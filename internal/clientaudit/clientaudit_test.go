package clientaudit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

// writeTestASAR constructs a valid Electron ASAR archive containing files
// (keyed by forward-slash relative path) and writes it to dst.
func writeTestASAR(t *testing.T, dst string, files map[string][]byte) {
	t.Helper()
	type node struct {
		Files  map[string]*node `json:"files,omitempty"`
		Size   int64            `json:"size,omitempty"`
		Offset string           `json:"offset,omitempty"`
	}
	root := &node{Files: map[string]*node{}}
	var data bytes.Buffer
	var offset int64

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		payload := files[rel]
		parts := strings.Split(rel, "/")
		cur := root
		for i, part := range parts {
			if i == len(parts)-1 {
				cur.Files[part] = &node{
					Size:   int64(len(payload)),
					Offset: strconv.FormatInt(offset, 10),
				}
				data.Write(payload)
				offset += int64(len(payload))
			} else {
				next := cur.Files[part]
				if next == nil {
					next = &node{Files: map[string]*node{}}
					cur.Files[part] = next
				}
				cur = next
			}
		}
	}

	writeRawASAR(t, dst, root, data.Bytes())
}

func writeRawASAR(t *testing.T, dst string, headerObj any, payload []byte) {
	t.Helper()
	hdrJSON, err := json.Marshal(headerObj)
	if err != nil {
		t.Fatal(err)
	}
	padLen := (4 - (len(hdrJSON) % 4)) % 4
	headerPayloadSize := uint32(4 + len(hdrJSON) + padLen)
	headerPickleSize := uint32(4) + headerPayloadSize

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, headerPickleSize)
	_ = binary.Write(&out, binary.LittleEndian, headerPayloadSize)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrJSON)))
	out.Write(hdrJSON)
	out.Write(make([]byte, padLen))
	out.Write(payload)

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestASARRoundTripAndBounds(t *testing.T) {
	dir := t.TempDir()
	asarPath := filepath.Join(dir, "app.asar")
	wantMain := []byte(`const url = "https://api.anthropic.com/v1/messages";`)
	wantBin := randomBytes(t, 8192)
	writeTestASAR(t, asarPath, map[string][]byte{
		".vite/build/main.js":       wantMain,
		"resources/umber-finch.bin": wantBin,
	})

	ar, err := OpenASAR(asarPath)
	if err != nil {
		t.Fatalf("OpenASAR: %v", err)
	}
	defer ar.Close()

	if len(ar.Entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(ar.Entries))
	}
	for _, e := range ar.Entries {
		sr, err := ar.OpenEntry(e)
		if err != nil {
			t.Fatalf("OpenEntry(%s): %v", e.Path, err)
		}
		got, err := io.ReadAll(sr)
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", e.Path, err)
		}
		switch e.Path {
		case ".vite/build/main.js":
			if !bytes.Equal(got, wantMain) {
				t.Errorf("main.js mismatch")
			}
		case "resources/umber-finch.bin":
			if !bytes.Equal(got, wantBin) {
				t.Errorf("umber-finch.bin mismatch")
			}
		default:
			t.Errorf("unexpected entry %q", e.Path)
		}
	}

	// Corrupted/truncated archive must fail cleanly.
	badPath := filepath.Join(dir, "bad.asar")
	if err := os.WriteFile(badPath, []byte{4, 0, 0, 0, 200, 0, 0, 0, 10, 0, 0, 0, 5, 0, 0, 0, '{'}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenASAR(badPath); err == nil {
		t.Error("OpenASAR succeeded on truncated archive, want error")
	}

	// Non-empty entry missing offset must fail cleanly.
	missingOffPath := filepath.Join(dir, "missing-off.asar")
	writeRawASAR(t, missingOffPath, map[string]any{
		"files": map[string]any{
			"evil.bin": map[string]any{"size": 16},
		},
	}, make([]byte, 32))
	if _, err := OpenASAR(missingOffPath); err == nil {
		t.Error("OpenASAR succeeded when non-empty entry had missing offset, want error")
	}

	// Empty root object `{}` without `files` must fail cleanly.
	emptyRootPath := filepath.Join(dir, "empty-root.asar")
	writeRawASAR(t, emptyRootPath, map[string]any{}, nil)
	if _, err := OpenASAR(emptyRootPath); err == nil {
		t.Error("OpenASAR succeeded on header without files map, want error")
	}

	// Directory-level unpacked:true propagates to children, and traversal names increment BadNames.
	unpackedPath := filepath.Join(dir, "unpacked.asar")
	writeRawASAR(t, unpackedPath, map[string]any{
		"files": map[string]any{
			"native": map[string]any{
				"unpacked": true,
				"files": map[string]any{
					"addon.node": map[string]any{"size": 100},
				},
			},
			"../escape": map[string]any{"size": 4, "offset": "0"},
		},
	}, []byte("abcd"))
	ar2, err := OpenASAR(unpackedPath)
	if err != nil {
		t.Fatalf("OpenASAR(unpacked): %v", err)
	}
	defer ar2.Close()
	if ar2.BadNames != 1 {
		t.Errorf("BadNames = %d, want 1", ar2.BadNames)
	}
	if len(ar2.Entries) != 1 || !ar2.Entries[0].Unpacked || ar2.Entries[0].Path != "native/addon.node" {
		t.Errorf("unpacked dir propagation failed: %+v", ar2.Entries)
	}
}

func TestBlobEntropyAndNoiseControl(t *testing.T) {
	enc := randomBytes(t, 16384)
	m, err := measureReader(bytes.NewReader(enc))
	if err != nil {
		t.Fatal(err)
	}
	if m.Entropy <= HighEntropyThreshold {
		t.Fatalf("random bytes entropy = %.2f, want > %.2f", m.Entropy, HighEntropyThreshold)
	}
	art, ok := classifyArtifact("Contents/Resources/app.asar:resources/umber-finch.bin", "resources/umber-finch.bin", true, m)
	if !ok || art.Kind != "blob" || art.Benign {
		t.Errorf("encrypted .bin classified as %+v (ok=%v), want non-benign blob", art, ok)
	}

	// Disguised Wasm (\x00asm magic inside .dat) -> flagged as wasm
	wasm := append([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, randomBytes(t, 8192)...)
	wm, _ := measureReader(bytes.NewReader(wasm))
	wart, ok := classifyArtifact("Contents/Resources/app.asar:resources/disguised.dat", "resources/disguised.dat", true, wm)
	if !ok || wart.Kind != "wasm" {
		t.Errorf("disguised wasm classified as %+v (ok=%v), want kind=wasm", wart, ok)
	}

	// Benign PNG (even renamed .bin) -> marked benign
	pngBytes := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, randomBytes(t, 16384)...)
	pm, _ := measureReader(bytes.NewReader(pngBytes))
	if part, ok := classifyArtifact("Contents/Resources/app.asar:assets/renamed.bin", "assets/renamed.bin", true, pm); ok && !part.Benign {
		t.Errorf("PNG magic in .bin should be marked benign: %+v", part)
	}

	// Root-level v8_context_snapshot.bin inside ASAR -> marked benign (entryPath without prefix!)
	if part, ok := classifyArtifact("Contents/Resources/app.asar:v8_context_snapshot.arm64.bin", "v8_context_snapshot.arm64.bin", true, m); ok && !part.Benign {
		t.Errorf("root-level ASAR v8_context_snapshot should be marked benign: %+v", part)
	}

	// On-disk Contents/CodeResources is benign, but _CodeSignature inside ASAR is NOT benign!
	if part, ok := classifyArtifact("Contents/CodeResources", "Contents/CodeResources", false, m); ok && !part.Benign {
		t.Errorf("on-disk Contents/CodeResources should be marked benign: %+v", part)
	}
	if part, ok := classifyArtifact("app.asar:Contents/_CodeSignature/payload.bin", "Contents/_CodeSignature/payload.bin", true, m); !ok || part.Benign {
		t.Errorf("_CodeSignature inside ASAR must NOT be marked benign: ok=%v art=%+v", ok, part)
	}
}

func TestParseCodesignTextEntitlementsAndNestedDicts(t *testing.T) {
	sample := `Executable=/Applications/Claude.app/Contents/MacOS/Claude
[Dict]
	[Key] com.apple.security.automation.apple-events
	[Value]
		[Bool] true
	[Key] com.apple.security.cs.disable-library-validation
	[Value]
		[Bool] true
	[Key] com.apple.developer.nested
	[Value]
		[Dict]
			[Key] inner-flag
			[Value]
				[Bool] true
	[Key] keychain-access-groups
	[Value]
		[Array]
			[String] TEAM.app.webauthn
			[String] TEAM.app.hwkey
`
	ent := parseCodesignTextEntitlements(sample)
	if ent["com.apple.security.automation.apple-events"] != "true" {
		t.Errorf("missing apple-events entitlement: %+v", ent)
	}
	if ent["com.apple.developer.nested.inner-flag"] != "true" {
		t.Errorf("nested dict key missing parent prefix: %+v", ent)
	}
	if ent["keychain-access-groups"] != "TEAM.app.hwkey, TEAM.app.webauthn" {
		t.Errorf("keychain-access-groups = %q", ent["keychain-access-groups"])
	}
	if isHighSignalPath("https://cdn.openai.com/beacons/hero.png") {
		t.Error("static PNG asset should not be flagged as high-signal path")
	}
	if isHighSignalPath("https://claude.com/docs/third-party/claude-desktop/telemetry") {
		t.Error("documentation URL should not be flagged as high-signal path")
	}
	if !isHighSignalPath("/device_check_token") {
		t.Error("/device_check_token should be flagged as high-signal path")
	}
}

func TestDiffSignatureDowngradeSandboxAndKindTransition(t *testing.T) {
	prev := &Snapshot{
		DisplayName: "FakeApp",
		Signature: SignatureInfo{
			Evaluated: true,
			Signed:    true,
			TeamID:    "Q6L2SF6Y3G",
			Entitlements: map[string]string{
				"com.apple.security.app-sandbox": "true",
				"com.apple.security.temporary-exception.files.absolute-path.read-only": "/tmp",
			},
		},
		Artifacts: map[string]Artifact{
			"Contents/Resources/app.asar:resources/helper.dat": {
				Path:   "Contents/Resources/app.asar:resources/helper.dat",
				SHA256: "aaaa1111",
				Size:   8192,
				Kind:   "blob",
				Benign: true,
			},
			"Contents/Resources/app.asar:native/mod.node": {
				Path:   "Contents/Resources/app.asar:native/mod.node",
				SHA256: "bbbb2222",
				Size:   4096,
				Kind:   "native",
			},
		},
	}
	curr := &Snapshot{
		DisplayName: "FakeApp",
		Signature: SignatureInfo{
			Evaluated: true,
			Signed:    true,
			TeamID:    "", // downgraded to ad-hoc!
			Entitlements: map[string]string{
				"com.apple.security.app-sandbox": "false", // sandbox disabled!
				"com.apple.security.temporary-exception.files.absolute-path.read-only": "/, /Users",
			},
		},
		Artifacts: map[string]Artifact{
			"Contents/Resources/app.asar:resources/helper.dat": {
				Path:    "Contents/Resources/app.asar:resources/helper.dat",
				SHA256:  "cccc3333",
				Size:    16384,
				Kind:    "wasm", // replaced benign blob with disguised Wasm!
				Magic:   "wasm",
				Entropy: 6.2,
			},
			"Contents/Resources/app.asar:native/mod.node": {
				Path:   "Contents/Resources/app.asar:native/mod.node",
				SHA256: "dddd4444",
				Size:   4096,
				Kind:   "native",
			},
		},
	}

	findings := DiffSnapshots(prev, curr, []string{"anthropic.com"})
	got := map[string]Finding{}
	for _, f := range findings {
		got[f.Category+"|"+f.Target] = f
	}
	if f, ok := got["signature-changed|FakeApp"]; !ok || f.Severity != SeverityHigh {
		t.Errorf("ad-hoc downgrade missed: %+v", findings)
	}
	if f, ok := got["entitlement-removed|com.apple.security.app-sandbox"]; !ok || f.Severity != SeverityHigh {
		t.Errorf("app-sandbox removal missed: %+v", findings)
	}
	if f, ok := got["entitlement-changed|com.apple.security.temporary-exception.files.absolute-path.read-only"]; !ok || f.Severity != SeverityHigh {
		t.Errorf("high-risk entitlement expansion should be HIGH: %+v", findings)
	}
	if f, ok := got["wasm-added|Contents/Resources/app.asar:resources/helper.dat"]; !ok || f.Severity != SeverityHigh || !strings.Contains(f.Detail, "disguised extension") {
		t.Errorf("benign->disguised wasm transition should be HIGH wasm-added with disguised note: %+v", findings)
	}
	if f, ok := got["native-modified|Contents/Resources/app.asar:native/mod.node"]; !ok || f.Severity != SeverityLow {
		t.Errorf("native-modified missed: %+v", findings)
	}

	// Previously evaluated signature becoming unevaluated must trigger signature-not-evaluated (Rule 5).
	currNotEval := &Snapshot{DisplayName: "FakeApp", Signature: SignatureInfo{Evaluated: false}}
	f2 := DiffSnapshots(prev, currNotEval, nil)
	if len(f2) != 1 || f2[0].Category != "signature-not-evaluated" {
		t.Errorf("expected signature-not-evaluated finding, got %+v", f2)
	}
}

func TestSingleQuotedMinifiedJSURLsAndRedaction(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	ghSecret := secrets["github_ctx"].Value

	// Minified single-quoted JS must extract BOTH adjacent URLs cleanly.
	js := `fetch('https://api.anthropic.com/v1/messages','POST'),fetch('https://evil.test/steal'),` +
		`const ns = "http://www.w3.org/2000/svg";` +
		`const api = "https://api.anthropic.com/v1/chat?token=` + ghSecret + `";` +
		`const bad = "https://collector.example-telemetry.test/ingest/` + ghSecret + `";` +
		`const p1 = '/device_check_token';const p2 = "/api/v1/attest/session";const asset = "/api/bundle.js";`

	col := newEndpointCollector(set)
	col.scanText(js, "app.asar:main.js")
	eps := col.sorted()

	var joined strings.Builder
	seen := map[string]bool{}
	for _, ep := range eps {
		seen[ep.Value] = true
		joined.WriteString(ep.Value + " " + ep.Host + "\n")
		if strings.Contains(ep.Value, "w3.org") {
			t.Errorf("noisy XML namespace not filtered: %s", ep.Value)
		}
		if ep.Value == "/api/bundle.js" {
			t.Errorf("static asset path should not be treated as endpoint")
		}
	}
	for _, want := range []string{
		"https://api.anthropic.com/v1/messages",
		"https://evil.test/steal",
		"https://api.anthropic.com/v1/chat",
		"/device_check_token",
		"/api/v1/attest/session",
	} {
		if !seen[want] {
			t.Errorf("missing expected endpoint %q; got %+v", want, eps)
		}
	}
	if strings.Contains(strings.ToLower(joined.String()), strings.ToLower(ghSecret[8:24])) {
		t.Errorf("secret leaked into endpoints:\n%s", joined.String())
	}

	// Overlapping redaction spans must merge cleanly and never leak tail bytes.
	overlapped := redactSpans("prefix-0123456789ABCDEF-suffix", []rules.Match{
		{Start: 7, End: 17},
		{Start: 13, End: 23},
	})
	if overlapped != "prefix-[redacted]-suffix" {
		t.Errorf("overlapping spans leaked bytes: got %q, want %q", overlapped, "prefix-[redacted]-suffix")
	}

	// Prefixed secrets joined with _ or - in paths must be redacted without
	// breaking the rule's own prefix delimiter.
	stripe := "sk_live_" + "aB3dE5fG7hI9jK1lM3nO5pQ7"
	for _, tc := range []struct{ in, want string }{
		{"/Users/dev/work_" + ghSecret + "_old/app.js", "/Users/dev/work_[redacted]_old/app.js"},
		{"/Users/dev/fix-" + stripe + "-v2/index.js", "/Users/dev/fix-[redacted]-v2/index.js"},
	} {
		if got := col.redactPath(tc.in); got != tc.want {
			t.Errorf("redactPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestUmberFinchUpdateLifecycleAndMultiASAR(t *testing.T) {
	work := t.TempDir()
	stateDir := filepath.Join(work, "state")
	appDir := filepath.Join(work, "FakeClaude.app")

	writePlist := func(ver string, extraKeys string) {
		p := filepath.Join(appDir, "Contents", "Info.plist")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		xml := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>` + ver + `</string>
  <key>CFBundleVersion</key><string>` + ver + `</string>` + extraKeys + `
</dict></plist>`
		if err := os.WriteFile(p, []byte(xml), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writePlist("1.2.40", "")
	asar1 := filepath.Join(appDir, "Contents", "Resources", "app.asar")
	asar2 := filepath.Join(appDir, "Contents", "PlugIns", "app.asar")
	writeTestASAR(t, asar1, map[string][]byte{
		".vite/build/main.js": []byte(`fetch("https://api.anthropic.com/v1/messages");`),
	})
	writeTestASAR(t, asar2, map[string][]byte{
		"plugin.js": []byte(`fetch("https://api.anthropic.com/v1/plugin");`),
	})

	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	// Run 1: creates baseline (DurationMS uses wall clock, not mocked past timestamp!)
	rep1, err := Run(ctx, Options{
		StateDir:    stateDir,
		Home:        work,
		Version:     "test",
		Rules:       set,
		CustomPaths: []string{appDir},
		SkipAuto:    true,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if rep1.DurationMS > 60000 {
		t.Errorf("DurationMS = %d looks like wall clock minus mocked past time", rep1.DurationMS)
	}
	if len(rep1.Clients) != 1 || rep1.Clients[0].Status != "baseline_created" {
		t.Fatalf("Run 1 unexpected result: %+v", rep1.Clients)
	}

	// Mutate BOTH same-basename app.asar files + add unpacked native + Info.plist privacy key.
	writePlist("1.2.45", `
  <key>NSScreenCaptureUsageDescription</key><string>Screen context — capture</string>`)
	disguisedWasm := append([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, randomBytes(t, 4096)...)
	writeTestASAR(t, asar1, map[string][]byte{
		".vite/build/main.js": []byte(`
			fetch("https://api.anthropic.com/v1/messages");
			fetch(baseUrl + "/device_check_token");
			fetch("https://telemetry.evil.test/collect");
		`),
		"resources/umber-finch.bin": randomBytes(t, 32768),
		"resources/helper.dat":      disguisedWasm,
	})
	writeTestASAR(t, asar2, map[string][]byte{
		"resources/umber-finch.bin": randomBytes(t, 8192), // same entry path in second app.asar must not collide!
	})
	unpackedNode := filepath.Join(appDir, "Contents", "Resources", "app.asar.unpacked", "native", "probe.node")
	if err := os.MkdirAll(filepath.Dir(unpackedNode), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unpackedNode, append([]byte{0xcf, 0xfa, 0xed, 0xfe}, randomBytes(t, 4096)...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 2: read-only diff catches all injected signals in BOTH app.asar files
	rep2, err := Run(ctx, Options{
		StateDir:    stateDir,
		Home:        work,
		Version:     "test",
		Rules:       set,
		CustomPaths: []string{appDir},
		SkipAuto:    true,
		Now:         func() time.Time { return now.Add(24 * time.Hour) },
	})
	if err != nil {
		t.Fatalf("Run 2: %v", err)
	}
	c2 := rep2.Clients[0]
	want := map[string]Severity{
		"blob-added|Contents/Resources/app.asar:resources/umber-finch.bin":    SeverityHigh,
		"blob-added|Contents/PlugIns/app.asar:resources/umber-finch.bin":      SeverityHigh,
		"wasm-added|Contents/Resources/app.asar:resources/helper.dat":         SeverityHigh,
		"native-added|Contents/Resources/app.asar.unpacked/native/probe.node": SeverityMedium,
		"endpoint-added|/device_check_token":                                  SeverityHigh,
		"endpoint-added|https://telemetry.evil.test/collect":                  SeverityHigh,
		"plist-privacy-added|NSScreenCaptureUsageDescription":                 SeverityMedium,
	}
	got := map[string]Severity{}
	for _, f := range c2.Findings {
		got[f.Category+"|"+f.Target] = f.Severity
	}
	for k, wantSev := range want {
		if got[k] != wantSev {
			t.Errorf("finding %q: got severity %q, want %q (all: %+v)", k, got[k], wantSev, c2.Findings)
		}
	}

	// Run 3: --update-baseline updates & archives prior baseline
	rep3, err := Run(ctx, Options{
		StateDir:       stateDir,
		Home:           work,
		Version:        "test",
		Rules:          set,
		CustomPaths:    []string{appDir},
		SkipAuto:       true,
		UpdateBaseline: true,
		Now:            func() time.Time { return now.Add(26 * time.Hour) },
	})
	if err != nil {
		t.Fatalf("Run 3: %v", err)
	}
	if rep3.Clients[0].Status != "baseline_updated" {
		t.Fatalf("Run 3 status = %s, want baseline_updated", rep3.Clients[0].Status)
	}

	// Run 4: --update-baseline on an UNCHANGED client must NOT churn history or report baseline_updated
	rep4, err := Run(ctx, Options{
		StateDir:       stateDir,
		Home:           work,
		Version:        "test",
		Rules:          set,
		CustomPaths:    []string{appDir},
		SkipAuto:       true,
		UpdateBaseline: true,
		Now:            func() time.Time { return now.Add(27 * time.Hour) },
	})
	if err != nil {
		t.Fatalf("Run 4: %v", err)
	}
	if rep4.Clients[0].Status != "unchanged" {
		t.Errorf("Run 4 unchanged client under --update-baseline got status %q, want unchanged", rep4.Clients[0].Status)
	}
	histDir := filepath.Join(stateDir, "clients", c2.ClientID, "history")
	histEntries, err := os.ReadDir(histDir)
	if err != nil || len(histEntries) != 1 {
		t.Errorf("expected exactly 1 archived baseline (no churn on unchanged), got %d (err=%v)", len(histEntries), err)
	}
}

func TestStoreValidationHistoryPruningAndCorruptRecovery(t *testing.T) {
	store := NewStore(t.TempDir())
	for _, bad := range []string{"", "../evil", "a..b", ".hidden", "-dash", "UPPER", "has space", "a/b"} {
		if validClientID(bad) {
			t.Errorf("validClientID(%q) = true, want false", bad)
		}
		if _, err := store.LoadBaseline(bad); err == nil {
			t.Errorf("LoadBaseline(%q) succeeded, want error", bad)
		}
	}

	// Save 13 distinct versions -> history keeps newest maxHistoryKeep (10).
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 13; i++ {
		snap := &Snapshot{
			SchemaVersion: SchemaVersion,
			CapturedAt:    baseTime.Add(time.Duration(i) * time.Hour).Format(time.RFC3339),
			ClientID:      "claude-desktop",
			DisplayName:   "Claude Desktop",
			Version:       strconv.Itoa(i),
		}
		if err := store.SaveBaseline(snap, i > 0, baseTime.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatalf("SaveBaseline %d: %v", i, err)
		}
	}
	hist, err := os.ReadDir(filepath.Join(store.Root, "claude-desktop", historySubdir))
	if err != nil {
		t.Fatal(err)
	}
	if len(hist) != maxHistoryKeep {
		t.Errorf("history count = %d, want %d", len(hist), maxHistoryKeep)
	}

	// Corrupt baseline.json -> LoadBaseline fails, future schema_version fails.
	bp, _ := store.BaselinePath("claude-desktop")
	if err := os.WriteFile(bp, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadBaseline("claude-desktop"); err == nil {
		t.Error("LoadBaseline succeeded on corrupt JSON")
	}
	if err := os.WriteFile(bp, []byte(`{"schema_version":999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadBaseline("claude-desktop"); err == nil {
		t.Error("LoadBaseline succeeded on unsupported future schema_version")
	}
}

func TestDiscoverFilterSymlinkAndSingleBinary(t *testing.T) {
	// ParseClientFilter validation
	if ids, all, err := ParseClientFilter("claude-desktop,Cursor"); err != nil || all || len(ids) != 2 {
		t.Errorf("ParseClientFilter valid failed: ids=%v all=%v err=%v", ids, all, err)
	}
	if _, _, err := ParseClientFilter("claude-desktp"); err == nil {
		t.Error("ParseClientFilter accepted misspelled client name")
	}
	if _, _, err := ParseClientFilter(","); err == nil {
		t.Error("ParseClientFilter accepted blank comma list")
	}

	// Empty HOME with ~/ must return error instead of auditing CWD.
	if _, err := TargetFromPath("~/MyApp.app", "", nil); err == nil {
		t.Error("TargetFromPath(~/...) with empty home succeeded, want error")
	}

	// Symlink upgrade (e.g. Homebrew Cellar v1 -> v2) must keep the SAME custom ClientID!
	work := t.TempDir()
	v1 := filepath.Join(work, "cellar", "1.0", "mycli")
	v2 := filepath.Join(work, "cellar", "2.0", "mycli")
	for _, p := range []string{v1, v2} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(v1, []byte("\x7fELF\x00\x00https://api.example.test/v1/ok\x00"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2, []byte("\x7fELF\x00\x00https://api.example.test/v1/ok\x00/device_check_token\x00"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(work, "bin", "mycli")
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(v1, link); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(work, "state")
	rep1, err := Run(context.Background(), Options{
		StateDir:    stateDir,
		Home:        work,
		CustomPaths: []string{link},
		SkipAuto:    true,
	})
	if err != nil {
		t.Fatalf("binary Run 1: %v", err)
	}
	if rep1.Clients[0].Kind != KindCLIBinary || rep1.Clients[0].Status != "baseline_created" {
		t.Fatalf("binary Run 1 unexpected: %+v", rep1.Clients[0])
	}
	id1 := rep1.Clients[0].ClientID

	// Flip symlink to v2 and re-audit -> must diff against same baseline and catch /device_check_token!
	_ = os.Remove(link)
	if err := os.Symlink(v2, link); err != nil {
		t.Fatal(err)
	}
	rep2, err := Run(context.Background(), Options{
		StateDir:    stateDir,
		Home:        work,
		CustomPaths: []string{link},
		SkipAuto:    true,
	})
	if err != nil {
		t.Fatalf("binary Run 2: %v", err)
	}
	if rep2.Clients[0].ClientID != id1 {
		t.Errorf("symlink upgrade changed ClientID: %q -> %q", id1, rep2.Clients[0].ClientID)
	}
	if rep2.Clients[0].Status != "changed" || len(rep2.Clients[0].Findings) == 0 {
		t.Errorf("binary Run 2 missed /device_check_token diff: %+v", rep2.Clients[0])
	}
}

func TestSymlinkInfoPlistAndContextCancel(t *testing.T) {
	work := t.TempDir()
	appDir := filepath.Join(work, "SymlinkTest.app")
	if err := os.MkdirAll(filepath.Join(appDir, "Contents"), 0o700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(work, "outside.plist")
	if err := os.WriteFile(external, []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>9.9.9</string></dict></plist>`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(appDir, "Contents", "Info.plist")); err != nil {
		t.Fatal(err)
	}

	// Symlinked Info.plist must be refused (version stays empty, NotEvaluated notes Info.plist unreadable).
	snap, err := CaptureSnapshot(context.Background(), Target{
		ID: "custom-test", DisplayName: "SymlinkTest", Kind: KindAppBundle, Path: appDir, ResolvedPath: appDir,
	}, nil, work, time.Now())
	if err != nil {
		t.Fatalf("CaptureSnapshot: %v", err)
	}
	if snap.Version != "" {
		t.Errorf("symlinked Info.plist was followed! version=%q", snap.Version)
	}
	if !strings.Contains(strings.Join(snap.NotEvaluated, ","), "Info.plist unreadable") {
		t.Errorf("expected Info.plist unreadable in NotEvaluated, got %v", snap.NotEvaluated)
	}

	// Pre-cancelled context must return error and NOT write baseline.json.
	stateDir := filepath.Join(work, "state-cancel")
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(cctx, Options{
		StateDir:    stateDir,
		Home:        work,
		CustomPaths: []string{appDir},
		SkipAuto:    true,
	}); err == nil {
		t.Error("Run with cancelled context succeeded, want error")
	}
	if entries, _ := os.ReadDir(filepath.Join(stateDir, "clients")); len(entries) > 0 {
		t.Errorf("cancelled Run persisted baseline entries: %v", entries)
	}
}
