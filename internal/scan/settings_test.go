package scan_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func TestLocalSettingsScanAndLocate(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	gh := secrets["github_typed"].Value
	pub := secrets["supabase_anon"].Value

	// Empty transcripts root so we verify LocalSettings is reported cleanly on its own.
	emptyRoot := t.TempDir()
	repoDir := t.TempDir()
	subDir := filepath.Join(repoDir, "packages", "web")
	for _, d := range []string{filepath.Join(repoDir, ".claude"), filepath.Join(repoDir, ".git"), subDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	settingsJSON := "{\n" +
		"  \"permissions\": {\n" +
		"    \"allow\": [\n" +
		"      \"Bash(curl -H 'Authorization: Bearer " + lin + "' https://api.linear.app/graphql)\"\n" +
		"    ]\n" +
		"  },\n" +
		"  \"env\": {\n" +
		"    \"GITHUB_TOKEN\": \"" + gh + "\",\n" +
		"    \"SUPABASE_ANON\": \"" + pub + "\"\n" +
		"  }\n" +
		"}\n"
	settingsPath := filepath.Join(repoDir, ".claude", "settings.local.json")
	if err := os.WriteFile(settingsPath, []byte(settingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Scan from both repo root and a nested subfolder.
	for name, dir := range map[string]string{"root": repoDir, "subfolder": subDir} {
		t.Run(name, func(t *testing.T) {
			rep, err := scan.Run(context.Background(), scan.Options{
				Root:    emptyRoot,
				RepoDir: dir,
				Key:     testutil.Key(),
				Rules:   set,
				Version: "test",
			})
			if err != nil {
				t.Fatalf("scan.Run: %v", err)
			}
			ls := rep.LocalSettings
			if ls == nil {
				t.Fatal("LocalSettings is nil")
			}
			if ls.GitStatus != "untracked" {
				t.Errorf("GitStatus = %q, want untracked", ls.GitStatus)
			}
			if len(ls.NearMisses) != 2 {
				t.Fatalf("NearMisses = %d, want 2: %+v", len(ls.NearMisses), ls.NearMisses)
			}
			if len(ls.PublicByDesign) != 1 || ls.PublicByDesign[0].Type != "supabase-anon-key" {
				t.Errorf("PublicByDesign = %+v, want 1 supabase-anon-key", ls.PublicByDesign)
			}
			if ls.Fix == nil || ls.Fix.ID != "scrub-local-settings" {
				t.Errorf("Fix = %+v, want scrub-local-settings", ls.Fix)
			}
			byFP := map[string]scan.SettingsFinding{}
			for _, f := range ls.NearMisses {
				byFP[f.Fingerprint] = f
			}
			linFP := testutil.Key().Sum(lin)
			if f, ok := byFP[linFP]; !ok || f.Type != "linear-api-key" || len(f.Keys) != 1 || f.Keys[0] != "permissions.allow[0]" {
				t.Errorf("linear finding: %+v", f)
			}
			ghFP := testutil.Key().Sum(gh)
			if f, ok := byFP[ghFP]; !ok || f.Type != "github-pat" || len(f.Keys) != 1 || f.Keys[0] != "env.GITHUB_TOKEN" {
				t.Errorf("github finding: %+v", f)
			}
			// Rule 1: never leak secret values.
			raw, _ := json.Marshal(rep)
			if leaked := testutil.Leaks(secrets, string(raw)); len(leaked) > 0 {
				t.Errorf("Report leaked secrets: %v", leaked)
			}

			// --locate finds the secret in settings.local.json with exact line number.
			locRep, err := scan.Locate(context.Background(), scan.Options{
				Root:    emptyRoot,
				RepoDir: dir,
				Key:     testutil.Key(),
				Rules:   set,
				Version: "test",
			}, linFP[:8])
			if err != nil {
				t.Fatalf("scan.Locate: %v", err)
			}
			if len(locRep.Locations) != 1 {
				t.Fatalf("locations = %d, want 1: %+v", len(locRep.Locations), locRep.Locations)
			}
			loc := locRep.Locations[0]
			if loc.Source != "settings_local" || loc.Line != 4 || loc.FilePath != "permissions.allow[0]" {
				t.Errorf("location = %+v, want settings_local line 4 permissions.allow[0]", loc)
			}
			rawLoc, _ := json.Marshal(locRep)
			if leaked := testutil.Leaks(secrets, string(rawLoc)); len(leaked) > 0 {
				t.Errorf("LocateReport leaked secrets: %v", leaked)
			}
		})
	}
}

func TestLocalSettingsLabelDependentRulesAndBoundaryKeyRedaction(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	// Label-dependent Heroku UUID key inside valid JSON env map, plus a Stripe
	// key placed both as a parent JSON key and inside the repo directory name.
	herokuUUID := "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	stripeKey := "sk_" + "live_" + "9X4mK2pQ7vR8wN3bT6yJ1cL5dF0hG2"
	repoDir := filepath.Join(t.TempDir(), "repo-"+stripeKey)
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	content := "{\n" +
		"  \"env\": {\n" +
		"    \"HEROKU_API_KEY\": \"" + herokuUUID + "\"\n" +
		"  },\n" +
		"  \"" + stripeKey + "\": [\"placeholder\"]\n" +
		"}\n"
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    t.TempDir(),
		RepoDir: repoDir,
		Key:     testutil.Key(),
		Rules:   set,
	})
	if err != nil {
		t.Fatal(err)
	}
	ls := rep.LocalSettings
	if ls == nil || ls.Unparseable {
		t.Fatalf("LocalSettings = %+v, want parsed", ls)
	}
	types := map[string]bool{}
	for _, f := range ls.NearMisses {
		types[f.Type] = true
	}
	if !types["heroku-api-key"] {
		t.Errorf("label-dependent heroku-api-key was missed in valid JSON env: %+v", ls.NearMisses)
	}
	if !types["stripe-access-token"] {
		t.Errorf("stripe-access-token object key was missed: %+v", ls.NearMisses)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), herokuUUID[8:20]) || strings.Contains(string(raw), stripeKey[8:24]) {
		t.Errorf("Report leaked secret from env/key/path: %s", raw)
	}
}

func TestLocalSettingsRejectsSymlinkAndDeepJSON(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	gh := testutil.Secrets(t)["github_typed"].Value

	// Symlinked settings.local.json pointing outside the repo must not be read.
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte(`{"env":{"TOKEN":"`+gh+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repoDir, ".claude", "settings.local.json")); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{Root: t.TempDir(), RepoDir: repoDir, Key: testutil.Key(), Rules: set})
	if err != nil {
		t.Fatal(err)
	}
	if rep.LocalSettings == nil || !rep.LocalSettings.Unreadable || len(rep.LocalSettings.NearMisses) != 0 {
		t.Errorf("symlink settings: %+v, want Unreadable=true and 0 findings", rep.LocalSettings)
	}
	locRep, err := scan.Locate(context.Background(), scan.Options{Root: t.TempDir(), RepoDir: repoDir, Key: testutil.Key(), Rules: set}, testutil.Key().Sum(gh)[:8])
	if err != nil {
		t.Fatal(err)
	}
	if !locRep.NotEvaluated.UnreadableSettings || len(locRep.Locations) != 0 {
		t.Errorf("locate on symlink settings: %+v", locRep)
	}

	// Deeply nested JSON (>64 levels) and concatenated multi-document JSON
	// must be marked Unparseable without OOM and still fall back to raw scan.
	for name, body := range map[string]string{
		"deep":      strings.Repeat(`{"a":`, 80) + `"` + gh + `"` + strings.Repeat(`}`, 80),
		"multi-doc": `{"a":"ok"}{"b":"` + gh + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.MkdirAll(filepath.Join(d, ".claude"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, ".claude", "settings.local.json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			r, err := scan.Run(context.Background(), scan.Options{Root: t.TempDir(), RepoDir: d, Key: testutil.Key(), Rules: set})
			if err != nil {
				t.Fatal(err)
			}
			if r.LocalSettings == nil || !r.LocalSettings.Unparseable || len(r.LocalSettings.NearMisses) != 1 {
				t.Errorf("%s: got %+v, want Unparseable=true and 1 near miss", name, r.LocalSettings)
			}
		})
	}
}

func makeGitIndex(ver uint32, extended bool, paths []string, extraExtSig string) []byte {
	var b bytes.Buffer
	b.WriteString("DIRC")
	_ = binary.Write(&b, binary.BigEndian, ver)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(paths)))
	prev := ""
	for _, p := range paths {
		start := b.Len()
		b.Write(make([]byte, 60)) // stat + sha1
		flags := uint16(len(p))
		if ver >= 3 && extended {
			flags |= 0x4000
		}
		_ = binary.Write(&b, binary.BigEndian, flags)
		if ver >= 3 && extended {
			_ = binary.Write(&b, binary.BigEndian, uint16(0))
		}
		if ver == 4 {
			common := 0
			for common < len(prev) && common < len(p) && prev[common] == p[common] {
				common++
			}
			strip := len(prev) - common
			// Encode strip as git offset varint (single byte for small test values).
			b.WriteByte(byte(strip))
			b.WriteString(p[common:])
			b.WriteByte(0)
			prev = p
		} else {
			b.WriteString(p)
			b.WriteByte(0)
			for (b.Len()-start)%8 != 0 {
				b.WriteByte(0)
			}
		}
	}
	if extraExtSig != "" {
		b.WriteString(extraExtSig)
		_ = binary.Write(&b, binary.BigEndian, uint32(4))
		b.Write([]byte{1, 2, 3, 4})
	}
	// 20-byte SHA-1 checksum trailer.
	b.Write(make([]byte, 20))
	return b.Bytes()
}

func TestLocalSettingsGitTrackingAndIndexEdgeCases(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	gh := testutil.Secrets(t)["github_typed"].Value
	emptyRoot := t.TempDir()

	setupRepo := func(t *testing.T, indexBytes []byte, gitConfig string) string {
		t.Helper()
		repoDir := t.TempDir()
		for _, d := range []string{filepath.Join(repoDir, ".claude"), filepath.Join(repoDir, ".git")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(`{"env":{"TOKEN":"`+gh+`"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if indexBytes != nil {
			if err := os.WriteFile(filepath.Join(repoDir, ".git", "index"), indexBytes, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if gitConfig != "" {
			if err := os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte(gitConfig), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return repoDir
	}

	// v2, v3 (extended flags), and v4 (prefix compression) tracked & untracked.
	cases := []struct {
		name      string
		index     []byte
		config    string
		wantState string
	}{
		{"v2 tracked", makeGitIndex(2, false, []string{"README.md", ".claude/settings.local.json", "main.go"}, ""), "", "tracked"},
		{"v2 untracked", makeGitIndex(2, false, []string{"README.md", "main.go"}, ""), "", "untracked"},
		{"v3 extended tracked", makeGitIndex(3, true, []string{".claude/settings.local.json"}, ""), "", "tracked"},
		{"v4 tracked", makeGitIndex(4, false, []string{".claude/settings.json", ".claude/settings.local.json"}, ""), "", "tracked"},
		{"v4 untracked", makeGitIndex(4, false, []string{".claude/settings.json", "README.md"}, ""), "", "untracked"},
		{"split-index link ext", makeGitIndex(2, false, []string{"README.md"}, "link"), "", "unknown"},
		{"sparse-index sdir ext", makeGitIndex(2, false, []string{"README.md"}, "sdir"), "", "unknown"},
		{"sha256 repo", makeGitIndex(2, false, []string{"README.md"}, ""), "[extensions]\n\tobjectformat = sha256\n", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repoDir := setupRepo(t, tc.index, tc.config)
			rep, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: repoDir, Key: testutil.Key(), Rules: set})
			if err != nil {
				t.Fatal(err)
			}
			if rep.LocalSettings == nil || rep.LocalSettings.GitStatus != tc.wantState {
				t.Errorf("GitStatus = %+v, want %q", rep.LocalSettings, tc.wantState)
			}
		})
	}

	// Malformed v4 index with negative/overflow varint (10 high-bit bytes) must
	// return "unknown" and NEVER panic.
	t.Run("v4 varint overflow never panics", func(t *testing.T) {
		var bad bytes.Buffer
		bad.WriteString("DIRC")
		_ = binary.Write(&bad, binary.BigEndian, uint32(4))
		_ = binary.Write(&bad, binary.BigEndian, uint32(1))
		bad.Write(make([]byte, 62))
		bad.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})
		bad.WriteString("a\x00")
		bad.Write(make([]byte, 20))
		repoDir := setupRepo(t, bad.Bytes(), "")
		rep, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: repoDir, Key: testutil.Key(), Rules: set})
		if err != nil {
			t.Fatal(err)
		}
		if rep.LocalSettings == nil || rep.LocalSettings.GitStatus != "unknown" {
			t.Errorf("v4 overflow GitStatus = %+v, want unknown", rep.LocalSettings)
		}
	})

	// Empty gitdir: file and broken worktree pointer must return "unknown", not "untracked".
	for name, gitFile := range map[string]string{
		"empty gitdir":  "gitdir:\n",
		"broken gitdir": "gitdir: /nonexistent/path/to/worktree\n",
	} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			if err := os.MkdirAll(filepath.Join(d, ".claude"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, ".git"), []byte(gitFile), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, ".claude", "settings.local.json"), []byte(`{"env":{"TOKEN":"`+gh+`"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: d, Key: testutil.Key(), Rules: set})
			if err != nil {
				t.Fatal(err)
			}
			if rep.LocalSettings == nil || rep.LocalSettings.GitStatus != "unknown" {
				t.Errorf("%s GitStatus = %+v, want unknown", name, rep.LocalSettings)
			}
		})
	}

	// GIT_INDEX_FILE override returns "unknown".
	t.Run("GIT_INDEX_FILE override", func(t *testing.T) {
		repoDir := setupRepo(t, makeGitIndex(2, false, []string{".claude/settings.local.json"}, ""), "")
		t.Setenv("GIT_INDEX_FILE", "/tmp/other-index")
		rep, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: repoDir, Key: testutil.Key(), Rules: set})
		if err != nil {
			t.Fatal(err)
		}
		if rep.LocalSettings == nil || rep.LocalSettings.GitStatus != "unknown" {
			t.Errorf("GIT_INDEX_FILE GitStatus = %+v, want unknown", rep.LocalSettings)
		}
	})

	// Non-git directory and missing settings file.
	nonGit := t.TempDir()
	if err := os.MkdirAll(filepath.Join(nonGit, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonGit, ".claude", "settings.local.json"), []byte(`{"env":{"TOKEN":"`+gh+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: nonGit, Key: testutil.Key(), Rules: set})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.LocalSettings == nil || rep2.LocalSettings.GitStatus != "not_git" {
		t.Errorf("non-git GitStatus = %+v, want not_git", rep2.LocalSettings)
	}
	rep3, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: t.TempDir(), Key: testutil.Key(), Rules: set})
	if err != nil {
		t.Fatal(err)
	}
	if rep3.LocalSettings != nil {
		t.Errorf("expected nil LocalSettings when file is absent, got %+v", rep3.LocalSettings)
	}

	// Also verify against real `git init && git add` if git is installed.
	if gitPath, err := exec.LookPath("git"); err == nil {
		realRepo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(realRepo, ".claude"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realRepo, ".claude", "settings.local.json"), []byte(`{"permissions":{"allow":[]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(gitPath, "init", "-q")
		cmd.Dir = realRepo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, out)
		}
		add := exec.Command(gitPath, "add", "-f", ".claude/settings.local.json")
		add.Dir = realRepo
		if out, err := add.CombinedOutput(); err != nil {
			t.Fatalf("git add: %v %s", err, out)
		}
		repReal, err := scan.Run(context.Background(), scan.Options{Root: emptyRoot, RepoDir: realRepo, Key: testutil.Key(), Rules: set})
		if err != nil {
			t.Fatal(err)
		}
		if repReal.LocalSettings == nil || repReal.LocalSettings.GitStatus != "tracked" {
			t.Errorf("real git repo GitStatus = %+v, want tracked", repReal.LocalSettings)
		}
	}
}

func TestLocalSettingsMalformedStillScans(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	gh := testutil.Secrets(t)["github_typed"].Value
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Invalid JSON (trailing comma + unclosed brace) containing a secret.
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte("{\n  \"token\": \""+gh+"\",\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{Root: t.TempDir(), RepoDir: repoDir, Key: testutil.Key(), Rules: set})
	if err != nil {
		t.Fatal(err)
	}
	if rep.LocalSettings == nil || !rep.LocalSettings.Unparseable || len(rep.LocalSettings.NearMisses) != 1 {
		t.Errorf("malformed settings: %+v, want Unparseable=true and 1 near miss", rep.LocalSettings)
	}
}
