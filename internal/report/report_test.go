package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func run(t *testing.T, root string) *scan.Report {
	t.Helper()
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{Root: root, Key: testutil.Key(), Rules: set, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func render(t *testing.T, fn func(io.Writer, *scan.Report) error, rep *scan.Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := fn(&b, rep); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNoSecretValuesInOutput(t *testing.T) {
	secrets := testutil.Secrets(t)
	rep := run(t, testutil.Projects())
	for name, fn := range map[string]func(io.Writer, *scan.Report) error{"text": report.Text, "json": report.JSON} {
		out := render(t, fn, rep)
		if len(out) < 500 {
			t.Errorf("%s output is suspiciously short (%d bytes)", name, len(out))
		}
		if leaked := testutil.Leaks(secrets, out); len(leaked) > 0 {
			t.Errorf("%s output contains fragments of fixture secrets: %v", name, leaked)
		}
	}

	// Control 1: a renderer that prints a matched value trips the check.
	leaky := func(w io.Writer, r *scan.Report) error {
		if err := report.Text(w, r); err != nil {
			return err
		}
		_, err := fmt.Fprintf(w, "  debug: token ends ...%s\n", secrets["linear"].Value[30:])
		return err
	}
	if leaked := testutil.Leaks(secrets, render(t, leaky, rep)); len(leaked) != 1 || leaked[0] != "linear" {
		t.Errorf("control: a leaky renderer was not caught (got %v)", leaked)
	}
	// Control 2: the check sees every fixture secret in the raw fixtures.
	var raw strings.Builder
	filepath.WalkDir(testutil.Projects(), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			raw.Write(b)
		}
		return nil
	})
	if got := len(testutil.Leaks(secrets, raw.String())); got != len(secrets) {
		t.Errorf("control: found %d of %d fixture secrets in the fixtures themselves", got, len(secrets))
	}
}

func TestTextReport(t *testing.T) {
	rep := run(t, testutil.Projects())
	out := render(t, report.Text, rep)
	short := testutil.Key().Sum(testutil.Secrets(t)["linear"].Value)[:8]
	for _, want := range []string{
		"offline, nothing left this machine",
		"10 sessions in 7 repos",
		"Not evaluated: 1 unparseable line,",
		"11 unique secrets in 7 of 10 sessions (70.0%)",
		"liveness not checked",
		"4 public-by-design keys (not counted)",
		"repo: /Users/dev/work/payments-service    2 secrets · 3 of 4 sessions",
		short + "  linear-api-key",
		"file read (.env), shell output, agent command",
		"MCP result (vault)",
		"  Fix: Stop the agent reading .env",
		"2 repos with no near misses found (2 sessions evaluated)",
		"Public by design (not near misses)",
		"supabase-anon-key",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q", want)
		}
	}
	// The full fingerprint stays in the JSON; the terminal shows 8 characters.
	if regexp.MustCompile(`[0-9a-f]{16}`).MatchString(out) {
		t.Error("text report shows more than a short fingerprint")
	}
	if t.Failed() {
		t.Logf("report:\n%s", out)
	}
}

// With nothing found the report says what was evaluated. It never says the
// machine is safe or clean.
func TestNothingFoundIsNotGreen(t *testing.T) {
	rep := run(t, testutil.Projects("-Users-dev-work-data-pipeline"))
	out := render(t, report.Text, rep)
	if !strings.Contains(out, "No near misses found in 1 session evaluated.") {
		t.Errorf("report:\n%s", out)
	}
	if !strings.Contains(out, "Not evaluated:") {
		t.Error("report does not say what was not evaluated")
	}
	lower := strings.ToLower(out)
	for _, banned := range []string{"safe", "clean", "no leak", "secure", "all clear"} {
		if strings.Contains(lower, banned) {
			t.Errorf("report claims %q", banned)
		}
	}
	// Control: the full fixture set does not print the nothing-found line.
	if strings.Contains(render(t, report.Text, run(t, testutil.Projects())), "No near misses found") {
		t.Error("control: nothing-found line printed although secrets were found")
	}
}

func TestJSONReport(t *testing.T) {
	rep := run(t, testutil.Projects())
	var doc struct {
		SchemaVersion int `json:"schema_version"`
		Fingerprint   struct {
			Scheme string `json:"scheme"`
			KeyID  string `json:"key_id"`
		} `json:"fingerprint"`
		NotEvaluated map[string]any `json:"not_evaluated"`
		Summary      struct {
			UniqueSecrets int    `json:"unique_secrets"`
			Liveness      string `json:"liveness"`
		} `json:"summary"`
		Repos []struct {
			Name          string `json:"name"`
			SessionsTotal int    `json:"sessions_total"`
			Fix           *struct {
				ID, Text string
			} `json:"fix"`
			NearMisses []struct {
				Fingerprint string   `json:"fingerprint"`
				Type        string   `json:"type"`
				Rules       []string `json:"rules"`
				Sources     []string `json:"sources"`
			} `json:"near_misses"`
			PublicByDesign []json.RawMessage `json:"public_by_design"`
		} `json:"repos"`
	}
	out := render(t, report.JSON, rep)
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("output is not one JSON document: %v", err)
	}
	if doc.SchemaVersion != 1 || doc.Fingerprint.Scheme != "hmac-sha256/v1" || doc.Fingerprint.KeyID == "" {
		t.Errorf("header: %+v", doc)
	}
	if doc.Summary.UniqueSecrets != 11 || doc.Summary.Liveness != "not_checked" {
		t.Errorf("summary: %+v", doc.Summary)
	}
	if _, ok := doc.NotEvaluated["unparseable_lines"]; !ok {
		t.Error("not_evaluated lacks unparseable_lines")
	}
	if len(doc.Repos) != 7 {
		t.Fatalf("repos: %d, want 7 (repos with nothing found are listed too)", len(doc.Repos))
	}
	first := doc.Repos[0]
	if first.Name != "/Users/dev/work/integrations" || len(first.NearMisses) != 5 || first.Fix == nil {
		t.Errorf("first repo: %+v", first)
	}
	for _, nm := range first.NearMisses {
		if len(nm.Fingerprint) != 64 || nm.Type == "" || len(nm.Rules) == 0 || len(nm.Sources) == 0 {
			t.Errorf("near miss: %+v", nm)
		}
	}
	// Empty lists are [], not null, so consumers need no nil checks.
	if strings.Contains(out, `"near_misses": null`) || strings.Contains(out, `"public_by_design": null`) {
		t.Error("an empty list is rendered as null")
	}
}

// token returns a synthetic GitHub token, built at run time so no key-shaped
// literal sits in the source. Each seed gives a different one.
func token(seed uint32) string {
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := []byte("ghp_")
	for i := 0; i < 36; i++ {
		seed = seed*1664525 + 1013904223
		b = append(b, alnum[(seed>>16)%uint32(len(alnum))])
	}
	return string(b)
}

// Names taken from a transcript (the working directory, the project folder,
// tool and MCP server names, the session file) can hold a credential. No
// report may print one.
func TestNoSecretValuesInLabels(t *testing.T) {
	type names struct{ cwd, folder, server, quietServer, tool, session string }
	write := func(n names, body string) string {
		root := t.TempDir()
		dir := filepath.Join(root, n.folder)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		line := func(v any) string {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return string(b) + "\n"
		}
		use := func(id, name string) string {
			return line(map[string]any{"type": "assistant", "cwd": n.cwd, "timestamp": "2026-11-02T10:00:00Z", "message": map[string]any{"role": "assistant",
				"content": []any{map[string]any{"type": "tool_use", "id": id, "name": name, "input": map[string]any{"q": "status"}}}}})
		}
		result := func(id, text string) string {
			return line(map[string]any{"type": "user", "cwd": n.cwd, "timestamp": "2026-11-02T10:00:01Z", "message": map[string]any{"role": "user",
				"content": []any{map[string]any{"type": "tool_result", "tool_use_id": id, "content": text}}}})
		}
		text := use("t1", "mcp__"+n.server+"__query") + result("t1", body) +
			use("t2", "mcp__"+n.quietServer+"__run") + use("t3", n.tool)
		if err := os.WriteFile(filepath.Join(dir, n.session+".jsonl"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return root
	}
	// What the MCP result holds: a near miss, so the repo and the server
	// are named in the report.
	body := "DEPLOY_TOKEN=" + token(1) + "\n"

	bad := names{
		cwd: "/Users/dev/work/app-" + token(2), folder: "-Users-dev-work-app-" + strings.ReplaceAll(token(2), "_", "-"),
		server: token(3), quietServer: token(4), tool: token(5), session: token(6),
	}
	var hidden []string
	for seed := uint32(1); seed <= 6; seed++ {
		hidden = append(hidden, token(seed)[4:])
	}
	leaks := func(out string) (n int) {
		for _, v := range hidden {
			for i := 0; i+8 <= len(v); i++ {
				if strings.Contains(out, v[i:i+8]) {
					n++
					break
				}
			}
		}
		return n
	}
	check := func(root string) {
		t.Helper()
		rep := run(t, root)
		// The one in the MCP result; a working directory that holds a
		// credential is a second.
		if rep.Summary.UniqueSecrets < 1 {
			t.Fatal("the near miss in the MCP result was not found")
		}
		for name, fn := range map[string]func(io.Writer, *scan.Report) error{
			"text":         report.Text,
			"text-verbose": func(w io.Writer, r *scan.Report) error { return report.TextWithOptions(w, r, report.TextOptions{Verbose: true}) },
			"json":         report.JSON,
		} {
			out := render(t, fn, rep)
			if n := leaks(out); n > 0 {
				t.Errorf("%s output holds fragments of %d credentials that were in labels", name, n)
			}
			if !strings.Contains(out, "[redacted]") {
				t.Errorf("%s output does not say that a label was redacted", name)
			}
		}
	}
	check(write(bad, body))
	// With no working directory in the transcript, the folder is the label.
	noCwd := bad
	noCwd.cwd = ""
	check(write(noCwd, body))

	// Control 1: the check sees all six credentials in the transcript folder.
	var raw strings.Builder
	root := write(bad, body)
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		raw.WriteString(path + "\n")
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(path)
			raw.Write(b)
		}
		return nil
	})
	if got := leaks(raw.String()); got != len(hidden) {
		t.Errorf("control: found %d of %d credentials in the transcript itself", got, len(hidden))
	}
	// Control 2: ordinary names are printed as they are.
	plain := names{cwd: "/Users/dev/work/app", folder: "-Users-dev-work-app", server: "vault", quietServer: "tracker", tool: "Deploy", session: "s1"}
	rep := run(t, write(plain, body))
	out := render(t, func(w io.Writer, r *scan.Report) error {
		return report.TextWithOptions(w, r, report.TextOptions{Verbose: true})
	}, rep)
	for _, want := range []string{"repo: /Users/dev/work/app ", "MCP result (vault)", "mcp__tracker", "Deploy"} {
		if !strings.Contains(out, want) {
			t.Errorf("control: text report lacks %q", want)
		}
	}
	js := render(t, report.JSON, rep)
	for _, want := range []string{`"-Users-dev-work-app"`, `"vault"`, `"mcp__tracker"`, `"Deploy"`, `"s1"`} {
		if !strings.Contains(js, want) {
			t.Errorf("control: JSON report lacks %s", want)
		}
	}
	if strings.Contains(out+js, "[redacted]") {
		t.Error("control: an ordinary label was redacted")
	}
	if t.Failed() {
		t.Logf("control report:\n%s", out)
	}
}

func TestLocateReport(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	fp := testutil.Key().Sum(secrets["linear"].Value)
	locRep, err := scan.Locate(context.Background(), scan.Options{Root: testutil.Projects(), Key: testutil.Key(), Rules: set, Version: "test"}, fp[:8])
	if err != nil {
		t.Fatal(err)
	}

	var textBuf, jsonBuf bytes.Buffer
	if err := report.LocateText(&textBuf, locRep); err != nil {
		t.Fatal(err)
	}
	if err := report.LocateJSON(&jsonBuf, locRep); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"text": textBuf.String(), "json": jsonBuf.String()} {
		if leaked := testutil.Leaks(secrets, out); len(leaked) > 0 {
			t.Errorf("locate %s leaked secrets: %v", name, leaked)
		}
	}
	if !strings.Contains(textBuf.String(), fp[:8]) || !strings.Contains(textBuf.String(), ".jsonl:") {
		t.Errorf("locate text missing expected fields:\n%s", textBuf.String())
	}
	if !json.Valid(jsonBuf.Bytes()) {
		t.Errorf("locate json invalid:\n%s", jsonBuf.String())
	}

	// Zero-match locate report must not use green/safe language.
	empty, err := scan.Locate(context.Background(), scan.Options{Root: testutil.Projects(), Key: testutil.Key(), Rules: set, Version: "test"}, "00000000")
	if err != nil {
		t.Fatal(err)
	}
	var emptyBuf bytes.Buffer
	if err := report.LocateText(&emptyBuf, empty); err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(emptyBuf.String())
	for _, banned := range []string{"safe", "clean", "no leak", "secure", "all clear"} {
		if strings.Contains(lower, banned) {
			t.Errorf("empty locate report claims %q", banned)
		}
	}
}

func TestLocalSettingsReport(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(`{"permissions":{"allow":["Bash(curl -H 'Authorization: Bearer `+lin+`')"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects("-Users-dev-work-data-pipeline"),
		RepoDir: repoDir,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, report.Text, rep)
	js := render(t, report.JSON, rep)
	if !strings.Contains(out, "Local Claude settings") || !strings.Contains(out, "linear-api-key") || !strings.Contains(out, "permissions.allow[0]") {
		t.Errorf("text report missing local settings section:\n%s", out)
	}
	if !strings.Contains(js, `"local_settings"`) {
		t.Errorf("json report missing local_settings:\n%s", js)
	}
	for name, s := range map[string]string{"text": out, "json": js} {
		if leaked := testutil.Leaks(secrets, s); len(leaked) > 0 {
			t.Errorf("%s leaked secrets: %v", name, leaked)
		}
	}
	// Tracked file with no secrets must warn without using banned green words.
	rep.LocalSettings.NearMisses = nil
	rep.LocalSettings.GitStatus = "tracked"
	trackedOut := render(t, report.Text, rep)
	if !strings.Contains(trackedOut, "tracked in git") {
		t.Errorf("tracked warning missing:\n%s", trackedOut)
	}
	lower := strings.ToLower(trackedOut)
	for _, banned := range []string{"safe", "clean", "no leak", "secure", "all clear"} {
		if strings.Contains(lower, banned) {
			t.Errorf("tracked settings report claims %q", banned)
		}
	}

	// Unreadable + tracked must still surface tracked git status.
	rep.LocalSettings.Unreadable = true
	unreadableOut := render(t, report.Text, rep)
	if !strings.Contains(unreadableOut, "could not be read") || !strings.Contains(unreadableOut, "tracked") {
		t.Errorf("unreadable tracked settings missing expected warning:\n%s", unreadableOut)
	}

	// Unknown git status must not be hidden.
	rep.LocalSettings.Unreadable = false
	rep.LocalSettings.GitStatus = "unknown"
	unknownOut := render(t, report.Text, rep)
	if !strings.Contains(unknownOut, "tracking status was not evaluated") {
		t.Errorf("unknown git status note missing:\n%s", unknownOut)
	}

	// Control characters / ANSI escape sequences in keys and labels are sanitized.
	rep.LocalSettings.GitStatus = "untracked"
	rep.LocalSettings.NearMisses = []scan.SettingsFinding{{
		Fingerprint: "abcdef0123456789",
		Type:        "github-pat",
		Keys:        []string{"env.\x1b[31mEVIL\x1b[0m"},
		Occurrences: 1,
	}}
	sanitizedOut := render(t, report.Text, rep)
	if strings.Contains(sanitizedOut, "\x1b") {
		t.Errorf("ANSI escape sequence leaked into terminal report: %q", sanitizedOut)
	}

	// LocateText renders NotEvaluated, collision note, and (public) suffix.
	var locBuf bytes.Buffer
	err = report.LocateText(&locBuf, &scan.LocateReport{
		Query:       "abcdef",
		Fingerprint: scan.KeyInfo{KeyID: "k1"},
		Matched:     []string{"abcdef01", "abcdef02"},
		Locations: []scan.Location{{
			Fingerprint: "abcdef01",
			Type:        "supabase-anon-key",
			Public:      true,
			File:        "/tmp/\x1b[31mtest.jsonl",
			Line:        3,
			Source:      "typed",
		}},
		NotEvaluated: scan.LocateNotEvaluated{
			UnparseableLines:   2,
			UnreadableFiles:    1,
			UnreadableSettings: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	locText := locBuf.String()
	for _, want := range []string{"Not evaluated:", "2 unparseable lines", "1 unreadable file or folder", "unreadable .claude/settings.local.json", "more than one fingerprint", "(public)"} {
		if !strings.Contains(locText, want) {
			t.Errorf("LocateText missing %q:\n%s", want, locText)
		}
	}
	if strings.Contains(locText, "\x1b") {
		t.Errorf("ANSI escape sequence leaked into LocateText: %q", locText)
	}

	// Concise default text omits zero Not-evaluated counters and verbose parser
	// telemetry; Verbose prints full comma-formatted parser counts.
	big := &scan.Report{
		Fingerprint: scan.KeyInfo{KeyID: "k1"},
		Scanned: scan.Scanned{
			Sessions:    1083,
			Repos:       275,
			ToolCalls:   111585,
			ToolResults: 111579,
			TextUnits:   map[string]int{"typed": 21431, "file_read": 30209, "shell_output": 90940, "mcp_result": 35758},
		},
		Summary: scan.Summary{SessionsEvaluated: 1080, SessionsTotal: 1083},
	}
	conciseOut := render(t, report.Text, big)
	if !strings.Contains(conciseOut, "1,083 sessions in 275 repos") || strings.Contains(conciseOut, "Text scanned:") || strings.Contains(conciseOut, "0 unparseable") {
		t.Errorf("concise report format unexpected:\n%s", conciseOut)
	}
	verboseOut := render(t, func(w io.Writer, r *scan.Report) error {
		return report.TextWithOptions(w, r, report.TextOptions{Verbose: true})
	}, big)
	for _, want := range []string{"1,083 sessions in 275 repos", "21,431 typed", "111,585 tool calls", "111,579 tool results", "30,209 file read", "90,940 shell", "35,758 MCP pieces"} {
		if !strings.Contains(verboseOut, want) {
			t.Errorf("comma formatting missing %q:\n%s", want, verboseOut)
		}
	}

	// LocateText deduplicates same-line "other" rows, hides redundant session UUID
	// when filename already equals <session>.jsonl, and suppresses redundant "claims: exp=none".
	var dedupBuf bytes.Buffer
	err = report.LocateText(&dedupBuf, &scan.LocateReport{
		Query:          "all",
		All:            true,
		IncludeContext: true,
		Fingerprint:    scan.KeyInfo{KeyID: "k1"},
		Matched:        []string{"deadbeef01234567"},
		Locations: []scan.Location{
			{
				Fingerprint: "deadbeef01234567",
				Type:        "jwt",
				Expiry:      "no_expiry",
				File:        "~/.claude/projects/-app/abc-123.jsonl",
				Line:        42,
				SessionID:   "abc-123",
				Source:      "agent_command",
				Claims:      "exp=none",
				Context:     "token=[REDACTED]",
				Occurrences: 1,
			},
			{
				Fingerprint: "deadbeef01234567",
				Type:        "jwt",
				Expiry:      "no_expiry",
				File:        "~/.claude/projects/-app/abc-123.jsonl",
				Line:        42,
				SessionID:   "abc-123",
				Source:      "other",
				Claims:      "exp=none",
				Context:     "token=[REDACTED]",
				Occurrences: 1,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dedupText := dedupBuf.String()
	if strings.Contains(dedupText, "2. ") || strings.Contains(dedupText, "session abc-123") || strings.Contains(dedupText, "claims:") {
		t.Errorf("LocateText failed to declutter duplicate/redundant fields:\n%s", dedupText)
	}

	// LocateText --locate all --context: grouped, capped with "+N more", claims/context shown, zero secrets leaked.
	locAll, err := scan.Locate(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		Key:     testutil.Key(),
		Rules:   set,
		Context: true,
		Version: "test",
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	var allBuf bytes.Buffer
	if err := report.LocateText(&allBuf, locAll); err != nil {
		t.Fatal(err)
	}
	allText := allBuf.String()
	for _, want := range []string{"all findings", "claims:", "context:", "[REDACTED]", "more location", "Keep output local"} {
		if !strings.Contains(allText, want) {
			t.Errorf("LocateText all --context missing %q:\n%s", want, allText)
		}
	}
	if leaked := testutil.Leaks(secrets, allText); len(leaked) > 0 {
		t.Errorf("LocateText all --context leaked secrets: %v", leaked)
	}

	// Styling respects CLICOLOR_FORCE and NO_COLOR.
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("NO_COLOR", "")
	var colorBuf bytes.Buffer
	if err := report.LocateText(&colorBuf, locAll); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(colorBuf.String(), "\x1b[") {
		t.Error("expected ANSI styling when CLICOLOR_FORCE=1 and NO_COLOR is unset")
	}
	t.Setenv("NO_COLOR", "1")
	var noColorBuf bytes.Buffer
	if err := report.LocateText(&noColorBuf, locAll); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noColorBuf.String(), "\x1b[") {
		t.Error("ANSI escape leaked when NO_COLOR=1")
	}
}

func TestPostureGroupingAndSemanticColors(t *testing.T) {
	rep := &scan.Report{
		Fingerprint: scan.KeyInfo{KeyID: "0eea2f5c"},
		Scanned:     scan.Scanned{Agent: "claude-code", Sessions: 2, Repos: 1},
		Summary:     scan.Summary{SessionsEvaluated: 2, SessionsTotal: 2},
		Posture: &scan.PostureReport{
			FilesChecked: []string{".mcp.json", ".claude/settings.json"},
			MCPServers: []scan.PostureMCP{
				{Name: "linear", Kind: "stdio", Scope: "project", Package: "@acme/linear-mcp", Version: "1.2", HasPlaintextSecret: true},
			},
			Guardrails: []scan.GuardrailCheck{
				{ID: "env-deny-rules", Status: "missing", Detail: "no .env read deny rule"},
				{ID: "sandbox-credential-masking", Status: "configured", Detail: "enabled in ~/.claude/settings.json"},
			},
		},
	}

	// Plain output: Guardrails must have its own heading, blank line separation
	// after MCP servers, and 4-space indented rows under both subheadings.
	plain := render(t, report.Text, rep)
	wantSection := "  Configured MCP servers (1)\n    linear  stdio  project  @acme/linear-mcp@1.2  plaintext secret in config\n\n  Guardrails (2)\n    env-deny-rules"
	if !strings.Contains(plain, wantSection) {
		t.Errorf("posture subsections not cleanly separated and indented:\n%s", plain)
	}

	// Color output: plaintext secret in config uses redBold (1;31), missing
	// guardrail uses amber (33), configured guardrail uses dim (2), and never
	// emits green (32).
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("NO_COLOR", "")
	colored := render(t, report.Text, rep)
	if !strings.Contains(colored, "\x1b[1;31mplaintext secret in config\x1b[0m") {
		t.Errorf("expected redBold for plaintext secret in config:\n%q", colored)
	}
	if !strings.Contains(colored, "\x1b[33mmissing\x1b[0m") {
		t.Errorf("expected amber for missing guardrail:\n%q", colored)
	}
	if !strings.Contains(colored, "\x1b[2mconfigured\x1b[0m") {
		t.Errorf("expected dim for configured guardrail:\n%q", colored)
	}
	if strings.Contains(colored, "\x1b[32m") || strings.Contains(colored, "\x1b[1;32m") {
		t.Errorf("report emitted green ANSI code (Rule 5 violation):\n%q", colored)
	}

	// Locate output compacts deep ~/.claude/projects paths and styles [REDACTED]
	// with cyanBold (1;36) rather than warning amber.
	var locBuf bytes.Buffer
	err := report.LocateText(&locBuf, &scan.LocateReport{
		Query:          "all",
		All:            true,
		IncludeContext: true,
		Fingerprint:    scan.KeyInfo{KeyID: "0eea2f5c"},
		Matched:        []string{"df44df0a00000000"},
		Locations: []scan.Location{{
			Fingerprint: "df44df0a00000000",
			Type:        "linear-api-key",
			File:        "~/.claude/projects/-Users-dev-work-payments-service/6893215c.jsonl",
			Line:        801,
			Source:      "file_read",
			FilePath:    ".env",
			Context:     "LINEAR_API_KEY=[REDACTED]",
			Occurrences: 1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	locOut := locBuf.String()
	if !strings.Contains(locOut, "~/.claude/.../6893215c.jsonl:801") {
		t.Errorf("expected compacted transcript path in LocateText:\n%s", locOut)
	}
	if !strings.Contains(locOut, "\x1b[1;36m[REDACTED]\x1b[0m") {
		t.Errorf("expected cyanBold [REDACTED] badge in LocateText:\n%q", locOut)
	}
}
