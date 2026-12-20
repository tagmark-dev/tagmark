package scan_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func TestCodexTranscriptScanAndLocate(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	linearKey := secrets["linear"].Value
	ghToken := secrets["github_ctx"].Value

	codexRoot := t.TempDir()
	dayDir := filepath.Join(codexRoot, "2026", "12", "18")
	if err := os.MkdirAll(dayDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rollout := strings.Join([]string{
		`{"timestamp":"2026-12-18T10:00:00Z","type":"session_meta","payload":{"id":"codex-sess-1","cwd":"/Users/dev/work/payments-service"}}`,
		`{"timestamp":"2026-12-18T10:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Use this Linear key: ` + linearKey + `"}]}}`,
		`{"timestamp":"2026-12-18T10:00:02Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"call_1","arguments":"{\"cmd\":\"env\"}"}}`,
		`{"timestamp":"2026-12-18T10:00:03Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call_1","output":"GITHUB_TOKEN=` + ghToken + `\n"}}`,
		`{"timestamp":"2026-12-18T10:00:04Z","type":"response_item","payload":{"type":"function_call","name":"mcp__vault__get_secret","call_id":"call_2","arguments":"{}"}}`,
		`{"timestamp":"2026-12-18T10:00:05Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call_2","output":"ok"}}`,
	}, "\n") + "\n"
	sessionFile := filepath.Join(dayDir, "rollout-2026-12-18T10-00-00-codex-sess-1.jsonl")
	if err := os.WriteFile(sessionFile, []byte(rollout), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Codex-only scan.
	rep, err := scan.Run(context.Background(), scan.Options{
		CodexRoot: codexRoot,
		Key:       testutil.Key(),
		Rules:     set,
		Version:   "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned.Agent != "codex" {
		t.Errorf("Agent = %q, want codex", rep.Scanned.Agent)
	}
	if rep.Summary.UniqueSecrets != 2 {
		t.Fatalf("UniqueSecrets = %d, want 2; repos=%+v", rep.Summary.UniqueSecrets, rep.Repos)
	}
	if len(rep.Repos) != 1 || rep.Repos[0].Name != "/Users/dev/work/payments-service" {
		t.Fatalf("unexpected repo rollup: %+v", rep.Repos)
	}
	byType := map[string][]string{}
	for _, nm := range rep.Repos[0].NearMisses {
		byType[nm.Type] = nm.Sources
	}
	if got := strings.Join(byType["linear-api-key"], ","); got != "typed" {
		t.Errorf("linear-api-key sources = %q, want typed", got)
	}
	if got := strings.Join(byType["github-pat"], ","); got != "shell_output" {
		t.Errorf("github-pat sources = %q, want shell_output", got)
	}

	// 2. Combined Claude Code + Codex scan rolls up into the same repo.
	combined, err := scan.Run(context.Background(), scan.Options{
		Root:      testutil.Projects(),
		CodexRoot: codexRoot,
		Key:       testutil.Key(),
		Rules:     set,
		Version:   "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if combined.Scanned.Agent != "claude-code, codex" {
		t.Errorf("combined Agent = %q, want claude-code, codex", combined.Scanned.Agent)
	}
	if combined.Scanned.Sessions != 11 {
		t.Errorf("combined Sessions = %d, want 11 (10 Claude + 1 Codex)", combined.Scanned.Sessions)
	}
	// Verify Codex session rolled into existing payments-service repo (no duplicate repo).
	if len(combined.Repos) != 7 {
		t.Errorf("combined Repos = %d, want 7 (Codex should merge into existing payments-service repo)", len(combined.Repos))
	}

	// 3. Locate works on Codex transcripts with redacted context and zero secret leakage.
	locRep, err := scan.Locate(context.Background(), scan.Options{
		CodexRoot: codexRoot,
		Key:       testutil.Key(),
		Rules:     set,
		Version:   "test",
		Context:   true,
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	if len(locRep.Locations) != 2 {
		t.Fatalf("expected 2 locate locations, got %+v", locRep.Locations)
	}

	var textBuf, combBuf, locBuf bytes.Buffer
	if err := report.Text(&textBuf, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.Text(&combBuf, combined); err != nil {
		t.Fatal(err)
	}
	if err := report.LocateText(&locBuf, locRep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "Codex transcripts") {
		t.Errorf("Codex header missing:\n%s", textBuf.String())
	}
	if !strings.Contains(combBuf.String(), "Claude Code & Codex transcripts") {
		t.Errorf("combined header missing:\n%s", combBuf.String())
	}
	if leaked := testutil.Leaks(secrets, textBuf.String()+combBuf.String()+locBuf.String()); len(leaked) > 0 {
		t.Fatalf("codex output leaked secret fragments: %v", leaked)
	}
}

func TestCodexLocalShellAndJSONOutputAndDedup(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	linearKey := secrets["linear"].Value
	ghToken := secrets["github_ctx"].Value

	realRoot := t.TempDir()
	// Session with local_shell_call + local_shell_call_output, raw JSON tool output,
	// Codex envelope wrapper, and exec_command_end with both aggregated_output and stdout.
	rollout := strings.Join([]string{
		`{"timestamp":"2026-12-18T11:00:00Z","type":"turn_context","payload":{"cwd":"/Users/dev/work/codex-only"}}`,
		`{"timestamp":"2026-12-18T11:00:01Z","type":"response_item","payload":{"type":"local_shell_call","call_id":"ls1","action":{"command":["env"]}}}`,
		`{"timestamp":"2026-12-18T11:00:02Z","type":"response_item","payload":{"type":"local_shell_call_output","call_id":"ls1","output":"{\"output\":\"LINEAR=` + linearKey + `\",\"metadata\":{\"exit_code\":0}}"}}`,
		`{"timestamp":"2026-12-18T11:00:03Z","type":"response_item","payload":{"type":"function_call","name":"read_file","call_id":"rf1","arguments":"{\"path\":\".env\"}"}}`,
		`{"timestamp":"2026-12-18T11:00:04Z","type":"response_item","payload":{"type":"function_call_output","call_id":"rf1","output":"{\"github_token\":\"` + ghToken + `\"}"}}`,
		`{"timestamp":"2026-12-18T11:00:05Z","type":"event_msg","payload":{"type":"exec_command_end","aggregated_output":"LINEAR=` + linearKey + `","stdout":"LINEAR=` + linearKey + `"}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(realRoot, "rollout-1.jsonl"), []byte(rollout), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlinked root directory must still descend into transcripts.
	linkRoot := filepath.Join(t.TempDir(), "codex-sessions-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatal(err)
	}

	rep, err := scan.Run(context.Background(), scan.Options{
		CodexRoot: linkRoot,
		Key:       testutil.Key(),
		Rules:     set,
		Version:   "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.NotEvaluated.SessionsMissingToolResults != 0 {
		t.Errorf("local_shell_call_output should count as answered; got SessionsMissingToolResults=%d", rep.NotEvaluated.SessionsMissingToolResults)
	}
	if rep.Summary.UniqueSecrets != 2 {
		t.Fatalf("UniqueSecrets = %d, want 2; repos=%+v", rep.Summary.UniqueSecrets, rep.Repos)
	}
	for _, nm := range rep.Repos[0].NearMisses {
		if nm.Type == "linear-api-key" && nm.Occurrences != 2 {
			// 1 from local_shell_call_output + 1 from exec_command_end (not 3!).
			t.Errorf("linear-api-key Occurrences = %d, want 2 (exec_command_end should not double-count stdout)", nm.Occurrences)
		}
		if nm.Type == "github-pat" && strings.Join(nm.Sources, ",") != "file_read" {
			t.Errorf("github-pat Sources = %v, want [file_read]", nm.Sources)
		}
	}
}
