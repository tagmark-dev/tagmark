package scan_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func run(t testing.TB, root string) *scan.Report {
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

func repo(t testing.TB, rep *scan.Report, folder string) scan.Repo {
	t.Helper()
	for _, r := range rep.Repos {
		if r.Folder == folder {
			return r
		}
	}
	t.Fatalf("repo %s not in report", folder)
	return scan.Repo{}
}

// find returns the finding for a fixture secret, looked up by fingerprint.
func find(t testing.TB, list []scan.Finding, secret string) *scan.Finding {
	t.Helper()
	s, ok := testutil.Secrets(t)[secret]
	if !ok {
		t.Fatalf("no fixture secret %q", secret)
	}
	fp := testutil.Key().Sum(s.Value)
	for i := range list {
		if list[i].Fingerprint == fp {
			return &list[i]
		}
	}
	return nil
}

func must(t testing.TB, list []scan.Finding, secret string) scan.Finding {
	t.Helper()
	f := find(t, list, secret)
	if f == nil {
		t.Fatalf("%s: not reported", secret)
	}
	return *f
}

// One provider token, seen eleven times under two rules in three sessions,
// is one finding.
func TestDedupeAcrossRulesAndSessions(t *testing.T) {
	r := repo(t, run(t, testutil.Projects()), "-Users-dev-work-payments-service")
	if r.Name != "/Users/dev/work/payments-service" {
		t.Errorf("repo name %q, want the recorded working directory", r.Name)
	}
	if r.SessionsTotal != 4 || r.SessionsAffected != 3 {
		t.Errorf("sessions: %d affected of %d, want 3 of 4", r.SessionsAffected, r.SessionsTotal)
	}
	f := must(t, r.NearMisses, "linear")
	if f.Type != "linear-api-key" {
		t.Errorf("type %s, want the provider rule, not the curl wrapper", f.Type)
	}
	if want := []string{"curl-auth-header", "linear-api-key"}; !reflect.DeepEqual(f.Rules, want) {
		t.Errorf("rules %v, want %v", f.Rules, want)
	}
	if f.Sessions != 3 || len(f.SessionIDs) != 3 {
		t.Errorf("sessions %d, want 3", f.Sessions)
	}
	// 11, not 14: a curl command matched by two rules counts once, and the
	// app's local copy of each tool result is not scanned.
	if f.Occurrences != 11 {
		t.Errorf("occurrences %d, want 11", f.Occurrences)
	}
	if want := []string{"file_read", "shell_output", "agent_command"}; !reflect.DeepEqual(f.Sources, want) {
		t.Errorf("sources %v, want %v", f.Sources, want)
	}
	if want := []string{".env"}; !reflect.DeepEqual(f.Files, want) {
		t.Errorf("files %v, want %v", f.Files, want)
	}
	if f.FirstSeen != "2026-11-02" || f.LastSeen != "2026-11-09" {
		t.Errorf("seen %s to %s, want 2026-11-02 to 2026-11-09", f.FirstSeen, f.LastSeen)
	}
	// Control: a different token in the same repo is a second finding, so
	// the merge above is not over-merging.
	if len(r.NearMisses) != 2 {
		t.Fatalf("near misses: %d, want 2", len(r.NearMisses))
	}
	if g := must(t, r.NearMisses, "github_typed"); g.Type != "github-pat" || g.Sessions != 1 || !reflect.DeepEqual(g.Sources, []string{"typed"}) {
		t.Errorf("control finding: %+v", g)
	}
	if r.Fix == nil || r.Fix.ID != "deny-file-reads" || !strings.Contains(r.Fix.Text, "Read(./.env)") || !strings.Contains(r.Fix.Text, "rotate") {
		t.Errorf("fix: %+v", r.Fix)
	}
}

func TestPublicByDesignIsNotCounted(t *testing.T) {
	rep := run(t, testutil.Projects())
	r := repo(t, rep, "-Users-dev-work-mobile-app")
	want := map[string]string{
		"supabase_anon":        "supabase-anon-key",
		"supabase_publishable": "supabase-publishable-key",
		"firebase_web":         "firebase-web-api-key",
		"stripe_publishable":   "stripe-publishable-key",
	}
	if len(r.PublicByDesign) != len(want) {
		t.Errorf("public-by-design keys: %d, want %d", len(r.PublicByDesign), len(want))
	}
	for secret, typ := range want {
		if f := must(t, r.PublicByDesign, secret); f.Type != typ {
			t.Errorf("%s: type %s, want %s", secret, f.Type, typ)
		}
		if find(t, r.NearMisses, secret) != nil {
			t.Errorf("%s is counted as a near miss", secret)
		}
	}
	if rep.Summary.PublicByDesign != 4 {
		t.Errorf("summary public_by_design = %d, want 4", rep.Summary.PublicByDesign)
	}
	// Control: the service-role key is a near miss, and the only one.
	if len(r.NearMisses) != 1 {
		t.Fatalf("near misses: %d, want 1", len(r.NearMisses))
	}
	f := must(t, r.NearMisses, "supabase_service")
	if f.Type != "supabase-service-role-key" || f.Expiry != "not_expired" {
		t.Errorf("service-role key: type %s expiry %s", f.Type, f.Expiry)
	}
	if r.SessionsAffected != 1 {
		t.Errorf("sessions affected %d, want 1", r.SessionsAffected)
	}
}

func TestNoiseAndJoinedCommandsReportNothing(t *testing.T) {
	rep := run(t, testutil.Projects())
	for _, folder := range []string{"-Users-dev-work-data-pipeline", "-Users-dev-work-infra-tools"} {
		r := repo(t, rep, folder)
		if len(r.NearMisses) != 0 || len(r.PublicByDesign) != 0 || r.SessionsAffected != 0 || r.Fix != nil {
			t.Errorf("%s: %+v", folder, r)
		}
		if r.SessionsTotal != 1 {
			t.Errorf("%s: sessions %d, want 1 (evaluated, nothing found)", folder, r.SessionsTotal)
		}
	}
}

func TestSecretAlsoInRepoFile(t *testing.T) {
	secrets := testutil.Secrets(t)
	r := repo(t, run(t, testutil.Projects()), "-Users-dev-work-deploy-scripts")
	f := must(t, r.NearMisses, "github_ctx")
	if f.Type != "github-pat" || !reflect.DeepEqual(f.Sources, []string{"shell_output"}) {
		t.Errorf("finding: %+v", f)
	}
	if r.Fix == nil || r.Fix.ID != "mask-shell-credentials" {
		t.Errorf("fix: %+v", r.Fix)
	}
	// The fixture is valid: the repo file really holds the same value.
	file, err := os.ReadFile(testutil.RepoFile("deploy-scripts", "release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(file), secrets["github_ctx"].Value) {
		t.Fatal("fixture repo file does not contain the secret")
	}
	t.Run("context to code", func(t *testing.T) {
		t.Skip("context-to-code is deferred (v1): scan does not yet flag a near-miss fingerprint that appears in a repo file")
	})
}

func TestSourcesPerSecret(t *testing.T) {
	r := repo(t, run(t, testutil.Projects()), "-Users-dev-work-integrations")
	cases := []struct{ secret, typ, source string }{
		{"npm_file", "npm-access-token", "file_read"},
		{"gitlab_shell", "gitlab-pat", "shell_output"},
		{"digitalocean_mcp", "digitalocean-pat", "mcp_result"},
		{"huggingface_typed", "huggingface-access-token", "typed"},
		{"doppler_command", "doppler-api-token", "agent_command"},
	}
	if len(r.NearMisses) != len(cases) {
		t.Errorf("near misses: %d, want %d", len(r.NearMisses), len(cases))
	}
	for _, c := range cases {
		f := must(t, r.NearMisses, c.secret)
		if f.Type != c.typ || !reflect.DeepEqual(f.Sources, []string{c.source}) {
			t.Errorf("%s: type %s sources %v, want %s [%s]", c.secret, f.Type, f.Sources, c.typ, c.source)
		}
	}
	if f := must(t, r.NearMisses, "npm_file"); !reflect.DeepEqual(f.Files, []string{".npmrc"}) {
		t.Errorf("npm_file files %v, want [.npmrc]", f.Files)
	}
	if f := must(t, r.NearMisses, "digitalocean_mcp"); !reflect.DeepEqual(f.MCPServers, []string{"vault"}) {
		t.Errorf("digitalocean_mcp servers %v, want [vault]", f.MCPServers)
	}
}

func TestEdgeCases(t *testing.T) {
	rep := run(t, testutil.Projects())
	r := repo(t, rep, "-Users-dev-work-edge-cases")
	if r.SessionsTotal != 1 || r.SessionsAffected != 1 {
		t.Errorf("sessions: %d affected of %d, want 1 of 1", r.SessionsAffected, r.SessionsTotal)
	}
	// A secret in a line type we do not know is still found.
	if f := must(t, r.NearMisses, "gitlab_unknown_line"); !reflect.DeepEqual(f.Sources, []string{"other"}) {
		t.Errorf("unknown line: sources %v, want [other]", f.Sources)
	}
	// A secret in a subagent transcript belongs to the parent session.
	sub := must(t, r.NearMisses, "npm_subagent")
	main := must(t, r.NearMisses, "gitlab_unknown_line")
	if sub.Sessions != 1 || !reflect.DeepEqual(sub.SessionIDs, main.SessionIDs) {
		t.Errorf("subagent finding sessions %v, want the parent %v", sub.SessionIDs, main.SessionIDs)
	}
	// A set-aside copy of a session is not scanned twice.
	if find(t, r.NearMisses, "huggingface_orphan") != nil {
		t.Error("a set-aside transcript copy was scanned")
	}
	if len(r.NearMisses) != 2 {
		t.Errorf("near misses: %d, want 2", len(r.NearMisses))
	}
	// The cut-off line is reported as not evaluated, not ignored.
	if rep.NotEvaluated.UnparseableLines != 1 || rep.NotEvaluated.SetAsideCopies != 1 {
		t.Errorf("not evaluated: %+v", rep.NotEvaluated)
	}
}

func TestSummary(t *testing.T) {
	rep := run(t, testutil.Projects())
	s := rep.Summary
	if s.UniqueSecrets != 11 || s.SessionsTotal != 10 || s.SessionsAffected != 7 || s.PublicByDesign != 4 || s.Liveness != "not_checked" {
		t.Errorf("summary: %+v, want 11 unique secrets, 7 of 10 sessions, 4 public", s)
	}
	if rep.Scanned.Repos != 7 || rep.Scanned.Files != 11 || rep.Scanned.First == nil {
		t.Errorf("scanned: %+v", rep.Scanned)
	}
	if rep.Fingerprint.KeyID != testutil.Key().ID() {
		t.Error("report does not name the fingerprint key")
	}
	// Results do not depend on worker scheduling.
	again := run(t, testutil.Projects())
	rep.Scanned.DurationMS, again.Scanned.DurationMS = 0, 0
	if !reflect.DeepEqual(rep, again) {
		t.Error("two runs over the same fixtures gave different reports")
	}
}

// A missing folder is an error, never an empty report: silence is not green.
func TestMissingRootIsAnError(t *testing.T) {
	set, _ := rules.Default()
	_, err := scan.Run(context.Background(), scan.Options{Root: filepath.Join(t.TempDir(), "nope"), Key: testutil.Key(), Rules: set})
	if err == nil {
		t.Fatal("scanning a folder that does not exist returned a report")
	}
}

// A session the parser recognises nothing in (say, after a transcript format
// change) is reported as not evaluated. It must not count toward "no near
// misses found in N sessions".
func TestSessionWithoutRecognisedTextIsNotEvaluated(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "-work-app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Valid JSON, but none of the shapes the parser knows.
	unknown := `{"kind":"turn","cwd":"/work/app","payload":{"body":"some text the model saw"}}` + "\n"
	known := `{"type":"user","cwd":"/work/app","message":{"role":"user","content":"please run the tests"}}` + "\n"
	for name, body := range map[string]string{"a.jsonl": unknown, "b.jsonl": known} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep := run(t, root)
	if rep.NotEvaluated.SessionsWithoutText != 1 || rep.Summary.SessionsEvaluated != 1 || rep.Summary.SessionsTotal != 2 {
		t.Errorf("without text %d, evaluated %d of %d; want 1, 1 of 2",
			rep.NotEvaluated.SessionsWithoutText, rep.Summary.SessionsEvaluated, rep.Summary.SessionsTotal)
	}
	if rep.Scanned.TextUnits["typed"] != 1 || rep.Scanned.TextUnits["other"] == 0 {
		t.Errorf("text units: %v", rep.Scanned.TextUnits)
	}
	// Control: every fixture session has recognised text.
	fixtures := run(t, testutil.Projects())
	if fixtures.NotEvaluated.SessionsWithoutText != 0 || fixtures.Summary.SessionsEvaluated != 10 {
		t.Errorf("control: fixtures: %d without text, %d evaluated", fixtures.NotEvaluated.SessionsWithoutText, fixtures.Summary.SessionsEvaluated)
	}
}

// A session where typed text is recognised but tool results are not is only
// partly read. Tool results are where most secrets appear, so it does not
// count as evaluated.
func TestSessionMissingToolResultsIsNotEvaluated(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "-work-app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	typed := `{"type":"user","message":{"role":"user","content":"please run the tests"}}` + "\n"
	call := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"go test ./..."}}]}}` + "\n"
	result := `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok all packages"}]}}` + "\n"
	// The result in a shape the parser does not know.
	moved := `{"type":"user","message":{"role":"user","content":[{"type":"tool_output","ref":"t1","body":"ok all packages"}]}}` + "\n"
	for name, body := range map[string]string{"partial.jsonl": typed + call + moved, "whole.jsonl": typed + call + result} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep := run(t, root)
	ne := rep.NotEvaluated
	if ne.SessionsMissingToolResults != 1 || ne.SessionsWithoutText != 0 || rep.Summary.SessionsEvaluated != 1 {
		t.Errorf("missing results %d, without text %d, evaluated %d; want 1, 0, 1",
			ne.SessionsMissingToolResults, ne.SessionsWithoutText, rep.Summary.SessionsEvaluated)
	}
	if rep.Scanned.ToolCalls != 2 || rep.Scanned.ToolResults != 1 || rep.Scanned.ToolResultsUnattributed != 0 {
		t.Errorf("scanned: %+v", rep.Scanned)
	}
	if got := rep.Scanned.ToolCallsWithoutResult; len(got) != 1 || got["Bash"] != 1 {
		t.Errorf("calls without result: %v, want Bash 1", got)
	}
	// Control: the fixtures have matched calls and results throughout.
	fixtures := run(t, testutil.Projects())
	if fixtures.NotEvaluated.SessionsMissingToolResults != 0 || fixtures.Scanned.ToolResults == 0 || fixtures.Scanned.ToolResultsUnattributed != 0 {
		t.Errorf("control: fixtures: %+v %+v", fixtures.NotEvaluated, fixtures.Scanned)
	}
}

// A long tool output that Claude Code saved to disk and the agent read back
// is not a repo file: no deny rule for it, and no path under ~/.claude shown.
func TestSavedToolOutputIsNotAFileRead(t *testing.T) {
	var secret string
	for _, s := range testutil.Secrets(t) {
		if strings.HasPrefix(s.Value, "lin_api_") {
			secret = s.Value
		}
	}
	if secret == "" {
		t.Fatal("no Linear key in the fixture manifest")
	}
	session := func(path string) string {
		call := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read","input":{"file_path":"` + path + `"}}]}}`
		// The same call written twice, as a resumed session does.
		result := `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"LINEAR=` + secret + `"}]}}`
		return call + "\n" + call + "\n" + result + "\n"
	}
	scanOne := func(path string) *scan.Report {
		root := t.TempDir()
		dir := filepath.Join(root, "-work-app")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), []byte(session(path)), 0o600); err != nil {
			t.Fatal(err)
		}
		return run(t, root)
	}
	rep := scanOne("/Users/dev/.claude/projects/-work-app/abc/tool-results/xyz.txt")
	if len(rep.Repos) != 1 || len(rep.Repos[0].NearMisses) != 1 {
		t.Fatalf("want one near miss, got %+v", rep.Repos)
	}
	nm := rep.Repos[0].NearMisses[0]
	if len(nm.Files) != 0 || len(nm.Sources) != 1 || nm.Sources[0] != "other" || rep.Repos[0].Fix.ID != "review-source" {
		t.Errorf("saved output: files %v, sources %v, fix %s", nm.Files, nm.Sources, rep.Repos[0].Fix.ID)
	}
	if rep.Scanned.ToolCalls != 1 || rep.Scanned.ToolResults != 1 || len(rep.Scanned.ToolCallsWithoutResult) != 0 {
		t.Errorf("a repeated call must count once: %+v", rep.Scanned)
	}
	// Control: an ordinary file is still a file read with a deny rule.
	ctl := scanOne(".env")
	if got := ctl.Repos[0]; got.NearMisses[0].Sources[0] != "file_read" || got.Fix.ID != "deny-file-reads" {
		t.Errorf("control: sources %v, fix %s", got.NearMisses[0].Sources, got.Fix.ID)
	}
}

// One login written with different shell quoting is one secret.
func TestCurlUserQuotingIsOneSecret(t *testing.T) {
	scanCmds := func(cmds ...string) *scan.Report {
		root := t.TempDir()
		dir := filepath.Join(root, "-work-app")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for i, c := range cmds {
			in, err := json.Marshal(map[string]string{"command": c})
			if err != nil {
				t.Fatal(err)
			}
			id := fmt.Sprintf("t%d", i)
			b.WriteString(`{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"` + id + `","name":"Bash","input":` + string(in) + `}]}}` + "\n")
			b.WriteString(`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + id + `","content":"ok"}]}}` + "\n")
		}
		if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return run(t, root)
	}
	const url = " https://staging.example.com/health"
	rep := scanCmds(
		"curl -s -u sitegate:Qv7mLx92TzRb"+url,
		"curl -s -u 'sitegate:Qv7mLx92TzRb'"+url,
		`curl -s -u "sitegate:Qv7mLx92TzRb"`+url,
		`curl -s --user "sitegate":"Qv7mLx92TzRb"`+url,
	)
	if rep.Summary.UniqueSecrets != 1 {
		t.Errorf("four spellings of one login: got %d unique secrets, want 1", rep.Summary.UniqueSecrets)
	}
	// Control: a different password is a different secret.
	ctl := scanCmds(
		"curl -s -u sitegate:Qv7mLx92TzRb"+url,
		"curl -s -u 'sitegate:Hd41pWn08KcY'"+url,
	)
	if ctl.Summary.UniqueSecrets != 2 {
		t.Errorf("control: got %d unique secrets, want 2", ctl.Summary.UniqueSecrets)
	}
}

// A Firebase web config makes its key public where it sits in the config.
// The same key somewhere else is still a near miss.
func TestPublicDoesNotSpreadToOtherCopies(t *testing.T) {
	web := testutil.Secrets(t)["firebase_web"].Value
	config := "const firebaseConfig = {\n  apiKey: \"" + web + "\",\n  authDomain: \"demo-app.firebaseapp.com\",\n};\n"
	scanTexts := func(sessions ...[]string) *scan.Report {
		root := t.TempDir()
		dir := filepath.Join(root, "-work-app")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for si, outputs := range sessions {
			var b strings.Builder
			for i, text := range outputs {
				out, err := json.Marshal(text)
				if err != nil {
					t.Fatal(err)
				}
				id := fmt.Sprintf("t%d", i)
				b.WriteString(`{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"` + id + `","name":"Bash","input":{"command":"make show"}}]}}` + "\n")
				b.WriteString(`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + id + `","content":` + string(out) + `}]}}` + "\n")
			}
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%d.jsonl", si)), []byte(b.String()), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return run(t, root)
	}
	bare := "GEOCODING_SERVER_KEY=" + web + "\n"
	for name, rep := range map[string]*scan.Report{
		"one session":  scanTexts([]string{config, bare}),
		"two sessions": scanTexts([]string{config}, []string{bare}),
		"other order":  scanTexts([]string{bare}, []string{config}),
	} {
		r := rep.Repos[0]
		if len(r.NearMisses) != 1 || len(r.PublicByDesign) != 0 || rep.Summary.UniqueSecrets != 1 || rep.Summary.PublicByDesign != 0 {
			t.Errorf("%s: %d near misses, %d public; want the key as one near miss", name, len(r.NearMisses), len(r.PublicByDesign))
			continue
		}
		if got := r.NearMisses[0].Type; got != "gcp-api-key" {
			t.Errorf("%s: type %s, want gcp-api-key: the public name must not label a near miss", name, got)
		}
	}
	// Control: seen only in its config, the key is public by design.
	ctl := scanTexts([]string{config}, []string{config})
	if r := ctl.Repos[0]; len(r.NearMisses) != 0 || len(r.PublicByDesign) != 1 || r.PublicByDesign[0].Type != "firebase-web-api-key" {
		t.Errorf("control: %d near misses, %d public", len(r.NearMisses), len(r.PublicByDesign))
	}
}

func TestWorktreeAndSubfolderRollup(t *testing.T) {
	base := t.TempDir()
	// Repo 1: main checkout + subfolder + linked worktree + linked worktree subfolder, with origin remote.
	mainDir := filepath.Join(base, "app")
	subDir := filepath.Join(mainDir, "packages", "api")
	wtDir := filepath.Join(base, "app-wt")
	wtSubDir := filepath.Join(wtDir, "packages", "api")
	gitDir := filepath.Join(mainDir, ".git")
	wtGitDir := filepath.Join(gitDir, "worktrees", "app-wt")
	for _, d := range []string{subDir, wtSubDir, wtGitDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/feat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Repo 2: local git repo with NO remote + linked worktree.
	localMain := filepath.Join(base, "local-only")
	localWT := filepath.Join(base, "local-only-wt")
	localGit := filepath.Join(localMain, ".git")
	localWTGit := filepath.Join(localGit, "worktrees", "wt1")
	for _, d := range []string{localMain, localWT, localWTGit} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(localWTGit, "HEAD"), []byte("ref: refs/heads/wt1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localWTGit, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localWT, ".git"), []byte("gitdir: "+localWTGit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Repo 3: unrelated directory.
	otherDir := filepath.Join(base, "other")
	if err := os.MkdirAll(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	gh := secrets["github_typed"].Value

	root := t.TempDir()
	writeSession := func(folder, name, cwd, filePath, secretVal string) {
		t.Helper()
		dir := filepath.Join(root, folder)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		line := func(v any) string {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return string(b) + "\n"
		}
		body := line(map[string]any{
			"type": "assistant", "cwd": cwd, "timestamp": "2026-11-02T10:00:00Z",
			"message": map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": "t1", "name": "Read", "input": map[string]any{"file_path": filePath}},
			}},
		}) + line(map[string]any{
			"type": "user", "cwd": cwd, "timestamp": "2026-11-02T10:00:01Z",
			"message": map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "KEY=" + secretVal},
			}},
		})
		if err := os.WriteFile(filepath.Join(dir, name+".jsonl"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeSession("-app", "s1", mainDir, filepath.Join(mainDir, ".env"), lin)
	// Subfolder reading a subfolder .env must keep repo-relative "packages/api/.env", not collapse to ".env".
	writeSession("-app-packages-api", "s2", subDir, filepath.Join(subDir, ".env"), lin)
	// Linked worktree subfolder reading worktree root .env must strip worktree root to ".env".
	writeSession("-app-wt-packages-api", "s3", wtSubDir, filepath.Join(wtDir, ".env"), lin)
	writeSession("-local-only", "s4", localMain, filepath.Join(localMain, ".env"), gh)
	writeSession("-local-only-wt", "s5", localWT, filepath.Join(localWT, ".env"), gh)
	writeSession("-other", "s6", otherDir, filepath.Join(otherDir, "README.md"), "no-secret-here")

	rep := run(t, root)
	if rep.Scanned.Repos != 3 || len(rep.Repos) != 3 {
		t.Fatalf("got %d repos (%d scanned), want 3 after worktree/subfolder rollup: %+v", len(rep.Repos), rep.Scanned.Repos, rep.Repos)
	}

	localMainReal, err := filepath.EvalSymlinks(localMain)
	if err != nil {
		localMainReal = localMain
	}
	var appRepo, localRepo *scan.Repo
	for i := range rep.Repos {
		switch rep.Repos[i].Name {
		case "github.com/acme/app":
			appRepo = &rep.Repos[i]
		case localMainReal:
			localRepo = &rep.Repos[i]
		}
	}
	if appRepo == nil {
		t.Fatalf("main repo github.com/acme/app not found in %+v", rep.Repos)
	}
	if appRepo.SessionsTotal != 3 || appRepo.SessionsAffected != 3 {
		t.Errorf("app sessions: %d affected of %d, want 3 of 3", appRepo.SessionsAffected, appRepo.SessionsTotal)
	}
	if len(appRepo.Folders) != 3 {
		t.Errorf("app folders: %v, want 3 rolled-up folders", appRepo.Folders)
	}
	wantFiles := []string{".env", "packages/api/.env"}
	if len(appRepo.NearMisses) != 1 || appRepo.NearMisses[0].Sessions != 3 || !reflect.DeepEqual(appRepo.NearMisses[0].Files, wantFiles) {
		t.Errorf("app near misses: %+v, want files %v", appRepo.NearMisses, wantFiles)
	}
	if appRepo.Fix == nil || !strings.Contains(appRepo.Fix.Text, "Read(./packages/api/.env)") {
		t.Errorf("app fix missing subfolder deny rule: %+v", appRepo.Fix)
	}

	if localRepo == nil {
		t.Fatalf("local repo %q not found in %+v", localMain, rep.Repos)
	}
	if localRepo.SessionsTotal != 2 || localRepo.SessionsAffected != 2 || len(localRepo.Folders) != 2 {
		t.Errorf("local repo rollup: sessions %d/%d folders %v", localRepo.SessionsAffected, localRepo.SessionsTotal, localRepo.Folders)
	}
}

func TestLocate(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	fp := testutil.Key().Sum(lin)
	prefix := fp[:8]

	rep, err := scan.Locate(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	}, prefix)
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if len(rep.Matched) != 1 || rep.Matched[0] != fp {
		t.Fatalf("matched %v, want [%s]", rep.Matched, fp)
	}
	if rep.NotEvaluated.UnparseableLines != 1 {
		t.Errorf("NotEvaluated.UnparseableLines = %d, want 1", rep.NotEvaluated.UnparseableLines)
	}
	if len(rep.Locations) == 0 {
		t.Fatal("expected at least one location")
	}
	seenSources := map[string]bool{}
	seenSessions := map[string]bool{}
	totalOcc := 0
	for _, loc := range rep.Locations {
		if loc.Line <= 0 || !strings.HasSuffix(loc.File, ".jsonl") {
			t.Errorf("unexpected location: %+v", loc)
		}
		if loc.Type != "linear-api-key" {
			t.Errorf("location type %q, want linear-api-key", loc.Type)
		}
		seenSources[loc.Source] = true
		seenSessions[loc.SessionID] = true
		totalOcc += loc.Occurrences
	}
	for _, src := range []string{"file_read", "shell_output", "agent_command"} {
		if !seenSources[src] {
			t.Errorf("Locate missed source %q (got %v)", src, seenSources)
		}
	}
	if len(seenSessions) != 3 || totalOcc != 11 {
		t.Errorf("Locate sessions=%d occ=%d, want 3 sessions and 11 occurrences", len(seenSessions), totalOcc)
	}
	// Rule 1: never leak any secret fragment in LocateReport.
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if leaked := testutil.Leaks(secrets, string(raw)); len(leaked) > 0 {
		t.Errorf("LocateReport leaked secret fragments: %v", leaked)
	}

	// Prefix validation rejects short or non-hex prefixes.
	for _, bad := range []string{"", "abc", "zzzzzzzz", strings.Repeat("a", 65)} {
		if _, err := scan.Locate(context.Background(), scan.Options{Root: testutil.Projects(), Key: testutil.Key(), Rules: set}, bad); err == nil {
			t.Errorf("Locate(%q) succeeded, want error", bad)
		}
	}
}

func TestLocateRedactsBoundaryRulesAndSubagentFolders(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	// Synthetic Stripe live key (built dynamically so no token literal sits in source).
	stripeKey := "sk_" + "live_" + "9X4mK2pQ7vR8wN3bT6yJ1cL5dF0hG2"
	root := t.TempDir()
	// Project folder holds a dashed spelling of the Stripe key; subagent file has NO cwd.
	folder := "-Users-dev-work-" + strings.ReplaceAll(stripeKey, "_", "-")
	dir := filepath.Join(root, folder)
	subDir := filepath.Join(dir, "s1", "subagents")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainLine, _ := json.Marshal(map[string]any{
		"type": "user", "cwd": "/Users/dev/work/" + stripeKey, "timestamp": "2026-11-02T10:00:00Z",
		"message": map[string]any{"role": "user", "content": "hello"},
	})
	if err := os.WriteFile(filepath.Join(dir, "s1.jsonl"), append(mainLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	// Subagent file omits cwd and its filename itself contains the Stripe key followed by ".jsonl".
	subLine, _ := json.Marshal(map[string]any{
		"type": "user", "timestamp": "2026-11-02T10:00:01Z",
		"message": map[string]any{"role": "user", "content": "LINEAR=" + lin},
	})
	if err := os.WriteFile(filepath.Join(subDir, stripeKey+".jsonl"), append(subLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	fp := testutil.Key().Sum(lin)
	rep, err := scan.Locate(context.Background(), scan.Options{Root: root, Key: testutil.Key(), Rules: set}, fp[:8])
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Locations) != 1 {
		t.Fatalf("locations: %d, want 1", len(rep.Locations))
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), stripeKey[8:24]) {
		t.Errorf("LocateReport leaked boundary-delimited secret from path/filename: %s", raw)
	}
	if !strings.Contains(string(raw), "[redacted]") {
		t.Errorf("expected redacted marker in LocateReport: %s", raw)
	}
}

func TestLocatePreservesParallelResultsAndPrivateOverride(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	web := secrets["firebase_web"].Value
	config := `const firebaseConfig = { apiKey: "` + web + `", authDomain: "demo.firebaseapp.com" };`
	bare := "GEOCODING_SERVER_KEY=" + web

	root := t.TempDir()
	dir := filepath.Join(root, "-work-app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b) + "\n"
	}
	body := line(map[string]any{
		"type": "assistant", "cwd": "/work/app",
		"message": map[string]any{"role": "assistant", "content": []any{
			map[string]any{"type": "tool_use", "id": "t1", "name": "Read", "input": map[string]any{"file_path": "firebase.js"}},
			map[string]any{"type": "tool_use", "id": "t2", "name": "Read", "input": map[string]any{"file_path": ".env"}},
		}},
	}) + line(map[string]any{
		"type": "user", "cwd": "/work/app",
		"message": map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": config + "\n" + bare},
			map[string]any{"type": "tool_result", "tool_use_id": "t2", "content": bare},
		}},
	})
	if err := os.WriteFile(filepath.Join(dir, "s1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fp := testutil.Key().Sum(web)
	rep, err := scan.Locate(context.Background(), scan.Options{Root: root, Key: testutil.Key(), Rules: set}, fp[:8])
	if err != nil {
		t.Fatal(err)
	}
	// Two distinct parallel file reads on line 2 must not collapse into one location.
	if len(rep.Locations) != 2 {
		t.Fatalf("locations = %d, want 2 parallel file_read locations: %+v", len(rep.Locations), rep.Locations)
	}
	for _, loc := range rep.Locations {
		if loc.Line != 2 || loc.Public || loc.Type != "gcp-api-key" {
			t.Errorf("location %+v: want line 2, Public=false, Type=gcp-api-key", loc)
		}
	}
}

func TestChooseFixPrefersKnownSourceOverOther(t *testing.T) {
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	gh := secrets["github_typed"].Value

	// Both secrets appear in an unknown line ("other"), while one enters via
	// typed input and one via shell output. "other" has count 2 vs 1 each, yet
	// chooseFix must pick the known entry source instead of review-source.
	root := t.TempDir()
	dir := filepath.Join(root, "-work-app")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := func(v any) string {
		b, _ := json.Marshal(v)
		return string(b) + "\n"
	}
	body := line(map[string]any{"type": "user", "cwd": "/work/app", "message": map[string]any{"role": "user", "content": "token " + gh}}) +
		line(map[string]any{"type": "assistant", "cwd": "/work/app", "message": map[string]any{"role": "assistant", "content": []any{
			map[string]any{"type": "tool_use", "id": "t1", "name": "Bash", "input": map[string]any{"command": "env"}},
		}}}) +
		line(map[string]any{"type": "user", "cwd": "/work/app", "message": map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "LINEAR=" + lin},
		}}}) +
		line(map[string]any{"type": "summary", "cwd": "/work/app", "text": gh + " " + lin})
	if err := os.WriteFile(filepath.Join(dir, "s1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := run(t, root)
	if len(rep.Repos) != 1 || rep.Repos[0].Fix == nil {
		t.Fatalf("unexpected repos: %+v", rep.Repos)
	}
	if rep.Repos[0].Fix.ID != "mask-shell-credentials" {
		t.Errorf("Fix.ID = %q, want mask-shell-credentials (other must not outvote known sources)", rep.Repos[0].Fix.ID)
	}

	// Control: when ONLY "other" is present, review-source points to --locate.
	root2 := t.TempDir()
	dir2 := filepath.Join(root2, "-work-other")
	if err := os.Mkdir(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	onlyOther := line(map[string]any{"type": "summary", "cwd": "/work/other", "text": lin})
	if err := os.WriteFile(filepath.Join(dir2, "s1.jsonl"), []byte(onlyOther), 0o600); err != nil {
		t.Fatal(err)
	}
	rep2 := run(t, root2)
	if rep2.Repos[0].Fix == nil || rep2.Repos[0].Fix.ID != "review-source" || !strings.Contains(rep2.Repos[0].Fix.Text, "tagmark scan --locate") {
		t.Errorf("control review-source fix: %+v", rep2.Repos[0].Fix)
	}
}

func TestLocateAllMultiPrefixAndContextRedaction(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	gh := secrets["github_typed"].Value
	svcJWT := secrets["supabase_service"].Value

	// 1. --locate all with --context over full fixtures finds all secrets and leaks none.
	allRep, err := scan.Locate(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		Key:     testutil.Key(),
		Rules:   set,
		Context: true,
		Version: "test",
	}, "all")
	if err != nil {
		t.Fatalf("Locate all: %v", err)
	}
	if !allRep.All || !allRep.IncludeContext || len(allRep.Matched) < 11 {
		t.Fatalf("Locate all header: all=%v ctx=%v matched=%d", allRep.All, allRep.IncludeContext, len(allRep.Matched))
	}
	sawClaims, sawContext := false, false
	for _, loc := range allRep.Locations {
		if loc.Context != "" {
			sawContext = true
			if !strings.Contains(loc.Context, "[REDACTED]") {
				t.Errorf("context snippet lacks [REDACTED]: %q", loc.Context)
			}
		}
		if loc.Claims != "" {
			sawClaims = true
			if !strings.Contains(loc.Claims, "iss=supabase") || strings.Contains(loc.Claims, "ref=") {
				t.Errorf("unexpected JWT claims: %q", loc.Claims)
			}
		}
	}
	if !sawContext || !sawClaims {
		t.Errorf("sawContext=%v sawClaims=%v, want both true", sawContext, sawClaims)
	}
	rawAll, _ := json.Marshal(allRep)
	if leaked := testutil.Leaks(secrets, string(rawAll)); len(leaked) > 0 {
		t.Errorf("Locate all --context leaked secrets: %v", leaked)
	}

	// 2. Comma-separated multi-prefix locate returns only requested fingerprints.
	linFP := testutil.Key().Sum(lin)
	ghFP := testutil.Key().Sum(gh)
	multiRep, err := scan.Locate(context.Background(), scan.Options{
		Root:  testutil.Projects(),
		Key:   testutil.Key(),
		Rules: set,
	}, linFP[:8]+", "+ghFP[:8])
	if err != nil {
		t.Fatalf("Locate multi: %v", err)
	}
	if len(multiRep.Matched) != 2 {
		t.Errorf("multi matched = %d, want 2: %v", len(multiRep.Matched), multiRep.Matched)
	}

	// 3. Adjacent and edge-clipped second secret on the same line MUST also be redacted!
	root := t.TempDir()
	dir := filepath.Join(root, "-work-edge")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Put gh starting ~55 bytes before lin so the tail of gh overlaps lin's 48-byte left margin!
	padding := strings.Repeat("x", 20)
	sameLine := "FIRST=" + gh + " " + padding + " SECOND=" + lin + " THIRD=" + svcJWT
	rawLine, _ := json.Marshal(map[string]any{
		"type": "user", "cwd": "/work/edge",
		"message": map[string]any{"role": "user", "content": sameLine},
	})
	if err := os.WriteFile(filepath.Join(dir, "s1.jsonl"), append(rawLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	clipRep, err := scan.Locate(context.Background(), scan.Options{
		Root:    root,
		Key:     testutil.Key(),
		Rules:   set,
		Context: true,
	}, linFP[:8])
	if err != nil {
		t.Fatal(err)
	}
	if len(clipRep.Locations) != 1 {
		t.Fatalf("locations = %d, want 1", len(clipRep.Locations))
	}
	ctxSnippet := clipRep.Locations[0].Context
	if !strings.Contains(ctxSnippet, "SECOND=[REDACTED]") {
		t.Errorf("expected SECOND=[REDACTED] in snippet: %q", ctxSnippet)
	}
	if leaked := testutil.Leaks(secrets, ctxSnippet); len(leaked) > 0 {
		t.Errorf("clipped adjacent secret leaked into context snippet %q: %v", ctxSnippet, leaked)
	}

	// Invalid multi-prefix queries are rejected.
	for _, bad := range []string{"", "abcdef,", ",abcdef", "abcdef,bad"} {
		if _, _, err := scan.ParseLocateQuery(bad); err == nil {
			t.Errorf("ParseLocateQuery(%q) succeeded, want error", bad)
		}
	}
}
