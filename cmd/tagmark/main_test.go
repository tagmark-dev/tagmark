package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/hook"
	"github.com/tagmark-dev/tagmark/internal/state"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

// TestBinaryLeaksNoSecretValues builds the real binary, runs both output
// modes over the fixtures with HOME and TMPDIR pointed at empty folders, and
// then searches everything the run produced (stdout, stderr and every file
// written) for any 8-character fragment of any fixture secret.
func TestBinaryLeaksNoSecretValues(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	secrets := testutil.Secrets(t)
	work := t.TempDir()
	bin := filepath.Join(work, "tagmark")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	home, tmp := filepath.Join(work, "home"), filepath.Join(work, "tmp")
	for _, d := range []string{home, tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"HOME=" + home, "USERPROFILE=" + home, "TMPDIR=" + tmp, "TMP=" + tmp, "TEMP=" + tmp, "PATH=" + os.Getenv("PATH")}

	var all strings.Builder
	var linearFP string
	for _, args := range [][]string{
		{"scan", "--path", testutil.Projects(), "--repo", ""},
		{"scan", "--path", testutil.Projects(), "--repo", "", "--json"},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		cmd.Dir = work
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr.String())
		}
		if stdout.Len() < 500 {
			t.Errorf("%v: stdout is suspiciously short:\n%s", args, stdout.String())
		}
		if args[len(args)-1] == "--json" {
			if !json.Valid(stdout.Bytes()) {
				t.Errorf("%v: stdout is not valid JSON", args)
			}
			var doc struct {
				Repos []struct {
					NearMisses []struct {
						Fingerprint string `json:"fingerprint"`
						Type        string `json:"type"`
					} `json:"near_misses"`
				} `json:"repos"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &doc); err == nil {
				for _, r := range doc.Repos {
					for _, nm := range r.NearMisses {
						if nm.Type == "linear-api-key" && linearFP == "" {
							linearFP = nm.Fingerprint[:8]
						}
					}
				}
			}
		}
		all.WriteString(stdout.String())
		all.WriteString(stderr.String())
	}
	if linearFP == "" {
		t.Fatal("failed to extract linear-api-key fingerprint from scan --json output")
	}
	repoWithSettings := filepath.Join(work, "repo-settings")
	if err := os.MkdirAll(filepath.Join(repoWithSettings, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	settingsContent := `{"permissions":{"allow":["Bash(curl -H 'Authorization: Bearer ` + secrets["linear"].Value + `')"]}}`
	settingsFile := filepath.Join(repoWithSettings, ".claude", "settings.local.json")
	if err := os.WriteFile(settingsFile, []byte(settingsContent), 0o600); err != nil {
		t.Fatal(err)
	}
	mcpFile := filepath.Join(repoWithSettings, ".mcp.json")
	mcpContent := `{"mcpServers":{"gh":{"command":"npx","args":["-y","@acme/gh"],"env":{"GH_TOKEN":"` + secrets["github_ctx"].Value + `"}}}}`
	if err := os.WriteFile(mcpFile, []byte(mcpContent), 0o600); err != nil {
		t.Fatal(err)
	}
	codeFile := filepath.Join(repoWithSettings, "deploy.sh")
	if err := os.WriteFile(codeFile, []byte("export TOKEN="+secrets["github_ctx"].Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	codexDir := filepath.Join(work, "codex-sessions")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexFile := filepath.Join(codexDir, "rollout-test.jsonl")
	codexContent := `{"timestamp":"2026-12-18T10:00:00Z","type":"session_meta","payload":{"id":"c1","cwd":"` + filepath.ToSlash(repoWithSettings) + `"}}` + "\n" +
		`{"timestamp":"2026-12-18T10:00:01Z","type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"key ` + secrets["linear"].Value + `"}]}}` + "\n"
	if err := os.WriteFile(codexFile, []byte(codexContent), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings},
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings, "--json"},
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings, "--locate", linearFP},
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings, "--locate", linearFP, "--json"},
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings, "--locate", "all", "--context"},
		{"scan", "--path", testutil.Projects(), "--codex-path", codexDir, "--repo", repoWithSettings, "--locate", "all", "--context", "--json"},
	} {
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		cmd.Dir = work
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, stderr.String())
		}
		if stdout.Len() < 100 {
			t.Errorf("%v: stdout is suspiciously short:\n%s", args, stdout.String())
		}
		if args[len(args)-1] == "--json" && !json.Valid(stdout.Bytes()) {
			t.Errorf("%v: stdout is not valid JSON", args)
		}
		if strings.Contains(strings.Join(args, " "), "--locate") && !strings.Contains(stdout.String(), "settings.local.json") {
			t.Errorf("%v: expected settings.local.json location in locate output:\n%s", args, stdout.String())
		}
		all.WriteString(stdout.String())
		all.WriteString(stderr.String())
	}

	// Everything written to disk. The only file expected is the key.
	var written []string
	err := filepath.WalkDir(work, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || path == bin || path == settingsFile || path == mcpFile || path == codeFile || path == codexFile {
			return err
		}
		written = append(written, strings.TrimPrefix(path, work))
		b, err := os.ReadFile(path)
		all.Write(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(string(filepath.Separator), "home", ".config", "tagmark", "fingerprint.key")
	if len(written) != 1 || written[0] != key {
		t.Errorf("files written: %v, want only %s", written, key)
	}
	if leaked := testutil.Leaks(secrets, all.String()); len(leaked) > 0 {
		t.Errorf("output or written files contain fragments of fixture secrets: %v", leaked)
	}
	// Control: the same search does find the secrets where they really
	// are, so a clean result above means something.
	fixture, err := os.ReadFile(testutil.RepoFile("deploy-scripts", "release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if leaked := testutil.Leaks(secrets, string(fixture)); len(leaked) != 1 || leaked[0] != "github_ctx" {
		t.Errorf("control: the search missed a secret in a fixture file (got %v)", leaked)
	}
}

func TestExitCodes(t *testing.T) {
	t.Setenv("TAGMARK_HOME", t.TempDir())
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", ""}, &out, &errOut); code != 0 {
		t.Errorf("scan with findings exited %d, want 0: %s", code, errOut.String())
	}
	if code := run(ctx, []string{"scan", "--path", filepath.Join(t.TempDir(), "missing"), "--repo", ""}, &out, &errOut); code != 1 {
		t.Errorf("scan of a missing folder exited %d, want 1", code)
	}
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", filepath.Join(t.TempDir(), "missing-repo")}, &out, &errOut); code != 1 {
		t.Errorf("scan with missing --repo exited %d, want 1", code)
	}
	if code := run(ctx, []string{"scan", "--locate", "bad"}, &out, &errOut); code != 2 {
		t.Errorf("invalid --locate exited %d, want 2", code)
	}
	if code := run(ctx, []string{"scan", "--context"}, &out, &errOut); code != 2 {
		t.Errorf("--context without --locate exited %d, want 2", code)
	}
	if code := run(ctx, []string{"scan", "--nope"}, &out, &errOut); code != 2 {
		t.Errorf("bad flag exited %d, want 2", code)
	}
	if code := run(ctx, []string{"version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "(rules: gitleaks ") || strings.Contains(out.String(), "without generic-api-key") {
		t.Errorf("version output: code=%d out=%q", code, out.String())
	}
	if code := run(ctx, nil, &out, &errOut); code != 2 {
		t.Errorf("no command exited %d, want 2", code)
	}
}

func TestIgnoreCommandEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	ctx := context.Background()
	secrets := testutil.Secrets(t)

	// Run initial scan to obtain linear's fingerprint under this temp home's key.
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", "", "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("initial scan exited %d: %s", code, errOut.String())
	}
	var doc struct {
		Summary struct {
			UniqueSecrets int `json:"unique_secrets"`
		} `json:"summary"`
		Repos []struct {
			NearMisses []struct {
				Fingerprint string `json:"fingerprint"`
				Type        string `json:"type"`
			} `json:"near_misses"`
		} `json:"repos"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	var linFP string
	for _, r := range doc.Repos {
		for _, nm := range r.NearMisses {
			if nm.Type == "linear-api-key" {
				linFP = nm.Fingerprint[:8]
			}
		}
	}
	if linFP == "" || doc.Summary.UniqueSecrets != 11 {
		t.Fatalf("unexpected initial scan: unique=%d linFP=%q", doc.Summary.UniqueSecrets, linFP)
	}

	// Refuse a reason that contains a credential.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"ignore", linFP, "--reason", "pasted " + secrets["github_typed"].Value}, &out, &errOut); code != 2 {
		t.Errorf("ignore with secret in reason exited %d, want 2: %s", code, errOut.String())
	}

	// Add ignore with flags AFTER positional fingerprint.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"ignore", linFP, "--reason", "synthetic unit test fixture"}, &out, &errOut); code != 0 {
		t.Fatalf("ignore add exited %d: %s", code, errOut.String())
	}

	// List ignore entries (text + JSON).
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"ignore"}, &out, &errOut); code != 0 {
		t.Fatalf("ignore list exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), linFP) || !strings.Contains(out.String(), "synthetic unit test fixture") {
		t.Errorf("ignore list missing entry:\n%s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"ignore", "--json"}, &out, &errOut); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("ignore --json failed: code=%d err=%s out=%s", code, errOut.String(), out.String())
	}

	// Scan now reports 10 unique secrets and notes 1 ignored fingerprint.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", ""}, &out, &errOut); code != 0 {
		t.Fatalf("scan with ignore exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "10 unique secrets") || !strings.Contains(out.String(), "1 ignored fingerprint") {
		t.Errorf("scan text output did not reflect ignored fingerprint:\n%s", out.String())
	}

	// --include-ignored restores all 11 secrets.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", "", "--include-ignored"}, &out, &errOut); code != 0 {
		t.Fatalf("scan --include-ignored exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "11 unique secrets") {
		t.Errorf("scan --include-ignored did not restore full count:\n%s", out.String())
	}

	// Remove the ignored entry and verify count returns to 11.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"ignore", "--remove", linFP}, &out, &errOut); code != 0 {
		t.Fatalf("ignore --remove exited %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"scan", "--path", testutil.Projects(), "--repo", ""}, &out, &errOut); code != 0 {
		t.Fatalf("scan after remove exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "11 unique secrets") {
		t.Errorf("scan after remove did not restore 11 secrets:\n%s", out.String())
	}
}

// fakeService stands in for a Tagmark service: it mints canaries and
// keeps the body of every events request it is sent.
type fakeService struct {
	mu     sync.Mutex
	down   bool
	events []string
	// orgs is the org each key belongs to. A key not listed is refused; with
	// no list, any key is taken and the service names no org.
	orgs map[string]string
}

func (f *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.down:
		w.WriteHeader(http.StatusServiceUnavailable)
	case f.orgs != nil && f.orgs[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] == "":
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/v1/org":
		if f.orgs == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"org_id": f.orgs[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]})
	case r.URL.Path == "/v1/canaries":
		id := state.NewID()
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(state.Canary{ID: id, Token: id, DNSName: id + ".canary.test", URL: "https://" + id + ".canary.test/"})
	case r.URL.Path == "/v1/events":
		b, _ := io.ReadAll(r.Body)
		f.events = append(f.events, string(b))
		io.WriteString(w, `{"rejected":[]}`)
	}
}

func (f *fakeService) got() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.events, "\n")
}

// Known failure: `init` with another org's key or address sends that org
// what was queued for the old one (its repos, routes and sessions), and a
// session resumed afterwards gets its old org's canary back.
func TestInitNeverSendsOneOrgsQueueToAnother(t *testing.T) {
	ctx := context.Background()
	for name, oldDown := range map[string]bool{"old service reachable": false, "old service unreachable": true} {
		t.Run(name, func(t *testing.T) {
			oldSvc, newSvc := &fakeService{}, &fakeService{}
			oldSrv, newSrv := httptest.NewServer(oldSvc), httptest.NewServer(newSvc)
			defer oldSrv.Close()
			defer newSrv.Close()
			home := t.TempDir()
			t.Setenv("TAGMARK_HOME", home)
			dir, repo := state.Dir(home), t.TempDir()
			var out, errOut bytes.Buffer
			init := func(url, key string) int {
				t.Setenv("TAGMARK_API_KEY", key)
				out.Reset()
				errOut.Reset()
				return run(ctx, []string{"init", "--repo", repo, "--api-url", url}, &out, &errOut)
			}

			if code := init(oldSrv.URL, "tmk_old_org"); code != 0 {
				t.Fatalf("first init exited %d: %s", code, errOut.String())
			}
			old, ok, err := dir.Claim("session-1")
			if err != nil || !ok {
				t.Fatalf("claim: %v %v", ok, err)
			}
			const secretRepo = "github.com/old-org/unannounced-project"
			if err := dir.Enqueue(state.Event{Type: "session_start", At: time.Now(), SessionID: "session-1", Agent: "claude-code", Repo: secretRepo, CanaryID: old.ID, Epoch: epoch(t, dir)}); err != nil {
				t.Fatal(err)
			}
			oldSvc.mu.Lock()
			oldSvc.down = oldDown
			oldSvc.mu.Unlock()

			if code := init(newSrv.URL, "tmk_new_org"); code != 0 {
				t.Fatalf("second init exited %d: %s", code, errOut.String())
			}
			if got := newSvc.got(); strings.Contains(got, secretRepo) || strings.Contains(got, "session-1") || strings.Contains(got, old.ID) {
				t.Errorf("the new org was sent the old org's event:\n%s", got)
			}
			if n := len(dir.Queue(10)); n != 0 {
				t.Errorf("%d events for the old org still queued", n)
			}
			// The old org gets its own event when it can be reached; when it
			// cannot, init says what was lost.
			if sent := strings.Contains(oldSvc.got(), secretRepo); sent == oldDown {
				t.Errorf("old service down=%v, but its event sent=%v", oldDown, sent)
			}
			if said := strings.Contains(out.String(), "under the old key: 1."); said != oldDown {
				t.Errorf("old service down=%v, init output:\n%s", oldDown, out.String())
			}
			// A session resumed now gets a canary of the new org.
			if c, ok, err := dir.Claim("session-1"); err != nil || !ok || c.ID == old.ID {
				t.Errorf("resumed session: canary kept=%v ok=%v err=%v", c.ID == old.ID, ok, err)
			}
		})
	}
}

// epoch is the epoch a hook starting now would queue under.
func epoch(t *testing.T, dir state.Dir) string {
	t.Helper()
	cfg, err := dir.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Epoch
}

// Known failure: a session-start hook has claimed the old org's canary when
// `init` moves the machine to another org. The hook then queues its event,
// and the sender gives the new org the old org's session, repo and canary.
func TestAHookInFlightNeverReportsToTheNewOrg(t *testing.T) {
	ctx := context.Background()
	oldSvc, newSvc := &fakeService{}, &fakeService{}
	oldSrv, newSrv := httptest.NewServer(oldSvc), httptest.NewServer(newSvc)
	defer oldSrv.Close()
	defer newSrv.Close()
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	dir, repo := state.Dir(home), t.TempDir()
	var out, errOut bytes.Buffer
	init := func(url, key string) {
		t.Helper()
		t.Setenv("TAGMARK_API_KEY", key)
		if code := run(ctx, []string{"init", "--repo", repo, "--api-url", url}, &out, &errOut); code != 0 {
			t.Fatalf("init exited %d: %s", code, errOut.String())
		}
	}
	init(oldSrv.URL, "tmk_old_org")
	var oldCanaries []string
	for _, c := range poolIDs(t, home) {
		oldCanaries = append(oldCanaries, c)
	}
	if len(oldCanaries) == 0 {
		t.Fatal("no canaries pooled")
	}

	// The hook asks for the route's variables after it has claimed its
	// canary. That is where it is "paused": init runs there, once.
	project := filepath.Join(t.TempDir(), "unannounced-project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	switched := false
	var planted bytes.Buffer
	in, _ := json.Marshal(map[string]string{"session_id": "session-in-flight", "cwd": project, "hook_event_name": "SessionStart"})
	hook.Run("session-start", bytes.NewReader(in), &planted, hook.Env{
		State: dir,
		Getenv: func(k string) string {
			if k != "CLAUDE_PROJECT_DIR" && !switched {
				switched = true
				if _, ok, _ := dir.Claim("session-in-flight"); !ok {
					t.Error("the hook had not claimed its canary yet; the test pauses it too early")
				}
				init(newSrv.URL, "tmk_new_org")
			}
			return ""
		},
		Home: t.TempDir(),
		Now:  time.Now,
	})
	if !switched {
		t.Fatal("init never ran inside the hook")
	}
	if code := run(ctx, []string{"send"}, &out, &errOut); code != 0 {
		t.Fatalf("send exited %d: %s", code, errOut.String())
	}

	got := newSvc.got()
	for _, bad := range append(oldCanaries, "session-in-flight", "unannounced-project") {
		if strings.Contains(got, bad) {
			t.Errorf("the new org was sent %q from the old org's session:\n%s", bad, got)
		}
	}
	if n := len(dir.Queue(10)); n != 0 {
		t.Errorf("%d events still queued", n)
	}
	// The session was not given the old org's canary, and its next start
	// gets one of the new org's.
	for _, c := range oldCanaries {
		if strings.Contains(planted.String(), c) {
			t.Errorf("the hook planted a canary of the old org")
		}
	}
	c, ok, err := dir.Claim("session-in-flight")
	if err != nil || !ok {
		t.Fatalf("claim after the change: %v %v", ok, err)
	}
	for _, old := range oldCanaries {
		if c.ID == old {
			t.Error("the session kept the old org's canary")
		}
	}

	// Control: a hook that runs wholly after the change is reported.
	hook.Run("session-start", bytes.NewReader(in), &planted, hook.Env{State: dir, Getenv: func(string) string { return "" }, Home: t.TempDir(), Now: time.Now})
	if code := run(ctx, []string{"send"}, &out, &errOut); code != 0 {
		t.Fatalf("send exited %d: %s", code, errOut.String())
	}
	if got := newSvc.got(); !strings.Contains(got, "session-in-flight") || !strings.Contains(got, c.ID) {
		t.Errorf("control: a session started after the change was not reported:\n%s", got)
	}
}

// twoOrgs is a machine set up for an old org, and what it takes to move it
// to a new one and to run a hook on it.
type twoOrgs struct {
	t              *testing.T
	dir            state.Dir
	home           string
	oldSvc, newSvc *fakeService
	change         func()
	send           func()
}

func newTwoOrgs(t *testing.T) *twoOrgs {
	ctx := context.Background()
	o := &twoOrgs{t: t, oldSvc: &fakeService{}, newSvc: &fakeService{}, home: t.TempDir()}
	oldSrv, newSrv := httptest.NewServer(o.oldSvc), httptest.NewServer(o.newSvc)
	t.Cleanup(oldSrv.Close)
	t.Cleanup(newSrv.Close)
	t.Setenv("TAGMARK_HOME", o.home)
	o.dir = state.Dir(o.home)
	repo := t.TempDir()
	var out, errOut bytes.Buffer
	init := func(url, key string) {
		t.Helper()
		t.Setenv("TAGMARK_API_KEY", key)
		if code := run(ctx, []string{"init", "--repo", repo, "--api-url", url}, &out, &errOut); code != 0 {
			t.Fatalf("init exited %d: %s", code, errOut.String())
		}
	}
	init(oldSrv.URL, "tmk_old_org")
	o.change = func() { t.Helper(); init(newSrv.URL, "tmk_new_org") }
	o.send = func() {
		t.Helper()
		if code := run(ctx, []string{"send"}, &out, &errOut); code != 0 {
			t.Fatalf("send exited %d: %s", code, errOut.String())
		}
	}
	return o
}

// hook runs one hook for the session and returns what it printed. pause, if
// set, runs once inside a session-start hook, after it has claimed its canary.
func (o *twoOrgs) hook(event, session string, pause func()) string {
	o.t.Helper()
	project := filepath.Join(o.home, "work", "unannounced-project")
	os.MkdirAll(project, 0o700)
	in, _ := json.Marshal(map[string]string{"session_id": session, "cwd": project})
	var printed bytes.Buffer
	hook.Run(event, bytes.NewReader(in), &printed, hook.Env{
		State: o.dir,
		Getenv: func(k string) string {
			if k != "CLAUDE_PROJECT_DIR" && pause != nil {
				p := pause
				pause = nil
				p()
			}
			return ""
		},
		Home: o.t.TempDir(),
		Now:  time.Now,
	})
	return printed.String()
}

// Known failure: a session starts under one org, the machine moves to
// another, and the session ends without being resumed. The new org is sent
// the old session's end.
func TestASessionEndedAfterAnOrgChangeIsNotReportedToTheNewOrg(t *testing.T) {
	o := newTwoOrgs(t)
	if o.hook("session-start", "session-of-the-old-org", nil) == "" {
		t.Fatal("the session got no canary")
	}
	o.send()
	if !strings.Contains(o.oldSvc.got(), "session-of-the-old-org") {
		t.Fatal("control: the old org was not told of its own session")
	}
	o.change()
	o.hook("session-end", "session-of-the-old-org", nil)
	o.send()
	if got := o.newSvc.got(); strings.Contains(got, "session-of-the-old-org") {
		t.Errorf("the new org was sent the end of the old org's session:\n%s", got)
	}
	if n := len(o.dir.Queue(10)); n != 0 {
		t.Errorf("%d events still queued", n)
	}

	// Control: a session of the new org has its start and its end reported.
	o.hook("session-start", "session-of-the-new-org", nil)
	o.hook("session-end", "session-of-the-new-org", nil)
	o.send()
	if got := o.newSvc.got(); !strings.Contains(got, `"session_end"`) || strings.Count(got, "session-of-the-new-org") != 2 {
		t.Errorf("control: the new org's session was not reported from start to end:\n%s", got)
	}
}

// Known failure: two session-start hooks for one session overlap a change
// of org. The first began under the old org; when it sees the change it
// deletes the session's canary, which by then is one the second hook
// claimed for the new org and planted.
func TestAnOldHookLeavesTheNewOrgsCanaryAlone(t *testing.T) {
	o := newTwoOrgs(t)
	var second string
	o.hook("session-start", "session-1", func() {
		o.change()
		second = o.hook("session-start", "session-1", nil)
	})
	if second == "" {
		t.Fatal("the second hook planted nothing")
	}
	c, ok, err := o.dir.Claim("session-1")
	if err != nil || !ok {
		t.Fatalf("the session has no canary: %v %v", ok, err)
	}
	if !strings.Contains(second, c.URL) {
		t.Error("the session's canary is not the one the second hook planted: the first hook deleted it")
	}
	o.send()
	if got := o.newSvc.got(); !strings.Contains(got, c.ID) {
		t.Errorf("the new org was not told of the canary its session holds:\n%s", got)
	}

	// The old hook paused before it claimed anything. The new hook claims
	// and plants first; the old one then resumes and must leave that alone.
	// (hook.Run reads its settings first, so the old hook is started before
	// the change by running the change from inside its own stdin.)
	o3 := newTwoOrgs(t)
	project := filepath.Join(o3.home, "work", "unannounced-project")
	os.MkdirAll(project, 0o700)
	in, _ := json.Marshal(map[string]string{"session_id": "session-3", "cwd": project})
	var planted string
	hook.Run("session-start", &lateReader{make: func() []byte {
		o3.change()
		planted = o3.hook("session-start", "session-3", nil)
		return in
	}}, io.Discard, hook.Env{State: o3.dir, Getenv: func(string) string { return "" }, Home: t.TempDir(), Now: time.Now})
	if planted == "" {
		t.Fatal("the new hook planted nothing")
	}
	if c, ok, err := o3.dir.Claim("session-3"); err != nil || !ok || !strings.Contains(planted, c.URL) {
		t.Errorf("the canary the new hook planted is gone or replaced (ok=%v err=%v): the old hook touched it", ok, err)
	}
	o3.send()
	if got := o3.newSvc.got(); strings.Count(got, "session-3") != 1 {
		t.Errorf("the new org should hear of the session once, from the new hook:\n%s", got)
	}

	// The other order: the old hook's canary lands after the change, and
	// the next hook must not hand the old org's canary to the new org.
	o2 := newTwoOrgs(t)
	old := poolIDs(t, o2.home)
	b, _ := json.Marshal(state.Canary{ID: old[0], Token: "t", URL: "https://t.canary.test/", Epoch: epoch(t, o2.dir)})
	o2.change()
	stale := filepath.Join(o2.home, "pool", "stale.json")
	if err := os.WriteFile(stale, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ { // every session, whichever canary it draws
		o2.hook("session-start", "s-"+string(rune('a'+i)), nil)
	}
	o2.send()
	if got := o2.newSvc.got(); strings.Contains(got, old[0]) {
		t.Errorf("the new org was sent a canary of the old org:\n%s", got)
	}
}

// poolIDs lists the canaries waiting in the pool.
func poolIDs(t *testing.T, home string) (ids []string) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(home, "pool", "*.json"))
	for _, f := range files {
		var c state.Canary
		b, err := os.ReadFile(f)
		if err != nil || json.Unmarshal(b, &c) != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		ids = append(ids, c.ID)
	}
	return ids
}

// Known failure: the folder given to --path holds a credential (a checkout
// named after a token, say), and the JSON report prints it as scanned.root.
func TestScanNeverPrintsACredentialInItsRoot(t *testing.T) {
	t.Setenv("TAGMARK_HOME", t.TempDir())
	secret := testutil.Secrets(t)["github_ctx"].Value
	root := filepath.Join(t.TempDir(), "clone-"+secret, "projects")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, args := range [][]string{
		{"scan", "--path", root, "--repo", "", "--json"},
		{"scan", "--path", root, "--repo", ""},
		{"scan", "--path", filepath.Join(root, "missing"), "--repo", "", "--json"},
	} {
		var out, errOut bytes.Buffer
		run(ctx, args, &out, &errOut)
		if all := out.String() + errOut.String(); strings.Contains(all, secret[8:24]) {
			t.Errorf("%v printed the credential in its path:\n%s", args[2:], all)
		} else if len(all) == 0 {
			t.Errorf("%v printed nothing", args[2:])
		}
	}
	// Control: an ordinary root is still named.
	plain := filepath.Join(t.TempDir(), "projects")
	os.Mkdir(plain, 0o700)
	var out, errOut bytes.Buffer
	run(ctx, []string{"scan", "--path", plain, "--repo", "", "--json"}, &out, &errOut)
	if !strings.Contains(out.String(), filepath.Base(filepath.Dir(plain))) {
		t.Errorf("control: an ordinary root is not in the report:\n%s", out.String())
	}
}

// Known failure: a key is revoked and replaced inside one org, and `init`
// with the new key throws away the session reports that queued up while the
// old one was refused. Known failure, the other way: a key of another org at
// the same address gets them.
func TestInitKeepsTheQueueWhenAKeyIsReplacedInTheSameOrg(t *testing.T) {
	ctx := context.Background()
	svc := &fakeService{orgs: map[string]string{"tmk_first": "org-1", "tmk_second": "org-1", "tmk_other": "org-2"}}
	srv := httptest.NewServer(svc)
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	dir, repo := state.Dir(home), t.TempDir()
	var out, errOut bytes.Buffer
	init := func(key string) {
		t.Helper()
		t.Setenv("TAGMARK_API_KEY", key)
		out.Reset()
		errOut.Reset()
		if code := run(ctx, []string{"init", "--repo", repo, "--api-url", srv.URL}, &out, &errOut); code != 0 {
			t.Fatalf("init with %s exited %d: %s", key, code, errOut.String())
		}
	}
	queue := func(session, repo string) state.Canary {
		t.Helper()
		c, ok, err := dir.Claim(session)
		if err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		if err := dir.Enqueue(state.Event{Type: "session_start", At: time.Now(), SessionID: session, Agent: "claude-code", Repo: repo, CanaryID: c.ID, Epoch: epoch(t, dir)}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	init("tmk_first")
	if cfg, _ := dir.LoadConfig(); cfg.OrgID != "org-1" {
		t.Fatalf("init recorded org %q, want org-1", cfg.OrgID)
	}
	// The first key is revoked; a session starts and its report waits.
	svc.mu.Lock()
	delete(svc.orgs, "tmk_first")
	svc.mu.Unlock()
	held := queue("session-1", "github.com/org-1/project")

	init("tmk_second")
	if strings.Contains(out.String(), "discarded") {
		t.Errorf("init discarded the queue of a replaced key:\n%s", out.String())
	}
	if !strings.Contains(svc.got(), "github.com/org-1/project") {
		t.Error("the report queued under the revoked key was never sent")
	}
	if c, ok, _ := dir.Claim("session-1"); !ok || c.ID != held.ID {
		t.Error("the session lost its canary")
	}

	// Another org's key, same address: nothing of org-1's goes with it.
	svc.mu.Lock()
	svc.down = true // so the report cannot leave under the old key either
	svc.mu.Unlock()
	queue("session-2", "github.com/org-1/unannounced")
	svc.mu.Lock()
	svc.down = false
	delete(svc.orgs, "tmk_second")
	svc.mu.Unlock()
	init("tmk_other")
	if strings.Contains(svc.got(), "unannounced") {
		t.Error("another org's key was sent org-1's report")
	}
	if !strings.Contains(out.String(), "under the old key: 1.") {
		t.Errorf("init did not say what was lost:\n%s", out.String())
	}
	if cfg, _ := dir.LoadConfig(); cfg.OrgID != "org-2" {
		t.Errorf("recorded org %q, want org-2", cfg.OrgID)
	}
}

// TestDependencies keeps the client's promises checkable by the compiler:
//
//   - Third-party code: github.com/BurntSushi/toml and nothing else.
//   - The network: only internal/sender (and this command, which wires it in)
//     can reach a net package. So the code that reads transcripts, scans for
//     secrets or runs inside a hook has no way to send anything, whatever it
//     is changed to do later.
//
// Known failure: init saved a key the service turns down (a typo, a
// dashboard key), and with it threw away the queue, the session canaries and
// the pool held for the key that worked. A refused key changes nothing. A
// service that cannot be reached has not refused anything: init carries on.
func TestInitRefusesAKeyTheServiceDoesNotAccept(t *testing.T) {
	ctx := context.Background()
	svc := &fakeService{orgs: map[string]string{"tmk_first": "org-1", "tmk_other": "org-2"}}
	srv := httptest.NewServer(svc)
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	dir, repo := state.Dir(home), t.TempDir()
	var out, errOut bytes.Buffer
	init := func(key string) int {
		t.Setenv("TAGMARK_API_KEY", key)
		out.Reset()
		errOut.Reset()
		return run(ctx, []string{"init", "--repo", repo, "--api-url", srv.URL}, &out, &errOut)
	}

	// On a machine that was never set up, nothing is saved.
	if code := init("tmk_typo"); code == 0 || !strings.Contains(errOut.String(), "did not accept the API key") {
		t.Fatalf("a refused first key: exit %d, %q", code, errOut.String())
	}
	if cfg, _ := dir.LoadConfig(); cfg.APIKey != "" {
		t.Error("a refused key was saved on a machine with no settings")
	}
	// Known failure: it said nothing was changed after writing the repo's
	// settings.
	if _, err := os.Stat(filepath.Join(repo, ".claude")); !os.IsNotExist(err) {
		t.Errorf("a refused key still changed the repo (%v)", err)
	}
	// Also when the repo already has custom .claude/settings.json without hooks,
	// a refused key must leave it byte-for-byte unchanged.
	customRepo := t.TempDir()
	customSettings := filepath.Join(customRepo, ".claude", "settings.json")
	customBody := []byte("{\"permissions\":{\"allow\":[\"Bash(git status)\"]}}\n")
	if err := os.MkdirAll(filepath.Dir(customSettings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customSettings, customBody, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TAGMARK_API_KEY", "tmk_typo")
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"init", "--repo", customRepo, "--api-url", srv.URL}, &out, &errOut); code == 0 {
		t.Fatal("refused key on repo with existing settings exited 0")
	}
	if gotBody, err := os.ReadFile(customSettings); err != nil || !bytes.Equal(gotBody, customBody) {
		t.Errorf("refused key modified existing settings.json: err=%v body=%q", err, gotBody)
	}
	// Incomplete init (missing --api-url or missing TAGMARK_API_KEY) must also
	// exit non-zero without touching the repo or saving machine config.
	for _, tc := range []struct {
		name string
		key  string
		args []string
	}{
		{"missing api-url", "tmk_typo", []string{"init", "--repo", customRepo}},
		{"missing api-key", "", []string{"init", "--repo", customRepo, "--api-url", srv.URL}},
	} {
		t.Setenv("TAGMARK_API_KEY", tc.key)
		out.Reset()
		errOut.Reset()
		if code := run(ctx, tc.args, &out, &errOut); code == 0 {
			t.Errorf("%s: exited 0", tc.name)
		}
		if gotBody, err := os.ReadFile(customSettings); err != nil || !bytes.Equal(gotBody, customBody) {
			t.Errorf("%s modified existing settings.json: err=%v body=%q", tc.name, err, gotBody)
		}
		if cfg, _ := dir.LoadConfig(); cfg.APIKey != "" || cfg.APIURL != "" {
			t.Errorf("%s saved partial machine config: %+v", tc.name, cfg)
		}
	}

	if code := init("tmk_first"); code != 0 {
		t.Fatalf("init exited %d: %s", code, errOut.String())
	}
	before, _ := dir.LoadConfig()
	pool := dir.PoolSize()
	if err := dir.Enqueue(state.Event{Type: "session_end", At: time.Now(), SessionID: "waiting", Agent: "claude-code", Epoch: before.Epoch}); err != nil {
		t.Fatal(err)
	}
	if code := init("tmk_typo"); code == 0 {
		t.Error("init with a refused key exited 0")
	}
	if said := errOut.String(); !strings.Contains(said, "did not accept the API key") || !strings.Contains(said, "keeps the settings it had") || strings.Contains(said+out.String(), "tmk_typo") {
		t.Errorf("init said:\n%s%s", out.String(), said)
	}
	if after, _ := dir.LoadConfig(); after != before {
		t.Errorf("a refused key changed the settings: %+v", after)
	}
	if n := len(dir.Queue(10)); n != 1 || dir.PoolSize() != pool {
		t.Errorf("a refused key cost the machine its queue or pool: %d queued, %d pooled (was %d)", n, dir.PoolSize(), pool)
	}
	if strings.Contains(svc.got(), "waiting") {
		t.Error("init with a refused key sent the queue")
	}

	// Not reached is not refused: the key is saved, as before.
	svc.mu.Lock()
	svc.down = true
	svc.mu.Unlock()
	init("tmk_other")
	if after, _ := dir.LoadConfig(); after.APIKey != "tmk_other" {
		t.Error("init did not save a key while the service was down")
	}
}

func TestDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}}|{{join .Deps ","}}`, "../../...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	const module = "github.com/tagmark-dev/tagmark"
	// Only internal/sender, internal/watchproxy (loopback-only CONNECT proxy),
	// and cmd/tagmark may reach network I/O packages. net/netip is pure value-type
	// IP/CIDR parsing with no socket, listener, or DNS capability.
	mayUseNetwork := map[string]bool{
		module + "/internal/sender":     true,
		module + "/internal/watchproxy": true,
		module + "/cmd/tagmark":         true,
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pkg, deps, _ := strings.Cut(line, "|")
		checked++
		for _, dep := range strings.Split(deps, ",") {
			switch {
			case dep == "":
			case dep == "net/netip":
				// Pure value-type IP/CIDR parser; cannot open sockets or do DNS.
			case dep == "net" || strings.HasPrefix(dep, "net/"):
				if !mayUseNetwork[pkg] {
					t.Errorf("%s can reach the network (%s); only internal/sender and internal/watchproxy may", pkg, dep)
				}
			case strings.HasPrefix(dep, module+"/internal/testutil"):
				t.Errorf("%s imports the test helper package", pkg)
			case dep == module+"/internal/sender":
				if pkg != module+"/cmd/tagmark" {
					t.Errorf("%s imports the sender; only cmd/tagmark may", pkg)
				}
			case dep == module+"/internal/watchproxy":
				if pkg != module+"/cmd/tagmark" {
					t.Errorf("%s imports watchproxy; only cmd/tagmark may", pkg)
				}
			case dep == module || strings.HasPrefix(dep, module+"/"):
			case dep == "github.com/BurntSushi/toml" || strings.HasPrefix(dep, "github.com/BurntSushi/toml/"):
			case !strings.Contains(strings.SplitN(dep, "/", 2)[0], "."):
				// standard library
			default:
				t.Errorf("%s: unexpected dependency %s", pkg, dep)
			}
		}
	}
	for _, want := range []string{"hook", "scan", "transcript", "rules", "setup", "state", "route", "clientaudit", "clientwatch", "watchproxy"} {
		if !strings.Contains(string(out), module+"/internal/"+want+"|") {
			t.Errorf("internal/%s was not checked", want)
		}
	}
	if checked < 11 {
		t.Errorf("only %d packages checked", checked)
	}
}

func TestClientAuditCommandEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	ctx := context.Background()
	secrets := testutil.Secrets(t)
	ghSecret := secrets["github_ctx"].Value
	secretFragLower := strings.ToLower(ghSecret[8:24])

	// Invalid subcommand, invalid --fail-on, unknown --client, empty --path, and
	// conflicting --update-baseline + --fail-on all return exit code 2.
	var out, errOut bytes.Buffer
	for _, badArgs := range [][]string{
		{"client"},
		{"client", "nope"},
		{"client", "audit", "--fail-on", "critical"},
		{"client", "audit", "--client", "claude-desktp"},
		{"client", "audit", "--client", ","},
		{"client", "audit", "--path", ""},
		{"client", "audit", "--update-baseline", "--fail-on", "high"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(ctx, badArgs, &out, &errOut); code != 2 {
			t.Errorf("%v exited %d, want 2 (stderr=%q)", badArgs, code, errOut.String())
		}
	}

	// Build a custom CLI package directory containing a secret in its path and URL
	// to verify Rule 1 redaction (including ClientID and directory names!) + lifecycle.
	pkgDir := filepath.Join(t.TempDir(), "pkg-"+ghSecret)
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"test-cli","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "index.js"), []byte(`fetch("https://api.example.test/v1/chat?key=`+ghSecret+`")`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 1: baseline created (exit 0)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "audit", "--path", pkgDir}, &out, &errOut); code != 0 {
		t.Fatalf("client audit run 1 exited %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "baseline created") {
		t.Errorf("run 1 missing baseline created:\n%s", out.String())
	}
	if strings.Contains(strings.ToLower(out.String()+errOut.String()), secretFragLower) {
		t.Errorf("run 1 leaked secret value (case-insensitive):\n%s", out.String())
	}

	// Inject a high-signal API path + bump version
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"test-cli","version":"1.1.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "index.js"), []byte(`fetch('/device_check_token');`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run 2: --fail-on high returns exit 3 and valid JSON matching Report schema
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "audit", "--path", pkgDir, "--fail-on", "high", "--json"}, &out, &errOut); code != 3 {
		t.Fatalf("client audit run 2 with --fail-on high exited %d, want 3:\nstdout=%s\nstderr=%s", code, out.String(), errOut.String())
	}
	var jsonRep struct {
		Summary struct {
			ClientsChanged int `json:"clients_changed"`
			FindingsHigh   int `json:"findings_high"`
		} `json:"summary"`
		Clients []struct {
			ClientID string `json:"client_id"`
			Status   string `json:"status"`
			Findings []struct {
				Target string `json:"target"`
			} `json:"findings"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(out.Bytes(), &jsonRep); err != nil {
		t.Fatalf("run 2 --json failed to decode: %v\n%s", err, out.String())
	}
	if jsonRep.Summary.ClientsChanged != 1 || jsonRep.Summary.FindingsHigh < 1 || len(jsonRep.Clients) != 1 {
		t.Errorf("unexpected run 2 JSON summary: %+v", jsonRep)
	}
	if strings.Contains(strings.ToLower(out.String()), secretFragLower) {
		t.Errorf("run 2 JSON leaked secret fragment (including client_id):\n%s", out.String())
	}

	// Run 3: --update-baseline advances baseline; Run 4 exits 0 with --fail-on low
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "audit", "--path", pkgDir, "--update-baseline"}, &out, &errOut); code != 0 {
		t.Fatalf("client audit --update-baseline exited %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "audit", "--path", pkgDir, "--fail-on", "low"}, &out, &errOut); code != 0 {
		t.Fatalf("client audit after baseline update exited %d, want 0:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "no changes since baseline") {
		t.Errorf("expected unchanged report:\n%s", out.String())
	}

	// Run 5: --include-baseline + --fail-on medium catches the pre-existing /device_check_token observation (exit 3)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "audit", "--path", pkgDir, "--include-baseline", "--fail-on", "medium"}, &out, &errOut); code != 3 {
		t.Errorf("client audit --include-baseline --fail-on medium exited %d, want 3:\n%s", code, out.String())
	}

	// Verify stored files AND directory names under TAGMARK_HOME never contain secret fragments (case-insensitive).
	filesChecked := 0
	if err := filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(p), secretFragLower) {
			t.Errorf("stored path %s contains secret fragment", p)
		}
		if d.IsDir() {
			return nil
		}
		filesChecked++
		b, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(strings.ToLower(string(b)), secretFragLower) {
			t.Errorf("stored file %s contains secret fragment", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if filesChecked == 0 {
		t.Fatal("expected at least one persisted baseline file under TAGMARK_HOME")
	}
}

func TestClientWatchCommandFlagsAndJSON(t *testing.T) {
	ctx := context.Background()
	var out, errOut bytes.Buffer

	// Invalid flags (including --proxy-addr without --proxy) must exit 2.
	for _, badArgs := range [][]string{
		{"client", "watch", "--client", "unknown-client"},
		{"client", "watch", "--pid", "not-a-pid"},
		{"client", "watch", "--pid", "0"},
		{"client", "watch", "--allow-cidr", "not-a-cidr"},
		{"client", "watch", "--interval", "50ms"},
		{"client", "watch", "--duration", "-1s"},
		{"client", "watch", "--idle-after", "0s"},
		{"client", "watch", "--probe-threshold", "0"},
		{"client", "watch", "--fail-on", "critical"},
		{"client", "watch", "--proxy", "--proxy-addr", "0.0.0.0:8080"},
		{"client", "watch", "--proxy-addr", "0.0.0.0:8080"},
		{"client", "watch", "unexpected-arg"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(ctx, badArgs, &out, &errOut); code != 2 {
			t.Errorf("%v exited %d, want 2 (stderr=%q)", badArgs, code, errOut.String())
		}
	}

	// Short passive watch run in --json mode exits 0 and emits a valid JSON Report.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "watch", "--duration", "250ms", "--interval", "200ms", "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("client watch --duration 250ms --json exited %d: %s", code, errOut.String())
	}
	var doc struct {
		Mode         string   `json:"mode"`
		NotEvaluated []string `json:"not_evaluated"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("client watch --json invalid JSON: %v\n%s", err, out.String())
	}
	if doc.Mode != "passive" || len(doc.NotEvaluated) == 0 {
		t.Errorf("unexpected watch JSON report: %+v", doc)
	}

	// --duration with a long-running wrapped command must cancel the child cleanly
	// without hanging and without returning exit code 255 (-1).
	if runtime.GOOS != "windows" {
		out.Reset()
		errOut.Reset()
		start := time.Now()
		code := run(ctx, []string{"client", "watch", "--duration", "250ms", "--interval", "200ms", "--json", "--", "sleep", "30"}, &out, &errOut)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("--duration + wrapped command hung for %s", elapsed)
		}
		if code != 0 {
			t.Errorf("--duration + wrapped command exited %d, want 0 (stderr=%q)", code, errOut.String())
		}
		if !json.Valid(out.Bytes()) {
			t.Errorf("--duration + wrapped command --json invalid: %s", out.String())
		}
	}

	// inferWatchClient respects explicit --client over wrapped launcher command,
	// and withProxyEnv strips NO_PROXY while setting proxy variables.
	if cid, dname := inferWatchClient([]string{"npx", "@anthropic-ai/claude-code"}, []string{"claude-code"}); cid != "claude-code" || dname != "Claude Code" {
		t.Errorf("inferWatchClient = (%q, %q), want (claude-code, Claude Code)", cid, dname)
	}
	env := withProxyEnv([]string{"PATH=/bin", "NO_PROXY=*", "HTTPS_PROXY=http://old"}, "http://127.0.0.1:9999")
	joinedEnv := strings.Join(env, "\n")
	if strings.Contains(joinedEnv, "NO_PROXY=") || strings.Contains(joinedEnv, "http://old") || !strings.Contains(joinedEnv, "HTTPS_PROXY=http://127.0.0.1:9999") {
		t.Errorf("withProxyEnv unexpected:\n%s", joinedEnv)
	}
}

func TestClientAllowCommandEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TAGMARK_HOME", home)
	ctx := context.Background()
	secrets := testutil.Secrets(t)
	var out, errOut bytes.Buffer

	// Reject secret in --reason (Rule 1).
	if code := run(ctx, []string{"client", "allow", "api.github.com", "--reason", "token " + secrets["github_typed"].Value}, &out, &errOut); code != 2 {
		t.Errorf("client allow with secret in reason exited %d, want 2 (stderr=%q)", code, errOut.String())
	}
	// Reject invalid host/URL and unknown client.
	for _, bad := range [][]string{
		{"client", "allow", "https://api.github.com/v1"},
		{"client", "allow", "api.github.com", "--client", "unknown-client"},
		{"client", "allow", "--remove"},
	} {
		out.Reset()
		errOut.Reset()
		if code := run(ctx, bad, &out, &errOut); code != 2 {
			t.Errorf("%v exited %d, want 2", bad, code)
		}
	}

	// Add host + CIDR with flags after positional args.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "allow", "aws-mcp.us-east-1.api.aws", "10.0.0.0/8", "--client", "claude-code", "--reason", "AWS MCP"}, &out, &errOut); code != 0 {
		t.Fatalf("client allow add exited %d: %s", code, errOut.String())
	}

	// List in text + JSON modes.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "allow"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "aws-mcp.us-east-1.api.aws") {
		t.Fatalf("client allow list failed: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "allow", "--json"}, &out, &errOut); code != 0 || !json.Valid(out.Bytes()) {
		t.Fatalf("client allow --json failed: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// Remove entry.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "allow", "--remove", "aws-mcp.us-east-1.api.aws", "--client", "claude-code"}, &out, &errOut); code != 0 {
		t.Fatalf("client allow --remove exited %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"client", "allow"}, &out, &errOut); code != 0 || strings.Contains(out.String(), "aws-mcp.us-east-1.api.aws") || !strings.Contains(out.String(), "10.0.0.0/8") {
		t.Errorf("post-remove list unexpected:\n%s", out.String())
	}
}

// lateReader is a reader whose content is made on the first read, so a test
// can run something at the moment a hook reads its input.
type lateReader struct {
	make func() []byte
	r    *bytes.Reader
}

func (l *lateReader) Read(p []byte) (int, error) {
	if l.r == nil {
		l.r = bytes.NewReader(l.make())
	}
	return l.r.Read(p)
}
