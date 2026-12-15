package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/state"
)

func newEnv(t *testing.T, ready bool) (Env, *int) {
	t.Helper()
	dir := state.Dir(filepath.Join(t.TempDir(), "tagmark"))
	if ready {
		if err := dir.SaveConfig(state.Config{APIURL: "http://127.0.0.1:1", APIKey: "k", MachineID: "m"}); err != nil {
			t.Fatal(err)
		}
	}
	spawned := 0
	vars := map[string]string{}
	return Env{
		State:  dir,
		Getenv: func(k string) string { return vars[k] },
		Home:   t.TempDir(),
		Now:    func() time.Time { return time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) },
		Spawn:  func() { spawned++ },
	}, &spawned
}

func payload(session, cwd string) string {
	b, _ := json.Marshal(map[string]string{"session_id": session, "cwd": cwd, "hook_event_name": "SessionStart", "source": "startup", "transcript_path": "/nowhere/t.jsonl"})
	return string(b)
}

func types(env Env) string {
	var out []string
	for _, q := range env.State.Queue(100) {
		s := q.Event.Type
		if q.Event.Kind != "" {
			s += ":" + q.Event.Kind
		}
		out = append(out, s)
	}
	// The test clock does not move, so order within one instant is arbitrary.
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestSessionStartPlantsOneCanary(t *testing.T) {
	env, spawned := newEnv(t, true)
	env.State.AddToPool(state.Canary{ID: "c1", Token: "tok", URL: "https://tok.canary.test/"})
	project := t.TempDir()

	var out bytes.Buffer
	Run("session-start", strings.NewReader(payload("s1", project)), &out, env)

	var got output
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not JSON: %q", out.String())
	}
	if got.HookSpecificOutput.HookEventName != "SessionStart" || !strings.HasSuffix(got.HookSpecificOutput.AdditionalContext, ": https://tok.canary.test/") {
		t.Errorf("output: %+v", got)
	}
	if len(got.HookSpecificOutput.AdditionalContext) > 10000 {
		t.Error("context is over Claude Code's 10,000 character cap")
	}
	q := env.State.Queue(10)
	if len(q) != 1 || q[0].Event.Type != "session_start" || q[0].Event.CanaryID != "c1" || q[0].Event.Route == nil ||
		q[0].Event.Route.BaseURL != "https://api.anthropic.com" || q[0].Event.Repo != "local/"+filepath.Base(project) {
		t.Errorf("queued: %+v", q)
	}
	if *spawned != 1 {
		t.Errorf("sender started %d times, want 1", *spawned)
	}

	// Compaction and resume fire the hook again: same canary.
	out.Reset()
	Run("session-start", strings.NewReader(payload("s1", project)), &out, env)
	if !strings.Contains(out.String(), "https://tok.canary.test/") {
		t.Error("the second start of the same session did not plant its canary again")
	}
}

// Known failures: every way the hook can go wrong still returns, prints
// nothing that would become context, and leaves a record.
func TestHookFailsOpen(t *testing.T) {
	t.Run("empty pool", func(t *testing.T) {
		env, spawned := newEnv(t, true)
		var out bytes.Buffer
		Run("session-start", strings.NewReader(payload("s1", t.TempDir())), &out, env)
		if out.Len() != 0 || types(env) != "hook_event:no_canary session_start" || *spawned != 1 {
			t.Errorf("stdout %q, queued %q, spawned %d", out.String(), types(env), *spawned)
		}
	})
	t.Run("input is not JSON", func(t *testing.T) {
		env, _ := newEnv(t, true)
		var out bytes.Buffer
		Run("session-start", strings.NewReader("sk-not-json-and-maybe-secret"), &out, env)
		q := env.State.Queue(10)
		if out.Len() != 0 || len(q) != 1 || q[0].Event.Kind != "error" || q[0].Event.Message != "read input" {
			t.Errorf("stdout %q, queued %+v", out.String(), q)
		}
	})
	t.Run("panic", func(t *testing.T) {
		env, spawned := newEnv(t, true)
		env.Now = func() time.Time { return time.Time{} }
		env.Getenv = func(k string) string {
			if k == "ANTHROPIC_BASE_URL" {
				panic("boom with sk-secret-text")
			}
			return ""
		}
		var out bytes.Buffer
		Run("session-start", strings.NewReader(payload("s1", t.TempDir())), &out, env)
		q := env.State.Queue(10)
		if len(q) != 1 || q[0].Event.Kind != "error" || q[0].Event.Message != "panic at describe session" || q[0].Event.SessionID != "s1" || *spawned != 1 {
			t.Errorf("queued %+v, spawned %d", q, *spawned)
		}
	})
	t.Run("unknown event", func(t *testing.T) {
		env, _ := newEnv(t, true)
		Run("pre-tool-use", strings.NewReader(payload("s1", t.TempDir())), &bytes.Buffer{}, env)
		if types(env) != "hook_event:error" {
			t.Errorf("queued %q", types(env))
		}
	})
	t.Run("machine not set up", func(t *testing.T) {
		env, spawned := newEnv(t, false)
		var out bytes.Buffer
		Run("session-start", strings.NewReader(payload("s1", t.TempDir())), &out, env)
		if _, err := os.Stat(string(env.State)); err == nil || out.Len() != 0 || *spawned != 0 {
			t.Errorf("stdout %q, spawned %d, state folder exists: %v", out.String(), *spawned, err == nil)
		}
	})
}

func TestSessionEndWithoutGit(t *testing.T) {
	env, _ := newEnv(t, true)
	// Known failure: the end of a session this machine never saw start
	// (it began under another org) is reported.
	Run("session-end", strings.NewReader(payload("s0", t.TempDir())), &bytes.Buffer{}, env)
	if q := env.State.Queue(10); len(q) != 0 {
		t.Errorf("the end of a session that never started here queued %+v", q)
	}
	Run("session-start", strings.NewReader(payload("s1", t.TempDir())), &bytes.Buffer{}, env)
	Run("session-end", strings.NewReader(payload("s1", t.TempDir())), &bytes.Buffer{}, env)
	var ends []state.Event
	for _, q := range env.State.Queue(10) {
		if q.Event.Type == "session_end" {
			ends = append(ends, q.Event)
		}
	}
	if len(ends) != 1 || ends[0].SessionID != "s1" || ends[0].Branch != "" || ends[0].Commit != "" {
		t.Errorf("queued ends %+v", ends)
	}
}

// Known failure: git does not answer in time (a busy machine), and the
// session is reported under "local/<folder>" instead of its repo, so one
// repo shows under two names.
func TestRepoIsNamedWithoutRunningGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no git at all
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	main := filepath.Join(root, "widgets")
	write(filepath.Join(main, ".git", "config"), "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://github.com/other/widgets.git\n"+
		"[remote \"origin\"]\n\turl = https://x-access-token:s3cret@github.com/acme/widgets.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\turl = nope\n")
	sub := filepath.Join(main, "pkg", "deep")
	os.MkdirAll(sub, 0o700)
	// A worktree: its .git is a file, and the remotes are in the main repo.
	tree := filepath.Join(root, "widgets-fix")
	write(filepath.Join(tree, ".git"), "gitdir: "+filepath.Join(main, ".git", "worktrees", "fix")+"\n")
	write(filepath.Join(main, ".git", "worktrees", "fix", "commondir"), "../..\n")
	quoted := filepath.Join(root, "quoted")
	write(filepath.Join(quoted, ".git", "config"), "[Remote \"origin\"] URL = \"git@gitlab.example:team/app.git\" ; main\n")
	none := filepath.Join(root, "scratch")
	write(filepath.Join(none, ".git", "config"), "[core]\n\tbare = false\n")
	plain := filepath.Join(root, "notes")
	os.MkdirAll(plain, 0o700)

	// Reached through a symlink that sits inside another repo: git names
	// the repo the real folder is in, not the one around the link.
	other := filepath.Join(root, "dotfiles")
	write(filepath.Join(other, ".git", "config"), "[remote \"origin\"]\n\turl = https://github.com/u/dotfiles.git\n")
	link := filepath.Join(other, "app")
	if err := os.Symlink(sub, link); err != nil {
		t.Skip("no symlinks here")
	}
	// .git itself a link to a folder.
	linked := filepath.Join(root, "linked")
	os.MkdirAll(linked, 0o700)
	os.Symlink(filepath.Join(main, ".git"), filepath.Join(linked, ".git"))
	// An include can change the answer, so the file alone does not decide.
	inc := filepath.Join(root, "inc")
	write(filepath.Join(inc, ".git", "config"), "[remote \"origin\"]\n\turl = https://github.com/acme/first.git\n[include]\n\tpath = more\n")
	// A config too long to read whole is not read in part.
	long := filepath.Join(root, "long")
	write(filepath.Join(long, ".git", "config"), "[remote \"origin\"]\n\turl = https://github.com/acme/long.git\n"+strings.Repeat("# pad\n", 60000))

	for dir, want := range map[string]string{
		link:   "github.com/acme/widgets",
		linked: "github.com/acme/widgets",
		inc:    "local/inc",
		long:   "local/long",
		main:   "github.com/acme/widgets",
		sub:    "github.com/acme/widgets",
		tree:   "github.com/acme/widgets",
		quoted: "gitlab.example/team/app",
		none:   "local/scratch",
		plain:  "local/notes",
	} {
		if got := repo(dir); got != want {
			t.Errorf("repo(%s) = %q, want %q", filepath.Base(dir), got, want)
		}
	}
	for _, name := range []string{"GIT_DIR", "GIT_COMMON_DIR", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, filepath.Join(other, ".git", "config"))
			if got := repo(main); got != "local/widgets" {
				t.Errorf("with %s set, repo = %q; git should have been left to answer", name, got)
			}
		})
	}
}
