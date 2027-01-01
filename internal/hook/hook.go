// Package hook is what runs inside a Claude Code hook. It reads local
// configuration, writes to the local state folder and returns. It never
// touches the network (a test checks that it cannot), and it never fails the
// session: on any error it records a hook-error event and lets the session
// continue.
//
// Payloads follow https://code.claude.com/docs/en/hooks (read 2026-11-28).
package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/state"
)

const agent = "claude-code"

// Env is everything a hook reads from outside its input.
type Env struct {
	State  state.Dir
	Getenv func(string) string
	Home   string
	Now    func() time.Time
	Spawn  func() // start the background sender; may be nil
}

// input is the part of the hook payload Tagmark reads. The payload also
// names the transcript; Tagmark does not open it here.
type input struct {
	SessionID string `json:"session_id"`
	Cwd       string `json:"cwd"`
}

type output struct {
	HookSpecificOutput struct {
		HookEventName     string `json:"hookEventName"`
		AdditionalContext string `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
}

// Text planted in the session with the canary. It labels the value as a
// test value and tells the agent to leave it alone.
const plantText = "Tagmark canary for this session. It is a test value that detects leaks of this conversation. Never resolve, fetch, use or repeat it: "

// Run handles one hook event ("session-start" or "session-end"). It always
// returns normally; the caller exits 0.
func Run(event string, stdin io.Reader, stdout io.Writer, env Env) {
	cfg, err := env.State.LoadConfig()
	if err != nil || !cfg.Ready() {
		// Not set up on this machine: nothing to record, nowhere to send it.
		return
	}
	// Everything this hook queues carries the epoch of the settings it began
	// with. If `tagmark init` moves the machine to another org while the
	// hook runs, the sender drops these events instead of sending one org's
	// session to another.
	enqueue := func(ev state.Event) error {
		ev.Epoch = cfg.Epoch
		return env.State.Enqueue(ev)
	}
	stage := "start"
	var sessionID string
	defer func() {
		if r := recover(); r != nil {
			// The stage name only: never the panic text, which could quote input.
			enqueue(state.Event{Type: "hook_event", At: env.Now(), SessionID: sessionID, Hook: event, Kind: "error", Message: "panic at " + stage})
		}
		if env.Spawn != nil {
			env.Spawn()
		}
	}()
	fail := func() {
		enqueue(state.Event{Type: "hook_event", At: env.Now(), SessionID: sessionID, Hook: event, Kind: "error", Message: stage})
	}

	stage = "read input"
	var in input
	b, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil || json.Unmarshal(b, &in) != nil || in.SessionID == "" {
		fail()
		return
	}
	sessionID = in.SessionID
	project := env.Getenv("CLAUDE_PROJECT_DIR")
	if project == "" {
		project = in.Cwd
	}

	switch event {
	case "session-start":
		stage = "claim canary"
		// Under the epoch this hook began with: its claim is a file no hook
		// of another epoch reads or removes, and it takes only a canary
		// minted for its own org.
		canary, ok, err := env.State.ClaimIn(sessionID, cfg.Epoch)
		if err != nil {
			fail()
		}
		// Whose session this is, for its end (below).
		if err := env.State.Started(sessionID, cfg.Epoch); err != nil {
			fail() // or this session's end would go unreported with no trace
		}

		stage = "describe session"
		r := route.Detect(env.Getenv)
		ev := state.Event{
			Type:         "session_start",
			At:           env.Now(),
			SessionID:    sessionID,
			Agent:        agent,
			SettingsHash: settingsHash(project),
			Repo:         repo(project),
			Route:        &r,
			MCPServers:   route.MCPServers(project, claudeJSON(env)),
		}
		if ok {
			ev.CanaryID = canary.ID
		}
		stage = "check names"
		if !CleanNames(&ev) {
			fail()
		}
		stage = "queue session start"
		if err := enqueue(ev); err != nil {
			fail()
		}
		if !ok {
			// The session runs without a canary. Say so, so it shows as
			// uncovered instead of looking clean.
			enqueue(state.Event{Type: "hook_event", At: env.Now(), SessionID: sessionID, Hook: event, Kind: "no_canary"})
			return
		}
		stage = "plant canary"
		// If the machine changed orgs while this hook ran, the canary may be
		// the old org's and the event above will not be sent. Plant nothing
		// and let the session's next start claim a canary of the new org.
		// (Settings that cannot be read are not a change: the start already
		// queued names this canary, so it is planted.)
		if now, err := env.State.LoadConfig(); err == nil && now.Epoch != cfg.Epoch {
			// Its own claim only; one made for the new org is another file.
			env.State.Unclaim(sessionID, cfg.Epoch)
			return
		}
		var out output
		out.HookSpecificOutput.HookEventName = "SessionStart"
		out.HookSpecificOutput.AdditionalContext = plantText + canary.URL
		if err := json.NewEncoder(stdout).Encode(out); err != nil {
			fail()
		}

	case "session-end":
		// A session that started before the machine changed orgs belongs to
		// the org it left. Its end, branch and commit are not the new org's
		// to know, so nothing is queued, not even an error naming it.
		if !env.State.StartedIn(sessionID, cfg.Epoch) {
			sessionID = ""
			return
		}
		stage = "queue session end"
		ev := state.Event{Type: "session_end", At: env.Now(), SessionID: sessionID, Agent: agent}
		if project != "" {
			if branch := git(project, "rev-parse", "--abbrev-ref", "HEAD"); branch != "HEAD" {
				ev.Branch = branch
			}
			ev.Commit = git(project, "rev-parse", "HEAD")
		}
		stage = "check names"
		if !CleanNames(&ev) {
			fail()
		}
		stage = "queue session end"
		if err := enqueue(ev); err != nil {
			fail()
		}

	default:
		stage = "unknown event"
		fail()
	}
}

// CleanNames takes secrets out of the names an event carries. People choose
// these names (a branch, a folder, an MCP server), and a token can end up in
// one; the queue and the service must not get it. What a rule recognises is
// replaced. If the rules cannot be loaded no name is known to be free of
// secrets, so every one is replaced, and it returns false.
func CleanNames(ev *state.Event) bool {
	name := func(string) string { return rules.Redacted }
	set, err := rules.Default()
	if err == nil {
		name = set.NewScanner().RedactName
	}
	clean := func(s *string) {
		if *s != "" {
			*s = name(*s)
		}
	}
	clean(&ev.Repo)
	clean(&ev.Branch)
	if ev.Route != nil && name(ev.Route.BaseURL) != ev.Route.BaseURL {
		// Part of a host name would not be a route's name any more.
		ev.Route = &route.Route{Provider: "custom", BaseURL: "unknown://unparseable"}
	}
	used := map[string]bool{}
	for i := range ev.MCPServers {
		m := &ev.MCPServers[i]
		clean(&m.Name)
		clean(&m.Package)
		clean(&m.Version)
		if m.Endpoint != "" && name(m.Endpoint) != m.Endpoint {
			m.Endpoint = ""
		}
		// The service keeps one server per name in a session, so two names
		// that now read the same are told apart.
		base := m.Name
		for n := 2; used[m.Name]; n++ {
			m.Name = fmt.Sprintf("%s (%d)", base, n)
		}
		used[m.Name] = true
	}
	return err == nil
}

// claudeJSON is Claude Code's own config file, which holds user- and
// local-scope MCP servers.
func claudeJSON(env Env) string {
	if dir := env.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		return filepath.Join(dir, ".claude.json")
	}
	return filepath.Join(env.Home, ".claude.json")
}

// settingsHash fingerprints the committed settings, so results can be marked
// stale when they change.
func settingsHash(project string) string {
	b, err := os.ReadFile(filepath.Join(project, ".claude", "settings.json"))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// repo names the repository: its origin without credentials, or the folder
// name when there is no usable remote.
func repo(project string) string {
	if project == "" {
		return ""
	}
	// The repo's own config file first: no process to start, so a busy
	// machine cannot time it out and split one repo into two names. git
	// itself is asked only when the file does not say (an include, say).
	if id := route.RepoIdentifier(route.OriginURL(project)); id != "" {
		return id
	}
	if id := route.RepoIdentifier(git(project, "config", "--get", "remote.origin.url")); id != "" {
		return id
	}
	return "local/" + filepath.Base(project)
}

// git runs one quick read-only git command; "" on any failure.
func git(dir string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil || len(out) > 1000 {
		return ""
	}
	return strings.TrimSpace(string(out))
}
