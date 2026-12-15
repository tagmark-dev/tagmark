// Package setup is `tagmark init`: the repo's committed Claude Code
// settings (hooks and deny rules for .env reads) and this machine's own
// Tagmark configuration.
//
// Settings keys follow https://code.claude.com/docs/en/settings and
// /hooks (read 2026-11-28).
package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark/internal/state"
)

// Hook commands. They name the binary and the event and nothing else, so a
// new tagmark release never changes the committed settings.
var hookCommands = map[string]string{
	"SessionStart": "tagmark hook session-start",
	"SessionEnd":   "tagmark hook session-end",
}

// Deny rules that keep the agent's file tools away from .env files.
var denyRules = []string{"Read(./.env)", "Read(./.env.*)"}

// hookTimeout is in seconds. The hooks do local work only and take
// milliseconds; this is the ceiling if a disk hangs.
const hookTimeout = 5

// Repo adds Tagmark's hooks and deny rules to <repo>/.claude/settings.json,
// keeping everything already there. It reports whether the file changed.
func Repo(repo string) (path string, changed bool, err error) {
	path = filepath.Join(repo, ".claude", "settings.json")
	settings := map[string]any{}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return path, false, err
	default:
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber() // keep the file's numbers exactly as written
		var root any
		if err := dec.Decode(&root); err != nil {
			return path, false, fmt.Errorf("%s is not valid JSON; fix it and run init again", path)
		}
		// Valid JSON that is not an object ("null", a list) has nowhere to
		// put hooks, and init does not replace what it cannot keep.
		var ok bool
		if settings, ok = root.(map[string]any); !ok || settings == nil {
			return path, false, fmt.Errorf("%s must hold a JSON object; fix it and run init again", path)
		}
	}

	hooks, ok := object(settings, "hooks")
	if !ok {
		return path, false, fmt.Errorf("%s: \"hooks\" is not an object", path)
	}
	for event, command := range hookCommands {
		groups, ok := hooks[event].([]any)
		if hooks[event] != nil && !ok {
			return path, false, fmt.Errorf("%s: hooks.%s is not a list", path, event)
		}
		if hasCommand(groups, command) {
			continue
		}
		hooks[event] = append(groups, map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": command, "timeout": hookTimeout}},
		})
		changed = true
	}

	perms, ok := object(settings, "permissions")
	if !ok {
		return path, false, fmt.Errorf("%s: \"permissions\" is not an object", path)
	}
	deny, ok := perms["deny"].([]any)
	if perms["deny"] != nil && !ok {
		return path, false, fmt.Errorf("%s: permissions.deny is not a list", path)
	}
	for _, rule := range denyRules {
		found := false
		for _, have := range deny {
			found = found || have == rule
		}
		if !found {
			deny = append(deny, rule)
			changed = true
		}
	}
	perms["deny"] = deny

	if !changed {
		return path, false, nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(settings); err != nil {
		return path, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return path, false, err
	}
	// Committed project config: world-readable like any source file.
	return path, true, os.WriteFile(path, out.Bytes(), 0o644)
}

// object returns settings[key] as an object, creating it if absent.
func object(settings map[string]any, key string) (map[string]any, bool) {
	if settings[key] == nil {
		m := map[string]any{}
		settings[key] = m
		return m, true
	}
	m, ok := settings[key].(map[string]any)
	return m, ok
}

func hasCommand(groups []any, command string) bool {
	for _, g := range groups {
		group, _ := g.(map[string]any)
		handlers, _ := group["hooks"].([]any)
		for _, h := range handlers {
			if handler, _ := h.(map[string]any); handler["command"] == command {
				return true
			}
		}
	}
	return false
}

// lockWait is how long Machine waits for a running sender to finish. A
// sender runs for a minute at most.
var lockWait = 70 * time.Second

// Plan works out the configuration an init would save, and whether what the
// machine holds for the old key has to be discarded first. orgID is the org
// the service says the new settings' key belongs to, or "" if it could not
// be asked.
//
// The key is what names the org. A new key is the same org only when the
// service, at the same address as before, names the org the old key
// belonged to: a key that was replaced. Then everything is kept, so what
// queued up while the old key was refused still goes. In every other case
// (another org, an org the old config never recorded, a service that could
// not be asked, a new address at the same time) the machine may now report
// to another org, and forget is true.
//
// A new address with the same key is the same org somewhere else (a typo
// put right, a service that moved): nothing is forgotten.
func Plan(before state.Config, apiURL, apiKey, orgID string) (after state.Config, forget bool) {
	// One address, however it is written: the sender leaves a trailing
	// slash off, so a slash more or less is not another service. (Without
	// this, a replaced key given with a slash threw the queue away.)
	before.APIURL = strings.TrimRight(before.APIURL, "/")
	after = before
	if apiURL != "" {
		after.APIURL = strings.TrimRight(apiURL, "/")
	}
	if apiKey != "" {
		after.APIKey = apiKey
	}
	if after.MachineID == "" {
		after.MachineID = state.NewID()
	}
	sameService := after.APIURL == before.APIURL
	sameKey := after.APIKey == before.APIKey
	// The org on record is only as good as the settings it was asked with.
	if orgID != "" || !sameService || !sameKey {
		after.OrgID = orgID
	}
	forget = !sameKey && !(sameService && before.OrgID != "" && orgID == before.OrgID)
	if forget {
		// A hook already running still holds the old epoch; what it queues
		// after this is dropped by the sender, not sent to the new org.
		after.Epoch = state.NewID()
	}
	return after, forget
}

// Machine writes this machine's configuration, keeping what is already set
// when apiURL or apiKey is empty, and giving the machine an ID once. Plan
// says what it saves and when it discards what was held for the old key:
// pooled canaries, session canaries and unsent events (state.Dir.Forget).
// dropped is the number of unsent events lost that way.
//
// A change happens under the sender lock, so no sender can ship the old
// queue with the new key, or refill the pool from the old address, in
// between.
func Machine(dir state.Dir, apiURL, apiKey, orgID string) (cfg state.Config, dropped int, err error) {
	before, err := dir.LoadConfig()
	if err != nil {
		return before, 0, err
	}
	cfg, forget := Plan(before, apiURL, apiKey, orgID)
	sameAddress := cfg.APIURL == strings.TrimRight(before.APIURL, "/")
	if sameAddress && cfg.APIKey == before.APIKey {
		return cfg, 0, dir.SaveConfig(cfg)
	}

	deadline := time.Now().Add(lockWait)
	unlock, ok := dir.Lock(2 * time.Minute)
	for !ok && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		unlock, ok = dir.Lock(2 * time.Minute)
	}
	if !ok {
		return before, 0, errors.New("a sender is still running with the old settings; nothing was changed, run init again in a minute")
	}
	defer unlock()
	switch {
	case forget:
		dropped = dir.Forget()
	case !sameAddress:
		dir.ClearPool()
	}
	return cfg, dropped, dir.SaveConfig(cfg)
}
