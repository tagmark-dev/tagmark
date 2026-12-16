// Package state is the client's local store: its configuration, the pool of
// canaries waiting for a session, the canary each session got, and the queue
// of events for the sender.
//
// Everything is a small file in one private folder. Writers create a file
// and rename it into place, so a reader sees a whole file or none, and a
// rename is how one process claims an item from another. Hooks only ever
// touch this folder; the sender is the only code that talks to the service.
package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tagmark-dev/tagmark/internal/route"
)

// Dir is the state folder ($TAGMARK_HOME or ~/.config/tagmark).
type Dir string

func (d Dir) path(parts ...string) string {
	return filepath.Join(append([]string{string(d)}, parts...)...)
}

// NewID returns a random 128-bit identifier in hex.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // no randomness: nothing sensible to do
	}
	return hex.EncodeToString(b[:])
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".tmp-"+NewID())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ---- configuration ----

// Config is this machine's settings, written by `tagmark init`.
type Config struct {
	APIURL    string `toml:"api_url"`
	APIKey    string `toml:"api_key"`
	MachineID string `toml:"machine_id"`
	// OrgID is the org the service said the key belongs to: an opaque ID,
	// empty until the service has been asked. It is how `init` tells a
	// replaced key from another org's key.
	OrgID string `toml:"org_id"`
	// Epoch changes each time the machine forgets what it held for an org
	// (setup.Plan). Every queued event carries the epoch its hook started
	// in, and the sender ships only the current one's: a hook that was
	// already running when the org changed cannot hand its event to the
	// new org. Empty on a machine that has never changed orgs.
	Epoch string `toml:"epoch"`
}

// Ready reports whether the machine can report sessions.
func (c Config) Ready() bool { return c.APIURL != "" && c.APIKey != "" && c.MachineID != "" }

// LoadConfig returns the zero Config if there is no file yet.
func (d Dir) LoadConfig() (Config, error) {
	var c Config
	b, err := os.ReadFile(d.path("config.toml"))
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := toml.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("config.toml: %w", err)
	}
	return c, nil
}

func (d Dir) SaveConfig(c Config) error {
	body := fmt.Sprintf("# Written by `tagmark init`. The API key is a credential: keep this file private.\napi_url = %q\napi_key = %q\nmachine_id = %q\norg_id = %q\nepoch = %q\n",
		c.APIURL, c.APIKey, c.MachineID, c.OrgID, c.Epoch)
	return writeAtomic(d.path("config.toml"), []byte(body))
}

// ---- canaries ----

// Canary is one minted canary. The client keeps the exact value so it can
// plant it again when a session resumes, and later tell its own canaries
// from secrets without a public marker.
type Canary struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	DNSName string `json:"dns_name"`
	URL     string `json:"url"`
	// Epoch is the config epoch the canary was minted under: which org's
	// it is. The sender sets it; the service never sees it.
	Epoch string `json:"epoch,omitempty"`
}

func readCanary(path string) (Canary, error) {
	var c Canary
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil || c.ID == "" || c.URL == "" {
		return Canary{}, fmt.Errorf("%s is not a canary file", filepath.Base(path))
	}
	return c, nil
}

// AddToPool stores a freshly minted canary for a future session.
func (d Dir) AddToPool(c Canary) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeAtomic(d.path("pool", NewID()+".json"), b)
}

func jsonFiles(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// PoolSize is the number of canaries waiting for a session.
func (d Dir) PoolSize() int { return len(jsonFiles(d.path("pool"))) }

// sessionPath is where a session's canary is kept. Each epoch has its own
// file for a session, so a hook that began under one org and a hook that
// began under the next can never read, replace or delete each other's
// claim. (The empty epoch keeps the name used before epochs existed.)
func (d Dir) sessionPath(sessionID, epoch string) string {
	key := sessionID
	if epoch != "" {
		key += "\x00" + epoch
	}
	sum := sha256.Sum256([]byte(key))
	return d.path("sessions", hex.EncodeToString(sum[:16])+".json")
}

// Claim is ClaimIn for the epoch in the saved settings.
func (d Dir) Claim(sessionID string) (c Canary, ok bool, err error) {
	cfg, err := d.LoadConfig()
	if err != nil {
		return Canary{}, false, err
	}
	return d.ClaimIn(sessionID, cfg.Epoch)
}

// ClaimIn returns the session's canary for epoch, taking one minted under
// that epoch from the pool the first time. ok is false when the pool has
// none. No two sessions get the same canary, and one session always gets
// the same one back. A hook passes the epoch it began with.
func (d Dir) ClaimIn(sessionID, epoch string) (c Canary, ok bool, err error) {
	dst := d.sessionPath(sessionID, epoch)
	if c, err := readCanary(dst); err == nil {
		return c, true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Canary{}, false, err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return Canary{}, false, err
	}
	// Serialize pool claims across concurrent hooks and threads. On Windows,
	// MoveFileExW opens the source path and renames the handle in two steps, so
	// concurrent renames of the same pool file can steal an already-claimed
	// temporary file. An O_CREATE|O_EXCL lock file is atomic on both POSIX and
	// NTFS.
	if unlock, ok := d.claimLock(); ok {
		defer unlock()
	}
	// Re-check after taking the lock in case another hook claimed for this session.
	if c, err := readCanary(dst); err == nil {
		return c, true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Canary{}, false, err
	}
	for _, name := range jsonFiles(d.path("pool")) {
		src := d.path("pool", name)
		if c, err := readCanary(src); err != nil || c.Epoch != epoch {
			continue // another org's, or already taken
		}
		held := d.path("sessions", ".claim-"+NewID())
		if os.Rename(src, held) != nil {
			continue // another session took it first
		}
		// Link, not rename: it fails if this session already has a canary
		// (two hooks for one session at once), where rename would replace it.
		err := os.Link(held, dst)
		switch {
		case err == nil:
			os.Remove(held)
		case errors.Is(err, fs.ErrExist):
			os.Rename(held, src) // back to the pool
		case errors.Is(err, fs.ErrNotExist):
			continue // another claimant took it concurrently
		default: // no hard links here
			if err := os.Rename(held, dst); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				os.Rename(held, src)
				return Canary{}, false, err
			}
		}
		// The file keeps the time the canary was minted. Pruning must count
		// from when the session took it, or an old pooled canary would be
		// deleted from under a live session.
		now := time.Now()
		os.Chtimes(dst, now, now)
		c, err := readCanary(dst)
		return c, err == nil, err
	}
	return Canary{}, false, nil
}

// claimLock briefly serializes pool claims via an O_CREATE|O_EXCL lock file.
func (d Dir) claimLock() (func(), bool) {
	p := d.path("sessions", ".claim.lock")
	for attempt := 0; attempt < 250; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(p) }, true
		}
		if info, statErr := os.Stat(p); statErr == nil && time.Since(info.ModTime()) > 5*time.Second {
			os.Remove(p)
			continue
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil, false
}

// Unclaim takes away the canary the session claimed under epoch, so its
// next start under that epoch claims another. Claims under other epochs
// are other files and are not touched.
func (d Dir) Unclaim(sessionID, epoch string) {
	os.Remove(d.sessionPath(sessionID, epoch))
}

// Started records that a session started under epoch. Forget deletes the
// record with the rest of sessions/.
func (d Dir) Started(sessionID, epoch string) error {
	return writeAtomic(strings.TrimSuffix(d.sessionPath(sessionID, epoch), ".json")+".start", nil)
}

// StartedIn reports whether the session started on this machine under
// epoch: whether it is a session of the org the machine reports to now. A
// session from before Started existed counts by its canary.
func (d Dir) StartedIn(sessionID, epoch string) bool {
	p := d.sessionPath(sessionID, epoch)
	if _, err := os.Stat(strings.TrimSuffix(p, ".json") + ".start"); err == nil {
		return true
	}
	_, err := os.Stat(p)
	return err == nil
}

// KeepPool deletes every pooled canary that was not minted under epoch, and
// any pool file that cannot be read. No session will ever claim one, and
// left in place it would count as ready and stop the sender minting. Call
// it holding the sender lock.
func (d Dir) KeepPool(epoch string) {
	for _, name := range jsonFiles(d.path("pool")) {
		p := d.path("pool", name)
		if c, err := readCanary(p); err != nil || c.Epoch != epoch {
			os.Remove(p)
		}
	}
}

// ClearPool discards the canaries waiting for a session. They belong to the
// service that minted them, so they are useless once the machine points at
// another one.
func (d Dir) ClearPool() {
	for _, name := range jsonFiles(d.path("pool")) {
		os.Remove(d.path("pool", name))
	}
}

// Forget discards everything held for the org this machine reported to:
// the canaries waiting for a session, the canary each session got, and the
// events not sent yet. None of it may reach another org: the events
// describe the old one's repos, routes and sessions, and its canaries mean
// nothing anywhere else. It returns how many unsent events were dropped.
// Call it holding the sender lock.
func (d Dir) Forget() (events int) {
	d.ClearPool()
	for _, sub := range []string{"sessions", "queue"} {
		entries, _ := os.ReadDir(d.path(sub))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if os.Remove(d.path(sub, e.Name())) == nil && sub == "queue" && !strings.HasPrefix(e.Name(), ".") {
				events++
			}
		}
	}
	return events
}

// ---- event queue ----

// Event is one item for the service. These fields are everything the client
// ever sends about a session: metadata only (docs/threat-model.md).
type Event struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // session_start, session_end, hook_event
	At        time.Time `json:"at"`
	SessionID string    `json:"session_id,omitempty"`

	Agent        string            `json:"agent,omitempty"`
	AgentVersion string            `json:"agent_version,omitempty"`
	SettingsHash string            `json:"settings_hash,omitempty"`
	Repo         string            `json:"repo,omitempty"`
	Route        *route.Route      `json:"route,omitempty"`
	MCPServers   []route.MCPServer `json:"mcp_servers,omitempty"`
	CanaryID     string            `json:"canary_id,omitempty"`

	Branch string `json:"branch,omitempty"`
	Commit string `json:"commit,omitempty"`

	Hook    string `json:"hook,omitempty"`
	Kind    string `json:"kind,omitempty"` // error, no_canary
	Message string `json:"message,omitempty"`

	// Epoch is the config epoch the event was queued under. It is kept in
	// the queue file and never sent.
	Epoch string `json:"-"`
}

// onDisk is an event as the queue holds it: the event, and its epoch.
type onDisk struct {
	Event
	Epoch string `json:"_epoch,omitempty"`
}

// Enqueue adds an event for the sender. It fills in the ID. Set ev.Epoch
// to the epoch of the config the caller read when it began.
func (d Dir) Enqueue(ev Event) error {
	ev.ID = NewID()
	b, err := json.Marshal(onDisk{Event: ev, Epoch: ev.Epoch})
	if err != nil {
		return err
	}
	// The name sorts by time, so the sender ships in order.
	name := fmt.Sprintf("%020d-%s.json", ev.At.UnixNano(), ev.ID[:8])
	return writeAtomic(d.path("queue", name), b)
}

// Queued is an event waiting in the queue.
type Queued struct {
	Path  string
	Event Event
}

// Queue returns up to max waiting events, oldest first. A file that does not
// parse is set aside so it cannot block the queue.
func (d Dir) Queue(max int) []Queued {
	out, _ := d.queue(max, nil)
	return out
}

// QueueFor is Queue for the sender: only events queued under epoch. Any
// other is deleted, never returned: it was queued by a hook that began
// before the machine changed orgs, and describes a session of the org it
// left. stale is how many were deleted.
func (d Dir) QueueFor(epoch string, max int) (out []Queued, stale int) {
	return d.queue(max, &epoch)
}

func (d Dir) queue(max int, epoch *string) (out []Queued, stale int) {
	for _, name := range jsonFiles(d.path("queue")) {
		if len(out) == max {
			break
		}
		p := d.path("queue", name)
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var f onDisk
		if json.Unmarshal(b, &f) != nil || f.ID == "" {
			d.SetAside(p)
			continue
		}
		if epoch != nil && f.Epoch != *epoch {
			if os.Remove(p) == nil {
				stale++
			}
			continue
		}
		f.Event.Epoch = f.Epoch
		out = append(out, Queued{Path: p, Event: f.Event})
	}
	return out, stale
}

// SetAside moves an event the service refused out of the queue. It is kept
// for a while so the refusal can be looked into.
func (d Dir) SetAside(path string) {
	dst := d.path("rejected", filepath.Base(path))
	if os.MkdirAll(filepath.Dir(dst), 0o700) != nil || os.Rename(path, dst) != nil {
		os.Remove(path)
	}
}

// Prune deletes old files: sessions long over, refused events, and queued
// events too old to be worth sending.
func (d Dir) Prune(now time.Time) {
	for sub, keep := range map[string]time.Duration{
		"sessions": 90 * 24 * time.Hour,
		"rejected": 30 * 24 * time.Hour,
		"queue":    30 * 24 * time.Hour,
	} {
		entries, _ := os.ReadDir(d.path(sub))
		for _, e := range entries {
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > keep {
				os.Remove(d.path(sub, e.Name()))
			}
		}
	}
}

// ---- sender lock ----

// Lock makes sure one sender runs at a time. A lock older than stale is
// taken over: its owner died.
func (d Dir) Lock(stale time.Duration) (unlock func(), ok bool) {
	p := d.path("send.lock")
	if os.MkdirAll(string(d), 0o700) != nil {
		return nil, false
	}
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(p) }, true
		}
		info, err := os.Stat(p)
		if err != nil || time.Since(info.ModTime()) < stale {
			return nil, false
		}
		os.Remove(p)
	}
	return nil, false
}
