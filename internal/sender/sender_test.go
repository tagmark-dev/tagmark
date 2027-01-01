package sender

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/state"
)

type fake struct {
	mu       sync.Mutex
	events   []state.Event
	minted   int
	auth     []string
	eventsFn func(w http.ResponseWriter, events []state.Event)
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	switch r.URL.Path {
	case "/v1/canaries":
		f.minted++
		id := state.NewID()
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(state.Canary{ID: id, Token: id, DNSName: id + ".canary.test", URL: "https://" + id + ".canary.test/"})
	case "/v1/events":
		var req struct {
			MachineID string        `json:"machine_id"`
			Events    []state.Event `json:"events"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		if f.eventsFn != nil {
			f.eventsFn(w, req.Events)
			return
		}
		f.events = append(f.events, req.Events...)
		io.WriteString(w, `{"accepted":1,"rejected":[]}`)
	default:
		http.NotFound(w, r)
	}
}

func setup(t *testing.T, h http.Handler) (state.Dir, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	dir := state.Dir(t.TempDir())
	if err := dir.SaveConfig(state.Config{APIURL: srv.URL, APIKey: "tmk_test", MachineID: "m1"}); err != nil {
		t.Fatal(err)
	}
	return dir, srv
}

func queue(t *testing.T, dir state.Dir, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := dir.Enqueue(state.Event{Type: "session_end", At: time.Now(), SessionID: "s", Agent: "claude-code"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRunShipsQueueAndFillsPool(t *testing.T) {
	f := &fake{}
	dir, _ := setup(t, f)
	queue(t, dir, 3)
	res, err := Run(context.Background(), dir, "test")
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 3 || res.Minted != PoolTarget || len(f.events) != 3 || dir.PoolSize() != PoolTarget || len(dir.Queue(10)) != 0 {
		t.Errorf("result %+v, service got %d events, pool %d, queue %d", res, len(f.events), dir.PoolSize(), len(dir.Queue(10)))
	}
	for _, a := range f.auth {
		if a != "Bearer tmk_test" {
			t.Errorf("Authorization = %q", a)
		}
	}
	// A full pool is left alone.
	if res, err := Run(context.Background(), dir, "test"); err != nil || res.Minted != 0 {
		t.Errorf("second run: %+v %v", res, err)
	}
}

func TestRunKeepsQueueWhenServiceFails(t *testing.T) {
	for name, status := range map[string]int{"server error": 500, "bad key": 401} {
		f := &fake{eventsFn: func(w http.ResponseWriter, _ []state.Event) { w.WriteHeader(status) }}
		dir, _ := setup(t, f)
		queue(t, dir, 2)
		if _, err := Run(context.Background(), dir, "test"); err == nil {
			t.Errorf("%s: no error", name)
		}
		if n := len(dir.Queue(10)); n != 2 {
			t.Errorf("%s: %d events left in the queue, want 2", name, n)
		}
	}
	// Unreachable: the error names no key and the queue stays.
	dir := state.Dir(t.TempDir())
	dir.SaveConfig(state.Config{APIURL: "http://127.0.0.1:1", APIKey: "tmk_secret_key", MachineID: "m1"})
	queue(t, dir, 1)
	_, err := Run(context.Background(), dir, "test")
	if err == nil || strings.Contains(err.Error(), "tmk_secret_key") {
		t.Errorf("unreachable: %v", err)
	}
	if n := len(dir.Queue(10)); n != 1 {
		t.Errorf("unreachable: %d events left, want 1", n)
	}
}

func TestRunSetsRefusedEventsAside(t *testing.T) {
	f := &fake{}
	f.eventsFn = func(w http.ResponseWriter, events []state.Event) {
		json.NewEncoder(w).Encode(map[string]any{"accepted": len(events) - 1, "rejected": []map[string]string{{"id": events[0].ID, "error": "nope"}}})
	}
	dir, _ := setup(t, f)
	queue(t, dir, 3)
	res, err := Run(context.Background(), dir, "test")
	if err != nil || res.Sent != 2 || res.Refused != 1 || len(dir.Queue(10)) != 0 {
		t.Errorf("per-event refusal: %+v %v, queue %d", res, err, len(dir.Queue(10)))
	}

	// A batch the service will never take must not block later events.
	g := &fake{eventsFn: func(w http.ResponseWriter, _ []state.Event) { w.WriteHeader(400) }}
	dir, _ = setup(t, g)
	queue(t, dir, 2)
	res, err = Run(context.Background(), dir, "test")
	if err != nil || res.Refused != 2 || len(dir.Queue(10)) != 0 {
		t.Errorf("refused batch: %+v %v, queue %d", res, err, len(dir.Queue(10)))
	}
}

// The API key goes to the configured host and nowhere else.
func TestRunDoesNotFollowRedirects(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	dir, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	queue(t, dir, 1)
	if _, err := Run(context.Background(), dir, "test"); err == nil {
		t.Error("a redirect was treated as success")
	}
	if elsewhere != 0 {
		t.Error("the sender followed a redirect to another host")
	}
}

func TestRunOneAtATimeAndNeedsSetup(t *testing.T) {
	dir, _ := setup(t, &fake{})
	unlock, ok := dir.Lock(time.Minute)
	if !ok {
		t.Fatal("lock")
	}
	res, err := Run(context.Background(), dir, "test")
	unlock()
	if err != nil || !res.Busy || res.Minted != 0 {
		t.Errorf("with another sender running: %+v %v", res, err)
	}
	if _, err := Run(context.Background(), state.Dir(t.TempDir()), "test"); err == nil {
		t.Error("a machine without setup sent something")
	}
}

func TestValidateURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://api.tagmark.example": true,
		"http://127.0.0.1:8090":         true,
		"http://localhost:8090":         true,
		"http://[::1]:8090":             true,
		"http://api.tagmark.example":  false, // the key would travel in the clear
		"http://localhost.evil.example": false,
		"https://user:pw@api.example":   false,
		"https://api.example/?key=1":    false,
		"ftp://api.example":             false,
		"api.example":                   false,
		"":                              false,
	} {
		if err := ValidateURL(raw); (err == nil) != ok {
			t.Errorf("ValidateURL(%q): err=%v, want ok=%v", raw, err, ok)
		}
	}
}

// Known failure: one oversized batch sends every queued event to rejected/.
func TestRunSendsSmallerBatchesWhenTooLarge(t *testing.T) {
	f := &fake{}
	var sizes []int
	f.eventsFn = func(w http.ResponseWriter, events []state.Event) {
		sizes = append(sizes, len(events))
		if len(events) > 2 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		f.events = append(f.events, events...)
		io.WriteString(w, `{"accepted":1,"rejected":[]}`)
	}
	dir, _ := setup(t, f)
	queue(t, dir, 9)
	res, err := Run(context.Background(), dir, "test")
	if err != nil || res.Sent != 9 || res.Refused != 0 || len(f.events) != 9 || len(dir.Queue(100)) != 0 {
		t.Errorf("sent %d, refused %d, received %d, left %d, batches %v: %v", res.Sent, res.Refused, len(f.events), len(dir.Queue(100)), sizes, err)
	}
}

// One event too large on its own is set aside; the rest still go.
func TestRunSetsAsideOneEventTheServiceCannotTake(t *testing.T) {
	f := &fake{}
	f.eventsFn = func(w http.ResponseWriter, events []state.Event) {
		for _, ev := range events {
			if ev.SessionID == "huge" {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
		}
		f.events = append(f.events, events...)
		io.WriteString(w, `{"accepted":1,"rejected":[]}`)
	}
	dir, _ := setup(t, f)
	queue(t, dir, 2)
	dir.Enqueue(state.Event{Type: "session_end", At: time.Now(), SessionID: "huge"})
	queue(t, dir, 2)
	res, err := Run(context.Background(), dir, "test")
	if err != nil || res.Sent != 4 || res.Refused != 1 || len(dir.Queue(100)) != 0 {
		t.Errorf("sent %d, refused %d, left %d: %v", res.Sent, res.Refused, len(dir.Queue(100)), err)
	}
}

// Known failure: an event queued while the sender is minting waits for the
// next hook, because the sender its own hook started found the lock taken.
func TestRunShipsEventsQueuedWhileItWasMinting(t *testing.T) {
	f := &fake{}
	dir, _ := setup(t, f)
	late := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/canaries" && dir.PoolSize() == PoolTarget-1 {
			if res, err := Run(context.Background(), dir, "test"); err != nil || !res.Busy {
				t.Errorf("second sender: %+v %v", res, err)
			}
			queue(t, dir, 1)
		}
		f.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(late)
	defer srv.Close()
	dir.SaveConfig(state.Config{APIURL: srv.URL, APIKey: "tmk_test", MachineID: "m1"})
	res, err := Run(context.Background(), dir, "test")
	if err != nil || res.Sent != 1 || len(f.events) != 1 || len(dir.Queue(100)) != 0 {
		t.Errorf("sent %d, received %d, left %d: %v", res.Sent, len(f.events), len(dir.Queue(100)), err)
	}
}

// A pooled canary no session will ever claim (another epoch's, or a file
// that does not parse) must not count as ready: the sender removes it and
// mints in its place, or every later session would run with no canary.
func TestRunReplacesPooledCanariesNoSessionCanClaim(t *testing.T) {
	f := &fake{}
	dir, _ := setup(t, f)
	cfg, _ := dir.LoadConfig()
	cfg.Epoch = "now"
	if err := dir.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < PoolTarget; i++ {
		id := state.NewID()
		if err := dir.AddToPool(state.Canary{ID: id, Token: id, URL: "https://" + id + ".canary.test/", Epoch: "before"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(string(dir), "pool", "broken.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), dir, "test"); err != nil {
		t.Fatal(err)
	}
	if f.minted != PoolTarget {
		t.Errorf("minted %d, want %d: stale canaries counted as ready", f.minted, PoolTarget)
	}
	if c, ok, err := dir.ClaimIn("s1", "now"); err != nil || !ok || c.Epoch != "now" {
		t.Errorf("a session start finds no canary: %+v ok=%v err=%v", c, ok, err)
	}
}

// Pre-upgrade events already sitting in the local queue must be re-scrubbed
// before transmission so secrets in old branch/repo/MCP names never leave.
func TestRunScrubsPreUpgradeQueuedEventNames(t *testing.T) {
	f := &fake{}
	dir, _ := setup(t, f)
	const body = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	gh := "ghp_" + body
	stripe := "sk_live_" + body[:24]
	if err := dir.Enqueue(state.Event{
		Type:      "session_start",
		At:        time.Now(),
		SessionID: "old-s1",
		Agent:     "claude-code",
		Repo:      "local/work-" + stripe + "-old",
		Branch:    "fix/" + gh,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), dir, "test")
	if err != nil || res.Sent != 1 || len(f.events) != 1 {
		t.Fatalf("sent=%d received=%d err=%v", res.Sent, len(f.events), err)
	}
	ev := f.events[0]
	if strings.Contains(ev.Repo+ev.Branch, body[:16]) {
		t.Errorf("sender transmitted unredacted pre-upgrade event: %+v", ev)
	}
	if ev.Repo != "local/work-[redacted]-old" || ev.Branch != "fix/[redacted]" {
		t.Errorf("unexpected redacted fields: repo=%q branch=%q", ev.Repo, ev.Branch)
	}
}
