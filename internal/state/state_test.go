package state

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestClaimGivesEachSessionItsOwnCanary(t *testing.T) {
	d := Dir(t.TempDir())
	const n = 8
	for i := 0; i < n; i++ {
		id := NewID()
		if err := d.AddToPool(Canary{ID: id, Token: id, URL: "https://" + id + ".canary.test/"}); err != nil {
			t.Fatal(err)
		}
	}
	// More sessions than canaries, all at once.
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := map[string]string{} // canary -> session
	empty := 0
	for i := 0; i < n+4; i++ {
		wg.Add(1)
		go func(session string) {
			defer wg.Done()
			c, ok, err := d.Claim(session)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if !ok {
				empty++
				return
			}
			if other, dup := got[c.ID]; dup {
				t.Errorf("sessions %s and %s share a canary", other, session)
			}
			got[c.ID] = session
		}(NewID())
	}
	wg.Wait()
	if len(got) != n || empty != 4 {
		t.Errorf("%d sessions got a canary and %d got none; want %d and 4", len(got), empty, n)
	}
	if d.PoolSize() != 0 {
		t.Errorf("pool still holds %d", d.PoolSize())
	}
	// A session keeps its canary, even with the pool empty.
	for id, session := range got {
		c, ok, err := d.Claim(session)
		if err != nil || !ok || c.ID != id {
			t.Fatalf("second claim for the same session: %v %v %v", c.ID, ok, err)
		}
		break
	}
}

func TestQueueOrderAndSetAside(t *testing.T) {
	d := Dir(t.TempDir())
	if got := d.Queue(10); len(got) != 0 {
		t.Fatalf("empty queue returned %d", len(got))
	}
	for _, typ := range []string{"session_start", "hook_event", "session_end"} {
		if err := d.Enqueue(Event{Type: typ, At: time.Now(), SessionID: "s"}); err != nil {
			t.Fatal(err)
		}
	}
	q := d.Queue(2)
	if len(q) != 2 || q[0].Event.Type != "session_start" || q[1].Event.Type != "hook_event" {
		t.Fatalf("queue order: %+v", q)
	}
	if q[0].Event.ID == "" || q[0].Event.ID == q[1].Event.ID {
		t.Error("events need distinct IDs so the service can drop repeats")
	}
	d.SetAside(q[0].Path)
	if rest := d.Queue(10); len(rest) != 2 {
		t.Errorf("after setting one aside: %d left, want 2", len(rest))
	}
	// A file that is not an event does not block the queue.
	os.WriteFile(filepath.Join(string(d), "queue", "00000000000000000000-junk.json"), []byte("{nope"), 0o600)
	if rest := d.Queue(10); len(rest) != 2 {
		t.Errorf("with a broken file: %d readable, want 2", len(rest))
	}
}

func TestFilesArePrivate(t *testing.T) {
	d := Dir(filepath.Join(t.TempDir(), "tagmark"))
	if err := d.SaveConfig(Config{APIURL: "https://x.example", APIKey: "k", MachineID: "m"}); err != nil {
		t.Fatal(err)
	}
	d.AddToPool(Canary{ID: "a", Token: "a", URL: "u"})
	d.Enqueue(Event{Type: "session_end", At: time.Now()})
	if runtime.GOOS != "windows" {
		filepath.Walk(string(d), func(p string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is readable by others (%v)", p, info.Mode().Perm())
			}
			return nil
		})
	}
	cfg, err := d.LoadConfig()
	if err != nil || !cfg.Ready() || cfg.APIKey != "k" {
		t.Errorf("config round trip: %+v %v", cfg, err)
	}
}

func TestLockIsExclusiveAndGoesStale(t *testing.T) {
	d := Dir(t.TempDir())
	unlock, ok := d.Lock(time.Minute)
	if !ok {
		t.Fatal("first lock refused")
	}
	if _, ok := d.Lock(time.Minute); ok {
		t.Fatal("second lock granted while the first is held")
	}
	// A sender that died leaves its lock behind; it must not block forever.
	if u, ok := d.Lock(0); !ok {
		t.Fatal("a stale lock was not taken over")
	} else {
		u()
	}
	unlock()
	if u, ok := d.Lock(time.Minute); !ok {
		t.Fatal("lock not free after unlock")
	} else {
		u()
	}
}

// Known failure: a canary that waited in the pool for months is pruned from
// under the session that just took it, so the session gets a second one.
func TestPruneCountsFromWhenTheSessionTookItsCanary(t *testing.T) {
	d := Dir(t.TempDir())
	for _, id := range []string{"a", "b"} {
		if err := d.AddToPool(Canary{ID: id, Token: id, URL: "https://" + id + ".canary.test/"}); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-100 * 24 * time.Hour)
	for _, name := range jsonFiles(d.path("pool")) {
		if err := os.Chtimes(d.path("pool", name), old, old); err != nil {
			t.Fatal(err)
		}
	}
	first, ok, err := d.Claim("s1")
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	d.Prune(time.Now())
	again, ok, err := d.Claim("s1")
	if !ok || err != nil || again.ID != first.ID {
		t.Errorf("after pruning the session has %q, want %q back (%v)", again.ID, first.ID, err)
	}
	// A session long over is still pruned.
	d.Prune(time.Now().Add(91 * 24 * time.Hour))
	if c, _, _ := d.Claim("s1"); c.ID == first.ID {
		t.Error("a session file older than the limit was kept")
	}
}
