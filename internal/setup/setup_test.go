package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/state"
)

func TestRepoKeepsWhatIsThereAndIsIdempotent(t *testing.T) {
	repo := t.TempDir()
	path := filepath.Join(repo, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, []byte(`{
  "model": "opus",
  "cleanupPeriodDays": 30,
  "permissions": {"allow": ["Bash(make test)"], "deny": ["Read(./.env)", "Read(./secrets/**)"]},
  "hooks": {"SessionStart": [{"matcher": "startup", "hooks": [{"type": "command", "command": "./scripts/hello.sh"}]}],
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./scripts/check.sh"}]}]}
}`), 0o644)

	_, changed, err := Repo(repo)
	if err != nil || !changed {
		t.Fatalf("first run: changed=%v err=%v", changed, err)
	}
	first, _ := os.ReadFile(path)
	var got struct {
		Model             string
		CleanupPeriodDays int
		Permissions       struct{ Allow, Deny []string }
		Hooks             map[string][]struct {
			Matcher string
			Hooks   []struct {
				Type, Command string
				Timeout       int
			}
		}
	}
	if err := json.Unmarshal(first, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "opus" || got.CleanupPeriodDays != 30 || len(got.Permissions.Allow) != 1 {
		t.Errorf("existing settings were lost: %s", first)
	}
	if deny := strings.Join(got.Permissions.Deny, " "); deny != "Read(./.env) Read(./secrets/**) Read(./.env.*)" {
		t.Errorf("deny rules: %s", deny)
	}
	if n := len(got.Hooks["SessionStart"]); n != 2 || got.Hooks["SessionStart"][0].Hooks[0].Command != "./scripts/hello.sh" {
		t.Errorf("SessionStart hooks: %+v", got.Hooks["SessionStart"])
	}
	ours := got.Hooks["SessionStart"][1]
	if ours.Matcher != "" || ours.Hooks[0].Command != "tagmark hook session-start" || ours.Hooks[0].Type != "command" || ours.Hooks[0].Timeout != 5 {
		t.Errorf("our SessionStart hook: %+v", ours)
	}
	if len(got.Hooks["SessionEnd"]) != 1 || got.Hooks["SessionEnd"][0].Hooks[0].Command != "tagmark hook session-end" {
		t.Errorf("SessionEnd hooks: %+v", got.Hooks["SessionEnd"])
	}
	if len(got.Hooks["PreToolUse"]) != 1 {
		t.Error("an unrelated hook was changed")
	}

	if _, changed, err := Repo(repo); err != nil || changed {
		t.Errorf("second run: changed=%v err=%v", changed, err)
	}
	if second, _ := os.ReadFile(path); string(second) != string(first) {
		t.Error("a second run rewrote the file")
	}
}

func TestRepoCreatesSettings(t *testing.T) {
	repo := t.TempDir()
	path, changed, err := Repo(repo)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	b, _ := os.ReadFile(path)
	for _, want := range []string{`"tagmark hook session-start"`, `"tagmark hook session-end"`, `"Read(./.env)"`, `"Read(./.env.*)"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("settings lack %s:\n%s", want, b)
		}
	}
}

// Known failure: a settings file init cannot understand is left alone.
func TestRepoRefusesWhatItCannotMerge(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":           `{"hooks": `,
		"hooks is a list":    `{"hooks": []}`,
		"event is an object": `{"hooks": {"SessionStart": {}}}`,
		"deny is a string":   `{"permissions": {"deny": "Read(./.env)"}}`,
	} {
		repo := t.TempDir()
		path := filepath.Join(repo, ".claude", "settings.json")
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(body), 0o644)
		if _, changed, err := Repo(repo); err == nil || changed {
			t.Errorf("%s: changed=%v err=%v; want an error", name, changed, err)
		}
		if after, _ := os.ReadFile(path); string(after) != body {
			t.Errorf("%s: the file was rewritten", name)
		}
	}
}

func TestMachineKeepsItsIdentity(t *testing.T) {
	dir := state.Dir(filepath.Join(t.TempDir(), "tagmark"))
	first, _, err := Machine(dir, "https://api.example", "key-1", "")
	if err != nil || !first.Ready() {
		t.Fatalf("%+v %v", first, err)
	}
	second, _, err := Machine(dir, "", "key-2", "")
	if err != nil || second.MachineID != first.MachineID || second.APIURL != "https://api.example" || second.APIKey != "key-2" {
		t.Errorf("second run: %+v %v", second, err)
	}
	if cfg, _, _ := Machine(state.Dir(filepath.Join(t.TempDir(), "x")), "", "", ""); cfg.Ready() {
		t.Error("a machine with no service address or key counts as set up")
	}
}

// Known failure: canaries from the old service planted after the machine is
// pointed at another service or org. They could never fire there.
func TestMachineDropsPooledCanariesOfAnotherService(t *testing.T) {
	dir := state.Dir(filepath.Join(t.TempDir(), "tagmark"))
	fill := func() {
		t.Helper()
		if err := dir.AddToPool(state.Canary{ID: "c", Token: "c", URL: "https://c.canary.test/"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := Machine(dir, "http://localhost:8090", "key-1", ""); err != nil {
		t.Fatal(err)
	}
	fill()
	// The same settings again, or none given: the pool is still good.
	Machine(dir, "http://localhost:8090", "key-1", "")
	Machine(dir, "", "", "")
	Machine(dir, "http://localhost:8090/", "", "") // the same address
	if dir.PoolSize() != 1 {
		t.Fatalf("pool after an unchanged init = %d, want 1", dir.PoolSize())
	}
	Machine(dir, "https://api.example", "", "")
	if dir.PoolSize() != 0 {
		t.Error("pool kept after the service address changed")
	}
	fill()
	Machine(dir, "", "key-2", "")
	if dir.PoolSize() != 0 {
		t.Error("pool kept after the API key changed")
	}
}

// Known failure: metadata queued for one org sent to another. After the key
// changes, nothing the machine held for the old one is left to send or to
// plant: no unsent events, and no session canaries for a resumed session to
// get back.
func TestMachineForgetsTheOldOrgWhenTheKeyChanges(t *testing.T) {
	dir := state.Dir(filepath.Join(t.TempDir(), "tagmark"))
	if _, _, err := Machine(dir, "http://localhost:8090", "key-1", ""); err != nil {
		t.Fatal(err)
	}
	if err := dir.AddToPool(state.Canary{ID: "old", Token: "old", URL: "https://old.canary.test/", Epoch: epochOf(dir)}); err != nil {
		t.Fatal(err)
	}
	if c, ok, err := dir.Claim("session-1"); err != nil || !ok || c.ID != "old" {
		t.Fatalf("claim: %+v %v %v", c, ok, err)
	}
	for i := 0; i < 3; i++ {
		if err := dir.Enqueue(state.Event{Type: "session_start", At: time.Now(), SessionID: "session-1", Repo: "github.com/old-org/secret-project"}); err != nil {
			t.Fatal(err)
		}
	}
	kept := func(when string) {
		t.Helper()
		if n := len(dir.Queue(10)); n != 3 {
			t.Fatalf("%s: %d events queued, want 3", when, n)
		}
		if c, ok, _ := dir.Claim("session-1"); !ok || c.ID != "old" {
			t.Fatalf("%s: the session lost its canary", when)
		}
	}

	// Known pass: the same settings again, or none given, lose nothing.
	for _, same := range [][2]string{{"http://localhost:8090", "key-1"}, {"", ""}} {
		if _, dropped, err := Machine(dir, same[0], same[1], ""); err != nil || dropped != 0 {
			t.Fatalf("unchanged init: dropped=%d err=%v", dropped, err)
		}
	}
	kept("unchanged init")

	// Known pass: a new address with the same key is the same org (a typo
	// put right). What was queued while the address was wrong still goes.
	if _, dropped, err := Machine(dir, "https://api.example", "", ""); err != nil || dropped != 0 {
		t.Fatalf("new address: dropped=%d err=%v", dropped, err)
	}
	kept("new address, same key")

	// A sender still running has the old key in hand. The change waits for
	// it; if it never finishes, nothing changes.
	lockWait = 200 * time.Millisecond
	unlock, ok := dir.Lock(time.Minute)
	if !ok {
		t.Fatal("lock")
	}
	if _, _, err := Machine(dir, "", "key-2", ""); err == nil {
		t.Error("the key changed under a running sender")
	}
	if cfg, _ := dir.LoadConfig(); cfg.APIKey != "key-1" {
		t.Error("a refused change still changed the key")
	}
	kept("refused change")
	unlock()

	cfg, dropped, err := Machine(dir, "", "key-2", "")
	if err != nil || dropped != 3 {
		t.Fatalf("new key: dropped=%d err=%v, want 3", dropped, err)
	}
	if saved, _ := dir.LoadConfig(); saved != cfg || saved.APIKey != "key-2" {
		t.Error("the new key was not saved")
	}
	if n := len(dir.Queue(10)); n != 0 {
		t.Errorf("%d events for the old org still queued", n)
	}
	if c, ok, _ := dir.Claim("session-1"); ok {
		t.Errorf("a resumed session got its old canary back (%s)", c.ID)
	}
	if unlock, ok := dir.Lock(time.Minute); !ok {
		t.Error("the sender lock was not released")
	} else {
		unlock()
	}
}

// Known failure, one way: a key replaced inside one org (revoked, rotated)
// throws away the reports that queued up while the old key was refused.
// Known failure, the other way: anything short of the same service naming
// the same org is treated as the same org, and one org's queue reaches
// another.
func TestPlanKeepsTheQueueOnlyForTheSameOrg(t *testing.T) {
	const here, there = "https://api.example", "https://other.example"
	for name, tc := range map[string]struct {
		beforeOrg        string
		url, key, orgNow string
		forget           bool
		orgSaved         string
	}{
		"nothing changed":                      {"org-1", "", "", "org-1", false, "org-1"},
		"nothing changed, service not reached": {"org-1", "", "", "", false, "org-1"},
		"org learned on a later init":          {"", "", "", "org-1", false, "org-1"},
		"new address, same key":                {"org-1", there, "", "org-1", false, "org-1"},
		"new address, org not learned":         {"org-1", there, "", "", false, ""},
		"replaced key, same org":               {"org-1", "", "key-2", "org-1", false, "org-1"},
		// The same address written with a slash is the same service.
		"replaced key, address with a slash": {"org-1", here + "/", "key-2", "org-1", false, "org-1"},
		"another org's key":                  {"org-1", "", "key-2", "org-2", true, "org-2"},
		"new key, service not reached":       {"org-1", "", "key-2", "", true, ""},
		"new key, old org never recorded":    {"", "", "key-2", "org-1", true, "org-1"},
		"new key, neither org known":         {"", "", "key-2", "", true, ""},
		// Another service's word for "org-1" is not this one's.
		"new key and new address, same org ID": {"org-1", there, "key-2", "org-1", true, "org-1"},
	} {
		before := state.Config{APIURL: here, APIKey: "key-1", MachineID: "m", OrgID: tc.beforeOrg}
		after, forget := Plan(before, tc.url, tc.key, tc.orgNow)
		if forget != tc.forget {
			t.Errorf("%s: forget=%v, want %v", name, forget, tc.forget)
		}
		if after.OrgID != tc.orgSaved {
			t.Errorf("%s: saved org %q, want %q", name, after.OrgID, tc.orgSaved)
		}
		if after.MachineID != "m" {
			t.Errorf("%s: the machine ID changed", name)
		}
	}
}

func TestMachineKeepsEverythingWhenAKeyIsReplacedInTheSameOrg(t *testing.T) {
	dir := state.Dir(filepath.Join(t.TempDir(), "tagmark"))
	if _, _, err := Machine(dir, "http://localhost:8090", "key-1", "org-1"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"held", "pooled"} {
		if err := dir.AddToPool(state.Canary{ID: id, Token: id, URL: "https://" + id + ".canary.test/", Epoch: epochOf(dir)}); err != nil {
			t.Fatal(err)
		}
		if id == "held" {
			if _, ok, err := dir.Claim("session-1"); err != nil || !ok {
				t.Fatalf("claim: %v %v", ok, err)
			}
		}
	}
	if err := dir.Enqueue(state.Event{Type: "session_start", At: time.Now(), SessionID: "session-1"}); err != nil {
		t.Fatal(err)
	}

	cfg, dropped, err := Machine(dir, "", "key-2", "org-1")
	if err != nil || dropped != 0 {
		t.Fatalf("replaced key: dropped=%d err=%v", dropped, err)
	}
	if saved, _ := dir.LoadConfig(); saved != cfg || saved.APIKey != "key-2" || saved.OrgID != "org-1" {
		t.Errorf("saved %+v", saved.OrgID)
	}
	if len(dir.Queue(10)) != 1 || dir.PoolSize() != 1 {
		t.Errorf("queue=%d pool=%d, want 1 and 1", len(dir.Queue(10)), dir.PoolSize())
	}
	if c, ok, _ := dir.Claim("session-1"); !ok || c.ID != "held" {
		t.Error("the session lost its canary")
	}

	// The next key is another org's: now it all goes.
	if _, dropped, err := Machine(dir, "", "key-3", "org-2"); err != nil || dropped != 1 {
		t.Fatalf("another org's key: dropped=%d err=%v, want 1", dropped, err)
	}
	if dir.PoolSize() != 0 {
		t.Error("pool kept for another org")
	}
	if c, ok, _ := dir.Claim("session-1"); ok {
		t.Errorf("a resumed session got its old org's canary back (%s)", c.ID)
	}
}

// A settings file that holds JSON but not an object is refused, not a panic.
func TestRepoRefusesSettingsThatAreNotAnObject(t *testing.T) {
	for _, body := range []string{"null", "null\n", `[]`, `"hooks"`, `7`} {
		repo := t.TempDir()
		path := filepath.Join(repo, ".claude", "settings.json")
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte(body), 0o644)
		_, changed, err := func() (p string, c bool, err error) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q: init panicked: %v", body, r)
				}
			}()
			return Repo(repo)
		}()
		if err == nil || changed || !strings.Contains(err.Error(), "JSON object") {
			t.Errorf("%q: changed=%v err=%v, want an error naming a JSON object", body, changed, err)
		}
		if got, _ := os.ReadFile(path); string(got) != body {
			t.Errorf("%q: the file was rewritten to %q", body, got)
		}
	}
	// Control: an empty object is a settings file like any other.
	repo := t.TempDir()
	path := filepath.Join(repo, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, []byte("{}"), 0o644)
	if _, changed, err := Repo(repo); err != nil || !changed {
		t.Errorf("control: changed=%v err=%v", changed, err)
	}
}

// epochOf is the epoch the sender would stamp on a canary minted now.
func epochOf(dir state.Dir) string {
	cfg, _ := dir.LoadConfig()
	return cfg.Epoch
}
