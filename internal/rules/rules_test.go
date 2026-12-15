package rules_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/testutil"
	"github.com/tagmark-dev/tagmark/internal/transcript"
)

const generic = "generic-api-key"

func defaultSet(t testing.TB) *rules.Set {
	t.Helper()
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func genericDoc(t testing.TB) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testutil.Dir(), "rules", "generic-api-key.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func has(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// units returns every decoded text unit of the transcripts under a fixture
// project.
func units(t testing.TB, project string) []transcript.Unit {
	t.Helper()
	var out []transcript.Unit
	err := filepath.WalkDir(testutil.Projects(project), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".jsonl") {
			return err
		}
		_, err = transcript.ScanFile(path, func(u transcript.Unit) { out = append(out, u) })
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("no units in fixture %s", project)
	}
	return out
}

func count(set *rules.Set, us []transcript.Unit) map[string]int {
	sc := set.NewScanner()
	got := map[string]int{}
	for _, u := range us {
		for _, m := range sc.Find(u.Text, u.FilePath) {
			got[m.RuleID]++
		}
	}
	return got
}

func TestEveryRuleCompiles(t *testing.T) {
	if err := defaultSet(t).Validate(); err != nil {
		t.Fatal(err)
	}
}

// The generic rule is kept out three ways: the vendored file lacks it, the
// loader drops it, and the loaded set lacks it.
func TestGenericRuleIsNeverLoaded(t *testing.T) {
	if strings.Contains(rules.EmbeddedGitleaksTOML(), `id = "`+generic+`"`) {
		t.Error("the vendored rules file defines generic-api-key")
	}
	if has(defaultSet(t).IDs(), generic) {
		t.Error("the default rule set contains generic-api-key")
	}
	filtered, err := rules.LoadForTest(true, rules.EmbeddedGitleaksTOML(), genericDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	if has(filtered.IDs(), generic) {
		t.Error("the loader did not drop generic-api-key")
	}
	// Control: without the loader's filter the rule does load, so the
	// check above can fail.
	unfiltered, err := rules.LoadForTest(false, rules.EmbeddedGitleaksTOML(), genericDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	if !has(unfiltered.IDs(), generic) {
		t.Error("control: the unfiltered set should contain generic-api-key")
	}
}

// UUIDs, hashes, git SHAs, base64 blobs and npm integrity strings are the
// shadow run's noise. Specific rules must stay silent on them.
func TestNoiseShapesMatchNothing(t *testing.T) {
	us := units(t, "-Users-dev-work-data-pipeline")
	if got := count(defaultSet(t), us); len(got) != 0 {
		t.Errorf("matches on noise shapes: %v", got)
	}
	// Control: the same text does trip the generic rule.
	unfiltered, err := rules.LoadForTest(false, rules.EmbeddedGitleaksTOML(), genericDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := count(unfiltered, us); got[generic] == 0 {
		t.Errorf("control: generic-api-key should match this fixture, got %v", got)
	}
}

// Commands that sit in one JSON array are separate strings. Scanned as
// decoded strings nothing matches; scanned as one raw line, curl-auth-user
// joins a curl command to a later "--user root:docker".
func TestDecodedStringsDoNotJoin(t *testing.T) {
	const project = "-Users-dev-work-infra-tools"
	set := defaultSet(t)
	if got := count(set, units(t, project)); len(got) != 0 {
		t.Errorf("matches on decoded content: %v", got)
	}
	// Control: the raw line is what the shadow run scanned.
	files, _ := filepath.Glob(filepath.Join(testutil.Projects(project), "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("want one transcript, got %d", len(files))
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var rawUnits []transcript.Unit
	for _, line := range strings.Split(string(raw), "\n") {
		rawUnits = append(rawUnits, transcript.Unit{Text: line})
	}
	if got := count(set, rawUnits); got["curl-auth-user"] == 0 {
		t.Errorf("control: raw lines should match curl-auth-user, got %v", got)
	}
}

func TestPublicByDesign(t *testing.T) {
	secrets := testutil.Secrets(t)
	set := defaultSet(t)
	sc := set.NewScanner()
	want := map[string]string{
		"supabase_anon":        "supabase-anon-key",
		"supabase_publishable": "supabase-publishable-key",
		"firebase_web":         "firebase-web-api-key",
		"stripe_publishable":   "stripe-publishable-key",
	}
	seen := map[string]bool{}
	var service *rules.Match
	for _, u := range units(t, "-Users-dev-work-mobile-app") {
		for _, m := range sc.Find(u.Text, u.FilePath) {
			m := m
			value := u.Text[m.Start:m.End]
			for name, typ := range want {
				if value == secrets[name].Value {
					seen[name] = true
					if !m.Public || m.Type != typ {
						t.Errorf("%s: public=%v type=%s, want public %s", name, m.Public, m.Type, typ)
					}
				}
			}
			if value == secrets["supabase_service"].Value {
				service = &m
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s was not detected", name)
		}
	}
	// Control: a service-role key has the same shape as an anon key and
	// must stay a near miss.
	if service == nil {
		t.Fatal("control: the service-role key was not detected")
	}
	if service.Public || service.Type != "supabase-service-role-key" {
		t.Errorf("control: service-role key: public=%v type=%s", service.Public, service.Type)
	}

	// A Google API key with no Firebase config around it is not public.
	bare := "GOOGLE_MAPS_KEY=" + secrets["firebase_web"].Value + "\n"
	ms := sc.Find(bare, "")
	if len(ms) != 1 || ms[0].Public {
		t.Errorf("bare Google API key: got %d matches, public=%v; want one near miss", len(ms), len(ms) > 0 && ms[0].Public)
	}
}

func TestSupabaseSecretKey(t *testing.T) {
	sc := defaultSet(t).NewScanner()
	// Built at run time so no key-shaped literal sits in the source.
	value := "sb_secret_" + strings.Repeat("aB3dE6gH9", 4)
	ms := sc.Find("SUPABASE_KEY="+value+"\n", "")
	if len(ms) != 1 || ms[0].RuleID != "supabase-secret-key" || ms[0].Public {
		t.Errorf("got %+v, want one supabase-secret-key near miss", ms)
	}
}

// TestParityWithGitleaks checks our matcher against the real Gitleaks binary
// on the fixtures' decoded text, using the same vendored rules. A difference
// here means scan results would drift from a Gitleaks run.
func TestParityWithGitleaks(t *testing.T) {
	bin, err := exec.LookPath("gitleaks")
	if err != nil {
		t.Skip("gitleaks is not installed; parity not checked")
	}
	if out, _ := exec.Command(bin, "version").Output(); !strings.Contains(string(out), rules.UpstreamVersion) {
		t.Skipf("gitleaks %s is installed, need %s; parity not checked", strings.TrimSpace(string(out)), rules.UpstreamVersion)
	}
	set := defaultSet(t)
	sc := set.NewScanner()
	dir := t.TempDir()
	unitsDir := filepath.Join(dir, "units")
	if err := os.Mkdir(unitsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "rules.toml")
	if err := os.WriteFile(config, []byte(rules.EmbeddedGitleaksTOML()), 0o600); err != nil {
		t.Fatal(err)
	}

	ours := map[string]int{}
	n := 0
	entries, err := os.ReadDir(testutil.Projects())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		for _, u := range units(t, e.Name()) {
			n++
			name := fmt.Sprintf("u%05d.txt", n)
			if err := os.WriteFile(filepath.Join(unitsDir, name), []byte(u.Text), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, m := range sc.Find(u.Text, "") {
				if !set.IsTagmarkOnly(m.RuleID) {
					ours[name+" "+m.RuleID]++
				}
			}
		}
	}

	reportPath := filepath.Join(dir, "report.json")
	cmd := exec.Command(bin, "dir", unitsDir, "--config", config, "--no-banner", "--redact",
		"--exit-code", "0", "--report-format", "json", "--report-path", reportPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gitleaks: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var findings []struct{ File, RuleID string }
	if err := json.Unmarshal(raw, &findings); err != nil {
		t.Fatal(err)
	}
	theirs := map[string]int{}
	for _, f := range findings {
		theirs[filepath.Base(f.File)+" "+f.RuleID]++
	}
	if len(theirs) == 0 {
		t.Fatal("gitleaks found nothing in the fixtures; the comparison is empty")
	}
	for k, v := range theirs {
		if ours[k] != v {
			t.Errorf("%s: gitleaks %d, tagmark %d", k, v, ours[k])
		}
	}
	for k, v := range ours {
		if _, ok := theirs[k]; !ok {
			t.Errorf("%s: gitleaks 0, tagmark %d", k, v)
		}
	}
}

// curl-auth-user must not pair a curl with the --user of a later command.
func TestCurlUserStaysInOneCommand(t *testing.T) {
	set := defaultSet(t)
	hit := func(text string) bool {
		return count(set, []transcript.Unit{{Text: text}})["curl-auth-user"] > 0
	}
	for _, text := range []string{
		"curl -fsSL https://get.docker.com -o get-docker.sh\ndocker run --rm --user root:docker alpine id\n",
		"curl -fsSL https://get.docker.com | sh && docker run --user root:docker alpine id\n",
		"curl -fsSL https://get.docker.com -o g.sh; docker exec --user root:docker web id\n",
	} {
		if hit(text) {
			t.Errorf("matched across commands: %q", text)
		}
	}
	// Control: one curl command, on one line or continued with a backslash.
	for _, text := range []string{
		"curl -s -u deploybot:Zq8vLm2Xw9Rt https://ci.internal.example/api\n",
		"curl -s \\\n  -u deploybot:Zq8vLm2Xw9Rt \\\n  https://ci.internal.example/api\n",
	} {
		if !hit(text) {
			t.Errorf("control: no match on %q", text)
		}
	}
}

// A UUID after a "heroku" label is only a key when the label says so.
func TestHerokuUUIDNeedsAKeyLabel(t *testing.T) {
	set := defaultSet(t)
	hit := func(text string) bool {
		return count(set, []transcript.Unit{{Text: text}})["heroku-api-key"] > 0
	}
	const id = "3f9c1e7a-52bd-4c06-9a1f-e8d7b2460c35"
	for _, text := range []string{
		"heroku-router request_id=" + id + " status=200\n",
		"shop-heroku-staging: " + id + "\n",
		"heroku_app_id = \"" + id + "\"\n",
	} {
		if hit(text) {
			t.Errorf("identifier reported as a key: %q", text)
		}
	}
	// Control: the same UUID under a key label.
	for _, text := range []string{
		"HEROKU_API_KEY=" + id + "\n",
		"heroku_token: \"" + id + "\"\n",
	} {
		if !hit(text) {
			t.Errorf("control: no match on %q", text)
		}
	}
}

// Every rule of the form "provider label, then a value" is classified in
// data/overrides.toml, exactly once. A rule added upstream fails this test
// until someone decides how to treat it.
func TestLabelThenValueRulesAreClassified(t *testing.T) {
	notSecrets, guard, specific, err := rules.Overrides()
	if err != nil {
		t.Fatal(err)
	}
	class := map[string]int{}
	for _, list := range [][]string{notSecrets, guard, specific} {
		for _, id := range list {
			class[id]++
		}
	}
	ids, err := rules.LabelThenValueRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) < 90 {
		t.Fatalf("found only %d label-then-value rules; the upstream pattern may have changed", len(ids))
	}
	upstream := map[string]bool{}
	for _, id := range ids {
		upstream[id] = true
		if class[id] != 1 {
			t.Errorf("%s is listed %d times in overrides.toml, want once", id, class[id])
		}
	}
	for id := range class {
		if !upstream[id] {
			t.Errorf("%s is in overrides.toml but is not a label-then-value rule upstream", id)
		}
	}
	loaded := map[string]bool{}
	for _, id := range defaultSet(t).IDs() {
		loaded[id] = true
	}
	for _, id := range notSecrets {
		if loaded[id] {
			t.Errorf("%s is an identifier, not a secret, but is loaded", id)
		}
	}
}

// Shapeless values need a label that names a credential; client IDs are not
// reported at all; values with their own prefix are untouched.
func TestLabelGuard(t *testing.T) {
	set := defaultSet(t)
	found := func(text string) map[string]int { return count(set, []transcript.Unit{{Text: text}}) }
	const hex64 = "9f2c4e1ab07d5386c1e4f9a02b7d6e3518c4a7f0e2d9b6351a8c7e4f0d2b9a61"
	const hex32 = "9f2c4e1ab07d5386c1e4f9a02b7d6e35"
	const uuid = "3f9c1e7a-52bd-4c06-9a1f-e8d7b2460c35"
	for _, text := range []string{
		"sentry_release = \"" + hex64 + "\"\n",
		"snyk-project: " + uuid + "\n",
		"adobe_client_id = \"" + hex32 + "\"\n",
		"ADOBE_CLIENT_ID_TOKEN = \"" + hex32 + "\"\n",
	} {
		if got := found(text); len(got) != 0 {
			t.Errorf("%q: got %v, want nothing", text, got)
		}
	}
	// Control: the same values under a credential label, and a value with
	// its own prefix under a plain label.
	for text, rule := range map[string]string{
		"SENTRY_AUTH_TOKEN=" + hex64 + "\n":            "sentry-access-token",
		"snyk_api_key: " + uuid + "\n":                 "snyk-api-token",
		"newrelic: " + "NRAK" + "-A1B2C3D4E5F6G7H8J9K0L1M2N3P\n": "new-relic-user-api-key",
	} {
		if got := found(text); got[rule] == 0 {
			t.Errorf("control: %q: got %v, want %s", text, got, rule)
		}
	}
}

// A curl login is found when another command shares its line, and when a
// quoted argument holds a shell separator.
func TestCurlUserIsFoundInItsOwnCommand(t *testing.T) {
	sc := defaultSet(t).NewScanner()
	const login = "deploybot:Zq8vLm2Xw9Rt"
	found := func(text string) []string {
		var out []string
		for _, m := range sc.Find(text, "") {
			if m.RuleID == "curl-auth-user" {
				out = append(out, text[m.Start:m.End])
			}
		}
		return out
	}
	for _, text := range []string{
		"curl -fsSL https://get.example.com -o get.sh; curl -s -u " + login + " https://ci.internal.example/api\n",
		"curl -fsSL https://get.example.com | sh && curl -s -u " + login + " https://ci.internal.example/api\n",
		"cd /srv && curl -s https://a.example/health || curl -s --user " + login + " https://b.example/health\n",
		`curl -s -H "Accept: application/json;q=0.9" -u ` + login + " https://ci.internal.example/api\n",
		`curl -s -H 'Cookie: a=1; b=2' -u ` + login + " https://ci.internal.example/api\n",
		`curl -s -d '{"q":"a|b && c"}' -u ` + login + " https://ci.internal.example/api\n",
		"curl -s -d '{\n  \"q\": 1\n}' \\\n  -u " + login + " https://ci.internal.example/api\n",
		"It's done; curl -s -u " + login + " https://ci.internal.example/api\n",
	} {
		if got := found(text); len(got) != 1 || got[0] != login {
			t.Errorf("want the login once, got %d matches on %q", len(got), text)
		}
	}
	// Two commands on one line, each with its own login, are two matches.
	two := "curl -u " + login + " https://a.example/; curl -u otherbot:Hd41pWn08KcY https://b.example/\n"
	if got := found(two); len(got) != 2 {
		t.Errorf("two logins on one line: got %d matches", len(got))
	}
	// Control: a separator inside quotes that belong to a later command does
	// not join that command to the curl before it.
	for _, text := range []string{
		"curl -fsSL https://get.example.com -o g.sh; docker exec --user root:docker web sh -c 'id; whoami'\n",
		"curl -fsSL https://get.example.com -o g.sh\necho \"a; b\" && docker run --user root:docker alpine id\n",
	} {
		if got := found(text); len(got) != 0 {
			t.Errorf("matched across commands: %q", text)
		}
	}
}

// A Google API key is public only when it is the apiKey of a Firebase web
// config, not when one happens to be close by.
func TestFirebaseConfigDoesNotHideAnotherGoogleKey(t *testing.T) {
	sc := defaultSet(t).NewScanner()
	web := testutil.Secrets(t)["firebase_web"].Value
	// Built at run time so no key-shaped literal sits in the source.
	private := "AIzaSy" + strings.Join([]string{"Qw7_rT2-xK9", "bN4mZp8LcV1", "hJ6dYs3GfU0"}, "")
	config := "const firebaseConfig = {\n  apiKey: \"" + web + "\",\n  authDomain: \"demo-app.firebaseapp.com\",\n" +
		"  projectId: \"demo-app\",\n  storageBucket: \"demo-app.appspot.com\",\n};\n"
	public := func(text, value string) (found, public bool) {
		for _, m := range sc.Find(text, "") {
			if text[m.Start:m.End] == value {
				return true, m.Public
			}
		}
		return false, false
	}
	for name, text := range map[string]string{
		"after the config":  config + "const GEOCODING_SERVER_KEY = \"" + private + "\";\n",
		"before the config": "GEOCODING_SERVER_KEY=" + private + "\n" + config,
		"another property":  strings.Replace(config, "  projectId:", "  geocodingKey: \""+private+"\",\n  projectId:", 1),
		"a nested object":   strings.Replace(config, "  projectId:", "  maps: { apiKey: \""+private+"\" },\n  projectId:", 1),
		// A storage bucket is not a Firebase config: any cloud SDK has one.
		"only a bucket":  config + "const gcs = {\n  apiKey: \"" + private + "\",\n  storageBucket: \"uploads-prod\",\n  region: \"eu\",\n};\n",
		"another object": config + "const maps = { apiKey: \"" + private + "\" };\n",
		// The private key's own object holds a Firebase config; the markers
		// are the nested object's, not its own.
		"around the config": "const settings = {\n  apiKey: \"" + private + "\",\n  firebaseConfig: {\n    apiKey: \"" + web +
			"\",\n    authDomain: \"demo-app.firebaseapp.com\",\n    projectId: \"demo-app\",\n  },\n  region: \"eu\",\n};\n",
		"around, on one line": "{\"apiKey\": \"" + private + "\", \"firebase\": {\"apiKey\": \"" + web + "\", \"authDomain\": \"demo-app.firebaseapp.com\", \"messagingSenderId\": \"1\"}}",
	} {
		if found, pub := public(text, private); !found || pub {
			t.Errorf("%s: private key found=%v public=%v, want a near miss", name, found, pub)
		}
		// Control: the config's own key is still public in the same text.
		if found, pub := public(text, web); !found || !pub {
			t.Errorf("%s: control: config key found=%v public=%v, want public", name, found, pub)
		}
	}
	// Control: the usual spellings of a web config stay public.
	for name, text := range map[string]string{
		"json":       "{\"apiKey\": \"" + web + "\", \"authDomain\": \"demo-app.firebaseapp.com\"}",
		"initialize": "firebase.initializeApp({ apiKey: '" + web + "', messagingSenderId: '1234567890' })",
		"env":        "NEXT_PUBLIC_FIREBASE_API_KEY=" + web + "\nNEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=demo-app.firebaseapp.com\n",
	} {
		if found, pub := public(text, web); !found || !pub {
			t.Errorf("control %s: found=%v public=%v, want public", name, found, pub)
		}
	}
}
