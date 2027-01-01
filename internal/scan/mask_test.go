package scan

import (
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

const fakePAT = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"

func contextOf(t *testing.T, line string) string {
	t.Helper()
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	line = strings.Replace(line, "PAT", fakePAT, 1)
	at := strings.Index(line, fakePAT)
	return extractRedactedContext(line, at, at+len(fakePAT), set.NewScanner())
}

// Known failure: --context prints a secret next to the match that no rule
// knows.
func TestContextHidesUnrecognisedNeighbours(t *testing.T) {
	for _, c := range []struct{ line, secret string }{
		{"DB_PASSWORD=Tr0ub4dorNeighbour GITHUB_TOKEN=PAT", "Tr0ub4dor"},
		{"DB_PASSWORD=correcthorse GITHUB_TOKEN=PAT", "correct"},
		{`DB_PASSWORD="correct horse battery" GITHUB_TOKEN=PAT`, "horse"},
		{`DB_PASSWORD="PAT correct horse"`, "horse"},
		{`{"password": "correct horse", "token": "PAT"}`, "horse"},
		{`{"password": "PAT swordfish"}`, "swordfish"},
		{`{\"password\": \"correct horse\", \"token\": \"PAT\"}`, "horse"},
		{`{\"password\": \"correct \\\"horse\", \"token\": \"PAT\"}`, "horse"},
		{`{"note": "a\"correct horse", "token": "PAT"}`, "horse"},
		{"password: swordfish token: PAT", "swordfish"},
		{"DB_PASSWORDS: swordfish PAT", "swordfish"},
		{"SECRETS: correct horse PAT", "horse"},
		{"setPassword(\"swordfish\") PAT", "swordfish"},
		{"the password is swordfish and the token is PAT", "swordfish"},
		{"the password is 'sword fish' and the token is PAT", "fish"},
		{"| password | swordfish | PAT |", "swordfish"},
		{"mysql -u root -pswordfish PAT", "swordfish"},
		{"mysql --password swordfish PAT", "swordfish"},
		{"curl -u admin:swordfish -H PAT", "swordfish"},
		{`curl -u "admin:correct horse" PAT`, "horse"},
		{`curl -u "admin:PAT correct horse"`, "horse"},
		{`curl -u "alice@example.com:correct horse" PAT`, "horse"},
		{"postgres://app:swordfish@db/app PAT", "swordfish"},
		{"https://swordfish@git.example/x PAT", "swordfish"},
		{"Authorization: Bearer swordfish PAT", "swordfish"},
		{"Authorization: Basic c3dvcmRmaXNo PAT", "c3dvcmRm"},
		{"PAT wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzzzzz", "bPxR"},
		{"PAT abc/def+K7MDENG", "abc"},
		{"PAT /abc/def+K7MDENG", "abc"},
		{"PAT p@ssword!", "ssword"},
		{"PAT !@#$%^&*", "!@#"},
		{"PAT a!b@c#d$1234", "1234"},
		{"PAT alice@example.com", "alice"},
		{"PAT 203.0.113.42", "203"},
		{"PAT sk-or-v1-ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34", "ab12"},
		{"password: abcd efgh ijkl mnop PAT", "mnop"},
		{"PAT passphrase: correct horse battery staple", "battery"},
		{"PAT the password is correct horse battery staple", "staple"},
		{"PAT DB_PASSWORD=sword'fish", "fish"},
		{"DB_PASSWORD=correct horse GITHUB_TOKEN=PAT", "horse"},
		{"GITHUB_TOKEN=PATswordfish", "swordfish"},
		{"redis-cli -a qzkvwpxjtrmb PAT", "qzkv"},
		{"redis-cli -a swordfish PAT", "swordfish"},
		{"PAT 4821-9937-1205", "9937"},
		{"PAT 4821 9937 1205", "9937"},
		{"PAT password=" + strings.Repeat("Ab1", 200), "Ab1"},
		{strings.Repeat("Ab1", 200) + " PAT", "Ab1"},
		{"password: " + strings.Repeat("word ", 70) + "swordfish PAT", "swordfish"},
	} {
		got := contextOf(t, c.line)
		if strings.Contains(got, c.secret) {
			t.Errorf("%q\n  shows %q in %q", c.line, c.secret, got)
		}
		if !strings.Contains(got, "[REDACTED]") || strings.Contains(got, fakePAT[:8]) {
			t.Errorf("%q\n  gives %q", c.line, got)
		}
	}
}

// Known pass: what is left still says where the finding is.
func TestContextKeepsPlainWords(t *testing.T) {
	for line, want := range map[string]string{
		"export GITHUB_TOKEN=PAT":                 "export GITHUB_TOKEN=[REDACTED]",
		"please use PAT when you push the branch": "please use [REDACTED] when you push the branch",
		"cat ./deploy/config.yaml PAT":            "cat ./deploy/config.yaml [REDACTED]",
		"use token PAT when you push":             "use token [REDACTED] when you push",
		"GITHUB_TOKEN=PAT npm run deploy":         "GITHUB_TOKEN=[REDACTED] npm run deploy",
		"DB_PASSWORD=abc GITHUB_TOKEN=PAT":        "DB_PASSWORD=*** GITHUB_TOKEN=[REDACTED]",
		"seen 2026-12-31 PAT":                     "seen 2026-12-31 [REDACTED]",
		"Note: the build failed with PAT":         "Note: the build failed with [REDACTED]",
	} {
		if got := contextOf(t, line); got != want {
			t.Errorf("%q\n  gives %q, want %q", line, got, want)
		}
	}
}

func TestIgnoreReasonRefusesCredentials(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"DB_PASSWORD=Tr0ub4dorNeighbour", "it was password=hunter", "password is hunter2x!",
		"password: hunter2", "DB_PASSWORDS: Tr0ub4dor1234",
		"password: 6ee4f78a1b2c3d4e5f60718293a4b5c6d7e8f901",
		"Authorization: Bearer 9f8e7d6c5b4a3210fedcba9876543210",
		"password: 482199371205",
		"password: 4821-9937-1205",
		"password: 482199/371205",
		"password: 482199.371205",
		"old one: postgres://app:sw0rdfish@db/app", "value was Xn9k3ksu9mI4ROnl89Sm995ytbxA",
		"rotated wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzzzzz",
		"copied p9Q7mN4bV2xL8rT5cW1k/aB3dE5fG7hI9jK1l",
		"rotated (" + "sk_" + "live_" + "aBcDeFgHiJkLmNoPqRsTuVwX)",
		"rotated " + fakePAT,
	} {
		if ValidateIgnoreReason(bad, set) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{
		"", "test key from the docs", "rotated in commit 6ee4f78a1b2c3d4e5f60718293a4b5c6d7e8f901",
		"token for staging, revoked 2026-12-01", "password: rotated in May", "false positive in path/to/fixture_2.json",
		"test key for api.example.com", "token for localhost:8080", "token for localhost:12345",
		"key for tests/fixture.json", "key for https://v2.api.example.com/app1",
		"see https://github.com/acme/app/issues/1234", "test key for https://github.com/acme/app/issues/12345",
		"test token for oauth2", "test key for s3-bucket", "test key for sha256",
		"session 3f2b8c1e-9d47-4a65-b0e2-7c5d1f8a9b34",
	} {
		if err := ValidateIgnoreReason(good, set); err != nil {
			t.Errorf("refused %q: %v", good, err)
		}
	}
}

// Whatever the line holds, masking must end and stay in range.
func FuzzMaskClasses(f *testing.F) {
	for _, s := range []string{`password\`, `key="`, "token:::", `\\\"`, "é=ü key é", "Bearer Bearer", "key key"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(maskClasses(s, nil)) != len(s) {
			t.Fatal("length")
		}
	})
}
