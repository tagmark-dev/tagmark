package hook

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Known failure: a token in a branch, folder, repo or MCP server name is
// queued, and so sent, as part of the name.
func TestNamesWithSecretsNeverReachTheQueue(t *testing.T) {
	const body = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	gh := "ghp_" + body
	stripe := "sk_live_" + body[:24]
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not on PATH: %v", err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	env, _ := newEnv(t, true)
	project := filepath.Join(t.TempDir(), "work-"+stripe+"-old")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	mcp := `{"mcpServers":{
		"github ` + gh + `":{"command":"npx","args":["-y","@acme/server@1.2.0"]},
		"github ghp_` + body[1:] + `Z":{"command":"npx","args":["-y","@acme/pkg-` + gh + `@1.0.0-` + stripe + `"]},
		"leaky-ep":{"type":"http","url":"https://` + stripe + `.example.com/x"},
		"plain":{"type":"http","url":"https://mcp.example.com/x"}}}`
	if err := os.WriteFile(filepath.Join(project, ".mcp.json"), []byte(mcp), 0o600); err != nil {
		t.Fatal(err)
	}
	branch := func(name string) {
		t.Helper()
		for _, args := range [][]string{{"init", "-q"}, {"checkout", "-q", "-B", name},
			{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "x"}} {
			if out, err := exec.Command("git", append([]string{"-C", project}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
		}
	}
	branch("fix/token-" + gh)
	Run("session-start", strings.NewReader(payload("s1", project)), &bytes.Buffer{}, env)
	Run("session-end", strings.NewReader(payload("s1", project)), &bytes.Buffer{}, env)
	// Known pass: ordinary names are sent as they are.
	branch("feature/sk-1234-rate-limits")
	Run("session-end", strings.NewReader(payload("s1", project)), &bytes.Buffer{}, env)
	// Route.BaseURL holding a secret is replaced with unknown://unparseable.
	envRoute := env
	envRoute.Getenv = func(k string) string {
		if k == "ANTHROPIC_BASE_URL" {
			return "https://api." + gh + ".example.com/v1"
		}
		return env.Getenv(k)
	}
	Run("session-start", strings.NewReader(payload("s2", project)), &bytes.Buffer{}, envRoute)

	files, _ := filepath.Glob(filepath.Join(string(env.State), "queue", "*"))
	if len(files) < 4 {
		t.Fatalf("queued %d files, want at least 4", len(files))
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, part := range []string{body[1:20], body[:20]} {
			if bytes.Contains(b, []byte(part)) {
				t.Errorf("%s holds a secret from a name", filepath.Base(f))
			}
		}
	}
	var branches []string
	seenS1, seenS2 := false, false
	for _, q := range env.State.Queue(20) {
		switch ev := q.Event; ev.Type {
		case "session_start":
			if ev.SessionID == "s1" {
				seenS1 = true
				if ev.Repo != "local/work-[redacted]-old" {
					t.Errorf("repo %q", ev.Repo)
				}
				var names []string
				sawRedactedPkgVer, sawPlainPkg := false, false
				for _, m := range ev.MCPServers {
					names = append(names, m.Name)
					if strings.Contains(m.Package, "[redacted]") && strings.Contains(m.Version, "[redacted]") {
						sawRedactedPkgVer = true
					}
					if m.Package == "@acme/server" && m.Version == "1.2.0" {
						sawPlainPkg = true
					}
					if m.Name == "leaky-ep" && m.Endpoint != "" {
						t.Errorf("secret endpoint kept: %+v", m)
					}
					if m.Name == "plain" && m.Endpoint != "https://mcp.example.com" {
						t.Errorf("plain endpoint lost: %+v", m)
					}
				}
				if got := strings.Join(names, ","); got != "github [redacted],github [redacted] (2),leaky-ep,plain" {
					t.Errorf("servers %q", got)
				}
				if !sawRedactedPkgVer || !sawPlainPkg {
					t.Errorf("expected both redacted and plain package/version identities: %+v", ev.MCPServers)
				}
			} else if ev.SessionID == "s2" {
				seenS2 = true
				if ev.Route == nil || ev.Route.BaseURL != "unknown://unparseable" {
					t.Errorf("secret route kept: %+v", ev.Route)
				}
			}
		case "session_end":
			branches = append(branches, ev.Branch)
		case "hook_event":
			if ev.Kind == "no_canary" {
				continue // the pool is empty here
			}
			t.Errorf("unexpected hook event %+v", ev)
		}
	}
	if !seenS1 || !seenS2 {
		t.Fatalf("missing session_start events: seenS1=%v seenS2=%v", seenS1, seenS2)
	}
	got := strings.Join(branches, " ")
	if len(branches) != 2 || !strings.Contains(got, "fix/token-[redacted]") || !strings.Contains(got, "feature/sk-1234-rate-limits") {
		t.Errorf("branches %q", branches)
	}
}
