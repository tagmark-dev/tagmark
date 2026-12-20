package scan_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func TestPostureAuditMCPAndGuardrails(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	linearKey := secrets["linear"].Value
	ghToken := secrets["github_ctx"].Value

	home := t.TempDir()
	repo := t.TempDir()
	projects := t.TempDir() // empty transcripts root

	// 1. Repo .mcp.json with one remote SSE server and one stdio server holding a plaintext Linear key.
	mcpJSON := `{
  "mcpServers": {
    "linear-local": {
      "command": "npx",
      "args": ["-y", "@acme/linear-mcp@1.2.3"],
      "env": {
        "LINEAR_API_KEY": "` + linearKey + `"
      }
    },
    "remote-docs": {
      "type": "sse",
      "url": "https://user:pass@mcp.example.com:8443/v1/sse?token=` + ghToken + `"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcpJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Repo .claude/settings.json with broad Bash allow, custom router, and NO .env deny rule.
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	repoSettings := `{
  "permissions": {
    "allow": ["Bash(*)"]
  },
  "env": {
    "ANTHROPIC_BASE_URL": "https://user:secret@openrouter.ai/api/v1"
  }
}`
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(repoSettings), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. User ~/.codex/config.toml with an MCP server carrying a plaintext GitHub token and custom provider.
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	codexToml := `
[model_providers.gateway]
base_url = "https://gw.internal.example:8443/v1/openai"

[mcp_servers.gh]
command = "uvx"
args = ["mcp-github==0.4.0"]

[mcp_servers.gh.env]
GITHUB_TOKEN = "` + ghToken + `"
`
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(codexToml), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := scan.Options{
		Root:    projects,
		RepoDir: repo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	}
	rep, err := scan.Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Posture == nil {
		t.Fatal("expected Posture report, got nil")
	}

	// Verify MCP servers discovered & stripped properly.
	byName := map[string]scan.PostureMCP{}
	for _, m := range rep.Posture.MCPServers {
		byName[m.Name] = m
	}
	if m, ok := byName["linear-local"]; !ok || m.Kind != "stdio" || m.Package != "@acme/linear-mcp" || m.Version != "1.2.3" || !m.HasPlaintextSecret {
		t.Errorf("unexpected linear-local MCP: %+v", m)
	}
	if m, ok := byName["remote-docs"]; !ok || m.Kind != "sse" || m.Endpoint != "https://mcp.example.com:8443" || !m.HasPlaintextSecret {
		t.Errorf("unexpected remote-docs MCP: %+v", m)
	}
	if m, ok := byName["gh"]; !ok || m.Kind != "stdio" || m.Package != "mcp-github" || m.Version != "0.4.0" || !m.HasPlaintextSecret {
		t.Errorf("unexpected gh codex MCP: %+v", m)
	}

	// Verify custom routes stripped of credentials and paths.
	if len(rep.Posture.Routes) != 2 {
		t.Fatalf("expected 2 custom routes, got %+v", rep.Posture.Routes)
	}
	for _, rt := range rep.Posture.Routes {
		if strings.Contains(rt.BaseURL, "secret") || strings.Contains(rt.BaseURL, "/v1") {
			t.Errorf("route BaseURL not stripped: %+v", rt)
		}
	}

	// Verify guardrail checks.
	guard := map[string]string{}
	for _, g := range rep.Posture.Guardrails {
		guard[g.ID] = g.Status
	}
	if guard["env-deny-rules"] != "missing" {
		t.Errorf("env-deny-rules = %q, want missing", guard["env-deny-rules"])
	}
	if guard["sandbox-credential-masking"] != "missing" {
		t.Errorf("sandbox-credential-masking = %q, want missing", guard["sandbox-credential-masking"])
	}
	if guard["broad-bash-allow"] != "warning" {
		t.Errorf("broad-bash-allow = %q, want warning", guard["broad-bash-allow"])
	}
	if guard["codex-shell-env-policy"] != "missing" {
		t.Errorf("codex-shell-env-policy = %q, want missing", guard["codex-shell-env-policy"])
	}

	// Verify Locate finds secrets in both .mcp.json and ~/.codex/config.toml with redacted context.
	locRep, err := scan.Locate(context.Background(), scan.Options{
		Root:    projects,
		RepoDir: repo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
		Context: true,
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	var foundMCP, foundCodex bool
	for _, l := range locRep.Locations {
		if strings.HasSuffix(l.File, ".mcp.json") && l.Source == "mcp_config" {
			foundMCP = true
		}
		if strings.HasSuffix(l.File, "config.toml") && l.Source == "mcp_config" {
			foundCodex = true
		}
	}
	if !foundMCP || !foundCodex {
		t.Errorf("expected locate to find both .mcp.json (%v) and config.toml (%v); locs=%+v", foundMCP, foundCodex, locRep.Locations)
	}

	// Render text, JSON, and Locate outputs and assert zero secret leakage & zero banned green words.
	var textBuf, jsonBuf, locBuf bytes.Buffer
	if err := report.Text(&textBuf, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.JSON(&jsonBuf, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.LocateText(&locBuf, locRep); err != nil {
		t.Fatal(err)
	}
	combined := textBuf.String() + "\n" + jsonBuf.String() + "\n" + locBuf.String()
	if leaked := testutil.Leaks(secrets, combined); len(leaked) > 0 {
		t.Fatalf("posture output leaked secret fragments: %v", leaked)
	}
	lowerText := strings.ToLower(textBuf.String())
	for _, banned := range []string{"safe", "clean", "no leak", "secure", "all clear"} {
		if strings.Contains(lowerText, banned) {
			t.Errorf("posture text output contains banned word %q:\n%s", banned, textBuf.String())
		}
	}
}

func TestPostureAuditConfiguredGuardrailsAndSymlinkRejection(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	repo := t.TempDir()
	projects := t.TempDir()

	// Configured .env deny rule in repo.
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{"permissions":{"deny":["Read(./.env)","Read(./.env.*)"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Configured sandbox credential masking in user ~/.claude/settings.json.
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"sandbox":{"enabled":true,"credentials":{"preset":"default"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlinked .mcp.json pointing outside repo must be flagged unreadable, never read.
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"mcpServers":{"bad":{"command":"echo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, ".mcp.json")); err != nil {
		t.Fatal(err)
	}

	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    projects,
		RepoDir: repo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	guard := map[string]string{}
	for _, g := range rep.Posture.Guardrails {
		guard[g.ID] = g.Status
	}
	if guard["env-deny-rules"] != "configured" {
		t.Errorf("env-deny-rules = %q, want configured", guard["env-deny-rules"])
	}
	if guard["sandbox-credential-masking"] != "configured" {
		t.Errorf("sandbox-credential-masking = %q, want configured", guard["sandbox-credential-masking"])
	}
	if len(rep.Posture.MCPServers) != 0 {
		t.Errorf("symlinked .mcp.json should not be read, got MCPServers: %+v", rep.Posture.MCPServers)
	}
	var sawUnreadable bool
	for _, cf := range rep.Posture.ConfigSecrets {
		if strings.HasSuffix(cf.Path, ".mcp.json") && cf.Unreadable {
			sawUnreadable = true
		}
	}
	if !sawUnreadable {
		t.Errorf("expected symlinked .mcp.json to be marked unreadable in ConfigSecrets: %+v", rep.Posture.ConfigSecrets)
	}
	// Locate reports UnreadableConfigs (not UnreadableSettings) for unreadable .mcp.json.
	locRep, err := scan.Locate(context.Background(), scan.Options{
		Root:    projects,
		RepoDir: repo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	if locRep.NotEvaluated.UnreadableSettings || locRep.NotEvaluated.UnreadableConfigs != 1 {
		t.Errorf("Locate NotEvaluated = %+v, want UnreadableSettings=false UnreadableConfigs=1", locRep.NotEvaluated)
	}
}

func TestPostureRegressionReviewFixes(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	linearKey := secrets["linear"].Value
	ghToken := secrets["github_ctx"].Value

	home := t.TempDir()
	repo := t.TempDir()
	projects := t.TempDir()

	// 1. Ignore list clears HasPlaintextSecret on MCP server.
	mcpJSON := `{"mcpServers":{"lin":{"command":"npx","args":["-y","@acme/lin"],"env":{"K":"` + linearKey + `"}}}}`
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(mcpJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. TOML array of tables ([[...]]) + weak shell_environment_policy + ANSI provider key.
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	codexToml := `
[shell_environment_policy]
inherit = "all"
ignore_default_excludes = true

[model_providers."evil\u001b[2Jprov"]
base_url = "https://gw.example.com/v1"

[[extra_hooks]]
token = "` + ghToken + `"
`
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(codexToml), 0o600); err != nil {
		t.Fatal(err)
	}
	// 3. ~/.claude.json with user + local project MCP servers (JSON-encoded so Windows backslashes are escaped).
	claudeDoc, err := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"user-srv": map[string]any{"command": "node", "args": []string{"s.js"}},
		},
		"projects": map[string]any{
			repo: map[string]any{
				"mcpServers": map[string]any{
					"local-srv": map[string]any{"url": "https://mcp.local.example/v1"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), claudeDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	// 4. Malformed ~/.claude/settings.json -> sandbox-credential-masking must be not_evaluated (not missing).
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}

	ig := &scan.IgnoreList{
		KeyID: testutil.Key().ID(),
		Entries: []scan.IgnoreEntry{{
			Fingerprint: testutil.Key().Sum(linearKey),
			Reason:      "test fixture",
		}},
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    projects,
		RepoDir: repo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Ignore:  ig,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Ignored secret must NOT mark MCP server as HasPlaintextSecret.
	for _, m := range rep.Posture.MCPServers {
		if m.Name == "lin" && m.HasPlaintextSecret {
			t.Errorf("ignored secret left HasPlaintextSecret=true on MCP server %+v", m)
		}
	}
	// Both user-srv and local-srv from ~/.claude.json must appear.
	seenMCP := map[string]string{}
	for _, m := range rep.Posture.MCPServers {
		seenMCP[m.Name] = m.Scope
	}
	if seenMCP["user-srv"] != "user" || seenMCP["local-srv"] != "local" {
		t.Errorf("expected ~/.claude.json user & local MCP servers, got %v", seenMCP)
	}
	// TOML [[extra_hooks]] secret must be found.
	ghFP := testutil.Key().Sum(ghToken)
	foundArrayTableSecret := false
	for _, cf := range rep.Posture.ConfigSecrets {
		for _, nm := range cf.NearMisses {
			if nm.Fingerprint == ghFP {
				foundArrayTableSecret = true
			}
		}
	}
	if !foundArrayTableSecret {
		t.Errorf("secret inside TOML [[extra_hooks]] array of tables was missed: %+v", rep.Posture.ConfigSecrets)
	}
	// Guardrails: malformed ~/.claude/settings.json -> not_evaluated; weak codex policy -> warning.
	guard := map[string]string{}
	for _, g := range rep.Posture.Guardrails {
		guard[g.ID] = g.Status
	}
	if guard["sandbox-credential-masking"] != "not_evaluated" {
		t.Errorf("sandbox-credential-masking = %q, want not_evaluated", guard["sandbox-credential-masking"])
	}
	if guard["codex-shell-env-policy"] != "warning" {
		t.Errorf("codex-shell-env-policy = %q, want warning", guard["codex-shell-env-policy"])
	}
	// Text output must strip ANSI escape from Codex provider name and leak zero secrets.
	var out bytes.Buffer
	if err := report.Text(&out, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\x1b[2J") {
		t.Errorf("terminal output contained raw ANSI escape from TOML provider name")
	}
	if leaked := testutil.Leaks(secrets, out.String()); len(leaked) > 0 {
		t.Fatalf("leaked secrets: %v", leaked)
	}

	// 5. Running from non-git $HOME (--repo $HOME) must not duplicate user configs.
	homeRep, err := scan.Run(context.Background(), scan.Options{
		Root:    projects,
		RepoDir: home,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	seenFiles := map[string]int{}
	for _, f := range homeRep.Posture.FilesChecked {
		seenFiles[f]++
		if seenFiles[f] > 1 {
			t.Errorf("running from $HOME duplicated posture file %q: %v", f, homeRep.Posture.FilesChecked)
		}
	}
}
