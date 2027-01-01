package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

// Known failure: a credential in an MCP or agent config that no provider's
// rule knows (a bearer header, a key in a URL, a database password) is not
// reported. Known pass: references and identifiers stay out.
func TestConfigCredentialsWithoutAProviderRule(t *testing.T) {
	const (
		bearer = "RTvetw0tESulEETldq8b8Vw2zbJYAxyL1aCcTlN9"
		query  = "Xn9k3ksu9mI4ROnl89Sm995ytbxAk7jqevt0MLaM"
		dbPass = "rl63XykWZeiNNCiia3an"
		flag   = "q8Zk2mV7nR4tY1pL6sW3xC9b"
		envKey = "f3K9dL2mQ8wE5rT1yU7iO4pA"
		codex     = "hT6gR3fD8sA1qW5eZ9xC2vB7"
		codexArg  = "kP9mR2tY5wE8qA3sD6fG1hJ4"
		codexQP   = "zX4cV7bN2mK9jH6gF3dS8aQ1"
		codexSet  = "pL5oK8iJ3uH6yG9tF2rD7eS4"
		codexExp  = "qW2eR5tY8uI3oP6aS9dF4gH7"
		claudeKey = "mK8jN5hB2vG9cF6xD3zS7aQ4"
		local     = "mN4bV7cX2zL9kJ6hG3fD8sA1"
		keyPass   = "wQ9rT4yU7iO2pA5sD8fG"
		pathKey   = "vN8mK5jH2gF9dS6aQ3wE7rT4"
		provPass  = "xZ9cV6bN3mK8jH5gF2dS"
		pat1      = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
		pat2      = "ghp_" + "zY5xW3vU1tS9rQ7pO5nM3lK1jI9hG7fE5dB3"
	)
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	repo, home := t.TempDir(), t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(repo, ".mcp.json"), `{"mcpServers":{
		"wiki":{"type":"http","url":"https://wiki.corp.example/mcp","headers":{"Authorization":"Bearer `+bearer+`"}},
		"search":{"type":"http","url":"https://mcp.corp.example/mcp?api_key=`+query+`"},
		"db":{"command":"npx","args":["-y","pg-mcp","postgres://app:`+dbPass+`@db.corp.example/app"]},
		"flag":{"command":"npx","args":["-y","x","--api-key","`+flag+`"]},
		"env":{"command":"npx","args":["x"],"env":{"CORP_API_KEY":"`+envKey+`"}},
		"postgres://app:`+keyPass+`@db.corp.example/app":{"command":"npx","args":["x"]},
		"https://mcp.corp.example/s/`+pathKey+`":{"command":"npx","args":["x"]},
		"srv_`+pat1+`_old":{"command":"npx","args":["clean"]},
		"srv_`+pat2+`_old":{"command":"npx","args":["dirty"],"env":{"CORP_API_KEY":"`+envKey+`"}},
		"ok":{"command":"npx","args":["ok","--token","${TOKEN}"],"env":{"API_KEY":"${API_KEY}","PROJECT_ID":"3f2b8c1e-9d47-4a65-b0e2-7c5d1f8a9b34"}}}}`)
	write(filepath.Join(repo, ".codex", "config.toml"), `
[shell_environment_policy.set]
CORP_SECRET = "`+codexSet+`"
[model_providers.gw]
base_url = "https://gw.corp.example/v1"
env_key = "CORP_GATEWAY_KEY_NAME"
experimental_bearer_token = "`+codexExp+`"
[model_providers.gw.http_headers]
X-Api-Key = "`+codex+`"
[model_providers.gw.query_params]
api_key = "`+codexQP+`"
[model_providers."postgres://app:`+provPass+`@db.corp.example/app"]
base_url = "https://gw2.corp.example/v1"
[mcp_servers.t]
command = "npx"
args = ["--api-key", "`+codexArg+`"]
bearer_token_env_var = "CORP_TOKEN_VARIABLE"
`)
	write(filepath.Join(repo, ".claude", "settings.local.json"),
		`{"permissions":{"allow":["Bash(CORP_TOKEN=`+local+` ./run.sh:*)","Bash(git log:*)"]}}`)
	// Prompt history in ~/.claude.json is text, not settings, while primaryApiKey is a setting.
	write(filepath.Join(home, ".claude.json"), `{"primaryApiKey":"`+claudeKey+`","projects":{"/x":{"history":[{"display":"set API_KEY=`+envKey+`x9 please"}]}}}`)

	rep, err := Run(context.Background(), Options{
		Root: t.TempDir(), Key: testutil.Key(), Rules: set,
		RepoDir: repo, Home: home,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotType := map[string]string{}
	gotFP := map[string]string{}
	collect := func(fs []SettingsFinding) {
		for _, f := range fs {
			for _, k := range f.Keys {
				gotType[k] = f.Type
				gotFP[k] = f.Fingerprint
			}
		}
	}
	for _, cf := range rep.Posture.ConfigSecrets {
		collect(cf.NearMisses)
	}
	if rep.LocalSettings != nil {
		collect(rep.LocalSettings.NearMisses)
	}
	want := map[string]struct{ typ, secret string }{
		"mcpServers.wiki.headers.Authorization":         {rules.ConfigCredentialRule, bearer},
		"mcpServers.search.url":                         {rules.URLKeyRule, query},
		"mcpServers.db.args[2]":                         {rules.URLPasswordRule, dbPass},
		"mcpServers.flag.args[3]":                       {rules.ConfigCredentialRule, flag},
		"mcpServers.env.env.CORP_API_KEY":               {rules.ConfigCredentialRule, envKey},
		"mcpServers.postgres://app:[redacted]@db.corp.example/app":     {rules.URLPasswordRule, keyPass},
		"mcpServers.https://mcp.corp.example/s/[redacted]":             {rules.URLKeyRule, pathKey},
		"mcpServers.srv_[redacted]_old.env.CORP_API_KEY":               {rules.ConfigCredentialRule, envKey},
		"shell_environment_policy.set.CORP_SECRET":                     {rules.ConfigCredentialRule, codexSet},
		"model_providers.gw.experimental_bearer_token":                 {rules.ConfigCredentialRule, codexExp},
		"model_providers.gw.http_headers.X-Api-Key":                    {rules.ConfigCredentialRule, codex},
		"model_providers.gw.query_params.api_key":                      {rules.ConfigCredentialRule, codexQP},
		"model_providers.postgres://app:[redacted]@db.corp.example/app": {rules.URLPasswordRule, provPass},
		"mcp_servers.t.args[1]":                                        {rules.ConfigCredentialRule, codexArg},
		"primaryApiKey":                                                {rules.ConfigCredentialRule, claudeKey},
		"permissions.allow[0]":                                         {rules.ConfigCredentialRule, local},
	}
	for k, w := range want {
		if gotType[k] != w.typ {
			t.Errorf("%s reported as %q, want %q", k, gotType[k], w.typ)
		}
		if wantFP := testutil.Key().Sum(w.secret); gotFP[k] != wantFP {
			t.Errorf("%s fingerprint = %q, want %q", k, gotFP[k], wantFP)
		}
	}
	for k := range gotType {
		if _, ok := want[k]; !ok && !strings.HasPrefix(k, "mcpServers.srv_[redacted]_old") {
			t.Errorf("harmless %s reported as %s", k, gotType[k])
		}
	}
	sawOk, sawWiki := false, false
	redactedMCPs := map[string]bool{}
	for _, m := range rep.Posture.MCPServers {
		switch m.Name {
		case "ok":
			sawOk = true
			if m.HasPlaintextSecret {
				t.Error("a server that only refers to variables is marked as holding a secret")
			}
		case "wiki":
			sawWiki = true
			if !m.HasPlaintextSecret {
				t.Error("a server with a bearer token is not marked")
			}
		case "srv_[redacted]_old", "srv_[redacted]_old (2)":
			redactedMCPs[m.Name] = m.HasPlaintextSecret
		}
	}
	if !sawOk || !sawWiki {
		t.Fatalf("missing expected MCP servers: sawOk=%v sawWiki=%v", sawOk, sawWiki)
	}
	// Both distinct secret-named servers must be retained without overwriting each other.
	if len(redactedMCPs) != 2 || !redactedMCPs["srv_[redacted]_old"] || !redactedMCPs["srv_[redacted]_old (2)"] {
		t.Errorf("redacted MCP collision lost a server or secret flag: %+v", redactedMCPs)
	}
	b, _ := json.Marshal(rep)
	allSecrets := []string{bearer, query, dbPass, flag, envKey, codex, codexArg, codexQP, codexSet, codexExp, claudeKey, local, keyPass, pathKey, provPass, pat1, pat2}
	for _, s := range allSecrets {
		if strings.Contains(string(b), s[:8]) || strings.Contains(string(b), s[len(s)-8:]) {
			t.Errorf("the report holds part of a secret (%s...)", s[:4])
		}
	}

	// Config-only findings must also work through Locate --context and never leak secrets.
	locRep, err := Locate(context.Background(), Options{
		Root: t.TempDir(), Key: testutil.Key(), Rules: set,
		RepoDir: repo, Home: home, Context: true,
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	locByFP := map[string]Location{}
	for _, loc := range locRep.Locations {
		if _, exists := locByFP[loc.Fingerprint]; !exists {
			locByFP[loc.Fingerprint] = loc
		}
	}
	for _, check := range []struct{ name, secret string }{
		{"url-password", dbPass},
		{"url-key", query},
		{"config-credential", local},
		{"key-path-secret", keyPass},
	} {
		fp := testutil.Key().Sum(check.secret)
		loc, ok := locByFP[fp]
		if !ok {
			t.Errorf("Locate missed %s finding (%s)", check.name, fp[:8])
			continue
		}
		if !strings.Contains(loc.Context, "[REDACTED]") {
			t.Errorf("Locate %s context missing [REDACTED]: %q", check.name, loc.Context)
		}
	}
	lb, _ := json.Marshal(locRep)
	for _, s := range allSecrets {
		if strings.Contains(string(lb), s[:8]) || strings.Contains(string(lb), s[len(s)-8:]) {
			t.Errorf("Locate JSON holds part of a secret (%s...)", s[:4])
		}
	}
}

// A secret straddling the 512-byte key-path truncation boundary in a JSON
// config must be redacted before truncation so its prefix never leaks.
func TestLongJSONKeyPathRedactsBeforeTruncating(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	pat := "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	pad := strings.Repeat("a", 500)
	repo, home := t.TempDir(), t.TempDir()
	localPath := filepath.Join(repo, ".claude", "settings.local.json")
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		t.Fatal(err)
	}
	body := `{"` + pad + `":{"srv_` + pat + `":"` + pat + `"}}`
	if err := os.WriteFile(localPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Options{
		Root: t.TempDir(), Key: testutil.Key(), Rules: set,
		RepoDir: repo, Home: home,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rep)
	if strings.Contains(string(b), pat[:8]) {
		t.Errorf("long key path leaked secret prefix in scan report: %s", b)
	}
	locRep, err := Locate(context.Background(), Options{
		Root: t.TempDir(), Key: testutil.Key(), Rules: set,
		RepoDir: repo, Home: home,
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := json.Marshal(locRep)
	if strings.Contains(string(lb), pat[:8]) {
		t.Errorf("long key path leaked secret prefix in locate report: %s", lb)
	}
}
