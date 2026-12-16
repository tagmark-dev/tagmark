package route

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

func env(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }

func TestDetect(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want Route
	}{
		"default":            {nil, Route{"anthropic", "https://api.anthropic.com"}},
		"first party, set":   {map[string]string{"ANTHROPIC_BASE_URL": "https://api.anthropic.com/"}, Route{"anthropic", "https://api.anthropic.com"}},
		"router":             {map[string]string{"ANTHROPIC_BASE_URL": "https://user:pw@Router.Example:8443/v1/?key=abc#x"}, Route{"custom", "https://router.example:8443"}},
		"default port":       {map[string]string{"ANTHROPIC_BASE_URL": "https://Router.Example:443/v1"}, Route{"custom", "https://router.example"}},
		"local proxy":        {map[string]string{"ANTHROPIC_BASE_URL": "http://127.0.0.1:4000"}, Route{"custom", "http://127.0.0.1:4000"}},
		"unparseable":        {map[string]string{"ANTHROPIC_BASE_URL": "not a url"}, Route{"custom", "unknown://unparseable"}},
		"bedrock":            {map[string]string{"CLAUDE_CODE_USE_BEDROCK": "1"}, Route{"bedrock", "bedrock://default"}},
		"bedrock, off":       {map[string]string{"CLAUDE_CODE_USE_BEDROCK": ""}, Route{"anthropic", "https://api.anthropic.com"}},
		"bedrock via router": {map[string]string{"CLAUDE_CODE_USE_BEDROCK": "1", "ANTHROPIC_BEDROCK_BASE_URL": "https://llm-gateway.corp.example/bedrock"}, Route{"custom", "https://llm-gateway.corp.example"}},
		"bedrock, own host":  {map[string]string{"CLAUDE_CODE_USE_BEDROCK": "1", "ANTHROPIC_BEDROCK_BASE_URL": "https://bedrock-runtime.us-east-1.amazonaws.com"}, Route{"bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com"}},
		"vertex":             {map[string]string{"CLAUDE_CODE_USE_VERTEX": "true"}, Route{"vertex", "vertex://default"}},
		// A key in the path stays on the machine.
		"key in path": {map[string]string{"ANTHROPIC_BASE_URL": "https://gw.example/k/sk-live-abc123/anthropic"}, Route{"custom", "https://gw.example"}},
		// A gateway hosted in a provider's cloud is still a gateway.
		"gateway on AWS":            {map[string]string{"ANTHROPIC_BASE_URL": "https://litellm.us-east-1.elb.amazonaws.com"}, Route{"custom", "https://litellm.us-east-1.elb.amazonaws.com"}},
		"gateway on Azure":          {map[string]string{"CLAUDE_CODE_USE_FOUNDRY": "1", "ANTHROPIC_FOUNDRY_BASE_URL": "https://myvm.eastus.cloudapp.azure.com"}, Route{"custom", "https://myvm.eastus.cloudapp.azure.com"}},
		"bedrock host, not bedrock": {map[string]string{"ANTHROPIC_BASE_URL": "https://bedrock-runtime.us-east-1.amazonaws.com"}, Route{"custom", "https://bedrock-runtime.us-east-1.amazonaws.com"}},
		"vertex, own host":          {map[string]string{"CLAUDE_CODE_USE_VERTEX": "1", "ANTHROPIC_VERTEX_BASE_URL": "https://us-east5-aiplatform.googleapis.com/v1"}, Route{"vertex", "https://us-east5-aiplatform.googleapis.com"}},
		"unknown override":          {map[string]string{"CLAUDE_CODE_USE_ANTHROPIC_AWS": "1", "ANTHROPIC_AWS_BASE_URL": "https://something.amazonaws.com"}, Route{"custom", "https://something.amazonaws.com"}},
		// A host that only ends like a provider's is not that provider.
		"lookalike host": {map[string]string{"ANTHROPIC_BASE_URL": "https://api.anthropic.com.evil.example"}, Route{"custom", "https://api.anthropic.com.evil.example"}},
	} {
		if got := Detect(env(tc.env)); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestRepoIdentifier(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/acme/widgets.git":                 "github.com/acme/widgets",
		"https://someone:tok3n@github.com/acme/widgets":       "github.com/acme/widgets",
		"git@github.com:acme/widgets.git":                     "github.com/acme/widgets",
		"ssh://git@GitLab.Example:2222/group/sub/widgets.git": "gitlab.example/group/sub/widgets",
		"https://github.com/acme/widgets.git?token=abc":       "github.com/acme/widgets",
		"/srv/git/widgets.git":                                "",
		"":                                                    "",
	} {
		if got := RepoIdentifier(in); got != want {
			t.Errorf("RepoIdentifier(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMCPServersNeverCarryCredentials(t *testing.T) {
	project, home := t.TempDir(), t.TempDir()
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(project, ".mcp.json"), `{"mcpServers":{
		"tickets":{"command":"npx","args":["-y","@acme/mcp-tickets@1.4.2","--token","s3cret-arg"],"env":{"K":"s3cret-env"}},
		"py":{"command":"uvx","args":["--from","acme-mcp==2.0","acme-mcp","s3cret-pos"]},
		"odd":{"command":"npx","args":["--registry","https://u:s3cret-reg@npm.example","pkg"]},
		"vendor":{"type":"http","url":"https://mcp.vendor.example/k/s3cret-path/mcp?key=s3cret-q","headers":{"Authorization":"Bearer s3cret-hdr"}},
		"shadowed":{"command":"/usr/bin/project-version"}}}`)
	claude := filepath.Join(home, ".claude.json")
	write(claude, `{"mcpServers":{"notes":{"command":"/opt/tools/notes-mcp","args":["s3cret-user"]},"shadowed":{"command":"/usr/bin/user-version"}},
		"projects":{`+quote(project)+`:{"mcpServers":{"shadowed":{"command":"/usr/bin/local-version"}}}}}`)

	got := MCPServers(project, claude)
	want := []MCPServer{
		{Name: "notes", Kind: "stdio", Package: "notes-mcp"},
		{Name: "odd", Kind: "stdio", Package: "npx"},
		{Name: "py", Kind: "stdio", Package: "acme-mcp", Version: "2.0"},
		{Name: "shadowed", Kind: "stdio", Package: "local-version"},
		{Name: "tickets", Kind: "stdio", Package: "@acme/mcp-tickets", Version: "1.4.2"},
		{Name: "vendor", Kind: "http", Endpoint: "https://mcp.vendor.example"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	// Missing or broken files are not an error: there is just nothing to report.
	if got := MCPServers(t.TempDir(), filepath.Join(home, "absent.json")); len(got) != 0 {
		t.Errorf("no config: got %+v", got)
	}
}

func quote(s string) string { return strconv.Quote(s) }
