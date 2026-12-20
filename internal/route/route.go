// Package route works out where a session's model requests go and which MCP
// servers it has configured. It reads configuration only, and keeps only
// what identifies a route: never credentials, arguments, headers or
// environment values (docs/threat-model.md).
package route

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Route is the provider or router a session talks to.
type Route struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"base_url"`
}

// MCPServer identifies one configured MCP server.
type MCPServer struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // stdio, http, sse
	Package  string `json:"package,omitempty"`
	Version  string `json:"version,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

const anthropicURL = "https://api.anthropic.com"

// Cloud providers, in the order Claude Code documents their selectors, with
// the variable that overrides each one's endpoint.
var clouds = []struct{ selector, provider, baseVar string }{
	{"CLAUDE_CODE_USE_BEDROCK", "bedrock", "ANTHROPIC_BEDROCK_BASE_URL"},
	{"CLAUDE_CODE_USE_VERTEX", "vertex", "ANTHROPIC_VERTEX_BASE_URL"},
	{"CLAUDE_CODE_USE_FOUNDRY", "foundry", "ANTHROPIC_FOUNDRY_BASE_URL"},
	{"CLAUDE_CODE_USE_MANTLE", "mantle", ""},
	{"CLAUDE_CODE_USE_ANTHROPIC_AWS", "anthropic-aws", "ANTHROPIC_AWS_BASE_URL"},
	{"CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "anthropic-google-cloud", "ANTHROPIC_GOOGLE_CLOUD_BASE_URL"},
}

// The endpoints each provider runs itself. Anything else is "custom": a
// router, gateway or reseller. The match is on the provider's own service
// names, not its whole cloud: a gateway on a load balancer under
// amazonaws.com is still a gateway. A provider with no pattern here has no
// endpoint this client knows, so any override of it counts as custom.
var firstParty = map[string]*regexp.Regexp{
	"anthropic": regexp.MustCompile(`^api\.anthropic\.com$`),
	"bedrock":   regexp.MustCompile(`^bedrock-runtime(-fips)?\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$`),
	"vertex":    regexp.MustCompile(`^([a-z0-9-]+-)?aiplatform\.googleapis\.com$`),
	"foundry":   regexp.MustCompile(`^[a-z0-9-]+\.(services\.ai|openai|cognitiveservices)\.azure\.com$`),
}

// Detect reads the route from the environment a hook runs in. Claude Code
// writes its settings `env` values into its own environment before it starts
// hooks, so this is the route the session really uses.
func Detect(getenv func(string) string) Route {
	for _, c := range clouds {
		if !truthy(getenv(c.selector)) {
			continue
		}
		if c.baseVar != "" && getenv(c.baseVar) != "" {
			return custom(c.provider, getenv(c.baseVar))
		}
		return Route{Provider: c.provider, BaseURL: c.provider + "://default"}
	}
	if raw := getenv("ANTHROPIC_BASE_URL"); raw != "" {
		return custom("anthropic", raw)
	}
	return Route{Provider: "anthropic", BaseURL: anthropicURL}
}

func custom(provider, raw string) Route {
	// Scheme, host and port only. Some gateways put a key or tenant token
	// in the path, and nothing here can tell such a path from a harmless one.
	u := CleanURL(raw, false)
	if u == "" {
		return Route{Provider: "custom", BaseURL: "unknown://unparseable"}
	}
	if re := firstParty[provider]; re != nil && re.MatchString(hostOf(u)) {
		return Route{Provider: provider, BaseURL: u}
	}
	return Route{Provider: "custom", BaseURL: u}
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

var (
	schemeRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
	hostRE   = regexp.MustCompile(`^(\[[0-9a-f:.]+\]|[a-z0-9]([a-z0-9.-]*[a-z0-9])?)(:[0-9]{1,5})?$`)
)

// CleanURL reduces a URL to scheme, host, port and, if keepPath, path.
// Userinfo, query and fragment can carry credentials and are always
// dropped. It returns "" for anything it cannot parse. (Parsed by hand: the
// hook path links no network package, net/url included.)
func CleanURL(raw string, keepPath bool) string {
	s := strings.TrimSpace(raw)
	i := strings.Index(s, "://")
	if i <= 0 {
		return ""
	}
	scheme := strings.ToLower(s[:i])
	rest := s[i+3:]
	authority, path := rest, ""
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		authority, path = rest[:j], rest[j:]
	}
	if j := strings.LastIndex(authority, "@"); j >= 0 {
		authority = authority[j+1:]
	}
	authority = strings.ToLower(authority)
	// The scheme's own port is not part of a route's name: with and without
	// it are one route, here and in the route probe.
	switch scheme {
	case "https":
		authority = strings.TrimSuffix(authority, ":443")
	case "http":
		authority = strings.TrimSuffix(authority, ":80")
	}
	if !schemeRE.MatchString(scheme) || !hostRE.MatchString(authority) {
		return ""
	}
	if j := strings.IndexAny(path, "?#"); j >= 0 {
		path = path[:j]
	}
	path = strings.TrimRight(path, "/")
	if !keepPath || len(path) > 200 {
		path = ""
	}
	return scheme + "://" + authority + path
}

func hostOf(clean string) string {
	h := clean[strings.Index(clean, "://")+3:]
	if j := strings.Index(h, "/"); j >= 0 {
		h = h[:j]
	}
	if j := strings.LastIndex(h, ":"); j >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:j]
	}
	return h
}

// RepoIdentifier turns a git remote URL into host/owner/repo, without
// credentials. It returns "" if the remote is not recognisable.
func RepoIdentifier(remote string) string {
	s := strings.TrimSpace(remote)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i] // a query can carry a token
	}
	s = strings.TrimSuffix(strings.TrimRight(s, "/"), ".git")
	var host, path string
	if i := strings.Index(s, "://"); i > 0 {
		rest := s[i+3:]
		j := strings.Index(rest, "/")
		if j < 0 {
			return ""
		}
		host, path = rest[:j], rest[j+1:]
		if k := strings.LastIndex(host, "@"); k >= 0 {
			host = host[k+1:]
		}
		if k := strings.LastIndex(host, ":"); k >= 0 {
			host = host[:k] // port
		}
	} else if i := strings.Index(s, ":"); i > 0 && !strings.Contains(s[:i], "/") {
		// scp form: git@host:owner/repo
		host, path = s[:i], s[i+1:]
		if k := strings.LastIndex(host, "@"); k >= 0 {
			host = host[k+1:]
		}
	} else {
		return ""
	}
	host = strings.ToLower(host)
	path = strings.Trim(path, "/")
	if !hostRE.MatchString(host) || path == "" || len(path) > 200 || strings.ContainsAny(path, "?#@ ") {
		return ""
	}
	return host + "/" + path
}

// ---- MCP servers ----

// mcpEntry holds the only fields read from an MCP server definition. `env`
// and `headers` are deliberately absent: they hold credentials.
type mcpEntry struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	URL     string   `json:"url"`
}

type mcpFile struct {
	MCPServers map[string]mcpEntry `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]mcpEntry `json:"mcpServers"`
	} `json:"projects"`
}

// MCPServers lists the servers configured for a project: user scope, then
// project scope (.mcp.json), then local scope, later ones replacing earlier
// ones of the same name, as Claude Code does. claudeJSON is the path of
// Claude Code's own config file (~/.claude.json).
//
// Not covered: managed MCP, plugin servers and claude.ai connectors.
func MCPServers(projectDir, claudeJSON string) []MCPServer {
	found := map[string]mcpEntry{}
	global := readMCP(claudeJSON)
	for name, e := range global.MCPServers {
		found[name] = e
	}
	for name, e := range readMCP(filepath.Join(projectDir, ".mcp.json")).MCPServers {
		found[name] = e
	}
	for name, e := range global.Projects[projectDir].MCPServers {
		found[name] = e
	}

	out := make([]MCPServer, 0, len(found))
	for name, e := range found {
		if len(name) > 100 || len(out) == 100 {
			continue
		}
		s := MCPServer{Name: name}
		switch {
		case e.URL != "":
			s.Kind = "http"
			if e.Type == "sse" {
				s.Kind = "sse"
			}
			// Host only: hosted MCP URLs often carry a key in the path.
			s.Endpoint = CleanURL(e.URL, false)
		case e.Command != "":
			s.Kind = "stdio"
			s.Package, s.Version = stdioIdentity(e.Command, e.Args)
		default:
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func readMCP(path string) mcpFile {
	var f mcpFile
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &f) // a bad file means no servers from it
	}
	return f
}

var (
	packageRE = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*((@|==)[0-9A-Za-z][0-9A-Za-z.+_-]*)?$`)
	commandRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	runners   = map[string]bool{"npx": true, "bunx": true, "pnpx": true, "uvx": true}
	// Runner flags that take no value, and those whose value is the package.
	boolFlags = map[string]bool{"-y": true, "--yes": true, "-q": true, "--quiet": true}
	pkgFlags  = map[string]bool{"-p": true, "--package": true, "--from": true}
)

// StdioIdentity names a stdio server: the package a known runner launches,
// otherwise just the program's name. Arguments can hold credentials, so an
// argument is used only when it is in the package position and looks like a
// package name; anything unexpected falls back to the program name.
func StdioIdentity(command string, args []string) (pkg, version string) {
	return stdioIdentity(command, args)
}

func stdioIdentity(command string, args []string) (pkg, version string) {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(command)), ".exe")
	base = strings.TrimSuffix(base, ".cmd")
	if !commandRE.MatchString(base) || len(base) > 100 {
		return "", ""
	}
	if !runners[base] {
		return base, ""
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case boolFlags[a]:
			continue
		case pkgFlags[a] && i+1 < len(args):
			a = args[i+1]
		case strings.HasPrefix(a, "-"):
			return base, "" // unknown flag: what follows may be its value
		}
		if len(a) > 100 || !packageRE.MatchString(a) {
			return base, ""
		}
		if j := strings.Index(a, "=="); j > 0 {
			return a[:j], a[j+2:]
		}
		if j := strings.LastIndex(a, "@"); j > 0 {
			return a[:j], a[j+1:]
		}
		return a, ""
	}
	return base, ""
}
