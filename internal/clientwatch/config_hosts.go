package clientwatch

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/tagmark-dev/tagmark/internal/route"
)

const maxConfigBytes = 4 << 20

// ConfigHost describes one host automatically discovered from local MCP or
// custom model-route config files (metadata only — never credentials or paths).
type ConfigHost struct {
	Host   string
	Client string // empty = applies to any client, or "claude-code" / "codex-cli"
	Source string // e.g. ".mcp.json", "~/.claude.json", "~/.codex/config.toml"
}

// DiscoverConfigHosts inspects local repo and user MCP/agent config files
// (.mcp.json, ~/.claude.json, .claude/settings.json, ~/.claude/settings.json,
// .codex/config.toml, ~/.codex/config.toml) and extracts configured remote MCP
// server hostnames and custom model-route base URL hostnames.
// Runs strictly offline with zero network imports.
func DiscoverConfigHosts(repoDir, home, claudeConfigDir, codexHome string) []ConfigHost {
	if claudeConfigDir == "" && home != "" {
		claudeConfigDir = filepath.Join(home, ".claude")
	}
	if codexHome == "" && home != "" {
		codexHome = filepath.Join(home, ".codex")
	}

	repoRoot := ""
	if repoDir != "" {
		if abs, err := filepath.Abs(repoDir); err == nil {
			if gi := route.InspectGit(abs); gi.WorkTree != "" {
				repoRoot = gi.WorkTree
			} else {
				repoRoot = abs
			}
		}
	}

	seen := map[string]bool{}
	var out []ConfigHost
	addHost := func(rawURL, clientID, source string) {
		clean := route.CleanURL(rawURL, false)
		if clean == "" {
			return
		}
		h := hostFromCleanURL(clean)
		if h == "" || isLoopbackHost(h) {
			return
		}
		key := clientID + "|" + h
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ConfigHost{Host: h, Client: clientID, Source: source})
	}

	// 1. Project .mcp.json
	if repoRoot != "" {
		if data, ok := route.ReadRegularBounded(filepath.Join(repoRoot, ".mcp.json"), maxConfigBytes); ok {
			extractMCPJSONHosts(data, "", ".mcp.json", addHost)
		}
		if data, ok := route.ReadRegularBounded(filepath.Join(repoRoot, ".claude", "settings.json"), maxConfigBytes); ok {
			extractClaudeSettingsRouteHosts(data, "claude-code", ".claude/settings.json", addHost)
		}
		if data, ok := route.ReadRegularBounded(filepath.Join(repoRoot, ".codex", "config.toml"), maxConfigBytes); ok {
			extractCodexTOMLHosts(data, "codex-cli", ".codex/config.toml", addHost)
		}
	}

	// 2. User ~/.claude.json (top-level mcpServers + repo-local projects.<repo>.mcpServers)
	if home != "" {
		if data, ok := route.ReadRegularBounded(filepath.Join(home, ".claude.json"), maxConfigBytes); ok {
			var root map[string]json.RawMessage
			if json.Unmarshal(data, &root) == nil {
				extractMCPServerMapHosts(root["mcpServers"], "claude-code", "~/.claude.json", addHost)
				if repoRoot != "" {
					var projects map[string]map[string]json.RawMessage
					if json.Unmarshal(root["projects"], &projects) == nil {
						if proj, ok := projects[repoRoot]; ok {
							extractMCPServerMapHosts(proj["mcpServers"], "claude-code", "~/.claude.json", addHost)
						}
					}
				}
			}
		}
	}

	// 3. User ~/.claude/settings.json
	if claudeConfigDir != "" {
		if data, ok := route.ReadRegularBounded(filepath.Join(claudeConfigDir, "settings.json"), maxConfigBytes); ok {
			extractClaudeSettingsRouteHosts(data, "claude-code", "~/.claude/settings.json", addHost)
		}
	}

	// 4. User ~/.codex/config.toml
	if codexHome != "" {
		if data, ok := route.ReadRegularBounded(filepath.Join(codexHome, "config.toml"), maxConfigBytes); ok {
			extractCodexTOMLHosts(data, "codex-cli", "~/.codex/config.toml", addHost)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Client < out[j].Client
	})
	return out
}

func extractMCPJSONHosts(data []byte, clientID, source string, add func(rawURL, clientID, source string)) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return
	}
	extractMCPServerMapHosts(raw["mcpServers"], clientID, source, add)
}

func extractMCPServerMapHosts(raw json.RawMessage, clientID, source string, add func(rawURL, clientID, source string)) {
	if len(raw) == 0 {
		return
	}
	var servers map[string]struct {
		URL  string   `json:"url"`
		Args []string `json:"args"`
	}
	if json.Unmarshal(raw, &servers) != nil {
		return
	}
	for _, srv := range servers {
		if srv.URL != "" {
			add(srv.URL, clientID, source)
		}
		// Also handle stdio wrappers like `npx mcp-remote https://...`
		for _, arg := range srv.Args {
			if strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://") {
				add(arg, clientID, source)
			}
		}
	}
}

func extractClaudeSettingsRouteHosts(data []byte, clientID, source string, add func(rawURL, clientID, source string)) {
	var doc struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(data, &doc) != nil || len(doc.Env) == 0 {
		return
	}
	for _, key := range []string{
		"ANTHROPIC_BASE_URL",
		"ANTHROPIC_BEDROCK_BASE_URL",
		"ANTHROPIC_VERTEX_BASE_URL",
		"ANTHROPIC_FOUNDRY_BASE_URL",
		"ANTHROPIC_AWS_BASE_URL",
		"ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
	} {
		if raw, ok := doc.Env[key].(string); ok && raw != "" {
			add(raw, clientID, source)
		}
	}
}

func extractCodexTOMLHosts(data []byte, clientID, source string, add func(rawURL, clientID, source string)) {
	var tree map[string]any
	if _, err := toml.Decode(string(data), &tree); err != nil {
		return
	}
	if servers, ok := tree["mcp_servers"].(map[string]any); ok {
		for _, rawSrv := range servers {
			m, ok := rawSrv.(map[string]any)
			if !ok {
				continue
			}
			if u, ok := m["url"].(string); ok && u != "" {
				add(u, clientID, source)
			}
			if args, ok := m["args"].([]any); ok {
				for _, a := range args {
					if s, ok := a.(string); ok && (strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")) {
						add(s, clientID, source)
					}
				}
			}
		}
	}
	if providers, ok := tree["model_providers"].(map[string]any); ok {
		for _, rawMP := range providers {
			m, ok := rawMP.(map[string]any)
			if !ok {
				continue
			}
			if u, ok := m["base_url"].(string); ok && u != "" {
				add(u, clientID, source)
			}
		}
	}
}

func hostFromCleanURL(clean string) string {
	idx := strings.Index(clean, "://")
	if idx < 0 {
		return ""
	}
	rest := clean[idx+3:]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		rest = rest[:j]
	}
	if strings.HasPrefix(rest, "[") {
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			return normalizeObservedHost(rest[1:j])
		}
		return ""
	}
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		rest = rest[:j]
	}
	return normalizeObservedHost(rest)
}
