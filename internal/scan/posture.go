package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

const postureConfigMaxBytes = 4 << 20 // 4 MB cap per config file

type postureTarget struct {
	path      string
	kind      string // "mcp_config" or "agent_config"
	format    string // "json" or "toml"
	scope     string // "project", "user", "codex-project", "codex-user"
	role      string // "mcp", "claude_settings", "claude_json", "codex_config"
	inRepo    bool
	isSymlink bool
}

// resolveRepoRoot returns the git working tree root enclosing repoDir, or
// abs(repoDir) if not inside a git working tree.
func resolveRepoRoot(repoDir string) string {
	if repoDir == "" {
		return ""
	}
	abs, err := filepath.Abs(repoDir)
	if err != nil {
		return ""
	}
	gitInfo := route.InspectGit(abs)
	if gitInfo.WorkTree != "" {
		return gitInfo.WorkTree
	}
	return abs
}

func canonicalPath(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

func sameCanonicalPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return canonicalPath(a) == canonicalPath(b)
}

// checkRepoConfig checks for relParts (e.g., ".claude", "settings.json") under
// base without following symlinks in intermediate directories or the target.
func checkRepoConfig(base string, relParts ...string) (path string, exists bool, isSymlink bool) {
	cur := base
	for i, part := range relParts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return "", false, false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			full := filepath.Join(append([]string{base}, relParts...)...)
			if i == len(relParts)-1 {
				return full, true, true
			}
			// Do not traverse symlinked .claude / .codex directories; report
			// the expected config path as unreadable if the symlink exists.
			return full, true, true
		}
		if i < len(relParts)-1 && !info.IsDir() {
			return "", false, false
		}
	}
	return cur, true, false
}

// checkUserConfig checks for a user-level regular config file (following
// symlinks for managed dotfiles, rejecting FIFOs/devices/directories).
func checkUserConfig(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func discoverPostureTargets(opts Options) (repoRoot string, targets []postureTarget) {
	repoRoot = resolveRepoRoot(opts.RepoDir)
	// When tagmark scan runs from $HOME (default --repo .) and $HOME is not a
	// git repository, treat it as user scope only so ~/.claude/settings.json
	// and ~/.codex/config.toml are not scanned twice or rejected as untrusted
	// repo symlinks.
	isHomeNonGit := repoRoot != "" && opts.Home != "" &&
		sameCanonicalPath(repoRoot, opts.Home) &&
		route.InspectGit(repoRoot).WorkTree == ""
	if isHomeNonGit {
		repoRoot = ""
	}

	// Discover user-scope targets first so canonical path deduplication always
	// prefers user scope when CLAUDE_CONFIG_DIR or CODEX_HOME overlaps repoRoot.
	claudeDir := opts.ClaudeConfigDir
	if claudeDir == "" && opts.Home != "" {
		claudeDir = filepath.Join(opts.Home, ".claude")
	}
	codexDir := opts.CodexHome
	if codexDir == "" && opts.Home != "" {
		codexDir = filepath.Join(opts.Home, ".codex")
	}

	var userTargets []postureTarget
	userPaths := map[string]bool{}
	addUser := func(t postureTarget) {
		key := canonicalPath(t.path)
		if userPaths[key] {
			return
		}
		userPaths[key] = true
		userTargets = append(userTargets, t)
	}
	if opts.Home != "" {
		p := filepath.Join(opts.Home, ".claude.json")
		if checkUserConfig(p) {
			addUser(postureTarget{
				path: p, kind: "mcp_config", format: "json", scope: "user", role: "claude_json",
			})
		}
	}
	if claudeDir != "" {
		p := filepath.Join(claudeDir, "settings.json")
		if checkUserConfig(p) {
			addUser(postureTarget{
				path: p, kind: "agent_config", format: "json", scope: "user", role: "claude_settings",
			})
		}
	}
	if codexDir != "" {
		p := filepath.Join(codexDir, "config.toml")
		if checkUserConfig(p) {
			addUser(postureTarget{
				path: p, kind: "agent_config", format: "toml", scope: "codex-user", role: "codex_config",
			})
		}
	}

	if repoRoot != "" {
		addRepo := func(t postureTarget) {
			if userPaths[canonicalPath(t.path)] {
				return
			}
			targets = append(targets, t)
		}
		if p, ok, sym := checkRepoConfig(repoRoot, ".mcp.json"); ok {
			addRepo(postureTarget{
				path: p, kind: "mcp_config", format: "json", scope: "project", role: "mcp", inRepo: true, isSymlink: sym,
			})
		}
		if p, ok, sym := checkRepoConfig(repoRoot, ".claude", "settings.json"); ok {
			addRepo(postureTarget{
				path: p, kind: "agent_config", format: "json", scope: "project", role: "claude_settings", inRepo: true, isSymlink: sym,
			})
		}
		if p, ok, sym := checkRepoConfig(repoRoot, ".codex", "config.toml"); ok {
			addRepo(postureTarget{
				path: p, kind: "agent_config", format: "toml", scope: "codex-project", role: "codex_config", inRepo: true, isSymlink: sym,
			})
		}
	}

	targets = append(targets, userTargets...)
	return repoRoot, targets
}

type ignoredRecorder func(fp, typ, repoName string, occ int, entry *IgnoreEntry)

// scanPosture audits local agent and MCP config files for plaintext secrets,
// configured MCP servers, custom model routes, and guardrail settings.
// Returns nil when neither RepoDir (excluding non-git $HOME) nor any user
// agent config file exists.
func scanPosture(opts Options, now time.Time, clean *redactor, activeIgnore *IgnoreList, keyID string, recordIgnored ignoredRecorder) *PostureReport {
	repoRoot, targets := discoverPostureTargets(opts)
	if repoRoot == "" && len(targets) == 0 {
		return nil
	}

	rep := &PostureReport{
		FilesChecked: []string{},
		NotEvaluated: []string{"managed/enterprise policies", "claude.ai connectors", "other repos and machines"},
	}

	sc := opts.Rules.NewScanner()

	type mcpKey struct {
		scope string
		name  string
	}
	mcpMap := map[mcpKey]PostureMCP{}
	mcpRaw := map[mcpKey]string{}
	addMCP := func(rawName string, m PostureMCP) {
		base := m.Name
		k := mcpKey{scope: m.Scope, name: m.Name}
		for n := 2; ; n++ {
			prevRaw, exists := mcpRaw[k]
			if !exists || prevRaw == rawName {
				break
			}
			m.Name = fmt.Sprintf("%s (%d)", base, n)
			k = mcpKey{scope: m.Scope, name: m.Name}
		}
		mcpMap[k] = m
		mcpRaw[k] = rawName
	}
	routeSeen := map[string]bool{}

	hasEnvDeny := false
	repoClaudeSettingsBad := false
	hasSandboxMask := false
	userClaudeSettingsBad := false
	var broadBashFiles []string
	broadBashSeen := map[string]bool{}
	addBroadBash := func(label string) {
		if !broadBashSeen[label] {
			broadBashSeen[label] = true
			broadBashFiles = append(broadBashFiles, label)
		}
	}
	hasCodexConfig := false
	codexConfigBad := false
	codexPolicyStatus := "" // "", "configured", "warning"

	// Also check .claude/settings.local.json for broad Bash allow rules (secrets
	// in settings.local.json are already handled by scanLocalSettings).
	if repoRoot != "" {
		if found := findLocalSettings(opts.RepoDir); found != nil && !found.isSymlink {
			if data, ok := route.ReadRegularBounded(found.path, settingsMaxBytes); ok {
				var cs claudeSettingsDoc
				if json.Unmarshal(data, &cs) == nil {
					if hasBroadBashAllow(cs.Permissions.Allow) {
						addBroadBash(clean.label(tilde(found.path, opts.Home)))
					}
				}
			}
		}
	}

	for _, t := range targets {
		displayPath := clean.label(tilde(t.path, opts.Home))
		rep.FilesChecked = append(rep.FilesChecked, displayPath)

		cf := ConfigSecretFile{
			Path:       displayPath,
			Kind:       t.kind,
			NearMisses: []SettingsFinding{},
		}
		if t.inRepo && !t.isSymlink {
			cf.GitStatus = gitTrackingStatus(t.path)
		}
		markRoleBad := func() {
			switch {
			case t.role == "claude_settings" && t.scope == "project":
				repoClaudeSettingsBad = true
			case t.role == "claude_settings" && t.scope == "user":
				userClaudeSettingsBad = true
			case t.role == "codex_config":
				hasCodexConfig = true
				codexConfigBad = true
			}
		}
		if t.isSymlink {
			cf.Unreadable = true
			markRoleBad()
			rep.ConfigSecrets = append(rep.ConfigSecrets, cf)
			continue
		}

		data, ok := route.ReadRegularBounded(t.path, postureConfigMaxBytes)
		if !ok {
			cf.Unreadable = true
			markRoleBad()
			rep.ConfigSecrets = append(rep.ConfigSecrets, cf)
			continue
		}

		// 1. Scan strings for plaintext credentials.
		var strs []settingsString
		var parseErr error
		if t.format == "toml" {
			strs, parseErr = extractTOMLStrings(data)
		} else {
			strs, parseErr = extractSettingsStrings(data)
		}
		if parseErr != nil {
			cf.Unparseable = true
			markRoleBad()
			strs = rawLineStrings(data)
		}

		hits := map[string]*hit{}
		keysByFP := map[string]set{}
		rawPathsByFP := map[string]set{}
		scanConfigEntries(strs, t.path, sc, opts.Key, func(fp string, p rules.Match, group []rules.Match, entry settingsString) {
			h := hits[fp]
			if h == nil {
				h = newHit()
				hits[fp] = h
			}
			h.occ++
			h.setType(p.Type, typeRank(p), p.Public)
			for _, m := range group {
				h.rules.add(m.RuleID)
			}
			if p.JWT != nil {
				h.jwt, h.jwtOK, h.jwtExp = true, p.JWT.Parsed, p.JWT.Exp
			}
			if keysByFP[fp] == nil {
				keysByFP[fp] = set{}
				rawPathsByFP[fp] = set{}
			}
			// Redact before truncating so a secret straddling the length limit
			// can never leak its prefix.
			keysByFP[fp].add(truncateRunes(clean.configLabel(entry.keyPath), maxKeyPathLen))
			rawPathsByFP[fp].add(entry.keyPath)
		})

		activeSecretKeyPaths := map[string]bool{}
		for fp, h := range hits {
			sf := SettingsFinding{
				Fingerprint: fp,
				Type:        h.name(),
				Rules:       h.rules.sorted(),
				Keys:        keysByFP[fp].sorted(),
				Occurrences: h.occ,
			}
			if h.jwt {
				sf.Expiry = jwtExpiry(h.jwtOK, h.jwtExp, now)
			}
			if h.public() {
				cf.PublicByDesign = append(cf.PublicByDesign, sf)
				continue
			}
			if activeIgnore != nil {
				if entry := activeIgnore.Match(fp, keyID); entry != nil {
					if recordIgnored != nil {
						recordIgnored(fp, sf.Type, displayPath, sf.Occurrences, entry)
					}
					continue
				}
			}
			cf.NearMisses = append(cf.NearMisses, sf)
			for kp := range rawPathsByFP[fp] {
				activeSecretKeyPaths[kp] = true
			}
		}
		sortConfigFindings(cf.NearMisses)
		sortConfigFindings(cf.PublicByDesign)

		// Include file in ConfigSecrets if it has any secrets or read/parse issues.
		if len(cf.NearMisses) > 0 || len(cf.PublicByDesign) > 0 || cf.Unparseable {
			rep.ConfigSecrets = append(rep.ConfigSecrets, cf)
		}

		if cf.Unparseable {
			continue
		}

		// 2. Extract structured agent posture (MCP inventory, custom routes, guardrails).
		switch t.role {
		case "mcp":
			var raw map[string]json.RawMessage
			if json.Unmarshal(data, &raw) == nil {
				servers := parseMCPServerMap(raw["mcpServers"])
				for _, name := range sortedMapKeys(servers) {
					if m, ok := buildPostureMCP(name, t.scope, servers[name], clean); ok {
						m.HasPlaintextSecret = hasSecretUnderServer(activeSecretKeyPaths, "mcpServers", name)
						addMCP(name, m)
					}
				}
			}

		case "claude_json":
			var raw map[string]json.RawMessage
			if json.Unmarshal(data, &raw) == nil {
				servers := parseMCPServerMap(raw["mcpServers"])
				for _, name := range sortedMapKeys(servers) {
					if m, ok := buildPostureMCP(name, "user", servers[name], clean); ok {
						m.HasPlaintextSecret = hasSecretUnderServer(activeSecretKeyPaths, "mcpServers", name)
						addMCP(name, m)
					}
				}
				if repoRoot != "" {
					var projects map[string]map[string]json.RawMessage
					if json.Unmarshal(raw["projects"], &projects) == nil {
						if proj, ok := projects[repoRoot]; ok {
							prefix := "projects." + repoRoot + ".mcpServers"
							localServers := parseMCPServerMap(proj["mcpServers"])
							for _, name := range sortedMapKeys(localServers) {
								if m, ok := buildPostureMCP(name, "local", localServers[name], clean); ok {
									m.HasPlaintextSecret = hasSecretUnderServer(activeSecretKeyPaths, prefix, name)
									addMCP(name, m)
								}
							}
						}
					}
				}
			}

		case "claude_settings":
			var raw map[string]json.RawMessage
			if json.Unmarshal(data, &raw) != nil {
				markRoleBad()
				continue
			}
			// Decode permissions, env, and sandbox independently so one
			// mistyped field (e.g., numeric env value) never drops the rest.
			var perms struct {
				Allow []string `json:"allow"`
				Deny  []string `json:"deny"`
			}
			if json.Unmarshal(raw["permissions"], &perms) == nil {
				if hasEnvDenyRule(perms.Deny) {
					hasEnvDeny = true
				}
				if hasBroadBashAllow(perms.Allow) {
					addBroadBash(displayPath)
				}
			}
			if t.scope == "user" {
				var sb claudeSandboxDoc
				if json.Unmarshal(raw["sandbox"], &sb) == nil && hasSandboxCredentialMasking(sb) {
					hasSandboxMask = true
				}
			}
			var rawEnv map[string]any
			if json.Unmarshal(raw["env"], &rawEnv) == nil && len(rawEnv) > 0 {
				envStr := make(map[string]string, len(rawEnv))
				for k, v := range rawEnv {
					switch x := v.(type) {
					case string:
						envStr[k] = x
					case bool:
						if x {
							envStr[k] = "true"
						}
					case float64:
						if x != 0 {
							envStr[k] = "1"
						}
					}
				}
				r := route.Detect(func(k string) string { return envStr[k] })
				if r.Provider != "anthropic" || r.BaseURL != "https://api.anthropic.com" {
					safeBase := clean.label(r.BaseURL)
					rk := "claude-code|" + t.scope + "|" + r.Provider + "|" + safeBase
					if !routeSeen[rk] {
						routeSeen[rk] = true
						rep.Routes = append(rep.Routes, PostureRoute{
							Agent:    "claude-code",
							Scope:    t.scope,
							Provider: clean.label(r.Provider),
							BaseURL:  safeBase,
						})
					}
				}
			}

		case "codex_config":
			hasCodexConfig = true
			var tree map[string]any
			if _, err := toml.Decode(string(data), &tree); err != nil {
				codexConfigBad = true
				continue
			}
			if pol, ok := tree["shell_environment_policy"].(map[string]any); ok {
				if isWeakCodexShellPolicy(pol) {
					if codexPolicyStatus == "" {
						codexPolicyStatus = "warning"
					}
				} else {
					codexPolicyStatus = "configured"
				}
			}
			if servers, ok := tree["mcp_servers"].(map[string]any); ok {
				for _, name := range sortedMapKeys(servers) {
					srvMap, ok := servers[name].(map[string]any)
					if !ok {
						continue
					}
					entry := mcpConfigEntry{
						Type:    asString(srvMap["type"]),
						Command: asString(srvMap["command"]),
						Args:    asStringSlice(srvMap["args"]),
						URL:     asString(srvMap["url"]),
					}
					if m, ok := buildPostureMCP(name, t.scope, entry, clean); ok {
						m.HasPlaintextSecret = hasSecretUnderServer(activeSecretKeyPaths, "mcp_servers", name)
						addMCP(name, m)
					}
				}
			}
			if providers, ok := tree["model_providers"].(map[string]any); ok {
				for provName, rawMP := range providers {
					mp, ok := rawMP.(map[string]any)
					if !ok {
						continue
					}
					rawURL := asString(mp["base_url"])
					if rawURL == "" {
						continue
					}
					cleaned := route.CleanURL(rawURL, false)
					if cleaned == "" {
						cleaned = "unknown://unparseable"
					} else {
						cleaned = clean.label(cleaned)
					}
					prov := clean.configLabel(provName)
					rk := "codex|" + t.scope + "|" + prov + "|" + cleaned
					if !routeSeen[rk] {
						routeSeen[rk] = true
						rep.Routes = append(rep.Routes, PostureRoute{
							Agent:    "codex",
							Scope:    t.scope,
							Provider: prov,
							BaseURL:  cleaned,
						})
					}
				}
			}
		}
	}

	for _, m := range mcpMap {
		rep.MCPServers = append(rep.MCPServers, m)
	}
	sort.Slice(rep.MCPServers, func(i, j int) bool {
		if rep.MCPServers[i].HasPlaintextSecret != rep.MCPServers[j].HasPlaintextSecret {
			return rep.MCPServers[i].HasPlaintextSecret
		}
		if rep.MCPServers[i].Name != rep.MCPServers[j].Name {
			return rep.MCPServers[i].Name < rep.MCPServers[j].Name
		}
		return rep.MCPServers[i].Scope < rep.MCPServers[j].Scope
	})
	sort.Slice(rep.Routes, func(i, j int) bool {
		if rep.Routes[i].Agent != rep.Routes[j].Agent {
			return rep.Routes[i].Agent < rep.Routes[j].Agent
		}
		if rep.Routes[i].BaseURL != rep.Routes[j].BaseURL {
			return rep.Routes[i].BaseURL < rep.Routes[j].BaseURL
		}
		return rep.Routes[i].Scope < rep.Routes[j].Scope
	})

	// 3. Build verifiable guardrail checks (never report "missing" when the
	// backing config file existed but was unreadable or unparseable).
	if repoRoot != "" {
		switch {
		case hasEnvDeny:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "env-deny-rules",
				Status: "configured",
				Detail: ".env read deny rule present in Claude settings",
			})
		case repoClaudeSettingsBad:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "env-deny-rules",
				Status: "not_evaluated",
				Detail: ".claude/settings.json could not be parsed or read",
			})
		default:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "env-deny-rules",
				Status: "missing",
				Detail: "no .env read deny rule in Claude settings",
			})
		}
	}
	if opts.Home != "" || opts.ClaudeConfigDir != "" {
		userSettingsLabel := "~/.claude/settings.json"
		if opts.ClaudeConfigDir != "" {
			userSettingsLabel = clean.label(tilde(filepath.Join(opts.ClaudeConfigDir, "settings.json"), opts.Home))
		}
		switch {
		case hasSandboxMask:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "sandbox-credential-masking",
				Status: "configured",
				Detail: "sandbox credential masking configured in " + userSettingsLabel,
			})
		case userClaudeSettingsBad:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "sandbox-credential-masking",
				Status: "not_evaluated",
				Detail: userSettingsLabel + " could not be parsed or read",
			})
		default:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "sandbox-credential-masking",
				Status: "missing",
				Detail: "sandbox credential masking not configured in " + userSettingsLabel,
			})
		}
	}
	if len(broadBashFiles) > 0 {
		sort.Strings(broadBashFiles)
		rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
			ID:     "broad-bash-allow",
			Status: "warning",
			Detail: "unrestricted Bash allow rule found in " + strings.Join(broadBashFiles, ", "),
		})
	}
	if hasCodexConfig {
		switch {
		case codexPolicyStatus == "configured":
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "codex-shell-env-policy",
				Status: "configured",
				Detail: "shell_environment_policy configured in Codex config.toml",
			})
		case codexPolicyStatus == "warning":
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "codex-shell-env-policy",
				Status: "warning",
				Detail: "shell_environment_policy sets inherit=\"all\" with ignore_default_excludes=true",
			})
		case codexConfigBad:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "codex-shell-env-policy",
				Status: "not_evaluated",
				Detail: "Codex config.toml could not be parsed or read",
			})
		default:
			rep.Guardrails = append(rep.Guardrails, GuardrailCheck{
				ID:     "codex-shell-env-policy",
				Status: "missing",
				Detail: "shell_environment_policy not configured in Codex config.toml",
			})
		}
	}

	rep.Fixes = buildPostureFixes(rep)
	return rep
}

func buildPostureFixes(rep *PostureReport) []Fix {
	var fixes []Fix
	hasMCPSecret := false
	hasAgentSecret := false
	for _, cf := range rep.ConfigSecrets {
		if len(cf.NearMisses) == 0 {
			continue
		}
		if cf.Kind == "mcp_config" {
			hasMCPSecret = true
		} else {
			hasAgentSecret = true
		}
	}
	if hasMCPSecret {
		fixes = append(fixes, Fix{
			ID:   "scrub-mcp-secrets",
			Text: "Move plaintext credentials out of MCP config files (.mcp.json / ~/.claude.json / config.toml) into environment variable references (such as ${VAR}) and rotate any key that was committed or shared.",
		})
	} else if hasAgentSecret {
		fixes = append(fixes, Fix{
			ID:   "scrub-agent-config-secrets",
			Text: "Remove plaintext credentials from agent config files and pass them via shell environment variables instead. Rotate any key that was committed or pushed.",
		})
	}
	for _, g := range rep.Guardrails {
		switch {
		case g.ID == "env-deny-rules" && g.Status == "missing":
			fixes = append(fixes, Fix{
				ID:   "add-env-deny",
				Text: "Add Read(./.env) and Read(./.env.*) to permissions.deny in .claude/settings.json so agents cannot read local .env files directly.",
			})
		case g.ID == "sandbox-credential-masking" && g.Status == "missing":
			fixes = append(fixes, Fix{
				ID:   "enable-sandbox-masking",
				Text: "Enable sandbox credential masking in ~/.claude/settings.json (sandbox.enabled and sandbox.credentials) to mask secrets in shell command output.",
			})
		}
	}
	if len(fixes) > 2 {
		fixes = fixes[:2]
	}
	return fixes
}

// locatePostureConfigs returns matching locations inside agent and MCP config
// files (excluding .claude/settings.local.json, which locateLocalSettings
// handles), plus the count of unreadable config files.
func locatePostureConfigs(opts Options, filter locateFilter, now time.Time, sc *rules.Scanner, clean *redactor) ([]rawLoc, int) {
	_, targets := discoverPostureTargets(opts)
	var out []rawLoc
	unreadableCount := 0

	for _, t := range targets {
		if t.isSymlink {
			unreadableCount++
			continue
		}
		data, ok := route.ReadRegularBounded(t.path, postureConfigMaxBytes)
		if !ok {
			unreadableCount++
			continue
		}
		var strs []settingsString
		var parseErr error
		if t.format == "toml" {
			strs, parseErr = extractTOMLStrings(data)
		} else {
			strs, parseErr = extractSettingsStrings(data)
		}
		if parseErr != nil {
			strs = rawLineStrings(data)
		}
		safeFile := clean.label(tilde(t.path, opts.Home))
		scanConfigEntries(strs, t.path, sc, opts.Key, func(fp string, p rules.Match, _ []rules.Match, entry settingsString) {
			if !filter.match(fp) {
				return
			}
			src := t.kind
			if t.format == "toml" && strings.HasPrefix(entry.keyPath, "mcp_servers.") {
				src = "mcp_config"
			}
			loc := Location{
				Fingerprint: fp,
				Type:        p.Type,
				Public:      p.Public,
				File:        safeFile,
				Line:        entry.line,
				Source:      src,
				FilePath:    truncateRunes(clean.configLabel(entry.keyPath), maxKeyPathLen),
				Occurrences: 1,
			}
			if p.JWT != nil {
				loc.Expiry = jwtExpiry(p.JWT.Parsed, p.JWT.Exp, now)
				if opts.Context {
					loc.Claims = rules.SafeJWTClaims(entry.text[p.Start:p.End], now)
				}
			}
			if opts.Context {
				loc.Context = extractRedactedContext(entry.text, p.Start, p.End, sc)
			}
			out = append(out, rawLoc{loc: loc, rank: typeRank(p)})
		})
	}
	return out, unreadableCount
}

func sortConfigFindings(fs []SettingsFinding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Occurrences != fs[j].Occurrences {
			return fs[i].Occurrences > fs[j].Occurrences
		}
		return fs[i].Fingerprint < fs[j].Fingerprint
	})
}

func truncateRunes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}

// ---- JSON & TOML schema helpers for posture extraction ----

type mcpConfigEntry struct {
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	URL     string   `json:"url"`
}

func parseMCPServerMap(raw json.RawMessage) map[string]mcpConfigEntry {
	if len(raw) == 0 {
		return nil
	}
	var entries map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	out := make(map[string]mcpConfigEntry, len(entries))
	for name, blob := range entries {
		var e mcpConfigEntry
		if json.Unmarshal(blob, &e) == nil {
			out[name] = e
		}
	}
	return out
}

type claudeSandboxDoc struct {
	Enabled     bool            `json:"enabled"`
	Credentials json.RawMessage `json:"credentials"`
}

type claudeSettingsDoc struct {
	Permissions struct {
		Allow []string `json:"allow"`
		Deny  []string `json:"deny"`
	} `json:"permissions"`
	Env     map[string]string `json:"env"`
	Sandbox claudeSandboxDoc  `json:"sandbox"`
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func isWeakCodexShellPolicy(pol map[string]any) bool {
	inherit, _ := pol["inherit"].(string)
	ignoreExcludes, _ := pol["ignore_default_excludes"].(bool)
	return strings.EqualFold(strings.TrimSpace(inherit), "all") && ignoreExcludes
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func buildPostureMCP(name, scope string, e mcpConfigEntry, clean *redactor) (PostureMCP, bool) {
	if name == "" || len(name) > 100 {
		return PostureMCP{}, false
	}
	m := PostureMCP{
		Name:  clean.configLabel(name),
		Scope: scope,
	}
	switch {
	case e.URL != "":
		m.Kind = "http"
		if strings.EqualFold(e.Type, "sse") {
			m.Kind = "sse"
		}
		m.Endpoint = clean.label(route.CleanURL(e.URL, false))
	case e.Command != "":
		m.Kind = "stdio"
		pkg, ver := route.StdioIdentity(e.Command, e.Args)
		m.Package = clean.label(pkg)
		m.Version = clean.label(ver)
	default:
		return PostureMCP{}, false
	}
	return m, true
}

// knownMCPServerFields are the top-level fields of an MCP server entry in
// Claude/Codex configs; matching against them prevents a server named "api"
// from false-matching a sibling server named "api.prod".
var knownMCPServerFields = map[string]bool{
	"env":                  true,
	"headers":              true,
	"http_headers":         true,
	"env_http_headers":     true,
	"bearer_token_env_var": true,
	"url":                  true,
	"args":                 true,
	"command":              true,
	"cwd":                  true,
	"type":                 true,
}

func hasSecretUnderServer(paths map[string]bool, sectionPrefix, serverName string) bool {
	prefix := sectionPrefix + "." + serverName
	if paths[prefix] {
		return true
	}
	dot := prefix + "."
	bracket := prefix + "["
	for k := range paths {
		if strings.HasPrefix(k, bracket) {
			return true
		}
		if rest, ok := strings.CutPrefix(k, dot); ok {
			seg := rest
			if i := strings.IndexAny(seg, ".["); i >= 0 {
				seg = seg[:i]
			}
			if knownMCPServerFields[seg] {
				return true
			}
		}
	}
	return false
}

func hasEnvDenyRule(rules []string) bool {
	for _, r := range rules {
		low := strings.ToLower(strings.TrimSpace(r))
		if strings.Contains(low, "read(") && strings.Contains(low, ".env") {
			return true
		}
	}
	return false
}

func hasBroadBashAllow(rules []string) bool {
	for _, r := range rules {
		trimmed := strings.TrimSpace(r)
		switch trimmed {
		case "Bash", "Bash(*)", "Bash(:*)", "Bash(*:*)":
			return true
		}
	}
	return false
}

func hasSandboxCredentialMasking(sb claudeSandboxDoc) bool {
	if !sb.Enabled {
		return false
	}
	raw := bytes.TrimSpace(sb.Credentials)
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "{}" || string(raw) == "[]" {
		return false
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		if p, ok := obj["preset"].(string); ok && strings.TrimSpace(p) != "" {
			return true
		}
		if containsMaskMode(obj) {
			return true
		}
	}
	var arr []any
	if json.Unmarshal(raw, &arr) == nil {
		for _, item := range arr {
			if containsMaskMode(item) {
				return true
			}
		}
	}
	return false
}

func containsMaskMode(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		if m, ok := x["mode"].(string); ok && strings.EqualFold(strings.TrimSpace(m), "mask") {
			return true
		}
		for _, child := range x {
			if containsMaskMode(child) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if containsMaskMode(item) {
				return true
			}
		}
	}
	return false
}

// extractTOMLStrings parses TOML and emits every string value (and map key)
// paired with its dotted key path and a 1-based line number. Handles tables,
// nested arrays, and arrays of tables (`[[...]]`, decoded by BurntSushi/toml
// as []map[string]any). Returns an error on invalid syntax or nesting past
// maxJSONDepth so the caller falls back to raw-line scanning (Rule 5).
func extractTOMLStrings(data []byte) ([]settingsString, error) {
	var tree map[string]any
	if _, err := toml.Decode(string(data), &tree); err != nil {
		return nil, err
	}

	// Build an O(lines) lookup table for assignment lines (key = ...) so line
	// lookup stays bounded instead of scanning all lines per string.
	lines := strings.Split(string(data), "\n")
	keyLines := make(map[string][]int, len(lines))
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq > 0 {
			lhs := strings.Trim(strings.TrimSpace(trimmed[:eq]), `"'`)
			if lhs != "" {
				keyLines[lhs] = append(keyLines[lhs], i+1)
			}
		}
	}
	findLine := func(leafKey, val string) int {
		firstLineVal := val
		if nl := strings.IndexByte(firstLineVal, '\n'); nl >= 0 {
			firstLineVal = firstLineVal[:nl]
		}
		if cands := keyLines[leafKey]; len(cands) > 0 {
			if firstLineVal != "" && len(cands) <= 32 {
				for _, ln := range cands {
					if strings.Contains(lines[ln-1], firstLineVal) {
						return ln
					}
				}
			}
			return cands[0]
		}
		return 1
	}

	var out []settingsString
	var walk func(prefix, parent, leafKey string, v any, depth int) error
	walk = func(prefix, parent, leafKey string, v any, depth int) error {
		if depth > maxJSONDepth {
			return fmt.Errorf("toml nesting exceeds maximum depth %d", maxJSONDepth)
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				next := k
				if prefix != "" {
					next = prefix + "." + k
				}
				if k != "" {
					out = append(out, settingsString{
						keyPath: next,
						text:    k,
						line:    findLine(k, ""),
					})
				}
				if err := walk(next, leafKey, k, x[k], depth+1); err != nil {
					return err
				}
			}
		case []map[string]any:
			for idx, item := range x {
				next := fmt.Sprintf("%s[%d]", prefix, idx)
				if err := walk(next, parent, leafKey, item, depth+1); err != nil {
					return err
				}
			}
		case []any:
			for idx, item := range x {
				next := fmt.Sprintf("%s[%d]", prefix, idx)
				if err := walk(next, parent, leafKey, item, depth+1); err != nil {
					return err
				}
			}
		case string:
			if x == "" {
				return nil
			}
			line := findLine(leafKey, x)
			if leafKey != "" {
				text := leafKey + "=" + x
				out = append(out, settingsString{
					keyPath:       prefix,
					parent:        parent,
					text:          text,
					minMatchStart: len(leafKey) + 1,
					line:          line,
				})
			} else {
				out = append(out, settingsString{
					keyPath: prefix,
					text:    x,
					line:    line,
				})
			}
		}
		return nil
	}
	if err := walk("", "", "", tree, 0); err != nil {
		return nil, err
	}
	return out, nil
}
