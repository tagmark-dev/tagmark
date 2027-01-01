package scan

import (
	"path/filepath"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

// namedValueTables are the tables whose keys the user chose to name a value:
// environment variables, headers, query parameters. A name there can be
// trusted to describe its value.
var namedValueTables = map[string]bool{
	"env":          true,
	"headers":      true,
	"http_headers": true,
	"query_params": true, // Codex model_providers
	"set":          true, // Codex shell_environment_policy.set
}

// scanConfigEntries matches every string of one agent or MCP config file
// against the provider rules, then against the config-only detectors
// (rules.FindConfig) for what no provider's rule covers.
func scanConfigEntries(entries []settingsString, fileHint string, sc *rules.Scanner, key fingerprint.Key, emit func(fp string, p rules.Match, group []rules.Match, entry settingsString)) {
	// ~/.claude.json also holds prompt history and caches: text, not
	// settings, where a name next to a value says nothing.
	mixedFile := filepath.Base(fileHint) == ".claude.json"
	for i, entry := range entries {
		ms := sc.Find(entry.text, fileHint)
		if entry.minMatchStart > 0 {
			filtered := ms[:0]
			for _, m := range ms {
				if m.Start >= entry.minMatchStart {
					filtered = append(filtered, m)
				}
			}
			ms = filtered
		}
		if !mixedFile || isSettingPath(entry.keyPath) {
			ms = addConfigMatches(ms, entries, i)
		}
		forEachGroupedMatch(ms, entry.text, key, func(fp string, p rules.Match, group []rules.Match) {
			emit(fp, p, group, entry)
		})
	}
}

// addConfigMatches adds what rules.FindConfig sees in entries[i] and no rule
// in known matched. A value a rule knows keeps that rule's type and
// fingerprint, so it is the same finding here and in a transcript.
func addConfigMatches(known []rules.Match, entries []settingsString, i int) []rules.Match {
	entry := entries[i]
	ce := rules.ConfigEntry{Value: entry.text[entry.minMatchStart:]}
	base, index := splitIndex(entry.keyPath)
	switch {
	case index > 0:
		if i > 0 {
			if prevBase, prevIndex := splitIndex(entries[i-1].keyPath); prevBase == base && prevIndex == index-1 {
				ce.Prev = entries[i-1].text[entries[i-1].minMatchStart:]
			}
		}
	case index < 0 && entry.minMatchStart > 0:
		ce.Label = entry.text[:entry.minMatchStart-1]
		ce.Named = namedValueTables[entry.parent]
	}
	out := known
	for _, m := range rules.FindConfig(ce) {
		m.Start += entry.minMatchStart
		m.End += entry.minMatchStart
		overlaps := false
		for _, k := range known {
			overlaps = overlaps || (m.Start < k.End && k.Start < m.End)
		}
		if !overlaps {
			out = append(out, m)
		}
	}
	return out
}

// splitIndex splits "a.args[2]" into "a.args" and 2; the index is -1 when the
// path does not end in one.
func splitIndex(path string) (string, int) {
	open := strings.LastIndexByte(path, '[')
	if open < 0 || !strings.HasSuffix(path, "]") {
		return path, -1
	}
	n := 0
	digits := path[open+1 : len(path)-1]
	if digits == "" || len(digits) > 9 {
		return path, -1
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return path, -1
		}
		n = n*10 + int(c-'0')
	}
	return path[:open], n
}

func isSettingPath(path string) bool {
	return strings.HasPrefix(path, "mcpServers.") || strings.Contains(path, ".mcpServers.") ||
		strings.HasPrefix(path, "env.") || path == "primaryApiKey"
}
