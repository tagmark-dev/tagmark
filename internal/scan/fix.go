package scan

import (
	"fmt"
	"path"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/transcript"
)

// Sources in the order a fix is chosen when two are equally common, and the
// order they are listed in.
var sourceOrder = []transcript.Source{
	transcript.FileRead, transcript.ShellOutput, transcript.MCPResult,
	transcript.Typed, transcript.AgentCommand, transcript.Other,
}

func sortSources(s set) []string {
	var out []string
	for _, src := range sourceOrder {
		if _, ok := s[string(src)]; ok {
			out = append(out, string(src))
		}
	}
	return out
}

// chooseFix returns the one change that would stop most of a repo's near
// misses: the fix for the source that the most secrets came through.
// Setting names were checked against the Claude Code settings and sandbox
// docs in December 2026.
func chooseFix(found []Finding) *Fix {
	if len(found) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, f := range found {
		for _, s := range f.Sources {
			counts[s]++
		}
	}
	top, n := transcript.Other, 0
	for _, src := range sourceOrder {
		// Only fall back to "other" when no finding has a recognised entry
		// source; otherwise assistant echoes / summary lines ("other") would
		// outvote the actual entry vector.
		if src == transcript.Other {
			continue
		}
		if counts[string(src)] > n {
			top, n = src, counts[string(src)]
		}
	}

	var fix Fix
	switch top {
	case transcript.FileRead:
		fix = Fix{ID: "deny-file-reads", Text: "Stop the agent reading " + fileList(found) + ": add " + denyRules(found) +
			" to permissions.deny in the committed .claude/settings.json."}
	case transcript.ShellOutput, transcript.AgentCommand:
		fix = Fix{ID: "mask-shell-credentials", Text: "Turn on sandbox credential masking on each machine: sandbox.enabled, " +
			"sandbox.network.tlsTerminate, and sandbox.credentials entries with mode \"mask\" in user settings (~/.claude/settings.json; " +
			"mask mode is ignored in repo settings). It covers shell commands only, not file reads or MCP results."}
	case transcript.MCPResult:
		fix = Fix{ID: "narrow-mcp-credential", Text: "These came back from " + serverList(found) +
			". Give that server a credential that reaches less, or stop it returning secret values to the agent."}
	case transcript.Typed:
		fix = Fix{ID: "stop-pasting-secrets", Text: "These were typed or pasted into the prompt. Keep them in an environment variable " +
			"or a secret manager and refer to them by name."}
	default:
		pronoun := "these"
		if len(found) == 1 {
			pronoun = "this"
		}
		fix = Fix{ID: "review-source", Text: "The transcripts do not show how " + pronoun + " reached the session. Run 'tagmark scan --locate <fingerprint>' to see file and line."}
	}
	noun, verb := "these "+fmt.Sprint(len(found))+" secrets", "they were"
	if len(found) == 1 {
		noun, verb = "this secret", "it was"
	}
	fix.Text += " Then rotate " + noun + ": " + verb + " already sent to a model provider."
	return &fix
}

func filesOf(found []Finding) []string {
	seen := set{}
	for _, f := range found {
		for _, p := range f.Files {
			seen.add(p)
		}
	}
	return seen.sorted()
}

func fileList(found []Finding) string {
	files := filesOf(found)
	if len(files) == 0 {
		return "the files that hold secrets"
	}
	if len(files) > 3 {
		return strings.Join(files[:3], ", ") + fmt.Sprintf(" and %d more", len(files)-3)
	}
	return strings.Join(files, ", ")
}

// denyRules builds Read(...) rules for files inside the repo. .env variants
// collapse to the two rules that cover them all.
func denyRules(found []Finding) string {
	rules := set{}
	for _, p := range filesOf(found) {
		p = strings.ReplaceAll(p, `\`, "/")
		if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || (len(p) >= 2 && p[1] == ':') {
			continue // outside the repo; a repo setting is the wrong place
		}
		if base := path.Base(p); base == ".env" || strings.HasPrefix(base, ".env.") {
			dir := path.Dir(p)
			rules.add("Read(./" + path.Join(dir, ".env") + ")")
			rules.add("Read(./" + path.Join(dir, ".env.*") + ")")
			continue
		}
		rules.add("Read(./" + p + ")")
	}
	out := rules.sorted()
	if len(out) == 0 {
		return "a Read(...) rule for each file"
	}
	if len(out) > 4 {
		out = append(out[:4], "...")
	}
	return strings.Join(out, ", ")
}

func serverList(found []Finding) string {
	seen := set{}
	for _, f := range found {
		for _, s := range f.MCPServers {
			seen.add(s)
		}
	}
	if len(seen) == 0 {
		return "an MCP server"
	}
	return "MCP server " + strings.Join(seen.sorted(), ", ")
}
