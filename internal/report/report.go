// Package report renders a scan report for the terminal and as JSON.
//
// Renderers receive metadata only (scan.Report has no field that can hold a
// secret), so nothing here can print one.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/tagmark-dev/tagmark/internal/scan"
)

// JSON writes the report as one indented JSON document.
func JSON(w io.Writer, r *scan.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

var sourceLabel = map[string]string{
	"file_read":      "file read",
	"shell_output":   "shell output",
	"mcp_result":     "MCP result",
	"typed":          "typed",
	"agent_command":  "agent command",
	"settings_local": "local settings",
	"other":          "other",
}

func sanitizeText(s string) string {
	dirty := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			dirty = true
			break
		}
	}
	if !dirty {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func formatType(typ, expiry string) string {
	switch expiry {
	case "expired":
		return typ + " (expired)"
	case "no_expiry":
		return typ + " (no expiry)"
	}
	return typ
}

func sources(f scan.Finding) string {
	var parts []string
	for _, s := range f.Sources {
		label := sourceLabel[s]
		if label == "" {
			label = s
		}
		switch {
		case s == "file_read" && len(f.Files) > 0:
			names := make([]string, 0, 2)
			for i, p := range f.Files {
				if i == 2 {
					names = append(names, "...")
					break
				}
				names = append(names, sanitizeText(path.Base(strings.ReplaceAll(p, "\\", "/"))))
			}
			label += " (" + strings.Join(names, ", ") + ")"
		case s == "mcp_result" && len(f.MCPServers) > 0:
			servers := make([]string, len(f.MCPServers))
			for i, srv := range f.MCPServers {
				servers[i] = sanitizeText(srv)
			}
			label += " (" + strings.Join(servers, ", ") + ")"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, ", ")
}

func short(fp string) string {
	if len(fp) > 8 {
		return fp[:8]
	}
	return fp
}

func row(tw *tabwriter.Writer, f scan.Finding) {
	seen := ""
	if f.LastSeen != "" {
		seen = "last seen " + f.LastSeen
	}
	fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", short(f.Fingerprint), formatType(f.Type, f.Expiry), sources(f), plural(f.Sessions, "session", "sessions"), seen)
}

// Text writes the terminal report.
func Text(w io.Writer, r *scan.Report) error {
	var b strings.Builder
	s, sum, ne := r.Scanned, r.Summary, r.NotEvaluated

	b.WriteString("Tagmark scan · Claude Code transcripts · offline, nothing left this machine\n")
	fmt.Fprintf(&b, "%s in %s", plural(s.Sessions, "session", "sessions"), plural(s.Repos, "repo", "repos"))
	if s.First != nil && s.Last != nil {
		fmt.Fprintf(&b, " · %s to %s", s.First.UTC().Format("2006-01-02"), s.Last.UTC().Format("2006-01-02"))
	}
	fmt.Fprintf(&b, " · %.1fs\n", float64(s.DurationMS)/1000)
	tu := s.TextUnits
	fmt.Fprintf(&b, "Text scanned: %d typed, %s, %s (%d file read, %d shell, %d MCP pieces; %d results with no matching call)\n",
		tu["typed"], plural(s.ToolCalls, "tool call", "tool calls"), plural(s.ToolResults, "tool result", "tool results"),
		tu["file_read"], tu["shell_output"], tu["mcp_result"], s.ToolResultsUnattributed)
	if line := unanswered(s.ToolCallsWithoutResult); line != "" {
		b.WriteString(line)
	}
	fmt.Fprintf(&b, "Not evaluated: %s, %s, %s, %s, sessions already deleted by transcript retention, other machines\n",
		plural(ne.UnparseableLines, "unparseable line", "unparseable lines"),
		plural(ne.UnreadableFiles+ne.UnreadableFolders, "unreadable file or folder", "unreadable files or folders"),
		plural(ne.SessionsWithoutText, "session with no recognised text", "sessions with no recognised text"),
		plural(ne.SessionsMissingToolResults, "session with tool calls but no tool results", "sessions with tool calls but no tool results"))
	if s.Sessions > 0 && 2*(ne.SessionsWithoutText+ne.SessionsMissingToolResults) > s.Sessions {
		b.WriteString("Warning: no typed input, tool call or tool result was recognised in most sessions. The transcript format\n" +
			"may have changed; treat this report as not evaluated.\n")
	}
	b.WriteString("\n")

	if sum.UniqueSecrets == 0 {
		fmt.Fprintf(&b, "No near misses found in %s evaluated.\n", plural(sum.SessionsEvaluated, "session", "sessions"))
		b.WriteString("That covers only what was evaluated, with provider-specific rules. It does not show that nothing was exposed.\n")
	} else {
		pct := 0.0
		if sum.SessionsTotal > 0 {
			pct = 100 * float64(sum.SessionsAffected) / float64(sum.SessionsTotal)
		}
		fmt.Fprintf(&b, "%s in %d of %s (%.1f%%) · %s deduplicated · liveness not checked\n",
			plural(sum.UniqueSecrets, "unique secret", "unique secrets"), sum.SessionsAffected,
			plural(sum.SessionsTotal, "session", "sessions"), pct, plural(sum.Occurrences, "match", "matches"))
	}
	if sum.PublicByDesign > 0 {
		fmt.Fprintf(&b, "%s (not counted)\n", plural(sum.PublicByDesign, "public-by-design key", "public-by-design keys"))
	}

	quiet, quietSessions := 0, 0
	for _, repo := range r.Repos {
		if len(repo.NearMisses) == 0 {
			quiet++
			quietSessions += repo.SessionsTotal
			continue
		}
		fmt.Fprintf(&b, "\nrepo: %s    %s · %d of %s\n", sanitizeText(repo.Name), plural(len(repo.NearMisses), "secret", "secrets"),
			repo.SessionsAffected, plural(repo.SessionsTotal, "session", "sessions"))
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, f := range repo.NearMisses {
			row(tw, f)
		}
		tw.Flush()
		if repo.Fix != nil {
			fmt.Fprintf(&b, "  Fix: %s\n", repo.Fix.Text)
		}
	}
	if quiet > 0 && sum.UniqueSecrets > 0 {
		fmt.Fprintf(&b, "\n%s with no near misses found (%s evaluated)\n", plural(quiet, "repo", "repos"),
			plural(quietSessions, "session", "sessions"))
	}

	if sum.PublicByDesign > 0 {
		b.WriteString("\nPublic by design (not near misses)\n")
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, repo := range r.Repos {
			for _, f := range repo.PublicByDesign {
				fmt.Fprintf(tw, "  %s\t%s\trepo: %s\n", short(f.Fingerprint), f.Type, sanitizeText(repo.Name))
			}
		}
		tw.Flush()
	}
	hasLocateTargets := sum.UniqueSecrets > 0 || sum.PublicByDesign > 0
	if ls := r.LocalSettings; ls != nil {
		if len(ls.NearMisses) > 0 || len(ls.PublicByDesign) > 0 {
			hasLocateTargets = true
		}
		writeLocalSettings(&b, ls)
	}
	if hasLocateTargets {
		b.WriteString("\nRun 'tagmark scan --locate <fingerprint>' to see file and line without printing the secret.\n")
	}
	fmt.Fprintf(&b, "\nFingerprints are keyed hashes (key %s, kept on this machine). No secret value is shown or stored.\n", r.Fingerprint.KeyID)

	_, err := io.WriteString(w, b.String())
	return err
}

func writeLocalSettings(b *strings.Builder, ls *scan.SettingsReport) {
	safePath := sanitizeText(ls.Path)
	gitNote := ""
	switch ls.GitStatus {
	case "tracked":
		gitNote = " · git: tracked (exposed if pushed)"
	case "untracked":
		gitNote = " · git: untracked"
	case "unknown":
		gitNote = " · git: tracking status not evaluated"
	}
	if ls.Unreadable {
		fmt.Fprintf(b, "\nLocal Claude settings (%s)%s\n  Not evaluated: file could not be read.\n", safePath, gitNote)
		return
	}
	if len(ls.NearMisses) == 0 && len(ls.PublicByDesign) == 0 && !ls.Unparseable && ls.GitStatus != "tracked" && ls.GitStatus != "unknown" {
		return
	}
	if len(ls.NearMisses) > 0 {
		fmt.Fprintf(b, "\nLocal Claude settings (%s)    %s%s\n", safePath, plural(len(ls.NearMisses), "secret", "secrets"), gitNote)
		if ls.Unparseable {
			b.WriteString("  Note: file is not valid JSON; scanned raw lines.\n")
		}
		tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
		for _, f := range ls.NearMisses {
			cleanKeys := make([]string, 0, 2)
			for i, k := range f.Keys {
				if i == 2 {
					cleanKeys = append(cleanKeys, "...")
					break
				}
				cleanKeys = append(cleanKeys, sanitizeText(k))
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", short(f.Fingerprint), formatType(f.Type, f.Expiry), strings.Join(cleanKeys, ", "), plural(f.Occurrences, "match", "matches"))
		}
		tw.Flush()
		if ls.Fix != nil {
			fmt.Fprintf(b, "  Fix: %s\n", ls.Fix.Text)
		}
	} else if ls.Unparseable {
		fmt.Fprintf(b, "\nLocal Claude settings (%s)%s\n  Not evaluated as JSON: file is not valid JSON (no secrets matched in raw lines).\n", safePath, gitNote)
	} else if ls.GitStatus == "tracked" {
		fmt.Fprintf(b, "\nLocal Claude settings (%s)%s\n  No secrets matched here, but this file is tracked in git. Add .claude/settings.local.json to .gitignore so future local allow rules are not committed.\n", safePath, gitNote)
	} else if ls.GitStatus == "unknown" {
		fmt.Fprintf(b, "\nLocal Claude settings (%s)%s\n  No secrets matched here; git tracking status was not evaluated.\n", safePath, gitNote)
	}
	if len(ls.PublicByDesign) > 0 {
		fmt.Fprintf(b, "\nPublic by design in local Claude settings (%s)\n", safePath)
		tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
		for _, f := range ls.PublicByDesign {
			cleanKeys := make([]string, len(f.Keys))
			for i, k := range f.Keys {
				cleanKeys[i] = sanitizeText(k)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", short(f.Fingerprint), f.Type, strings.Join(cleanKeys, ", "))
		}
		tw.Flush()
	}
}

// LocateJSON writes a locate report as one indented JSON document.
func LocateJSON(w io.Writer, r *scan.LocateReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func locateSource(l scan.Location) string {
	label := sourceLabel[l.Source]
	if label == "" {
		label = l.Source
	}
	switch {
	case l.Source == "file_read" && l.FilePath != "":
		label += " (" + sanitizeText(path.Base(strings.ReplaceAll(l.FilePath, "\\", "/"))) + ")"
	case l.Source == "mcp_result" && l.MCPServer != "":
		label += " (" + sanitizeText(l.MCPServer) + ")"
	case l.Source == "settings_local" && l.FilePath != "":
		label += " (" + sanitizeText(l.FilePath) + ")"
	}
	return label
}

// LocateText writes a terminal report of file and line locations for one
// fingerprint prefix. It prints metadata only, never a secret value.
func LocateText(w io.Writer, r *scan.LocateReport) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Tagmark locate · fingerprint %s · offline, nothing left this machine\n", r.Query)
	ne := r.NotEvaluated
	if ne.UnparseableLines > 0 || ne.UnreadableFiles > 0 || ne.UnreadableFolders > 0 || ne.UnreadableSettings {
		var parts []string
		if ne.UnparseableLines > 0 {
			parts = append(parts, plural(ne.UnparseableLines, "unparseable line", "unparseable lines"))
		}
		if ne.UnreadableFiles+ne.UnreadableFolders > 0 {
			parts = append(parts, plural(ne.UnreadableFiles+ne.UnreadableFolders, "unreadable file or folder", "unreadable files or folders"))
		}
		if ne.UnreadableSettings {
			parts = append(parts, "unreadable .claude/settings.local.json")
		}
		fmt.Fprintf(&b, "Not evaluated: %s\n", strings.Join(parts, ", "))
	}
	if len(r.Locations) == 0 {
		fmt.Fprintf(&b, "\nNo matches found for fingerprint prefix %s in the evaluated files.\n", r.Query)
		b.WriteString("That covers only files currently evaluated on this machine, not deleted transcripts or other machines.\n")
		fmt.Fprintf(&b, "\nFingerprints are keyed hashes (key %s, kept on this machine). No secret value is shown or stored.\n", r.Fingerprint.KeyID)
		_, err := io.WriteString(w, b.String())
		return err
	}
	fmt.Fprintf(&b, "%s in %s\n",
		plural(len(r.Matched), "matching fingerprint", "matching fingerprints"),
		plural(len(r.Locations), "location", "locations"))
	if len(r.Matched) > 1 {
		b.WriteString("Note: prefix matched more than one fingerprint; pass a longer prefix to narrow it.\n")
	}
	b.WriteString("\n")
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	for _, l := range r.Locations {
		typ := l.Type
		if l.Public {
			typ += " (public)"
		}
		place := sanitizeText(l.File)
		if l.Line > 0 {
			place = fmt.Sprintf("%s:%d", place, l.Line)
		}
		sess := ""
		if l.SessionID != "" {
			sess = "session " + sanitizeText(l.SessionID)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n", short(l.Fingerprint), typ, locateSource(l), place, sess, l.Time)
	}
	tw.Flush()
	fmt.Fprintf(&b, "\nFingerprints are keyed hashes (key %s, kept on this machine). No secret value is shown or stored.\n", r.Fingerprint.KeyID)
	_, err := io.WriteString(w, b.String())
	return err
}

// unanswered lists the tools whose calls most often have no recognised
// result. Tool names only.
func unanswered(m map[string]int) string {
	type kv struct {
		name string
		n    int
	}
	var all []kv
	total := 0
	for name, n := range m {
		if name == "" {
			name = "(unnamed)"
		}
		all = append(all, kv{name, n})
		total += n
	}
	if total == 0 {
		return ""
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n > all[j].n
		}
		return all[i].name < all[j].name
	})
	var parts []string
	for i, e := range all {
		if i == 6 {
			parts = append(parts, fmt.Sprintf("%d more tools", len(all)-6))
			break
		}
		parts = append(parts, fmt.Sprintf("%s %d", sanitizeText(e.name), e.n))
	}
	return fmt.Sprintf("Tool calls with no result recognised: %d (%s)\n", total, strings.Join(parts, ", "))
}
