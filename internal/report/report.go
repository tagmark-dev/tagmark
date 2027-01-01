// Package report renders a scan report for the terminal and as JSON.
//
// Renderers receive metadata only (and optional secret-redacted context
// snippets during --locate --context), so nothing here can print a secret.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/scan"
)

// JSON writes the report as one indented JSON document.
func JSON(w io.Writer, r *scan.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func comma(n int) string {
	s := fmt.Sprintf("%d", n)
	if n < 0 {
		return "-" + comma(-n)
	}
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%s %s", comma(n), one)
	}
	return fmt.Sprintf("%s %s", comma(n), many)
}

var sourceLabel = map[string]string{
	"file_read":      "file read",
	"shell_output":   "shell output",
	"mcp_result":     "MCP result",
	"typed":          "typed",
	"agent_command":  "agent command",
	"settings_local": "local settings",
	"mcp_config":     "MCP config",
	"agent_config":   "agent config",
	"other":          "other",
}

// SanitizeText replaces ASCII C0, DEL, 8-bit C1 control characters (U+0080..U+009F),
// and Unicode Bidi override/isolate controls with spaces so untrusted names or
// bundle strings cannot inject terminal escape sequences or spoof display order.
func SanitizeText(s string) string {
	return sanitizeText(s)
}

func isUnsafeTerminalRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch {
	case r == 0x061c, r == 0x200e, r == 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

func sanitizeText(s string) string {
	dirty := false
	for _, r := range s {
		if isUnsafeTerminalRune(r) {
			dirty = true
			break
		}
	}
	if !dirty {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isUnsafeTerminalRune(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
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

// writeTable writes aligned rows indented by two spaces with two-space column
// gaps and optional per-column stylers, computing widths on plain text so ANSI
// codes never disturb alignment.
func writeTable(b *strings.Builder, rows [][]string, colStyles []func(string) string) {
	writeTableIndent(b, "  ", rows, colStyles)
}

func writeTableIndent(b *strings.Builder, indent string, rows [][]string, colStyles []func(string) string) {
	if len(rows) == 0 {
		return
	}
	cols := len(rows[0])
	widths := make([]int, cols)
	for _, r := range rows {
		for i, cell := range r {
			if n := len([]rune(cell)); n > widths[i] {
				widths[i] = n
			}
		}
	}
	for _, r := range rows {
		b.WriteString(indent)
		// Trim trailing empty cells so lines don't end with dangling spaces.
		last := len(r) - 1
		for last > 0 && r[last] == "" {
			last--
		}
		for i := 0; i <= last; i++ {
			cell := r[i]
			styled := cell
			if i < len(colStyles) && colStyles[i] != nil {
				styled = colStyles[i](cell)
			}
			b.WriteString(styled)
			if i < last {
				pad := widths[i] - len([]rune(cell)) + 2
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		b.WriteByte('\n')
	}
}

// TextOptions controls optional details in TextWithOptions.
type TextOptions struct {
	// Verbose prints detailed parser telemetry (typed/tool-call/tool-result
	// counts and unanswered tool breakdowns).
	Verbose bool
}

// Text writes the terminal report using default (concise) options.
func Text(w io.Writer, r *scan.Report) error {
	return TextWithOptions(w, r, TextOptions{})
}

// TextWithOptions writes the terminal report.
func TextWithOptions(w io.Writer, r *scan.Report, opts TextOptions) error {
	st := newStyler(w)
	var b strings.Builder
	s, sum, ne := r.Scanned, r.Summary, r.NotEvaluated

	agentHeader := "Claude Code transcripts"
	switch s.Agent {
	case "codex":
		agentHeader = "Codex transcripts"
	case "claude-code, codex":
		agentHeader = "Claude Code & Codex transcripts"
	}
	fmt.Fprintf(&b, "%s %s\n", st.bold("Tagmark scan"), st.dim("· "+agentHeader+" · offline, nothing left this machine"))
	metaLine := fmt.Sprintf("%s in %s", plural(s.Sessions, "session", "sessions"), plural(s.Repos, "repo", "repos"))
	if s.First != nil && s.Last != nil {
		metaLine += fmt.Sprintf(" · %s to %s", s.First.UTC().Format("2006-01-02"), s.Last.UTC().Format("2006-01-02"))
	}
	metaLine += fmt.Sprintf(" · %.1fs", float64(s.DurationMS)/1000)
	b.WriteString(st.dim(metaLine) + "\n")

	if opts.Verbose {
		tu := s.TextUnits
		scannedLine := fmt.Sprintf("Text scanned: %s typed, %s, %s (%s file read, %s shell, %s MCP pieces; %s results with no matching call)",
			comma(tu["typed"]), plural(s.ToolCalls, "tool call", "tool calls"), plural(s.ToolResults, "tool result", "tool results"),
			comma(tu["file_read"]), comma(tu["shell_output"]), comma(tu["mcp_result"]), comma(s.ToolResultsUnattributed))
		b.WriteString(st.dim(scannedLine) + "\n")
		if line := unanswered(s.ToolCallsWithoutResult); line != "" {
			b.WriteString(st.dim(strings.TrimSuffix(line, "\n")) + "\n")
		}
	}

	var notEvalParts []string
	if opts.Verbose || ne.UnparseableLines > 0 {
		notEvalParts = append(notEvalParts, plural(ne.UnparseableLines, "unparseable line", "unparseable lines"))
	}
	if opts.Verbose || ne.UnreadableFiles+ne.UnreadableFolders > 0 {
		notEvalParts = append(notEvalParts, plural(ne.UnreadableFiles+ne.UnreadableFolders, "unreadable file or folder", "unreadable files or folders"))
	}
	if opts.Verbose || ne.SessionsWithoutText > 0 {
		notEvalParts = append(notEvalParts, plural(ne.SessionsWithoutText, "session with no recognised text", "sessions with no recognised text"))
	}
	if opts.Verbose || ne.SessionsMissingToolResults > 0 {
		notEvalParts = append(notEvalParts, plural(ne.SessionsMissingToolResults, "session with tool calls but no tool results", "sessions with tool calls but no tool results"))
	}
	if ne.IgnoredSecrets > 0 {
		notEvalParts = append(notEvalParts, plural(ne.IgnoredSecrets, "ignored fingerprint", "ignored fingerprints"))
	}
	notEvalParts = append(notEvalParts, "sessions deleted by retention", "other machines")
	b.WriteString(st.dim("Not evaluated: "+wrapWords(strings.Join(notEvalParts, ", "), 65, 78, "  ")) + "\n")

	if s.Sessions > 0 && 2*(ne.SessionsWithoutText+ne.SessionsMissingToolResults) > s.Sessions {
		b.WriteString(st.redBold("Warning:") + " no typed input, tool call or tool result was recognised in most sessions. The transcript format\n" +
			"may have changed; treat this report as not evaluated.\n")
	}
	b.WriteString("\n")

	if sum.UniqueSecrets == 0 {
		fmt.Fprintf(&b, "%s\n", st.bold(fmt.Sprintf("No near misses found in %s evaluated.", plural(sum.SessionsEvaluated, "session", "sessions"))))
		b.WriteString(st.dim("That covers only what was evaluated, with provider-specific rules. It does not show that nothing was exposed.") + "\n")
	} else {
		pct := 0.0
		if sum.SessionsTotal > 0 {
			pct = 100 * float64(sum.SessionsAffected) / float64(sum.SessionsTotal)
		}
		fmt.Fprintf(&b, "%s in %s of %s (%.1f%%) %s\n",
			st.amberBold(plural(sum.UniqueSecrets, "unique secret", "unique secrets")),
			comma(sum.SessionsAffected),
			plural(sum.SessionsTotal, "session", "sessions"),
			pct,
			st.dim(fmt.Sprintf("· %s deduplicated · liveness not checked", plural(sum.Occurrences, "match", "matches"))))
	}
	if sum.PublicByDesign > 0 {
		b.WriteString(st.dim(fmt.Sprintf("%s (not counted)", plural(sum.PublicByDesign, "public-by-design key", "public-by-design keys"))) + "\n")
	}
	if sum.Ignored > 0 {
		b.WriteString(st.dim(fmt.Sprintf("%s matched (run 'tagmark ignore' to audit, or '--include-ignored' to show)",
			plural(sum.Ignored, "ignored fingerprint", "ignored fingerprints"))) + "\n")
	}

	findingStyles := []func(string) string{st.dim, st.bold, nil, st.dim, st.dim}
	quiet, quietSessions := 0, 0
	for _, repo := range r.Repos {
		if len(repo.NearMisses) == 0 {
			quiet++
			quietSessions += repo.SessionsTotal
			continue
		}
		fmt.Fprintf(&b, "\n%s    %s %s\n",
			st.bold("repo: "+sanitizeText(repo.Name)),
			st.amberBold(plural(len(repo.NearMisses), "secret", "secrets")),
			st.dim(fmt.Sprintf("· %s of %s", comma(repo.SessionsAffected), plural(repo.SessionsTotal, "session", "sessions"))))
		rows := make([][]string, 0, len(repo.NearMisses))
		for _, f := range repo.NearMisses {
			seen := ""
			if f.LastSeen != "" {
				seen = "last seen " + f.LastSeen
			}
			rows = append(rows, []string{
				short(f.Fingerprint),
				formatType(f.Type, f.Expiry),
				sources(f),
				plural(f.Sessions, "session", "sessions"),
				seen,
			})
		}
		writeTable(&b, rows, findingStyles)
		if repo.Fix != nil {
			fmt.Fprintf(&b, "  %s %s\n", st.cyanBold("Fix:"), wrapWords(repo.Fix.Text, 73, 73, "       "))
		}
	}
	if quiet > 0 && sum.UniqueSecrets > 0 {
		fmt.Fprintf(&b, "\n%s\n", st.dim(fmt.Sprintf("%s with no near misses found (%s evaluated)",
			plural(quiet, "repo", "repos"), plural(quietSessions, "session", "sessions"))))
	}

	if sum.PublicByDesign > 0 {
		b.WriteString("\n" + st.bold("Public by design (not near misses)") + "\n")
		var pubRows [][]string
		for _, repo := range r.Repos {
			for _, f := range repo.PublicByDesign {
				pubRows = append(pubRows, []string{short(f.Fingerprint), f.Type, "repo: " + sanitizeText(repo.Name)})
			}
		}
		writeTable(&b, pubRows, []func(string) string{st.dim, nil, st.dim})
	}

	hasLocateTargets := sum.UniqueSecrets > 0 || sum.PublicByDesign > 0
	if ls := r.LocalSettings; ls != nil {
		if len(ls.NearMisses) > 0 || len(ls.PublicByDesign) > 0 {
			hasLocateTargets = true
		}
		writeLocalSettings(&b, ls, st)
	}
	if c2c := r.ContextToCode; c2c != nil && (len(c2c.Findings) > 0 || c2c.FilesScanned > 0 || c2c.Truncated || c2c.UnreadableFiles > 0 || c2c.LargeFiles > 0 || len(c2c.SkippedFolders) > 0) {
		if len(c2c.Findings) > 0 {
			hasLocateTargets = true
		}
		writeContextToCode(&b, c2c, st)
	}
	if p := r.Posture; p != nil {
		for _, cf := range p.ConfigSecrets {
			if len(cf.NearMisses) > 0 || len(cf.PublicByDesign) > 0 {
				hasLocateTargets = true
			}
		}
		writePosture(&b, p, st)
	}
	if hasLocateTargets {
		fmt.Fprintf(&b, "\n%s Run %s (or %s) to see the redacted text around each finding.\n",
			st.cyanBold("Tip:"),
			st.cyan("tagmark scan --locate <fingerprint> --context"),
			st.cyan("--locate all --context"))
	}
	b.WriteString("\n" + st.dim(fmt.Sprintf("Fingerprints are keyed hashes (key %s, kept on this machine). Secrets found are shown only as fingerprints.", r.Fingerprint.KeyID)) + "\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func writeLocalSettings(b *strings.Builder, ls *scan.SettingsReport, st styler) {
	safePath := sanitizeText(ls.Path)
	gitNote := ""
	switch ls.GitStatus {
	case "tracked":
		gitNote = " " + st.redBold("· git: tracked (exposed if pushed)")
	case "untracked":
		gitNote = " " + st.dim("· git: untracked")
	case "unknown":
		gitNote = " " + st.amber("· git: tracking status not evaluated")
	}
	if ls.Unreadable {
		fmt.Fprintf(b, "\n%s%s\n  %s\n", st.bold("Local Claude settings ("+safePath+")"), gitNote, st.dim("Not evaluated: file could not be read."))
		return
	}
	if len(ls.NearMisses) == 0 && len(ls.PublicByDesign) == 0 && !ls.Unparseable && ls.GitStatus != "tracked" && ls.GitStatus != "unknown" {
		return
	}
	if len(ls.NearMisses) > 0 {
		fmt.Fprintf(b, "\n%s    %s%s\n",
			st.bold("Local Claude settings ("+safePath+")"),
			st.amberBold(plural(len(ls.NearMisses), "secret", "secrets")),
			gitNote)
		if ls.Unparseable {
			b.WriteString("  " + st.amber("Note: file is not valid JSON; scanned raw lines.") + "\n")
		}
		rows := make([][]string, 0, len(ls.NearMisses))
		for _, f := range ls.NearMisses {
			cleanKeys := make([]string, 0, 2)
			for i, k := range f.Keys {
				if i == 2 {
					cleanKeys = append(cleanKeys, "...")
					break
				}
				cleanKeys = append(cleanKeys, sanitizeText(k))
			}
			rows = append(rows, []string{
				short(f.Fingerprint),
				formatType(f.Type, f.Expiry),
				strings.Join(cleanKeys, ", "),
				plural(f.Occurrences, "match", "matches"),
			})
		}
		writeTable(b, rows, []func(string) string{st.dim, st.bold, nil, st.dim})
		if ls.Fix != nil {
			fmt.Fprintf(b, "  %s %s\n", st.cyanBold("Fix:"), wrapWords(ls.Fix.Text, 73, 73, "       "))
		}
	} else if ls.Unparseable {
		fmt.Fprintf(b, "\n%s%s\n  %s\n", st.bold("Local Claude settings ("+safePath+")"), gitNote,
			st.dim("Not evaluated as JSON: file is not valid JSON (no secrets matched in raw lines)."))
	} else if ls.GitStatus == "tracked" {
		fmt.Fprintf(b, "\n%s%s\n  No secrets matched here, but this file is tracked in git. Add .claude/settings.local.json to .gitignore so future local allow rules are not committed.\n",
			st.bold("Local Claude settings ("+safePath+")"), gitNote)
	} else if ls.GitStatus == "unknown" {
		fmt.Fprintf(b, "\n%s%s\n  %s\n", st.bold("Local Claude settings ("+safePath+")"), gitNote,
			st.dim("No secrets matched here; git tracking status was not evaluated."))
	}
	if len(ls.PublicByDesign) > 0 {
		fmt.Fprintf(b, "\n%s\n", st.bold("Public by design in local Claude settings ("+safePath+")"))
		rows := make([][]string, 0, len(ls.PublicByDesign))
		for _, f := range ls.PublicByDesign {
			cleanKeys := make([]string, len(f.Keys))
			for i, k := range f.Keys {
				cleanKeys[i] = sanitizeText(k)
			}
			rows = append(rows, []string{short(f.Fingerprint), f.Type, strings.Join(cleanKeys, ", ")})
		}
		writeTable(b, rows, []func(string) string{st.dim, nil, st.dim})
	}
}

func writeContextToCode(b *strings.Builder, c2c *scan.ContextToCodeReport, st styler) {
	safeRepo := sanitizeText(c2c.RepoPath)
	if len(c2c.Findings) > 0 {
		fmt.Fprintf(b, "\n%s    %s %s\n",
			st.bold("Context to code ("+safeRepo+")"),
			st.redBold(plural(len(c2c.Findings), "match in repo files", "matches in repo files")),
			st.dim("· secrets seen in transcripts and present on disk"))
		rows := make([][]string, 0, len(c2c.Findings))
		for _, f := range c2c.Findings {
			gitLabel := "git: " + f.GitStatus
			if f.GitStatus == "tracked" {
				gitLabel = "git: tracked (exposed if pushed)"
			} else if f.GitStatus == "not_git" {
				gitLabel = "not a git repo"
			}
			rows = append(rows, []string{
				short(f.Fingerprint),
				f.Type,
				fmt.Sprintf("%s:%d", sanitizeText(f.File), f.Line),
				gitLabel,
			})
		}
		writeTable(b, rows, []func(string) string{st.dim, st.bold, nil, st.redBold})
		if c2c.Fix != nil {
			fmt.Fprintf(b, "  %s %s\n", st.cyanBold("Fix:"), wrapWords(c2c.Fix.Text, 73, 73, "       "))
		}
	} else {
		fmt.Fprintf(b, "\n%s\n", st.bold("Context to code ("+safeRepo+")"))
		if c2c.FilesScanned > 0 {
			fmt.Fprintf(b, "  %s\n", st.dim(fmt.Sprintf("No matches in %s checked.", plural(c2c.FilesScanned, "repo file", "repo files"))))
		}
	}
	var notes []string
	if c2c.Truncated {
		notes = append(notes, fmt.Sprintf("stopped at scan limit after %s", plural(c2c.FilesScanned, "file", "files")))
	}
	if c2c.UnreadableFiles > 0 {
		notes = append(notes, plural(c2c.UnreadableFiles, "unreadable file", "unreadable files"))
	}
	if c2c.LargeFiles > 0 {
		notes = append(notes, plural(c2c.LargeFiles, "file over 1 MB", "files over 1 MB"))
	}
	if len(c2c.SkippedFolders) > 0 {
		notes = append(notes, "folders named "+strings.Join(c2c.SkippedFolders, ", "))
	}
	if len(notes) > 0 {
		fmt.Fprintf(b, "  %s\n", st.dim(wrapWords("Not evaluated: "+strings.Join(notes, ", "), 78, 78, "  ")))
	}
}

func writePosture(b *strings.Builder, p *scan.PostureReport, st styler) {
	if len(p.ConfigSecrets) == 0 && len(p.MCPServers) == 0 && len(p.Routes) == 0 && len(p.Guardrails) == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s", st.bold("Agent & MCP config posture"))
	if len(p.FilesChecked) > 0 {
		fmt.Fprintf(b, " %s", st.dim(fmt.Sprintf("· %s checked", plural(len(p.FilesChecked), "file", "files"))))
	}
	b.WriteByte('\n')

	// Plaintext secrets in MCP & agent config files.
	wroteSubsection := false
	for _, cf := range p.ConfigSecrets {
		safePath := sanitizeText(cf.Path)
		gitNote := ""
		switch cf.GitStatus {
		case "tracked":
			gitNote = " " + st.redBold("· git: tracked (exposed if pushed)")
		case "untracked":
			gitNote = " " + st.dim("· git: untracked")
		case "unknown":
			gitNote = " " + st.amber("· git: tracking status not evaluated")
		}
		if cf.Unreadable {
			if wroteSubsection {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "  %s%s  %s\n", st.bold(safePath), gitNote, st.dim("not evaluated (unreadable)"))
			wroteSubsection = true
			continue
		}
		if len(cf.NearMisses) > 0 {
			if wroteSubsection {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "  %s    %s%s\n", st.bold(safePath), st.redBold(plural(len(cf.NearMisses), "plaintext secret", "plaintext secrets")), gitNote)
			if cf.Unparseable {
				b.WriteString("    " + st.amber("Note: file is not valid syntax; scanned raw lines.") + "\n")
			}
			rows := make([][]string, 0, len(cf.NearMisses))
			for _, f := range cf.NearMisses {
				cleanKeys := make([]string, 0, 2)
				for i, k := range f.Keys {
					if i == 2 {
						cleanKeys = append(cleanKeys, "...")
						break
					}
					cleanKeys = append(cleanKeys, sanitizeText(k))
				}
				rows = append(rows, []string{
					short(f.Fingerprint),
					formatType(f.Type, f.Expiry),
					strings.Join(cleanKeys, ", "),
					plural(f.Occurrences, "match", "matches"),
				})
			}
			writeTableIndent(b, "    ", rows, []func(string) string{st.dim, st.bold, nil, st.dim})
			wroteSubsection = true
		} else if cf.Unparseable {
			if wroteSubsection {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "  %s%s  %s\n", st.bold(safePath), gitNote, st.dim("not evaluated as structured syntax (invalid format; no secrets matched in raw lines)"))
			wroteSubsection = true
		}
		if len(cf.PublicByDesign) > 0 {
			if wroteSubsection {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "  %s %s\n", st.bold(safePath), st.dim("· public by design (not near misses)"))
			rows := make([][]string, 0, len(cf.PublicByDesign))
			for _, f := range cf.PublicByDesign {
				cleanKeys := make([]string, len(f.Keys))
				for i, k := range f.Keys {
					cleanKeys[i] = sanitizeText(k)
				}
				rows = append(rows, []string{short(f.Fingerprint), f.Type, strings.Join(cleanKeys, ", ")})
			}
			writeTableIndent(b, "    ", rows, []func(string) string{st.dim, nil, st.dim})
			wroteSubsection = true
		}
	}

	// MCP servers inventory.
	if len(p.MCPServers) > 0 {
		if wroteSubsection {
			b.WriteByte('\n')
		}
		fmt.Fprintf(b, "  %s\n", st.bold(fmt.Sprintf("Configured MCP servers (%d)", len(p.MCPServers))))
		rows := make([][]string, 0, len(p.MCPServers))
		for _, m := range p.MCPServers {
			target := m.Package
			if m.Version != "" {
				target += "@" + m.Version
			}
			if m.Endpoint != "" {
				target = m.Endpoint
			}
			flag := ""
			if m.HasPlaintextSecret {
				flag = "plaintext secret in config"
			}
			rows = append(rows, []string{
				sanitizeText(m.Name),
				sanitizeText(m.Kind),
				sanitizeText(m.Scope),
				sanitizeText(target),
				flag,
			})
		}
		writeTableIndent(b, "    ", rows, []func(string) string{st.bold, st.dim, st.dim, nil, st.redBold})
		wroteSubsection = true
	}

	// Custom model routes.
	if len(p.Routes) > 0 {
		if wroteSubsection {
			b.WriteByte('\n')
		}
		fmt.Fprintf(b, "  %s\n", st.bold(fmt.Sprintf("Configured custom model routes (%d)", len(p.Routes))))
		rows := make([][]string, 0, len(p.Routes))
		for _, rt := range p.Routes {
			rows = append(rows, []string{
				sanitizeText(rt.Agent),
				sanitizeText(rt.Provider),
				sanitizeText(rt.BaseURL),
				sanitizeText(rt.Scope),
			})
		}
		writeTableIndent(b, "    ", rows, []func(string) string{st.dim, st.bold, nil, st.dim})
		wroteSubsection = true
	}

	// Guardrail posture checks.
	if len(p.Guardrails) > 0 {
		if wroteSubsection {
			b.WriteByte('\n')
		}
		fmt.Fprintf(b, "  %s\n", st.bold(fmt.Sprintf("Guardrails (%d)", len(p.Guardrails))))
		rows := make([][]string, 0, len(p.Guardrails))
		for _, g := range p.Guardrails {
			rows = append(rows, []string{g.ID, g.Status, sanitizeText(g.Detail)})
		}
		statusStyle := func(s string) string {
			if s == "configured" {
				return st.dim(s)
			}
			return st.amber(s)
		}
		writeTableIndent(b, "    ", rows, []func(string) string{st.bold, statusStyle, st.dim})
		wroteSubsection = true
	}

	if len(p.Fixes) > 0 && wroteSubsection {
		b.WriteByte('\n')
	}
	for _, fix := range p.Fixes {
		fmt.Fprintf(b, "  %s %s\n", st.cyanBold("Fix:"), wrapWords(fix.Text, 73, 73, "       "))
	}
	if len(p.NotEvaluated) > 0 {
		fmt.Fprintf(b, "  %s\n", st.dim("Posture not evaluated: "+strings.Join(p.NotEvaluated, ", ")))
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
	case (l.Source == "settings_local" || l.Source == "mcp_config" || l.Source == "agent_config") && l.FilePath != "":
		label += " (" + sanitizeText(l.FilePath) + ")"
	}
	return label
}

type locateGroup struct {
	fp     string
	typ    string
	expiry string
	public bool
	claims string
	occ    int
	locs   []scan.Location
}

// sourcePriority ranks entry sources so batch audit mode (--locate all) picks
// the most informative examples first (e.g., file_read / shell_output / typed
// ahead of "other").
var sourcePriority = map[string]int{
	"settings_local": 0,
	"mcp_config":     0,
	"agent_config":   0,
	"file_read":      1,
	"shell_output":   2,
	"mcp_result":     3,
	"typed":          4,
	"agent_command":  5,
	"other":          6,
}

// collapseOtherOnSameLine drops redundant "other" entries when a recognised
// entry source (file_read, shell_output, typed, agent_command, mcp_result)
// already covers the exact same file and line number.
func collapseOtherOnSameLine(locs []scan.Location) []scan.Location {
	type fl struct {
		file string
		line int
	}
	hasKnown := map[fl]bool{}
	for _, l := range locs {
		if l.Source != "other" {
			hasKnown[fl{l.File, l.Line}] = true
		}
	}
	out := make([]scan.Location, 0, len(locs))
	for _, l := range locs {
		if l.Source == "other" && hasKnown[fl{l.File, l.Line}] {
			continue
		}
		out = append(out, l)
	}
	return out
}

func selectExamples(locs []scan.Location, limit int) []scan.Location {
	locs = collapseOtherOnSameLine(locs)
	if limit <= 0 || len(locs) <= limit {
		return locs
	}
	ordered := make([]scan.Location, len(locs))
	copy(ordered, locs)
	sort.SliceStable(ordered, func(i, j int) bool {
		pi, ok := sourcePriority[ordered[i].Source]
		if !ok {
			pi = 99
		}
		pj, ok := sourcePriority[ordered[j].Source]
		if !ok {
			pj = 99
		}
		if pi != pj {
			return pi < pj
		}
		// Prefer entries with context snippets and more recent timestamps.
		if (ordered[i].Context != "") != (ordered[j].Context != "") {
			return ordered[i].Context != ""
		}
		if ordered[i].Time != ordered[j].Time {
			return ordered[i].Time > ordered[j].Time
		}
		return false
	})
	picked := make([]scan.Location, 0, limit)
	seenSrc := map[string]bool{}
	for _, l := range ordered {
		if !seenSrc[l.Source] {
			picked = append(picked, l)
			seenSrc[l.Source] = true
			if len(picked) == limit {
				return picked
			}
		}
	}
	for _, l := range ordered {
		dup := false
		for _, p := range picked {
			if p.File == l.File && p.Line == l.Line && p.Source == l.Source && p.FilePath == l.FilePath {
				dup = true
				break
			}
		}
		if !dup {
			picked = append(picked, l)
			if len(picked) == limit {
				break
			}
		}
	}
	return picked
}

// LocateText writes a grouped terminal audit report of file and line locations
// (and optional redacted context snippets). It never prints a matched secret.
func LocateText(w io.Writer, r *scan.LocateReport) error {
	st := newStyler(w)
	var b strings.Builder

	scope := "fingerprint " + r.Query
	if r.All {
		scope = "all findings"
	}
	timing := ""
	if r.DurationMS > 0 {
		timing = fmt.Sprintf(" · %.1fs", float64(r.DurationMS)/1000)
	}
	fmt.Fprintf(&b, "%s %s\n", st.bold("Tagmark locate"), st.dim(fmt.Sprintf("· %s · offline, nothing left this machine%s", scope, timing)))

	ne := r.NotEvaluated
	if ne.UnparseableLines > 0 || ne.UnreadableFiles > 0 || ne.UnreadableFolders > 0 || ne.UnreadableSettings || ne.UnreadableConfigs > 0 || ne.IgnoredSecrets > 0 {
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
		if ne.UnreadableConfigs > 0 {
			parts = append(parts, plural(ne.UnreadableConfigs, "unreadable agent/MCP config", "unreadable agent/MCP configs"))
		}
		if ne.IgnoredSecrets > 0 {
			parts = append(parts, plural(ne.IgnoredSecrets, "ignored fingerprint", "ignored fingerprints"))
		}
		b.WriteString(st.dim("Not evaluated: "+strings.Join(parts, ", ")) + "\n")
	}

	if len(r.Locations) == 0 {
		if r.All {
			b.WriteString("\n" + st.bold("No near misses found in the evaluated files.") + "\n")
		} else {
			fmt.Fprintf(&b, "\n%s\n", st.bold(fmt.Sprintf("No matches found for fingerprint prefix %s in the evaluated files.", r.Query)))
		}
		b.WriteString(st.dim("That covers only files currently evaluated on this machine, not deleted transcripts or other machines.") + "\n")
		b.WriteString("\n" + st.dim(fmt.Sprintf("Fingerprints are keyed hashes (key %s, kept on this machine). Secrets found are shown only as fingerprints.", r.Fingerprint.KeyID)) + "\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	fmt.Fprintf(&b, "%s in %s\n",
		st.amberBold(plural(len(r.Matched), "matching fingerprint", "matching fingerprints")),
		plural(len(r.Locations), "location", "locations"))
	if !r.All && !strings.Contains(r.Query, ",") && len(r.Matched) > 1 {
		b.WriteString(st.amber("Note: prefix matched more than one fingerprint; pass a longer prefix to narrow it.") + "\n")
	}

	// Group by fingerprint so multi-hit audits are scannable.
	byFP := map[string]*locateGroup{}
	for _, l := range r.Locations {
		g := byFP[l.Fingerprint]
		if g == nil {
			g = &locateGroup{fp: l.Fingerprint, typ: l.Type, expiry: l.Expiry, public: l.Public, claims: l.Claims}
			byFP[l.Fingerprint] = g
		} else {
			// Private occurrence overrides public-by-design across locations.
			if !l.Public && g.public {
				g.public = false
				g.typ = l.Type
			}
			if g.expiry == "" && l.Expiry != "" {
				g.expiry = l.Expiry
			}
			if g.claims == "" && l.Claims != "" {
				g.claims = l.Claims
			}
		}
		g.occ += l.Occurrences
		g.locs = append(g.locs, l)
	}
	var nearMissGroups, publicGroups []*locateGroup
	for _, g := range byFP {
		if g.public {
			publicGroups = append(publicGroups, g)
		} else {
			nearMissGroups = append(nearMissGroups, g)
		}
	}
	sortGroups := func(gs []*locateGroup) {
		sort.Slice(gs, func(i, j int) bool {
			if gs[i].occ != gs[j].occ {
				return gs[i].occ > gs[j].occ
			}
			return gs[i].fp < gs[j].fp
		})
	}
	sortGroups(nearMissGroups)
	sortGroups(publicGroups)

	exampleCap := 0
	if r.All {
		exampleCap = 2
	}

	writeGroup := func(g *locateGroup) {
		typ := formatType(g.typ, g.expiry)
		if g.public {
			typ += " (public)"
		}
		fpLabel := st.amberBold(short(g.fp))
		if g.public {
			fpLabel = st.dim(short(g.fp))
		}
		dedupLocs := collapseOtherOnSameLine(g.locs)
		fmt.Fprintf(&b, "\n%s  %s  %s\n",
			fpLabel,
			st.bold(typ),
			st.dim(fmt.Sprintf("%s · %s", plural(len(dedupLocs), "location", "locations"), plural(g.occ, "match", "matches"))))
		// Skip "claims: exp=none" when the header already says "(no expiry)".
		if g.claims != "" && !(g.claims == "exp=none" && g.expiry == "no_expiry") {
			fmt.Fprintf(&b, "  %s %s\n", st.cyan("claims: "), sanitizeText(g.claims))
		}
		shown := selectExamples(dedupLocs, exampleCap)
		srcWidth := 0
		for _, l := range shown {
			if n := len([]rune(locateSource(l))); n > srcWidth {
				srcWidth = n
			}
		}
		for i, l := range shown {
			src := locateSource(l)
			place := compactLocatePath(sanitizeText(l.File))
			base := path.Base(strings.ReplaceAll(l.File, "\\", "/"))
			if l.Line > 0 {
				place = fmt.Sprintf("%s:%d", place, l.Line)
			}
			var meta []string
			// Omit redundant "session <id>" when the filename already is <id>.jsonl.
			if l.SessionID != "" && base != l.SessionID+".jsonl" {
				meta = append(meta, "session "+sanitizeText(l.SessionID))
			}
			if l.Time != "" {
				meta = append(meta, l.Time)
			}
			tail := ""
			if len(meta) > 0 {
				tail = "  " + st.dim(strings.Join(meta, "  "))
			}
			pad := ""
			if extra := srcWidth - len([]rune(src)); extra > 0 {
				pad = strings.Repeat(" ", extra)
			}
			fmt.Fprintf(&b, "  %s %s%s  %s%s\n",
				st.dim(fmt.Sprintf("%d.", i+1)),
				st.bold(src),
				pad,
				place,
				tail)
			if l.Context != "" {
				fmt.Fprintf(&b, "     %s %s\n", st.cyan("context:"), st.highlightRedacted(sanitizeText(l.Context)))
			}
		}
		if hidden := len(dedupLocs) - len(shown); hidden > 0 {
			cmd := fmt.Sprintf("tagmark scan --locate %s", short(g.fp))
			if r.IncludeContext {
				cmd += " --context"
			}
			fmt.Fprintf(&b, "  %s\n", st.dim(fmt.Sprintf("+%s (run '%s' to list all)", plural(hidden, "more location", "more locations"), cmd)))
		}
	}

	for _, g := range nearMissGroups {
		writeGroup(g)
	}
	if len(publicGroups) > 0 {
		if len(nearMissGroups) > 0 {
			b.WriteString("\n" + st.bold("Public by design (not near misses)") + "\n")
		}
		for _, g := range publicGroups {
			writeGroup(g)
		}
	}

	if r.IncludeContext {
		b.WriteString("\n" + st.dim("Context shows plain words only: matched secrets become [REDACTED] and anything else unusual becomes ***. A password that reads like ordinary words can still show. Keep output local.") + "\n")
	}
	b.WriteString("\n" + st.dim(fmt.Sprintf("Fingerprints are keyed hashes (key %s, kept on this machine). Secrets found are shown only as fingerprints.", r.Fingerprint.KeyID)) + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// IgnoreJSON writes the auditable ignore list as one indented JSON document.
func IgnoreJSON(w io.Writer, list *scan.IgnoreList, ignorePath string) error {
	doc := struct {
		Path    string             `json:"path"`
		KeyID   string             `json:"key_id,omitempty"`
		Entries []scan.IgnoreEntry `json:"entries"`
	}{
		Path:    ignorePath,
		KeyID:   list.KeyID,
		Entries: list.Entries,
	}
	if doc.Entries == nil {
		doc.Entries = []scan.IgnoreEntry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// IgnoreText renders the auditable ignore list for the terminal.
func IgnoreText(w io.Writer, list *scan.IgnoreList, ignorePath string) error {
	st := newStyler(w)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", st.bold("Tagmark ignore list"), st.dim("· "+sanitizeText(ignorePath)))
	if len(list.Entries) == 0 {
		b.WriteString("\nNo ignored fingerprints recorded.\n")
		b.WriteString(st.dim("Add one with: tagmark ignore <fingerprint> --reason \"synthetic test fixture\"") + "\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	keyNote := ""
	if list.KeyID != "" {
		keyNote = " · key " + list.KeyID
	}
	b.WriteString(st.dim(plural(len(list.Entries), "ignored fingerprint", "ignored fingerprints")+keyNote) + "\n\n")
	entries := append([]scan.IgnoreEntry(nil), list.Entries...)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		added := e.AddedAt
		if len(added) >= 10 {
			added = added[:10]
		}
		reason := sanitizeText(e.Reason)
		if reason == "" {
			reason = "(no reason recorded)"
		}
		rows = append(rows, []string{e.Fingerprint, added, reason})
	}
	writeTable(&b, rows, []func(string) string{st.bold, st.dim, nil})
	b.WriteString("\n" + st.dim("Bypass during a scan with 'tagmark scan --include-ignored', or remove with 'tagmark ignore --remove <fingerprint>'.") + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// compactLocatePath shortens $HOME to ~ and collapses deep Claude/Codex
// transcript folders in terminal locate output so lines stay scannable in
// 80–100 column panes. JSON output always keeps the full path.
func compactLocatePath(p string) string {
	norm := strings.ReplaceAll(p, "\\", "/")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homeSlash := filepath.ToSlash(home)
		if strings.HasPrefix(norm, homeSlash+"/") {
			norm = "~" + norm[len(homeSlash):]
		}
	}
	if len([]rune(norm)) <= 48 {
		return norm
	}
	for _, marker := range []string{"/.claude/projects/", "/.codex/sessions/"} {
		if idx := strings.Index(norm, marker); idx >= 0 {
			prefix := norm[:idx+len("/.claude")]
			if strings.HasPrefix(marker, "/.codex") {
				prefix = norm[:idx+len("/.codex")]
			}
			base := path.Base(norm)
			if base != "" && base != "." && base != "/" {
				return prefix + "/.../" + base
			}
		}
	}
	return norm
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
