package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
)

// ClientAuditJSON writes the client audit report as one indented JSON document.
func ClientAuditJSON(w io.Writer, r *clientaudit.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// ClientAuditOptions controls optional detail in ClientAuditText.
type ClientAuditOptions struct {
	Verbose bool
}

// ClientAuditText writes the human-readable client audit report.
func ClientAuditText(w io.Writer, r *clientaudit.Report, opts ClientAuditOptions) error {
	st := newStyler(w)
	var b strings.Builder
	sum := r.Summary

	fmt.Fprintf(&b, "%s %s\n",
		st.bold("Tagmark client audit"),
		st.dim(fmt.Sprintf("· %s · offline, nothing left this machine", plural(sum.ClientsDiscovered, "client discovered", "clients discovered"))))

	meta := fmt.Sprintf("baselines: %s · %.1fs", sanitizeText(r.BaselineDir), float64(r.DurationMS)/1000)
	b.WriteString(st.dim(meta) + "\n")

	if len(r.NotEvaluated) > 0 {
		cleanNotes := make([]string, len(r.NotEvaluated))
		for i, n := range r.NotEvaluated {
			cleanNotes[i] = sanitizeText(n)
		}
		b.WriteString(st.dim("Not evaluated: "+wrapWords(strings.Join(cleanNotes, ", "), 65, 78, "  ")) + "\n")
	}

	if len(r.Clients) == 0 {
		b.WriteString("\n" + st.bold("No supported AI clients discovered on this machine.") + "\n")
		b.WriteString(st.dim("Pass --path /path/to/App.app or CLI binary to audit a custom installation.") + "\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	sevStyle := func(s string) string {
		switch s {
		case "HIGH":
			return st.redBold(s)
		case "MEDIUM":
			return st.amberBold(s)
		default:
			return st.dim(s)
		}
	}

	for _, c := range r.Clients {
		b.WriteByte('\n')
		ver := sanitizeText(c.Version)
		if c.PreviousVersion != "" && c.Version != "" && c.PreviousVersion != c.Version {
			ver = sanitizeText(c.PreviousVersion) + " -> " + sanitizeText(c.Version)
		}
		header := st.bold(sanitizeText(c.DisplayName))
		if ver != "" {
			header += "  " + ver
		}
		header += "  " + st.dim("("+sanitizeText(c.InstallPath)+")")
		b.WriteString(header + "\n")

		switch c.Status {
		case "error":
			fmt.Fprintf(&b, "  %s %s\n", st.redBold("ERROR"), sanitizeText(c.Error))
		case "baseline_created":
			statsLine := formatClientStats(c.Stats)
			fmt.Fprintf(&b, "  %s %s\n",
				st.cyan("baseline created"),
				st.dim("(no prior snapshot to diff) · "+statsLine))
			writeClientFindings(&b, c.BaselineObservations, "Baseline observations (pre-existing in this version):", sevStyle, st, opts.Verbose)
		case "unchanged":
			date := safeDatePrefix(c.BaselineCapturedAt)
			line := fmt.Sprintf("no changes since baseline (%s)", date)
			if opts.Verbose {
				line += " · " + formatClientStats(c.Stats)
			}
			b.WriteString("  " + st.dim(line) + "\n")
			if len(c.BaselineObservations) > 0 {
				writeClientFindings(&b, c.BaselineObservations, "Baseline observations:", sevStyle, st, opts.Verbose)
			}
		case "changed", "baseline_updated":
			if opts.Verbose {
				b.WriteString("  " + st.dim("Stats: "+formatClientStats(c.Stats)) + "\n")
			}
			if len(c.Findings) == 0 {
				msg := "snapshot metadata changed; no high-signal artifact, permission, or endpoint diffs"
				if c.PreviousVersion != "" && c.Version != "" && c.PreviousVersion != c.Version {
					msg = "version changed; no high-signal artifact, permission, or endpoint diffs"
				}
				if c.Status == "baseline_updated" {
					msg += " (baseline updated)"
				}
				b.WriteString("  " + st.dim(msg) + "\n")
			} else {
				writeClientFindings(&b, c.Findings, "", sevStyle, st, opts.Verbose)
				if c.Status == "baseline_updated" {
					b.WriteString("  " + st.cyan("baseline updated to current snapshot (prior baseline archived)") + "\n")
				}
			}
			if len(c.BaselineObservations) > 0 {
				writeClientFindings(&b, c.BaselineObservations, "Baseline observations:", sevStyle, st, opts.Verbose)
			}
		}

		// Rule 5: always surface per-client NotEvaluated warnings regardless of status.
		if len(c.NotEvaluated) > 0 {
			b.WriteString("  " + st.dim("Not evaluated: "+sanitizeText(strings.Join(c.NotEvaluated, ", "))) + "\n")
		}
	}

	b.WriteByte('\n')
	var sumParts []string
	totalDiffFindings := sum.FindingsHigh + sum.FindingsMedium + sum.FindingsLow
	if sum.ClientsChanged > 0 {
		sumParts = append(sumParts, fmt.Sprintf("%s (%d high, %d medium, %d low)",
			plural(sum.ClientsChanged, "client changed", "clients changed"),
			sum.FindingsHigh, sum.FindingsMedium, sum.FindingsLow))
	}
	if sum.BaselinesUpdated > 0 {
		part := plural(sum.BaselinesUpdated, "baseline updated", "baselines updated")
		if sum.ClientsChanged == 0 && totalDiffFindings > 0 {
			part += fmt.Sprintf(" (%d high, %d medium, %d low)", sum.FindingsHigh, sum.FindingsMedium, sum.FindingsLow)
		}
		sumParts = append(sumParts, part)
	}
	if sum.ClientsUnchanged > 0 {
		sumParts = append(sumParts, fmt.Sprintf("%d unchanged", sum.ClientsUnchanged))
	}
	if sum.BaselinesCreated > 0 {
		sumParts = append(sumParts, plural(sum.BaselinesCreated, "new baseline", "new baselines"))
	}
	totalObs := sum.BaselineObsHigh + sum.BaselineObsMedium + sum.BaselineObsLow
	if totalObs > 0 {
		sumParts = append(sumParts, fmt.Sprintf("%d baseline obs (%d high, %d medium, %d low)",
			totalObs, sum.BaselineObsHigh, sum.BaselineObsMedium, sum.BaselineObsLow))
	}
	if sum.Errors > 0 {
		sumParts = append(sumParts, st.redBold(plural(sum.Errors, "error", "errors")))
	}
	fmt.Fprintf(&b, "%s %s.\n", st.bold("Summary:"), strings.Join(sumParts, ", "))

	if sum.ClientsChanged > 0 {
		fmt.Fprintf(&b, "%s Review the changes above, then run %s to accept the new versions.\n",
			st.cyanBold("Tip:"),
			st.cyan("tagmark client audit --update-baseline"))
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func safeDatePrefix(ts string) string {
	clean := sanitizeText(ts)
	r := []rune(clean)
	if len(r) >= 10 {
		return string(r[:10])
	}
	if clean == "" {
		return "unknown"
	}
	return clean
}

const defaultMaxFindingsShown = 25

func writeClientFindings(b *strings.Builder, findings []clientaudit.Finding, heading string, sevStyle func(string) string, st styler, verbose bool) {
	if len(findings) == 0 {
		return
	}
	if heading != "" {
		b.WriteString("  " + st.dim(heading) + "\n")
	}
	shown := findings
	truncated := 0
	if !verbose && len(findings) > defaultMaxFindingsShown {
		shown = findings[:defaultMaxFindingsShown]
		truncated = len(findings) - defaultMaxFindingsShown
	}
	rows := make([][]string, 0, len(shown))
	for _, f := range shown {
		rows = append(rows, []string{
			strings.ToUpper(string(f.Severity)),
			sanitizeText(f.Category),
			sanitizeText(f.Target),
			sanitizeText(f.Detail),
		})
	}
	writeTableIndent(b, "  ", rows, []func(string) string{sevStyle, st.bold, nil, st.dim})
	if truncated > 0 {
		fmt.Fprintf(b, "  %s\n", st.dim(fmt.Sprintf("... and %d more (re-run with --verbose or --json to view all)", truncated)))
	}
}

func formatClientStats(s clientaudit.SnapshotStats) string {
	var parts []string
	if s.OpaqueBlobs > 0 {
		parts = append(parts, plural(s.OpaqueBlobs, "opaque blob", "opaque blobs"))
	}
	if s.WasmModules > 0 {
		parts = append(parts, plural(s.WasmModules, "wasm module", "wasm modules"))
	}
	parts = append(parts, plural(s.NativeModules, "native module", "native modules"))
	if s.Entitlements > 0 {
		parts = append(parts, plural(s.Entitlements, "entitlement", "entitlements"))
	}
	if s.PrivacyKeys > 0 {
		parts = append(parts, plural(s.PrivacyKeys, "privacy key", "privacy keys"))
	}
	parts = append(parts, plural(s.Endpoints, "endpoint", "endpoints"))
	return strings.Join(parts, ", ")
}
