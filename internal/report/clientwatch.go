package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/clientwatch"
)

// ClientWatchJSON writes the final watch report as one indented JSON document.
func ClientWatchJSON(w io.Writer, r *clientwatch.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// ClientWatchHeader prints the initial live watch banner in interactive mode.
func ClientWatchHeader(w io.Writer, mode, proxyURL string, wrappedCmd []string, allowSummary string) {
	st := newStyler(w)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n",
		st.bold("Tagmark client watch"),
		st.dim("· "+sanitizeText(mode)+" · zero-root, nothing sent off this machine"))
	if proxyURL != "" {
		fmt.Fprintf(&b, "%s %s %s\n",
			st.cyanBold("Proxy:"),
			st.cyan("HTTPS_PROXY="+sanitizeText(proxyURL)),
			st.dim("(loopback CONNECT metadata only; no TLS MITM)"))
	}
	if allowSummary != "" {
		fmt.Fprintf(&b, "%s %s\n", st.dim("Allowlist:"), st.dim(sanitizeText(allowSummary)))
	}
	if len(wrappedCmd) > 0 {
		// Rule 1: never echo raw CLI arguments (which may contain tokens or URLs).
		cmdLabel := sanitizeText(filepath.Base(wrappedCmd[0]))
		if len(wrappedCmd) > 1 {
			cmdLabel += fmt.Sprintf(" (+%d %s)", len(wrappedCmd)-1, func() string {
				if len(wrappedCmd)-1 == 1 {
					return "arg"
				}
				return "args"
			}())
		}
		fmt.Fprintf(&b, "%s %s\n", st.dim("Running:"), cmdLabel)
	} else {
		b.WriteString(st.dim("Watching active AI client processes (Ctrl-C to stop and print summary)...") + "\n")
	}
	_, _ = io.WriteString(w, b.String())
}

// ClientWatchAlertLine writes a single live-streamed alert line as it occurs.
func ClientWatchAlertLine(w io.Writer, a clientwatch.Alert) {
	st := newStyler(w)
	ts := safeTimeSuffix(a.At)
	sev := strings.ToUpper(sanitizeText(string(a.Severity)))
	sevPadded := padRight(sev, 6)
	sevStyled := st.dim(sevPadded)
	switch sev {
	case "HIGH":
		sevStyled = st.redBold(sevPadded)
	case "MEDIUM":
		sevStyled = st.amberBold(sevPadded)
	}
	catStyled := st.bold(padRight(sanitizeText(a.Category), 16))
	cidStyled := st.dim(padRight(sanitizeText(a.ClientID), 15))
	fmt.Fprintf(w, "  %s  %s  %s  %s  %s  %s\n",
		st.dim(ts),
		sevStyled,
		catStyled,
		cidStyled,
		sanitizeText(a.Target),
		st.dim(sanitizeText(a.Detail)))
}

// ClientWatchText writes the final human-readable summary report.
func ClientWatchText(w io.Writer, r *clientwatch.Report) error {
	st := newStyler(w)
	var b strings.Builder
	sum := r.Summary

	fmt.Fprintf(&b, "\n%s %s\n",
		st.bold("Tagmark client watch summary"),
		st.dim(fmt.Sprintf("· %s · %.1fs · %s",
			sanitizeText(r.Mode),
			float64(r.DurationMS)/1000,
			plural(sum.PollCycles, "poll cycle", "poll cycles"))))

	if len(r.NotEvaluated) > 0 {
		cleanNotes := make([]string, len(r.NotEvaluated))
		for i, n := range r.NotEvaluated {
			cleanNotes[i] = sanitizeText(n)
		}
		b.WriteString(st.dim("Not evaluated: "+wrapWords(strings.Join(cleanNotes, ", "), 65, 78, "  ")) + "\n")
	}

	if len(r.Clients) == 0 && len(r.Alerts) == 0 {
		b.WriteString("\n" + st.bold("No active AI client processes or proxied connections observed.") + "\n")
		b.WriteString(st.dim("Start an AI client, pass --pid <PID>, or use --proxy -- <command> to observe exact hostnames.") + "\n")
		_, err := io.WriteString(w, b.String())
		return err
	}

	if len(r.Clients) > 0 {
		b.WriteString("\n" + st.bold("Watched clients") + "\n")
		rows := make([][]string, 0, len(r.Clients))
		for _, c := range r.Clients {
			rows = append(rows, []string{
				sanitizeText(c.DisplayName),
				plural(len(c.PIDs), "PID", "PIDs"),
				plural(len(c.ExternalTargets), "external target", "external targets"),
				plural(c.AlertCount, "alert", "alerts"),
			})
		}
		writeTable(&b, rows, []func(string) string{st.bold, st.dim, st.dim, nil})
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

	if len(r.Alerts) > 0 {
		b.WriteString("\n" + st.bold("Alerts") + "\n")
		rows := make([][]string, 0, len(r.Alerts))
		for _, a := range r.Alerts {
			target := sanitizeText(a.Target)
			if a.Count > 1 {
				target += fmt.Sprintf(" (x%d)", a.Count)
			}
			rows = append(rows, []string{
				strings.ToUpper(sanitizeText(string(a.Severity))),
				sanitizeText(a.Category),
				sanitizeText(a.ClientID),
				target,
				sanitizeText(a.Detail),
			})
		}
		writeTable(&b, rows, []func(string) string{sevStyle, st.bold, st.dim, nil, st.dim})
	}

	b.WriteByte('\n')
	totalAlerts := sum.AlertsHigh + sum.AlertsMedium + sum.AlertsLow
	if totalAlerts == 0 {
		fmt.Fprintf(&b, "%s %s observed (%s, %s); no unexpected alerts.\n",
			st.bold("Summary:"),
			plural(sum.ClientsWatched, "client", "clients"),
			plural(sum.PIDsObserved, "PID", "PIDs"),
			plural(sum.ExternalDestinations, "external destination", "external destinations"))
	} else {
		fmt.Fprintf(&b, "%s %s (%d high, %d medium, %d low) across %s (%s).\n",
			st.bold("Summary:"),
			plural(totalAlerts, "alert", "alerts"),
			sum.AlertsHigh, sum.AlertsMedium, sum.AlertsLow,
			plural(sum.ClientsWatched, "client", "clients"),
			plural(sum.ExternalDestinations, "external destination", "external destinations"))
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func safeTimeSuffix(ts string) string {
	clean := sanitizeText(ts)
	if idx := strings.IndexByte(clean, 'T'); idx >= 0 && len(clean) >= idx+9 {
		return clean[idx+1 : idx+9]
	}
	return clean
}

// WatchAllowJSON writes the auditable watch-allowlist.toml entries as JSON.
func WatchAllowJSON(w io.Writer, af *clientwatch.AllowlistFile, displayPath string) error {
	doc := struct {
		Path    string                   `json:"path"`
		Entries []clientwatch.AllowEntry `json:"entries"`
	}{
		Path:    displayPath,
		Entries: af.Entries,
	}
	if doc.Entries == nil {
		doc.Entries = []clientwatch.AllowEntry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// WatchAllowText writes a human-readable view of watch-allowlist.toml.
func WatchAllowText(w io.Writer, af *clientwatch.AllowlistFile, displayPath string) error {
	st := newStyler(w)
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n",
		st.bold("Tagmark client watch allowlist"),
		st.dim("· "+sanitizeText(displayPath)))
	if len(af.Entries) == 0 {
		b.WriteString("\n" + st.dim("No saved allowlist entries.") + "\n")
		b.WriteString(st.dim("Add one with: tagmark client allow <host|cidr> --reason \"...\"") + "\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	b.WriteByte('\n')
	rows := make([][]string, 0, len(af.Entries))
	for _, e := range af.Entries {
		target := e.Host
		kind := "host"
		if e.CIDR != "" {
			target = e.CIDR
			kind = "cidr"
		}
		scope := e.Client
		if scope == "" {
			scope = "all"
		}
		added := safeDatePrefix(e.AddedAt)
		rows = append(rows, []string{
			kind,
			sanitizeText(target),
			sanitizeText(scope),
			added,
			sanitizeText(e.Reason),
		})
	}
	writeTable(&b, rows, []func(string) string{st.dim, st.bold, st.cyan, st.dim, nil})
	b.WriteString("\n" + st.dim("Bypass with `tagmark client watch --no-allowlist` for a raw audit.") + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}
