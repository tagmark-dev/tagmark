package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
)

func TestClientAuditTextAndSanitization(t *testing.T) {
	// 1. Empty report
	var buf bytes.Buffer
	emptyRep := &clientaudit.Report{
		BaselineDir: "~/.config/tagmark/clients",
		NotEvaluated: []string{
			"Mach-O/ELF bytecode disassembly",
		},
	}
	if err := ClientAuditText(&buf, emptyRep, ClientAuditOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No supported AI clients discovered") {
		t.Errorf("empty report missing hint:\n%s", buf.String())
	}

	// 2. Unchanged client MUST still print per-client NotEvaluated (Rule 5),
	//    and C0, C1 (\u009b), and Bidi (\u202e) escape sequences must be stripped.
	buf.Reset()
	findings := make([]clientaudit.Finding, 28)
	for i := range findings {
		findings[i] = clientaudit.Finding{
			Severity: clientaudit.SeverityHigh,
			Category: "blob-added",
			Scope:    "diff",
			Target:   fmt.Sprintf("app.asar:blob-%02d.bin", i),
			Detail:   "16.0 KB, entropy 7.99",
		}
	}
	rep := &clientaudit.Report{
		BaselineDir: "~/.config/tagmark/clients",
		DurationMS:  1200,
		Summary: clientaudit.Summary{
			ClientsDiscovered: 3,
			ClientsUnchanged:  1,
			BaselinesUpdated:  1,
			Errors:            1,
			FindingsHigh:      28,
			BaselineObsMedium: 1,
		},
		Clients: []clientaudit.ClientResult{
			{
				ClientID:           "unchanged-app",
				DisplayName:        "Safe\x1b[31mApp\u009b2J\u202eevil",
				InstallPath:        "/Applications/Safe.app",
				Version:            "1.0.0",
				Status:             "unchanged",
				BaselineCapturedAt: "2026-12-20\x1b[2K",
				NotEvaluated:       []string{"asar parse failed"},
				BaselineObservations: []clientaudit.Finding{
					{Severity: clientaudit.SeverityMedium, Category: "baseline-endpoint", Scope: "baseline", Target: "/device_check_token", Detail: "main.js"},
				},
			},
			{
				ClientID:        "updated-app",
				DisplayName:     "UpdatedApp",
				InstallPath:     "/Applications/Updated.app",
				PreviousVersion: "1.0.0",
				Version:         "1.1.0",
				Status:          "baseline_updated",
				Findings:        findings,
				Stats:           clientaudit.SnapshotStats{NativeModules: 2, Endpoints: 10},
			},
			{
				ClientID:    "broken-app",
				DisplayName: "BrokenApp",
				InstallPath: "/Applications/Broken.app",
				Status:      "error",
				Error:       "baseline unreadable",
			},
		},
	}

	if err := ClientAuditText(&buf, rep, ClientAuditOptions{Verbose: false}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Rule 5: unchanged client's NotEvaluated MUST be shown even without --verbose.
	if !strings.Contains(out, "Not evaluated: asar parse failed") {
		t.Errorf("unchanged client NotEvaluated was hidden:\n%s", out)
	}
	// Truncation at 25 findings without --verbose.
	if !strings.Contains(out, "... and 3 more") {
		t.Errorf("expected >25 findings truncation notice:\n%s", out)
	}
	// Summary must include baseline_updated findings AND baseline observations even when BaselinesCreated==0.
	if !strings.Contains(out, "1 baseline updated (28 high, 0 medium, 0 low)") || !strings.Contains(out, "1 baseline obs (0 high, 1 medium, 0 low)") {
		t.Errorf("summary missing expected counts:\n%s", out)
	}
	// ANSI C0, 8-bit C1, and Bidi override controls must be stripped.
	for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contained unsanitized control sequence %q", bad)
		}
	}

	// Verbose disables truncation and shows Stats on baseline_updated clients.
	buf.Reset()
	if err := ClientAuditText(&buf, rep, ClientAuditOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "... and 3 more") || !strings.Contains(buf.String(), "Stats: 2 native modules, 10 endpoints") {
		t.Errorf("verbose output did not expand findings/stats:\n%s", buf.String())
	}

	// JSON output must be valid JSON.
	buf.Reset()
	if err := ClientAuditJSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) {
		t.Errorf("ClientAuditJSON emitted invalid JSON")
	}
}
