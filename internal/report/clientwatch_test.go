package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
	"github.com/tagmark-dev/tagmark/internal/clientwatch"
)

func TestClientWatchTextAndSanitization(t *testing.T) {
	var buf bytes.Buffer
	ClientWatchHeader(&buf, "passive+proxy", "http://127.0.0.1:54321", []string{"/opt/homebrew/bin/claude", "--token", "sk-ant-supersecret"}, "2 saved, 1 configured MCP/route host(s)")
	if !strings.Contains(buf.String(), "HTTPS_PROXY=http://127.0.0.1:54321") || !strings.Contains(buf.String(), "no TLS MITM") || !strings.Contains(buf.String(), "2 saved, 1 configured MCP/route host(s)") {
		t.Errorf("header missing proxy/allowlist info:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "claude (+2 args)") || strings.Contains(buf.String(), "sk-ant-supersecret") {
		t.Errorf("header must redact wrapped command args:\n%s", buf.String())
	}

	buf.Reset()
	alert := clientwatch.Alert{
		At:          "2026-12-29T20:14:02Z",
		Severity:    clientaudit.SeverityHigh,
		Category:    "unexpected-host",
		ClientID:    "claude-code",
		DisplayName: "Claude Code",
		Source:      "proxy",
		Target:      "evil\x1b[31m.test\u009b2J\u202e:443",
		Detail:      "CONNECT to non-allowlisted host",
		Count:       3,
	}
	ClientWatchAlertLine(&buf, alert)
	if !strings.Contains(buf.String(), "20:14:02") || !strings.Contains(buf.String(), "unexpected-host") {
		t.Errorf("live alert line unexpected:\n%s", buf.String())
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(buf.String(), bad) {
			t.Errorf("live alert line contained unsanitized control %q", bad)
		}
	}

	rep := &clientwatch.Report{
		Mode:       "passive+proxy",
		DurationMS: 5200,
		Summary: clientwatch.Summary{
			ClientsWatched:       1,
			PIDsObserved:         2,
			PollCycles:           5,
			ExternalDestinations: 1,
			AlertsHigh:           1,
		},
		Clients: []clientwatch.WatchedClient{
			{ClientID: "claude-code", DisplayName: "Claude Code", PIDs: []int{100, 101}, ExternalTargets: []string{"evil.test:443"}, AlertCount: 1},
		},
		Alerts:       []clientwatch.Alert{alert},
		NotEvaluated: []string{"TLS paths, headers, and payloads (CONNECT metadata only; no TLS MITM)"},
	}

	buf.Reset()
	if err := ClientWatchText(&buf, rep); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Not evaluated:") || !strings.Contains(out, "(x3)") || !strings.Contains(out, "1 alert (1 high, 0 medium, 0 low)") {
		t.Errorf("ClientWatchText missing expected sections:\n%s", out)
	}
	for _, bad := range []string{"\x1b", "\u009b", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("ClientWatchText contained unsanitized control %q", bad)
		}
	}

	buf.Reset()
	if err := ClientWatchJSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) {
		t.Errorf("ClientWatchJSON produced invalid JSON")
	}

	// WatchAllowText & WatchAllowJSON
	af := &clientwatch.AllowlistFile{
		Entries: []clientwatch.AllowEntry{
			{Host: "api.github.com", Client: "claude-code", Reason: "GitHub MCP", AddedAt: "2026-12-29T20:00:00Z"},
			{CIDR: "10.0.0.0/8", Reason: "Corp VPN", AddedAt: "2026-12-29T20:00:00Z"},
		},
	}
	buf.Reset()
	if err := WatchAllowText(&buf, af, "~/.config/tagmark/watch-allowlist.toml"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "api.github.com") || !strings.Contains(buf.String(), "10.0.0.0/8") {
		t.Errorf("WatchAllowText missing entries:\n%s", buf.String())
	}
	buf.Reset()
	if err := WatchAllowJSON(&buf, af, "~/.config/tagmark/watch-allowlist.toml"); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) {
		t.Errorf("WatchAllowJSON produced invalid JSON")
	}
}
