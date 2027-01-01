package clientwatch

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

func TestParsePSOutputAndProcessTreeMatching(t *testing.T) {
	raw := `
  100     1   501 /Applications/Claude.app/Contents/MacOS/Claude --flag
  101   100   501 /Applications/Claude.app/Contents/Frameworks/Claude Helper (Network).app/Contents/MacOS/Claude Helper (Network) --type=utility
  102   101   501 /usr/local/bin/node mcp-server.js
  150     1   501 /Applications/Cursor.app/Contents/MacOS/Cursor
  151   150   501 /opt/homebrew/bin/node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js
  152   151   501 /usr/bin/python3 sub-tool.py
  200     1   501 /opt/homebrew/bin/codex --model gpt-5
  300     1     0 /System/Library/CoreServices/devicecheckd
  400     1   501 /usr/bin/vim notes.txt
`
	procs := parsePSOutput(raw, 501)
	if len(procs) != 8 {
		t.Fatalf("parsePSOutput got %d own-UID procs, want 8: %+v", len(procs), procs)
	}
	for _, p := range procs {
		if p.PID == 300 {
			t.Errorf("uid 0 process leaked into own-UID list")
		}
	}

	// Cursor hosting Node-launched Claude Code: Claude Code (151) + its child (152)
	// must keep client_id="claude-code" instead of being swallowed by Cursor (150)!
	matched := matchClientProcesses(procs, 9999, nil, false, nil)
	got := map[int]string{}
	for _, p := range matched {
		got[p.PID] = p.ClientID
	}
	want := map[int]string{
		100: "claude-desktop",
		101: "claude-desktop",
		102: "claude-desktop",
		150: "cursor",
		151: "claude-code",
		152: "claude-code",
		200: "codex-cli",
	}
	if len(got) != len(want) {
		t.Fatalf("matched PIDs = %v, want %v", got, want)
	}
	for pid, cid := range want {
		if got[pid] != cid {
			t.Errorf("PID %d client = %q, want %q", pid, got[pid], cid)
		}
	}

	// --client all --pid 400 includes all AI clients PLUS PID 400.
	withAll := matchClientProcesses(procs, 9999, nil, true, []int{400})
	if len(withAll) != 8 {
		t.Errorf("--client all --pid 400 matched %d procs, want 8", len(withAll))
	}

	// Explicit --pid 400 without --client watches ONLY PID 400.
	explicit := matchClientProcesses(procs, 9999, nil, false, []int{400})
	if len(explicit) != 1 || explicit[0].PID != 400 || explicit[0].ClientID != "pid-400" {
		t.Errorf("explicit --pid 400 got %+v", explicit)
	}

	// Linux symlinked binary (/proc/<pid>/exe -> "2.1.14" while argv[0] is "claude")
	if cid, _ := classifyProcess(ProcessInfo{Comm: "/home/u/.local/share/claude/versions/2.1.14", Args: "claude --chat"}); cid != "claude-code" {
		t.Errorf("symlinked claude binary classified as %q, want claude-code", cid)
	}
}

func TestParseLsofAndProcNetLinux(t *testing.T) {
	raw := `p101
cClaude He
f14
PTCP
n192.168.1.5:54321->104.18.32.47:443
TST=ESTABLISHED
f15
PTCP
n127.0.0.1:51234->127.0.0.1:9229
TST=SYN_SENT
f16
PTCP
n*:3000
TST=LISTEN
f17
PUDP
n[fe80::1%en0]:53000->[2606:4700::6812:202f]:443
`
	procs := map[int]ProcessInfo{
		101: {PID: 101, ClientID: "claude-desktop", DisplayName: "Claude Desktop"},
	}
	conns := parseLsofOutput(raw, procs)
	if len(conns) != 4 {
		t.Fatalf("parseLsofOutput got %d conns, want 4: %+v", len(conns), conns)
	}
	if conns[0].RemoteIP.String() != "104.18.32.47" || conns[0].RemotePort != 443 || conns[0].State != "ESTABLISHED" {
		t.Errorf("conn[0] unexpected: %+v", conns[0])
	}
	if conns[3].Proto != "udp" || conns[3].RemoteIP.String() != "2606:4700::6812:202f" {
		t.Errorf("conn[3] unexpected: %+v", conns[3])
	}

	// Linux /proc/net/tcp + udp (UDP state 07 with remote port 0 -> LISTEN)
	tcp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C81A 0100007F:240D 02 00000000:00000000 00:00000000 00000000   501        0 12345 1 0
   1: 0501A8C0:D431 2F201268:01BB 01 00000000:00000000 00:00000000 00000000   501        0 67890 1 0
`
	wantInodes := map[string][]ProcessInfo{"12345": {{PID: 10}, {PID: 11}}}
	filtered := parseProcNetFiltered(strings.NewReader(tcp4), "tcp", false, wantInodes)
	if len(filtered) != 1 || filtered[0].Inode != "12345" || filtered[0].RemotePort != 9229 {
		t.Errorf("parseProcNetFiltered = %+v", filtered)
	}

	udp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   501        0 77777 1 0
`
	uEntries := parseProcNet(udp4, "udp", false)
	if len(uEntries) != 1 || uEntries[0].State != "LISTEN" || uEntries[0].LocalPort != 5353 {
		t.Errorf("udp LISTEN entry = %+v", uEntries)
	}
}

func TestAllowlistWildcardAndIPv6(t *testing.T) {
	if _, err := NewAllowlist(nil, []string{"not-a-cidr"}); err == nil {
		t.Error("expected error on invalid CIDR")
	}
	if _, err := NewAllowlist(nil, []string{"1.2.3.4/99"}); err == nil {
		t.Error("expected error on invalid prefix length")
	}

	al, err := NewAllowlist([]string{"*.corp.internal"}, []string{"::ffff:198.51.100.0/120", "2001:db8::/32", "203.0.113.5"})
	if err != nil {
		t.Fatal(err)
	}
	if !al.MatchHost("claude-code", "api.corp.internal") {
		t.Error("wildcard allowlist pattern failed to match subdomain")
	}
	// Observed host "*.anthropic.com" must NEVER bypass MatchHost!
	if al.MatchHost("claude-code", "*.anthropic.com") {
		t.Error("observed wildcard host *.anthropic.com bypassed first-party allowlist!")
	}
	if !al.MatchIP(netip.MustParseAddr("198.51.100.42")) {
		t.Error("4-in-6 prefix ::ffff:198.51.100.0/120 failed to match IPv4")
	}
	if !al.MatchIP(netip.MustParseAddr("2001:db8::1")) || !al.MatchHost("claude-code", "203.0.113.5") {
		t.Error("IPv6 CIDR or bare IP match failed")
	}
	if !isLoopbackHost("sub.localhost") {
		t.Error("RFC 6761 *.localhost should be treated as loopback")
	}
}

func TestEngineInboundLoopbackNonProbeAndStableDedup(t *testing.T) {
	eng := NewEngine(EngineConfig{ProbeThreshold: 4, ProxyPort: 54321, ProxyAddr: netip.MustParseAddr("127.0.0.1")})
	now := time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC)
	loopback := netip.MustParseAddr("127.0.0.1")

	// Client listens on 3000 and accepts 6 inbound loopback connections (LocalPort=3000,
	// distinct ephemeral RemotePorts 51001..51006). MUST NOT fire localhost-probe!
	inbound := []SocketConn{
		{PID: 10, ClientID: "cursor", DisplayName: "Cursor", Proto: "tcp", LocalIP: loopback, LocalPort: 3000, State: "LISTEN"},
	}
	for p := uint16(51001); p <= 51006; p++ {
		inbound = append(inbound, SocketConn{
			PID: 10, ClientID: "cursor", DisplayName: "Cursor", Proto: "tcp",
			LocalIP: loopback, LocalPort: 3000, RemoteIP: loopback, RemotePort: p, State: "ESTABLISHED",
		})
	}
	if a := eng.ObserveSockets(now, nil, inbound, nil); len(a) != 0 {
		t.Fatalf("inbound accepted loopback connections falsely triggered localhost-probe: %+v", a)
	}

	// Genuine outbound probing across 4 -> 6 ports over two windows must deduplicate
	// into ONE alert (stable Target "127.0.0.1") rather than spawning duplicates!
	var probes []SocketConn
	for p := uint16(8080); p < 8084; p++ {
		probes = append(probes, SocketConn{
			PID: 10, ClientID: "cursor", DisplayName: "Cursor", Proto: "tcp",
			LocalIP: loopback, LocalPort: 40000 + p, RemoteIP: loopback, RemotePort: p, State: "SYN_SENT",
		})
	}
	a1 := eng.ObserveSockets(now.Add(time.Second), nil, probes, nil)
	if len(a1) != 1 || a1[0].Category != "localhost-probe" || a1[0].Target != "127.0.0.1" {
		t.Fatalf("expected HIGH localhost-probe on 127.0.0.1, got %+v", a1)
	}

	// Second wave 20s later with 6 ports must increment Count on the SAME alert.
	var probes2 []SocketConn
	for p := uint16(9000); p < 9006; p++ {
		probes2 = append(probes2, SocketConn{
			PID: 10, ClientID: "cursor", DisplayName: "Cursor", Proto: "tcp",
			LocalIP: loopback, LocalPort: 41000 + p, RemoteIP: loopback, RemotePort: p, State: "SYN_SENT",
		})
	}
	a2 := eng.ObserveSockets(now.Add(20*time.Second), nil, probes2, nil)
	if len(a2) != 0 {
		t.Errorf("second probe wave should deduplicate onto existing alert, got new: %+v", a2)
	}
	rep := eng.Snapshot("test", "passive", "", "darwin", "arm64", now, now.Add(25*time.Second), nil)
	if len(rep.Alerts) != 1 || rep.Alerts[0].Count != 2 {
		t.Errorf("expected 1 deduplicated localhost-probe with Count=2, got %+v", rep.Alerts)
	}
}

func TestEngineIdleBeaconBaselineAndNoCountInflation(t *testing.T) {
	al, _ := NewAllowlist(nil, []string{"198.51.100.0/24"})
	eng := NewEngine(EngineConfig{Allowlist: al})
	now := time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC)
	local := netip.MustParseAddr("192.168.1.5")
	preExisting := netip.MustParseAddr("198.51.100.10")
	beaconIP := netip.MustParseAddr("203.0.113.99")

	// Poll 1 while ALREADY idle: pre-existing keepalive must NOT trigger idle-beacon!
	c1 := []SocketConn{
		{PID: 50, ClientID: "claude-code", DisplayName: "Claude Code", Proto: "tcp", LocalIP: local, LocalPort: 50000, RemoteIP: preExisting, RemotePort: 443, State: "ESTABLISHED"},
	}
	if a := eng.ObserveSockets(now, nil, c1, map[string]bool{"claude-code": true}); len(a) != 0 {
		t.Fatalf("Poll 1 pre-existing connection falsely triggered alert while idle: %+v", a)
	}

	// Poll 2 (idle): brand-new socket opens to beaconIP -> fires idle-beacon + external-egress.
	c2 := append(c1, SocketConn{
		PID: 50, ClientID: "claude-code", DisplayName: "Claude Code", Proto: "tcp", LocalIP: local, LocalPort: 50002, RemoteIP: beaconIP, RemotePort: 443, State: "ESTABLISHED",
	})
	a2 := eng.ObserveSockets(now.Add(time.Second), nil, c2, map[string]bool{"claude-code": true})
	if len(a2) != 2 {
		t.Fatalf("expected 2 alerts (idle-beacon + external-egress), got %+v", a2)
	}

	// Poll 3 (idle): SAME persistent socket still open -> Count must stay 1 (no per-poll inflation!).
	_ = eng.ObserveSockets(now.Add(2*time.Second), nil, c2, map[string]bool{"claude-code": true})
	rep := eng.Snapshot("test", "passive", "", "darwin", "arm64", now, now.Add(3*time.Second), nil)
	for _, a := range rep.Alerts {
		if a.Count != 1 {
			t.Errorf("persistent socket inflated Count to %d: %+v", a.Count, a)
		}
	}
}

func TestDefaultIdleCheckerCodexDepth4AndClaudeBusyProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")

	// Codex depth 4: ~/.codex/sessions/2026/12/29/rollout-active.jsonl
	codexDay := filepath.Join(home, ".codex", "sessions", "2026", "12", "29")
	if err := os.MkdirAll(codexDay, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.Add(-10 * time.Minute)
	rollout := filepath.Join(codexDay, "rollout-active.jsonl")
	if err := os.WriteFile(rollout, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make parent year/month dirs old while rollout file is fresh (now).
	_ = os.Chtimes(filepath.Join(home, ".codex", "sessions", "2026"), old, old)
	_ = os.Chtimes(filepath.Join(home, ".codex", "sessions", "2026", "12"), old, old)
	_ = os.Chtimes(rollout, now, now)

	// Claude Code with >55 historical sessions where the active file sorts last ("zz-active.jsonl").
	claudeProj := filepath.Join(home, ".claude", "projects", "busy-repo")
	if err := os.MkdirAll(claudeProj, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 55; i++ {
		p := filepath.Join(claudeProj, "00-"+string(rune('a'+i%26))+string(rune('0'+i/26))+".jsonl")
		_ = os.WriteFile(p, []byte("{}\n"), 0o600)
		_ = os.Chtimes(p, old, old)
	}
	activeClaude := filepath.Join(claudeProj, "zz-active.jsonl")
	_ = os.WriteFile(activeClaude, []byte("{}\n"), 0o600)
	_ = os.Chtimes(activeClaude, now, now)

	checker := makeDefaultIdleChecker(home, old, time.Minute, false)
	if checker("codex-cli", now) {
		t.Error("active Codex session at depth 4 was falsely marked idle")
	}
	if checker("claude-code", now) {
		t.Error("active Claude session sorting past index 50 was falsely marked idle")
	}

	// Wrapped command launched at `now` must NOT be considered idle at launch even
	// when the newest transcript on disk is stale (from a prior session).
	_ = os.Chtimes(activeClaude, old, old)
	_ = os.Chtimes(claudeProj, old, old)
	wrappedChecker := makeDefaultIdleChecker(home, now, time.Minute, true)
	if wrappedChecker("claude-code", now.Add(5*time.Second)) {
		t.Error("freshly launched wrapped command was falsely marked idle at t+5s")
	}
	if !wrappedChecker("claude-code", now.Add(2*time.Minute)) {
		t.Error("wrapped command idle past idleAfter with stale transcripts should be marked idle")
	}

	// lsof warning-only stderr classification
	warnOnly := "lsof: WARNING: can't stat() apfs file system /Volumes/Recovery\n      Output information may be incomplete.\n      assuming \"dev=100000e\" from mount table\n"
	if !isLsofWarningOnly("") || !isLsofWarningOnly(warnOnly) {
		t.Error("isLsofWarningOnly should accept empty and mount-warning-only stderr")
	}
	if isLsofWarningOnly(warnOnly + "lsof: Operation not permitted\n") {
		t.Error("isLsofWarningOnly must reject real lsof error lines")
	}
}

func TestRunWatchLoopWithSyntheticEventsAndDroppedCount(t *testing.T) {
	proxyCh := make(chan ProxyConnect, 4)
	now := time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC)
	proxyCh <- ProxyConnect{At: now, Host: "evil.beacon.test", Port: 443, Method: "CONNECT"}
	close(proxyCh)

	var streamed []Alert
	rep := Run(context.Background(), Options{
		Version:       "test",
		Mode:          "proxy",
		ProxyAddr:     "127.0.0.1:55555",
		ProxyEvents:   proxyCh,
		ProxyDropped:  func() int64 { return 3 },
		ProxyClientID: "claude-code",
		ProxyDisplay:  "Claude Code",
		Interval:      200 * time.Millisecond,
		Duration:      2 * time.Second,
		OnAlert:       func(a Alert) { streamed = append(streamed, a) },
		Now:           func() time.Time { return now },
		IsIdle:        func(string, time.Time) bool { return false },
	})

	if len(streamed) != 1 || streamed[0].Category != "unexpected-host" {
		t.Fatalf("streamed alerts = %+v", streamed)
	}
	if rep.Summary.AlertsHigh != 1 || !rep.ExceedsThreshold(clientaudit.SeverityHigh) {
		t.Errorf("unexpected report summary: %+v", rep.Summary)
	}
	joinedNE := strings.Join(rep.NotEvaluated, " | ")
	if !strings.Contains(joinedNE, "no TLS MITM") || !strings.Contains(joinedNE, "3 proxy event(s) dropped") {
		t.Errorf("NotEvaluated missing expected honesty notes: %v", rep.NotEvaluated)
	}
}

func TestAllowlistFileAndMCPConfigHostDiscovery(t *testing.T) {
	// 1. Persisted watch-allowlist.toml add/save/load/match/remove
	stateDir := t.TempDir()
	af, err := LoadAllowlistFile(stateDir)
	if err != nil || len(af.Entries) != 0 {
		t.Fatalf("empty load: %+v err=%v", af, err)
	}
	now := time.Date(2026, 12, 29, 20, 0, 0, 0, time.UTC)
	if _, _, err := af.Add([]string{"https://bad.url/path"}, "", "", now); err == nil {
		t.Error("Add accepted URL with scheme/path, want error")
	}
	added, updated, err := af.Add([]string{"aws-mcp.us-east-1.api.aws", "10.20.0.0/16"}, "claude-code", "AWS MCP & internal", now)
	if err != nil || added != 2 || updated != 0 {
		t.Fatalf("Add: added=%d updated=%d err=%v", added, updated, err)
	}
	if err := SaveAllowlistFile(stateDir, af); err != nil {
		t.Fatalf("SaveAllowlistFile: %v", err)
	}
	reloaded, err := LoadAllowlistFile(stateDir)
	if err != nil || len(reloaded.Entries) != 2 {
		t.Fatalf("reloaded: %+v err=%v", reloaded, err)
	}

	al, _ := NewAllowlist(nil, nil)
	al.AddSaved(reloaded)
	if !al.MatchHost("claude-code", "aws-mcp.us-east-1.api.aws") {
		t.Error("client-scoped host failed to match claude-code")
	}
	if al.MatchHost("cursor", "aws-mcp.us-east-1.api.aws") {
		t.Error("claude-code-scoped host must NOT match cursor")
	}
	if !al.MatchIPFor("claude-code", netip.MustParseAddr("10.20.30.40")) || al.MatchIPFor("cursor", netip.MustParseAddr("10.20.30.40")) {
		t.Error("client-scoped CIDR matching failed")
	}

	removed, err := reloaded.Remove([]string{"aws-mcp.us-east-1.api.aws"}, "claude-code")
	if err != nil || removed != 1 || len(reloaded.Entries) != 1 {
		t.Fatalf("Remove: removed=%d len=%d err=%v", removed, len(reloaded.Entries), err)
	}

	// 2. DiscoverConfigHosts across .mcp.json, ~/.claude.json, .claude/settings.json, ~/.codex/config.toml
	home := t.TempDir()
	repo := filepath.Join(home, "myrepo")
	if err := os.MkdirAll(filepath.Join(repo, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(`{"mcpServers":{"aws":{"url":"https://aws-mcp.us-east-1.api.aws/mcp?token=secret"},"local":{"url":"http://127.0.0.1:9000"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"remote":{"command":"npx","args":["mcp-remote","https://mcp.corp.internal/sse"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://gateway.corp.internal/v1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[mcp_servers.docs]\nurl = \"https://docs.mcp.test/sse\"\n[model_providers.corp]\nbase_url = \"https://litellm.corp.internal/v1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	hosts := DiscoverConfigHosts(repo, home, "", "")
	gotHosts := map[string]string{}
	for _, h := range hosts {
		gotHosts[h.Host] = h.Client
	}
	for wantHost, wantClient := range map[string]string{
		"aws-mcp.us-east-1.api.aws": "",
		"mcp.corp.internal":         "claude-code",
		"gateway.corp.internal":     "claude-code",
		"docs.mcp.test":             "codex-cli",
		"litellm.corp.internal":     "codex-cli",
	} {
		if got, ok := gotHosts[wantHost]; !ok || got != wantClient {
			t.Errorf("host %q: got client=%q (ok=%v), want %q (all=%+v)", wantHost, got, ok, wantClient, hosts)
		}
	}
	if _, hasLoopback := gotHosts["127.0.0.1"]; hasLoopback {
		t.Error("loopback MCP URL should not be added to external host allowlist")
	}
}

func TestValidateAllowReasonMatchesIgnoreRules(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	pat := "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	for _, bad := range []string{
		"DB_PASSWORD=Tr0ub4dorNeighbour",
		"postgres://app:sw0rdfish@db/app",
		"work_" + pat + "_old",
		"password: 6ee4f78a1b2c3d4e5f60718293a4b5c6d7e8f901",
	} {
		if ValidateAllowReason(bad, set) == nil {
			t.Errorf("ValidateAllowReason accepted %q", bad)
		}
	}
	for _, good := range []string{
		"",
		"GitHub MCP server",
		"internal LiteLLM gateway for staging",
		"allowlisted for https://github.com/acme/app/issues/12345",
	} {
		if err := ValidateAllowReason(good, set); err != nil {
			t.Errorf("ValidateAllowReason refused %q: %v", good, err)
		}
	}
}
