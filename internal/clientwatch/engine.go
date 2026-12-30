package clientwatch

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
)

const (
	defaultProbeThreshold = 5
	probeWindowDuration   = 15 * time.Second
	maxEngineAlerts       = 500
	maxEngineTargets      = 2000
	maxEnginePIDs         = 5000
)

// EngineConfig configures the runtime alert detection engine.
type EngineConfig struct {
	Allowlist      *Allowlist
	ProbeThreshold int        // distinct loopback remote ports within 15s (default 5)
	ProxyPort      uint16     // optional loopback proxy port to ignore as non-probe
	ProxyAddr      netip.Addr // optional loopback proxy bind IP
}

type clientTracker struct {
	id          string
	displayName string
	pids        map[int]struct{}
	extTargets  map[string]struct{}
	listenPorts map[uint16]struct{} // refreshed per poll cycle
	probePorts  map[uint16]time.Time
	lastProbeAt time.Time
	seenFlows   map[string]struct{} // currently open socket flows (proto|pid|localPort|remote)
	baselined   bool                // true after first poll cycle for this client
	alertCount  int
}

// Engine evaluates polled socket snapshots and optional proxy CONNECT events
// to produce deduplicated runtime alerts.
type Engine struct {
	mu            sync.Mutex
	cfg           EngineConfig
	clients       map[string]*clientTracker
	alertsByKey   map[string]int // dedup key -> index in alerts slice
	alerts        []Alert
	pollCycles    int
	proxyConns    int
	allPIDs       map[int]struct{}
	allExtTargets map[string]struct{}
	alertsCapped  bool
	targetsCapped bool
}

// NewEngine creates a new runtime detection Engine.
func NewEngine(cfg EngineConfig) *Engine {
	if cfg.ProbeThreshold <= 0 {
		cfg.ProbeThreshold = defaultProbeThreshold
	}
	if cfg.Allowlist == nil {
		cfg.Allowlist = &Allowlist{}
	}
	return &Engine{
		cfg:           cfg,
		clients:       map[string]*clientTracker{},
		alertsByKey:   map[string]int{},
		allPIDs:       map[int]struct{}{},
		allExtTargets: map[string]struct{}{},
	}
}

func (e *Engine) tracker(clientID, displayName string) *clientTracker {
	if clientID == "" {
		clientID = "unknown"
	}
	if displayName == "" {
		displayName = clientID
	}
	t := e.clients[clientID]
	if t == nil {
		t = &clientTracker{
			id:          clientID,
			displayName: displayName,
			pids:        map[int]struct{}{},
			extTargets:  map[string]struct{}{},
			listenPorts: map[uint16]struct{}{},
			probePorts:  map[uint16]time.Time{},
			seenFlows:   map[string]struct{}{},
		}
		e.clients[clientID] = t
	}
	return t
}

func (e *Engine) recordPID(tr *clientTracker, pid int) {
	if pid <= 0 {
		return
	}
	if len(tr.pids) < maxEnginePIDs {
		tr.pids[pid] = struct{}{}
	}
	if len(e.allPIDs) < maxEnginePIDs {
		e.allPIDs[pid] = struct{}{}
	}
}

func (e *Engine) recordExtTarget(tr *clientTracker, target string) {
	if len(tr.extTargets) < maxEngineTargets {
		tr.extTargets[target] = struct{}{}
	} else {
		e.targetsCapped = true
	}
	if len(e.allExtTargets) < maxEngineTargets {
		e.allExtTargets[target] = struct{}{}
	} else {
		e.targetsCapped = true
	}
}

// ObserveSockets evaluates one poll cycle of processes and sockets, returning
// any newly created alerts (for immediate streaming to the terminal).
func (e *Engine) ObserveSockets(now time.Time, procs []ProcessInfo, conns []SocketConn, idleClients map[string]bool) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.pollCycles++
	for _, p := range procs {
		tr := e.tracker(p.ClientID, p.DisplayName)
		e.recordPID(tr, p.PID)
	}

	// Pass 1: refresh each client's active listening ports for this poll cycle
	// (avoids stale ports persisting after a listener closes).
	for _, tr := range e.clients {
		clear(tr.listenPorts)
	}
	for _, c := range conns {
		if strings.EqualFold(c.State, "LISTEN") && c.LocalPort > 0 {
			tr := e.tracker(c.ClientID, c.DisplayName)
			tr.listenPorts[c.LocalPort] = struct{}{}
		}
	}

	// Pass 2: inspect outbound / peer connections.
	currentFlows := map[string]map[string]struct{}{}
	var emitted []Alert
	for _, c := range conns {
		if strings.EqualFold(c.State, "LISTEN") {
			continue
		}
		if !c.RemoteIP.IsValid() || c.RemotePort == 0 {
			continue
		}
		remote := c.RemoteIP.Unmap()
		if remote.IsUnspecified() || remote.IsMulticast() || remote.IsLinkLocalUnicast() || remote.IsLinkLocalMulticast() {
			continue
		}

		tr := e.tracker(c.ClientID, c.DisplayName)
		e.recordPID(tr, c.PID)

		// Loopback connections: ignore our own proxy socket, connections TO the
		// client's own listening ports, and server-side accepted sockets FROM
		// the client's own listening LocalPort (prevents self-IPC false positives).
		if remote.IsLoopback() {
			if e.isOwnProxySocket(remote, c.RemotePort) {
				continue
			}
			if _, selfClient := tr.listenPorts[c.RemotePort]; selfClient {
				continue
			}
			if _, selfServer := tr.listenPorts[c.LocalPort]; selfServer {
				continue
			}
			targetHost := "127.0.0.1"
			if remote.Is6() {
				targetHost = "::1"
			}
			if alert, ok := e.recordLoopbackAttempt(now, tr, c.PID, c.Command, "socket", targetHost, c.RemotePort); ok {
				emitted = append(emitted, alert)
			}
			continue
		}

		// External destination (non-loopback IP).
		target := formatAddrPort(remote, c.RemotePort)
		e.recordExtTarget(tr, target)

		flowKey := fmt.Sprintf("%s|%d|%d|%s", c.Proto, c.PID, c.LocalPort, target)
		if currentFlows[tr.id] == nil {
			currentFlows[tr.id] = map[string]struct{}{}
		}
		currentFlows[tr.id][flowKey] = struct{}{}

		_, alreadySeen := tr.seenFlows[flowKey]
		tr.seenFlows[flowKey] = struct{}{}
		if alreadySeen {
			// Same persistent socket seen on a previous poll — do not re-count
			// or re-alert while it stays open.
			continue
		}

		isIdle := idleClients[tr.id]
		// Idle / background beacon: only flag brand-new connections opened
		// after the client's initial baseline poll (avoids flagging pre-existing
		// keepalive sockets on Poll 1).
		if tr.baselined && isIdle {
			if !(c.RemotePort == 53 && isRoutineDNSResolver(remote)) {
				detail := fmt.Sprintf("new %s connection (%s) opened while client was idle", strings.ToUpper(c.Proto), nonEmptyState(c.State))
				if alert, isNew := e.recordAlert(now, Alert{
					Severity:    clientaudit.SeverityMedium,
					Category:    "idle-beacon",
					ClientID:    tr.id,
					DisplayName: tr.displayName,
					PID:         c.PID,
					Command:     c.Command,
					Source:      "socket",
					Target:      target,
					Detail:      detail,
				}); isNew {
					emitted = append(emitted, alert)
				}
			}
		}

		if e.cfg.Allowlist.MatchIPFor(tr.id, remote) {
			continue
		}
		if c.RemotePort == 53 && isRoutineDNSResolver(remote) {
			continue
		}

		detail := fmt.Sprintf("%s %s · IP-only observation (use --proxy for exact hostname)", strings.ToUpper(c.Proto), nonEmptyState(c.State))
		if c.RemotePort == 53 {
			detail = fmt.Sprintf("%s DNS to non-standard resolver %s", strings.ToUpper(c.Proto), remote.String())
		}
		if alert, isNew := e.recordAlert(now, Alert{
			Severity:    clientaudit.SeverityMedium,
			Category:    "external-egress",
			ClientID:    tr.id,
			DisplayName: tr.displayName,
			PID:         c.PID,
			Command:     c.Command,
			Source:      "socket",
			Target:      target,
			Detail:      detail,
		}); isNew {
			emitted = append(emitted, alert)
		}
	}

	// Prune closed flows and mark every active client as baselined after its
	// first poll so subsequent brand-new flows while idle are detected cleanly.
	for cid, tr := range e.clients {
		live := currentFlows[cid]
		for fk := range tr.seenFlows {
			if _, ok := live[fk]; !ok {
				delete(tr.seenFlows, fk)
			}
		}
		tr.baselined = true
	}

	return emitted
}

func (e *Engine) isOwnProxySocket(remote netip.Addr, port uint16) bool {
	if e.cfg.ProxyPort == 0 || port != e.cfg.ProxyPort {
		return false
	}
	if e.cfg.ProxyAddr.IsValid() {
		return remote == e.cfg.ProxyAddr.Unmap()
	}
	return remote.IsLoopback()
}

// ObserveProxy evaluates one metadata-only CONNECT/HTTP event from watchproxy
// and returns any newly created alerts.
func (e *Engine) ObserveProxy(ev ProxyConnect, clientID, displayName string, idle bool) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := ev.At
	if now.IsZero() {
		now = time.Now()
	}
	e.proxyConns++
	tr := e.tracker(clientID, displayName)
	host := normalizeObservedHost(ev.Host)
	if host == "" {
		return nil
	}

	var emitted []Alert
	if isLoopbackHost(host) {
		if e.cfg.ProxyPort > 0 && ev.Port == e.cfg.ProxyPort {
			return nil
		}
		if _, selfListen := tr.listenPorts[ev.Port]; selfListen {
			return nil
		}
		targetHost := "127.0.0.1"
		if host == "::1" {
			targetHost = "::1"
		}
		if alert, ok := e.recordLoopbackAttempt(now, tr, 0, "proxy", "proxy", targetHost, ev.Port); ok {
			emitted = append(emitted, alert)
		}
		return emitted
	}

	target := host
	if ev.Port > 0 {
		if strings.Contains(host, ":") {
			target = fmt.Sprintf("[%s]:%d", host, ev.Port)
		} else {
			target = fmt.Sprintf("%s:%d", host, ev.Port)
		}
	}
	e.recordExtTarget(tr, target)

	if idle {
		detail := fmt.Sprintf("new %s tunnel opened while client was idle", nonEmptyMethod(ev.Method))
		if alert, isNew := e.recordAlert(now, Alert{
			Severity:    clientaudit.SeverityMedium,
			Category:    "idle-beacon",
			ClientID:    tr.id,
			DisplayName: tr.displayName,
			Source:      "proxy",
			Target:      target,
			Detail:      detail,
		}); isNew {
			emitted = append(emitted, alert)
		}
	}

	if !e.cfg.Allowlist.MatchHost(tr.id, host) {
		detail := fmt.Sprintf("%s to non-allowlisted host (pass --allow-host %s to allow)", nonEmptyMethod(ev.Method), host)
		if alert, isNew := e.recordAlert(now, Alert{
			Severity:    clientaudit.SeverityHigh,
			Category:    "unexpected-host",
			ClientID:    tr.id,
			DisplayName: tr.displayName,
			Source:      "proxy",
			Target:      target,
			Detail:      detail,
		}); isNew {
			emitted = append(emitted, alert)
		}
	}

	return emitted
}

func (e *Engine) recordLoopbackAttempt(now time.Time, tr *clientTracker, pid int, cmd, source, targetHost string, port uint16) (Alert, bool) {
	cutoff := now.Add(-probeWindowDuration)
	for p, ts := range tr.probePorts {
		if ts.Before(cutoff) {
			delete(tr.probePorts, p)
		}
	}
	tr.probePorts[port] = now
	if len(tr.probePorts) < e.cfg.ProbeThreshold {
		return Alert{}, false
	}
	if !tr.lastProbeAt.IsZero() && now.Sub(tr.lastProbeAt) < probeWindowDuration {
		return Alert{}, false
	}
	tr.lastProbeAt = now

	ports := make([]int, 0, len(tr.probePorts))
	for p := range tr.probePorts {
		ports = append(ports, int(p))
	}
	sort.Ints(ports)
	sample := make([]string, 0, 8)
	for i, p := range ports {
		if i == 8 {
			sample = append(sample, "...")
			break
		}
		sample = append(sample, strconv.Itoa(p))
	}

	// Stable Target ("127.0.0.1" or "::1") so growing scans deduplicate cleanly
	// rather than spawning a new alert for every port count increment.
	alert, isNew := e.recordAlert(now, Alert{
		Severity:    clientaudit.SeverityHigh,
		Category:    "localhost-probe",
		ClientID:    tr.id,
		DisplayName: tr.displayName,
		PID:         pid,
		Command:     cmd,
		Source:      source,
		Target:      targetHost,
		Detail:      fmt.Sprintf("contacted %d distinct loopback ports in %s: %s", len(ports), probeWindowDuration, strings.Join(sample, ", ")),
	})
	return alert, isNew
}

func (e *Engine) recordAlert(now time.Time, a Alert) (Alert, bool) {
	key := a.ClientID + "|" + a.Category + "|" + a.Source + "|" + a.Target
	if idx, exists := e.alertsByKey[key]; exists {
		e.alerts[idx].Count++
		if a.Category == "localhost-probe" && a.Detail != "" {
			e.alerts[idx].Detail = a.Detail
		}
		return e.alerts[idx], false
	}
	if len(e.alerts) >= maxEngineAlerts {
		e.alertsCapped = true
		return Alert{}, false
	}
	a.At = now.UTC().Format(time.RFC3339)
	a.Count = 1
	e.alertsByKey[key] = len(e.alerts)
	e.alerts = append(e.alerts, a)
	if tr := e.clients[a.ClientID]; tr != nil {
		tr.alertCount++
	}
	return a, true
}

// Snapshot builds the final Report summary from all observations recorded so far.
func (e *Engine) Snapshot(version, mode, proxyAddr, goos, goarch string, startedAt, endedAt time.Time, notEvaluated []string) *Report {
	e.mu.Lock()
	defer e.mu.Unlock()

	alerts := make([]Alert, len(e.alerts))
	copy(alerts, e.alerts)
	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].Severity.Rank() != alerts[j].Severity.Rank() {
			return alerts[i].Severity.Rank() > alerts[j].Severity.Rank()
		}
		if alerts[i].ClientID != alerts[j].ClientID {
			return alerts[i].ClientID < alerts[j].ClientID
		}
		return alerts[i].Target < alerts[j].Target
	})

	sum := Summary{
		ClientsWatched:       len(e.clients),
		PIDsObserved:         len(e.allPIDs),
		PollCycles:           e.pollCycles,
		ProxyConnections:     e.proxyConns,
		ExternalDestinations: len(e.allExtTargets),
	}
	for _, a := range alerts {
		switch a.Severity {
		case clientaudit.SeverityHigh:
			sum.AlertsHigh++
		case clientaudit.SeverityMedium:
			sum.AlertsMedium++
		case clientaudit.SeverityLow:
			sum.AlertsLow++
		}
	}

	clients := make([]WatchedClient, 0, len(e.clients))
	for _, tr := range e.clients {
		pids := make([]int, 0, len(tr.pids))
		for pid := range tr.pids {
			pids = append(pids, pid)
		}
		sort.Ints(pids)
		ext := make([]string, 0, len(tr.extTargets))
		for dst := range tr.extTargets {
			ext = append(ext, dst)
		}
		sort.Strings(ext)
		clients = append(clients, WatchedClient{
			ClientID:        tr.id,
			DisplayName:     tr.displayName,
			PIDs:            pids,
			ExternalTargets: ext,
			AlertCount:      tr.alertCount,
		})
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].ClientID < clients[j].ClientID })

	ne := append([]string(nil), notEvaluated...)
	if e.alertsCapped {
		ne = append(ne, fmt.Sprintf("distinct alerts capped at %d", maxEngineAlerts))
	}
	if e.targetsCapped {
		ne = append(ne, fmt.Sprintf("distinct external targets capped at %d", maxEngineTargets))
	}
	sort.Strings(ne)

	dur := endedAt.Sub(startedAt).Milliseconds()
	if dur < 0 {
		dur = 0
	}
	return &Report{
		TagmarkVersion: version,
		StartedAt:      startedAt.UTC().Format(time.RFC3339),
		EndedAt:        endedAt.UTC().Format(time.RFC3339),
		OS:             goos,
		Arch:           goarch,
		DurationMS:     dur,
		Mode:           mode,
		ProxyAddr:      proxyAddr,
		Summary:        sum,
		Clients:        clients,
		Alerts:         alerts,
		NotEvaluated:   ne,
	}
}

func formatAddrPort(addr netip.Addr, port uint16) string {
	return netip.AddrPortFrom(addr.Unmap(), port).String()
}

func nonEmptyState(s string) string {
	if s == "" {
		return "ACTIVE"
	}
	return s
}

func nonEmptyMethod(m string) string {
	if m == "" {
		return "CONNECT"
	}
	return m
}
