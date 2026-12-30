// Package clientwatch provides lightweight, zero-privilege runtime egress
// monitoring for active AI desktop applications and CLIs.
//
// Passive inspection uses OS-native user-space process and socket readers
// (ps/lsof on macOS, /proc on Linux) and imports no network I/O packages
// (only net/netip for value-type IP/CIDR parsing). An optional loopback-only
// HTTP CONNECT metadata proxy lives separately in internal/watchproxy.
package clientwatch

import (
	"net/netip"
	"time"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
)

// ProcessInfo describes one user-owned process belonging to a watched AI client.
type ProcessInfo struct {
	PID         int
	PPID        int
	UID         int
	Comm        string
	Args        string
	ClientID    string
	DisplayName string
}

// SocketConn represents one TCP/UDP socket observed for a watched process.
type SocketConn struct {
	PID         int
	Command     string
	ClientID    string
	DisplayName string
	Proto       string // "tcp" or "udp"
	LocalIP     netip.Addr
	LocalPort   uint16
	RemoteIP    netip.Addr
	RemotePort  uint16
	State       string // ESTABLISHED, SYN_SENT, LISTEN, etc.
}

// ProxyConnect is a metadata-only event emitted by the optional loopback
// CONNECT proxy (never contains TLS payloads, HTTP paths, query strings,
// headers, or secrets).
type ProxyConnect struct {
	At     time.Time
	Host   string
	Port   uint16
	Method string // "CONNECT" or "HTTP"
}

// Alert is a deduplicated runtime finding emitted during `tagmark client watch`.
type Alert struct {
	At          string               `json:"at"`
	Severity    clientaudit.Severity `json:"severity"`
	Category    string               `json:"category"` // unexpected-host, external-egress, localhost-probe, idle-beacon
	ClientID    string               `json:"client_id"`
	DisplayName string               `json:"display_name"`
	PID         int                  `json:"pid,omitempty"`
	Command     string               `json:"command,omitempty"`
	Source      string               `json:"source"` // "socket" or "proxy"
	Target      string               `json:"target"`
	Detail      string               `json:"detail"`
	Count       int                  `json:"count"`
}

// WatchedClient summarizes runtime observations for one AI client.
type WatchedClient struct {
	ClientID        string   `json:"client_id"`
	DisplayName     string   `json:"display_name"`
	PIDs            []int    `json:"pids,omitempty"`
	ExternalTargets []string `json:"external_targets,omitempty"`
	AlertCount      int      `json:"alert_count"`
}

// Summary aggregates runtime watch metrics and alert counts.
type Summary struct {
	ClientsWatched       int `json:"clients_watched"`
	PIDsObserved         int `json:"pids_observed"`
	PollCycles           int `json:"poll_cycles"`
	ProxyConnections     int `json:"proxy_connections,omitempty"`
	ExternalDestinations int `json:"external_destinations"`
	AlertsHigh           int `json:"alerts_high"`
	AlertsMedium         int `json:"alerts_medium"`
	AlertsLow            int `json:"alerts_low"`
}

// Report is the structured final output of `tagmark client watch`.
type Report struct {
	TagmarkVersion string          `json:"tagmark_version"`
	StartedAt      string          `json:"started_at"`
	EndedAt        string          `json:"ended_at"`
	OS             string          `json:"os"`
	Arch           string          `json:"arch"`
	DurationMS     int64           `json:"duration_ms"`
	Mode           string          `json:"mode"` // passive, proxy, passive+proxy
	ProxyAddr      string          `json:"proxy_addr,omitempty"`
	Summary        Summary         `json:"summary"`
	Clients        []WatchedClient `json:"clients,omitempty"`
	Alerts         []Alert         `json:"alerts,omitempty"`
	NotEvaluated   []string        `json:"not_evaluated,omitempty"`
}

// ExceedsThreshold reports whether any alert meets or exceeds threshold.
func (r *Report) ExceedsThreshold(threshold clientaudit.Severity) bool {
	if threshold == "" {
		return false
	}
	for _, a := range r.Alerts {
		if a.Severity.Meets(threshold) {
			return true
		}
	}
	return false
}
