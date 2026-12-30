// Package clientaudit inspects installed AI desktop applications and CLIs,
// records local metadata baselines, and diffs subsequent versions for
// high-signal client-layer changes (encrypted/high-entropy blobs, Wasm and
// native binaries, macOS entitlements and privacy strings, and newly
// introduced URLs or API paths).
//
// Everything runs strictly offline with zero network imports; no user data,
// prompts, source code or secrets ever leave the machine or enter snapshots.
package clientaudit

import (
	"fmt"
	"strings"
)

// SchemaVersion is the on-disk snapshot format version.
const SchemaVersion = 1

// Severity ranks finding importance.
type Severity string

const (
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// ParseSeverity parses a CLI severity threshold ("low", "medium", "high").
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow, nil
	case "medium":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected low, medium, or high)", s)
	}
}

// Rank returns a comparable numeric rank (low=1, medium=2, high=3).
func (s Severity) Rank() int {
	switch s {
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Meets reports whether s is at least as severe as threshold.
func (s Severity) Meets(threshold Severity) bool {
	return s.Rank() >= threshold.Rank() && threshold.Rank() > 0
}

// ClientKind describes the packaging shape of an audited AI client.
type ClientKind string

const (
	KindAppBundle  ClientKind = "app_bundle"
	KindCLIPackage ClientKind = "cli_package"
	KindCLIBinary  ClientKind = "cli_binary"
	KindDirectory  ClientKind = "directory"
)

// Target describes one discovered or user-specified AI client installation.
type Target struct {
	ID              string
	DisplayName     string
	Kind            ClientKind
	Path            string // display/discovered path
	ResolvedPath    string // symlink-resolved canonical path
	FirstPartyHosts []string
}

// SignatureInfo records macOS code signing metadata and entitlements.
type SignatureInfo struct {
	Evaluated    bool              `json:"evaluated"`
	Signed       bool              `json:"signed,omitempty"`
	Identifier   string            `json:"identifier,omitempty"`
	TeamID       string            `json:"team_id,omitempty"`
	CDHash       string            `json:"cdhash,omitempty"`
	Flags        []string          `json:"flags,omitempty"`
	Entitlements map[string]string `json:"entitlements,omitempty"`
}

// Artifact records metadata for a tracked binary, native module, Wasm file,
// or opaque/high-entropy blob. Never stores file contents.
type Artifact struct {
	Path    string  `json:"path"`
	SHA256  string  `json:"sha256"`
	Size    int64   `json:"size"`
	Kind    string  `json:"kind"` // blob, wasm, native, binary
	Entropy float64 `json:"entropy"`
	Magic   string  `json:"magic,omitempty"`
	InASAR  bool    `json:"in_asar,omitempty"`
	Benign  bool    `json:"benign,omitempty"`
}

// Endpoint records a canonicalized URL or relative API path discovered in
// client resources. Userinfo, query strings and fragments are stripped.
type Endpoint struct {
	Value   string   `json:"value"`
	Kind    string   `json:"kind"` // "url" or "path"
	Host    string   `json:"host,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

// SnapshotStats summarizes what a snapshot inspected.
type SnapshotStats struct {
	ASARFiles        int `json:"asar_files,omitempty"`
	FilesScanned     int `json:"files_scanned"`
	ArtifactsTracked int `json:"artifacts_tracked"`
	OpaqueBlobs      int `json:"opaque_blobs"`
	WasmModules      int `json:"wasm_modules"`
	NativeModules    int `json:"native_modules"`
	Entitlements     int `json:"entitlements"`
	PrivacyKeys      int `json:"privacy_keys"`
	Endpoints        int `json:"endpoints"`
}

// Snapshot is the persisted baseline for one installed client.
type Snapshot struct {
	SchemaVersion int                 `json:"schema_version"`
	CapturedAt    string              `json:"captured_at"`
	ClientID      string              `json:"client_id"`
	DisplayName   string              `json:"display_name"`
	Kind          ClientKind          `json:"kind"`
	InstallPath   string              `json:"install_path"`
	Version       string              `json:"version,omitempty"`
	OS            string              `json:"os"`
	Arch          string              `json:"arch"`
	Signature     SignatureInfo       `json:"signature"`
	PlistPrivacy  map[string]string   `json:"plist_privacy,omitempty"`
	Artifacts     map[string]Artifact `json:"artifacts,omitempty"`
	Endpoints     []Endpoint          `json:"endpoints,omitempty"`
	Stats         SnapshotStats       `json:"stats"`
	NotEvaluated  []string            `json:"not_evaluated,omitempty"`
}

// Finding is a single diff finding or standalone baseline observation.
type Finding struct {
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Scope    string   `json:"scope"` // "diff" or "baseline"
	Target   string   `json:"target"`
	Detail   string   `json:"detail"`
}

// ClientResult is the audit outcome for one discovered client.
type ClientResult struct {
	ClientID             string        `json:"client_id"`
	DisplayName          string        `json:"display_name"`
	Kind                 ClientKind    `json:"kind"`
	InstallPath          string        `json:"install_path"`
	Version              string        `json:"version,omitempty"`
	PreviousVersion      string        `json:"previous_version,omitempty"`
	Status               string        `json:"status"` // baseline_created, unchanged, changed, baseline_updated, error
	BaselineCapturedAt   string        `json:"baseline_captured_at,omitempty"`
	Findings             []Finding     `json:"findings,omitempty"`
	BaselineObservations []Finding     `json:"baseline_observations,omitempty"`
	Stats                SnapshotStats `json:"stats"`
	NotEvaluated         []string      `json:"not_evaluated,omitempty"`
	Error                string        `json:"error,omitempty"`
}

// Summary aggregates counts across all audited clients.
type Summary struct {
	ClientsDiscovered int `json:"clients_discovered"`
	ClientsChanged    int `json:"clients_changed"`
	ClientsUnchanged  int `json:"clients_unchanged"`
	BaselinesCreated  int `json:"baselines_created"`
	BaselinesUpdated  int `json:"baselines_updated"`
	Errors            int `json:"errors"`
	FindingsHigh      int `json:"findings_high"`
	FindingsMedium    int `json:"findings_medium"`
	FindingsLow       int `json:"findings_low"`
	BaselineObsHigh   int `json:"baseline_obs_high"`
	BaselineObsMedium int `json:"baseline_obs_medium"`
	BaselineObsLow    int `json:"baseline_obs_low"`
}

// Report is the top-level output of `tagmark client audit`.
type Report struct {
	TagmarkVersion string         `json:"tagmark_version"`
	GeneratedAt    string         `json:"generated_at"`
	OS             string         `json:"os"`
	Arch           string         `json:"arch"`
	DurationMS     int64          `json:"duration_ms"`
	BaselineDir    string         `json:"baseline_dir"`
	Summary        Summary        `json:"summary"`
	Clients        []ClientResult `json:"clients"`
	NotEvaluated   []string       `json:"not_evaluated,omitempty"`
}

// ExceedsThreshold reports whether any diff finding (or baseline observation
// when includeBaseline is true) meets or exceeds threshold.
func (r *Report) ExceedsThreshold(threshold Severity, includeBaseline bool) bool {
	if threshold == "" {
		return false
	}
	for _, c := range r.Clients {
		for _, f := range c.Findings {
			if f.Severity.Meets(threshold) {
				return true
			}
		}
		if includeBaseline {
			for _, f := range c.BaselineObservations {
				if f.Severity.Meets(threshold) {
					return true
				}
			}
		}
	}
	return false
}
