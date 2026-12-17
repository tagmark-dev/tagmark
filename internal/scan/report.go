package scan

import "time"

// SchemaVersion is the version of the JSON report format.
const SchemaVersion = 1

// Report is the result of a scan. It holds metadata only: no secret value,
// no prompt text, no command text.
type Report struct {
	SchemaVersion int              `json:"schema_version"`
	Tool          ToolInfo         `json:"tool"`
	Fingerprint   KeyInfo          `json:"fingerprint"`
	Scanned       Scanned          `json:"scanned"`
	NotEvaluated  NotEvaluated     `json:"not_evaluated"`
	Summary       Summary          `json:"summary"`
	Repos         []Repo           `json:"repos"`
	Ignored       []IgnoredFinding `json:"ignored,omitempty"`
	LocalSettings *SettingsReport  `json:"local_settings,omitempty"`
}

// IgnoredFinding records a secret that matched an entry in ignore.toml during
// the scan so ignored findings remain auditable.
type IgnoredFinding struct {
	Fingerprint string   `json:"fingerprint"`
	Type        string   `json:"type"`
	Reason      string   `json:"reason,omitempty"`
	AddedAt     string   `json:"added_at,omitempty"`
	Repos       []string `json:"repos"`
	Occurrences int      `json:"occurrences"`
}

type ToolInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Rules     string `json:"rules"`
	RuleCount int    `json:"rule_count"`
}

// KeyInfo says how fingerprints were made. Fingerprints from reports with
// different key IDs cannot be compared.
type KeyInfo struct {
	Scheme string `json:"scheme"`
	KeyID  string `json:"key_id"`
}

type Scanned struct {
	Agent      string     `json:"agent"`
	Root       string     `json:"root"`
	Repos      int        `json:"repos"`
	Sessions   int        `json:"sessions"`
	Files      int        `json:"files"`
	Bytes      int64      `json:"bytes"`
	First      *time.Time `json:"first,omitempty"`
	Last       *time.Time `json:"last,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	// TextUnits counts the pieces of text scanned, by source. "other" is
	// text the parser could not tie to a tool call or to typed input.
	TextUnits map[string]int `json:"text_units"`
	// ToolCalls and ToolResults count what the parser recognised.
	// ToolResultsUnattributed were scanned, but their tool call was not
	// found, so their source shows as "other".
	ToolCalls               int `json:"tool_calls"`
	ToolResults             int `json:"tool_results"`
	ToolResultsUnattributed int `json:"tool_results_unattributed"`
	// ToolCallsWithoutResult counts calls with no recognised result, by
	// tool name (MCP tools by server).
	ToolCallsWithoutResult map[string]int `json:"tool_calls_without_result"`
}

// NotEvaluated lists what the scan could not look at. None of it is known
// to be free of secrets.
type NotEvaluated struct {
	UnparseableLines  int `json:"unparseable_lines"`
	UnreadableFiles   int `json:"unreadable_files"`
	UnreadableFolders int `json:"unreadable_folders"`
	SetAsideCopies    int `json:"set_aside_copies_skipped"`
	// SessionsWithoutText are sessions where no typed input, tool call or
	// tool result was recognised. Nothing can be said about them.
	SessionsWithoutText int `json:"sessions_without_text"`
	// SessionsMissingToolResults made tool calls, but no tool result was
	// recognised. Tool results are where most secrets appear, so these
	// sessions are not counted as evaluated.
	SessionsMissingToolResults int    `json:"sessions_missing_tool_results"`
	IgnoredSecrets             int    `json:"ignored_secrets,omitempty"`
	Note                       string `json:"note"`
}

type Summary struct {
	UniqueSecrets     int    `json:"unique_secrets"`
	SessionsAffected  int    `json:"sessions_affected"`
	SessionsTotal     int    `json:"sessions_total"`
	SessionsEvaluated int    `json:"sessions_evaluated"`
	Occurrences       int    `json:"occurrences"`
	PublicByDesign    int    `json:"public_by_design"`
	Ignored           int    `json:"ignored,omitempty"`
	Liveness          string `json:"liveness"`
}

type Repo struct {
	// Name is the repository identifier (origin or main working tree when
	// present on disk), or the working directory / transcript folder name.
	Name string `json:"name"`
	// Folder is the primary transcript folder name; Folders lists all
	// transcript folders that rolled up into this repo when there is more
	// than one (for example, worktrees and subfolders).
	Folder                     string    `json:"folder"`
	Folders                    []string  `json:"folders,omitempty"`
	SessionsTotal              int       `json:"sessions_total"`
	SessionsAffected           int       `json:"sessions_affected"`
	SessionsWithoutText        int       `json:"sessions_without_text"`
	SessionsMissingToolResults int       `json:"sessions_missing_tool_results"`
	Fix                        *Fix      `json:"fix,omitempty"`
	NearMisses                 []Finding `json:"near_misses"`
	PublicByDesign             []Finding `json:"public_by_design"`
}

// Fix is the one suggested change for a repo.
type Fix struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Finding is one unique secret in one repo.
type Finding struct {
	Fingerprint string   `json:"fingerprint"`
	Type        string   `json:"type"`
	Rules       []string `json:"rules"`
	Sources     []string `json:"sources"`
	Files       []string `json:"files,omitempty"`
	MCPServers  []string `json:"mcp_servers,omitempty"`
	Sessions    int      `json:"sessions"`
	SessionIDs  []string `json:"session_ids"`
	Occurrences int      `json:"occurrences"`
	FirstSeen   string   `json:"first_seen,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
	// Expiry is set for JSON Web Tokens: "expired", "not_expired",
	// "no_expiry" or "unknown". Read from the token, offline.
	Expiry string `json:"expiry,omitempty"`
}

// SettingsReport describes secrets found in a repository's local Claude Code
// settings file (.claude/settings.local.json). It is reported separately from
// transcripts because local settings are a repository/git-exposure surface
// rather than text confirmed to have been sent to a model provider.
type SettingsReport struct {
	Path           string            `json:"path"`
	GitStatus      string            `json:"git_status"` // "tracked", "untracked", "not_git", "unknown"
	Unreadable     bool              `json:"unreadable,omitempty"`
	Unparseable    bool              `json:"unparseable,omitempty"`
	NearMisses     []SettingsFinding `json:"near_misses"`
	PublicByDesign []SettingsFinding `json:"public_by_design"`
	Fix            *Fix              `json:"fix,omitempty"`
}

// SettingsFinding is one unique secret found in .claude/settings.local.json.
type SettingsFinding struct {
	Fingerprint string   `json:"fingerprint"`
	Type        string   `json:"type"`
	Rules       []string `json:"rules"`
	Keys        []string `json:"keys"`
	Occurrences int      `json:"occurrences"`
	Expiry      string   `json:"expiry,omitempty"`
}
