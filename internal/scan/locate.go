package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/transcript"
)

// MinLocatePrefix is the shortest fingerprint prefix accepted by Locate.
const MinLocatePrefix = 6

// LocateReport holds the transcript file and line locations for one or more
// queried fingerprint prefixes (or all findings). Unless IncludeContext is
// requested, it carries metadata only; when IncludeContext is true, Context
// carries a short single-line snippet with every matched secret replaced by
// [REDACTED].
type LocateReport struct {
	SchemaVersion  int                `json:"schema_version"`
	Tool           ToolInfo           `json:"tool"`
	Fingerprint    KeyInfo            `json:"fingerprint"`
	Query          string             `json:"query"`
	All            bool               `json:"all,omitempty"`
	IncludeContext bool               `json:"include_context,omitempty"`
	DurationMS     int64              `json:"duration_ms,omitempty"`
	Matched        []string           `json:"matched_fingerprints"`
	Locations      []Location         `json:"locations"`
	NotEvaluated   LocateNotEvaluated `json:"not_evaluated"`
}

// LocateNotEvaluated lists what Locate could not inspect.
type LocateNotEvaluated struct {
	UnparseableLines   int  `json:"unparseable_lines"`
	UnreadableFiles    int  `json:"unreadable_files"`
	UnreadableFolders  int  `json:"unreadable_folders"`
	UnreadableSettings bool `json:"unreadable_settings,omitempty"`
	UnreadableConfigs  int  `json:"unreadable_configs,omitempty"`
	IgnoredSecrets     int  `json:"ignored_secrets,omitempty"`
}

// Location is one file and 1-based line number where a fingerprinted secret
// appeared.
type Location struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Expiry      string `json:"expiry,omitempty"`
	Public      bool   `json:"public,omitempty"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	SessionID   string `json:"session_id,omitempty"`
	Source      string `json:"source"`
	FilePath    string `json:"file_path,omitempty"`
	MCPServer   string `json:"mcp_server,omitempty"`
	Occurrences int    `json:"occurrences"`
	Time        string `json:"time,omitempty"`
	Claims      string `json:"claims,omitempty"`
	Context     string `json:"context,omitempty"`
}

// ValidFingerprintPrefix checks that q is a hex fingerprint prefix of at
// least MinLocatePrefix characters (and at most 64).
func ValidFingerprintPrefix(q string) (string, error) {
	q = strings.ToLower(strings.TrimSpace(q))
	if len(q) < MinLocatePrefix || len(q) > 64 {
		return "", fmt.Errorf("fingerprint prefix must be %d to 64 hex characters", MinLocatePrefix)
	}
	for i := 0; i < len(q); i++ {
		c := q[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("fingerprint prefix must be hex characters")
		}
	}
	return q, nil
}

// ParseLocateQuery parses a --locate value: either "all" or one or more
// comma-separated hex fingerprint prefixes.
func ParseLocateQuery(q string) (all bool, prefixes []string, err error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return false, nil, fmt.Errorf("expected \"all\" or a %d to 64 hex character fingerprint prefix", MinLocatePrefix)
	}
	if strings.EqualFold(q, "all") {
		return true, nil, nil
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(q, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false, nil, fmt.Errorf("empty fingerprint prefix in list")
		}
		p, err := ValidFingerprintPrefix(part)
		if err != nil {
			return false, nil, err
		}
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 {
		return false, nil, fmt.Errorf("expected \"all\" or a %d to 64 hex character fingerprint prefix", MinLocatePrefix)
	}
	return false, prefixes, nil
}

type locateFilter struct {
	all      bool
	prefixes []string
}

func (f locateFilter) match(fp string) bool {
	if f.all {
		return true
	}
	for _, p := range f.prefixes {
		if strings.HasPrefix(fp, p) {
			return true
		}
	}
	return false
}

type locKey struct {
	fp        string
	file      string
	line      int
	source    string
	filePath  string
	mcpServer string
}

type rawLoc struct {
	loc  Location
	rank int
}

type mergedLoc struct {
	loc     Location
	typ     string
	typRank int
	pubTyp  string
	pubRank int
	private bool
}

func (m *mergedLoc) addType(typ string, rank int, public bool) {
	if public {
		if rank < m.pubRank || (rank == m.pubRank && (m.pubTyp == "" || typ < m.pubTyp)) {
			m.pubTyp, m.pubRank = typ, rank
		}
		return
	}
	m.private = true
	if rank < m.typRank || (rank == m.typRank && (m.typ == "" || typ < m.typ)) {
		m.typ, m.typRank = typ, rank
	}
}

func (m *mergedLoc) finalize() Location {
	out := m.loc
	if m.private {
		out.Type = m.typ
		out.Public = false
	} else {
		out.Type = m.pubTyp
		out.Public = true
	}
	return out
}

// Locate finds every file and 1-based line number under opts.Root (and
// .claude/settings.local.json when opts.RepoDir is set) matching query ("all"
// or comma-separated hex fingerprint prefixes), without printing or storing
// any secret value.
func Locate(ctx context.Context, opts Options, query string) (*LocateReport, error) {
	if opts.Rules == nil {
		return nil, fmt.Errorf("locate: no rules")
	}
	all, prefixes, err := ParseLocateQuery(query)
	if err != nil {
		return nil, fmt.Errorf("locate: %w", err)
	}
	start := time.Now()
	now := opts.Now
	if now.IsZero() {
		now = start
	}
	filter := locateFilter{all: all, prefixes: prefixes}
	normalizedQuery := "all"
	if !all {
		normalizedQuery = strings.Join(prefixes, ",")
	}

	disc, claudeProjects, _, _, err := discoverAll(opts)
	if err != nil {
		return nil, fmt.Errorf("locate: %w", err)
	}

	type ljob struct {
		projIdx   int
		sessionID string
		path      string
		size      int64
	}
	type lres struct {
		projIdx  int
		cwd      string
		badLines int
		err      error
		locs     []rawLoc
	}
	var jobs []ljob
	for pi, p := range disc.Projects {
		for _, s := range p.Sessions {
			for _, f := range s.Files {
				var sz int64
				if info, err := os.Stat(f); err == nil {
					sz = info.Size()
				}
				jobs = append(jobs, ljob{projIdx: pi, sessionID: s.ID, path: f, size: sz})
			}
		}
	}
	// Schedule largest transcripts first (LPT) so giant sessions don't stall
	// the tail of the worker pool.
	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].size != jobs[j].size {
			return jobs[i].size > jobs[j].size
		}
		return jobs[i].path < jobs[j].path
	})

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	jobCh := make(chan ljob)
	resCh := make(chan lres, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := opts.Rules.NewScanner()
			pathOK := map[string]bool{}
			for j := range jobCh {
				locs, stats, scanErr := locateFile(j.path, j.sessionID, filter, opts.Context, now, sc, opts.Key, pathOK)
				resCh <- lres{
					projIdx:  j.projIdx,
					cwd:      stats.Cwd,
					badLines: stats.BadLines,
					err:      scanErr,
					locs:     locs,
				}
			}
		}()
	}
	go func() {
		defer close(jobCh)
		for _, j := range jobs {
			select {
			case jobCh <- j:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(resCh) }()

	// Aggregate CWDs and results per project so subagent files without cwd
	// still benefit from project-wide folder redaction.
	projCWDs := make([]map[string]int, len(disc.Projects))
	projLocs := make([][]rawLoc, len(disc.Projects))
	notEval := LocateNotEvaluated{UnreadableFolders: disc.Unreadable}
	for res := range resCh {
		if res.err != nil {
			notEval.UnreadableFiles++
		}
		notEval.UnparseableLines += res.badLines
		if res.cwd != "" {
			if projCWDs[res.projIdx] == nil {
				projCWDs[res.projIdx] = map[string]int{}
			}
			projCWDs[res.projIdx][res.cwd]++
		}
		if len(res.locs) > 0 {
			projLocs[res.projIdx] = append(projLocs[res.projIdx], res.locs...)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	clean := newRedactor(opts.Rules.NewScanner())
	safeRoot := clean.label(tilde(opts.Root, opts.Home))
	byKey := map[locKey]*mergedLoc{}
	matched := set{}
	ignoredFPs := set{}
	keyID := opts.Key.ID()
	var activeIgnore *IgnoreList
	if all && !opts.IncludeIgnored {
		activeIgnore = opts.Ignore
	}

	mergeOne := func(rl rawLoc) {
		l := rl.loc
		if activeIgnore != nil && !l.Public && activeIgnore.Match(l.Fingerprint, keyID) != nil {
			ignoredFPs.add(l.Fingerprint)
			return
		}
		matched.add(l.Fingerprint)
		k := locKey{
			fp:        l.Fingerprint,
			file:      l.File,
			line:      l.Line,
			source:    l.Source,
			filePath:  l.FilePath,
			mcpServer: l.MCPServer,
		}
		cur := byKey[k]
		if cur == nil {
			cur = &mergedLoc{loc: l, typRank: 99, pubRank: 99}
			byKey[k] = cur
		} else {
			cur.loc.Occurrences += l.Occurrences
			if cur.loc.Time == "" || (l.Time != "" && l.Time < cur.loc.Time) {
				cur.loc.Time = l.Time
			}
			if cur.loc.Context == "" && l.Context != "" {
				cur.loc.Context = l.Context
			}
			if cur.loc.Claims == "" && l.Claims != "" {
				cur.loc.Claims = l.Claims
			}
			if cur.loc.Expiry == "" && l.Expiry != "" {
				cur.loc.Expiry = l.Expiry
			}
		}
		cur.addType(l.Type, rl.rank, l.Public)
	}

	for pi, p := range disc.Projects {
		if len(projLocs[pi]) == 0 {
			continue
		}
		safeFolder := ""
		if pi < claudeProjects && p.Folder != "" {
			safeFolder = clean.folder(p.Folder, projCWDs[pi])
		}
		for _, rl := range projLocs[pi] {
			if pi < claudeProjects {
				rl.loc.File = redactProjectFilePath(rl.loc.File, opts.Root, safeRoot, p.Folder, safeFolder, opts.Home, clean)
			} else {
				rl.loc.File = clean.label(tilde(rl.loc.File, opts.Home))
			}
			rl.loc.SessionID = clean.label(rl.loc.SessionID)
			rl.loc.MCPServer = clean.label(rl.loc.MCPServer)
			if rl.loc.Claims != "" {
				rl.loc.Claims = clean.label(rl.loc.Claims)
			}
			mergeOne(rl)
		}
	}

	if opts.RepoDir != "" {
		settingsLocs, unreadable := locateLocalSettings(opts, filter, now, opts.Rules.NewScanner(), clean)
		notEval.UnreadableSettings = unreadable
		for _, rl := range settingsLocs {
			if rl.loc.Claims != "" {
				rl.loc.Claims = clean.label(rl.loc.Claims)
			}
			mergeOne(rl)
		}
	}
	if postureLocs, unreadableConfigs := locatePostureConfigs(opts, filter, now, opts.Rules.NewScanner(), clean); len(postureLocs) > 0 || unreadableConfigs > 0 {
		notEval.UnreadableConfigs = unreadableConfigs
		for _, rl := range postureLocs {
			if rl.loc.Claims != "" {
				rl.loc.Claims = clean.label(rl.loc.Claims)
			}
			mergeOne(rl)
		}
	}

	notEval.IgnoredSecrets = len(ignoredFPs)

	locs := make([]Location, 0, len(byKey))
	for _, m := range byKey {
		locs = append(locs, m.finalize())
	}
	sort.Slice(locs, func(i, j int) bool {
		if locs[i].File != locs[j].File {
			return locs[i].File < locs[j].File
		}
		if locs[i].Line != locs[j].Line {
			return locs[i].Line < locs[j].Line
		}
		if locs[i].Source != locs[j].Source {
			return locs[i].Source < locs[j].Source
		}
		if locs[i].FilePath != locs[j].FilePath {
			return locs[i].FilePath < locs[j].FilePath
		}
		if locs[i].MCPServer != locs[j].MCPServer {
			return locs[i].MCPServer < locs[j].MCPServer
		}
		return locs[i].Fingerprint < locs[j].Fingerprint
	})

	return &LocateReport{
		SchemaVersion:  SchemaVersion,
		Tool:           makeToolInfo(opts),
		Fingerprint:    KeyInfo{Scheme: fingerprint.Scheme, KeyID: opts.Key.ID()},
		Query:          normalizedQuery,
		All:            all,
		IncludeContext: opts.Context,
		DurationMS:     time.Since(start).Milliseconds(),
		Matched:        matched.sorted(),
		Locations:      locs,
		NotEvaluated:   notEval,
	}, nil
}

// redactProjectFilePath replaces the exact project-folder segment of filePath
// with safeFolder and redacts every remaining segment.
func redactProjectFilePath(filePath, root, safeRoot, folder, safeFolder, home string, clean *redactor) string {
	if rel, err := filepath.Rel(root, filePath); err == nil && !strings.HasPrefix(rel, "..") {
		slashRel := filepath.ToSlash(rel)
		if folder != "" && safeFolder != "" {
			if slashRel == folder {
				slashRel = safeFolder
			} else if strings.HasPrefix(slashRel, folder+"/") {
				slashRel = safeFolder + slashRel[len(folder):]
			}
		}
		joined := strings.TrimRight(filepath.ToSlash(safeRoot), "/") + "/" + clean.label(slashRel)
		return filepath.FromSlash(joined)
	}
	return clean.label(tilde(filePath, home))
}

func locateFile(filePath, sessionID string, filter locateFilter, includeCtx bool, now time.Time, sc *rules.Scanner, key fingerprint.Key, pathOK map[string]bool) ([]rawLoc, transcript.FileStats, error) {
	var out []rawLoc
	stats, err := transcript.ScanFile(filePath, func(u transcript.Unit) {
		ms := sc.Find(u.Text, u.FilePath)
		forEachGroupedMatch(ms, u.Text, key, func(fp string, p rules.Match, _ []rules.Match) {
			if !filter.match(fp) {
				return
			}
			loc := Location{
				Fingerprint: fp,
				Type:        p.Type,
				Public:      p.Public,
				File:        filePath,
				Line:        u.Line,
				SessionID:   sessionID,
				Source:      string(u.Source),
				MCPServer:   u.MCPServer,
				Occurrences: 1,
			}
			if p.JWT != nil {
				loc.Expiry = jwtExpiry(p.JWT.Parsed, p.JWT.Exp, now)
				if includeCtx {
					loc.Claims = rules.SafeJWTClaims(u.Text[p.Start:p.End], now)
				}
			}
			if includeCtx {
				loc.Context = extractRedactedContext(u.Text, p.Start, p.End, sc)
			}
			if u.FilePath != "" {
				ok, known := pathOK[u.FilePath]
				if !known {
					ok = isPathSafe(sc, u.FilePath)
					pathOK[u.FilePath] = ok
				}
				if ok {
					loc.FilePath = u.FilePath
				}
			}
			if !u.Time.IsZero() {
				loc.Time = u.Time.UTC().Format("2006-01-02")
			}
			out = append(out, rawLoc{loc: loc, rank: typeRank(p)})
		})
	})
	return out, stats, err
}

// extractRedactedContext returns a short single-line snippet around
// text[start:end] with the target match and every other rule-matched secret
// (including any partially-clipped secret overlapping the window edge)
// replaced by "[REDACTED]".
func extractRedactedContext(text string, start, end int, sc *rules.Scanner) string {
	if start < 0 || end < start || end > len(text) {
		return ""
	}
	const margin = 48
	const scanPad = 256

	// Restrict to the single line holding the match.
	lineStart := strings.LastIndexByte(text[:start], '\n') + 1
	lineEnd := len(text)
	if nl := strings.IndexByte(text[end:], '\n'); nl >= 0 {
		lineEnd = end + nl
	}
	// Trim trailing \r on CRLF lines.
	if lineEnd > lineStart && text[lineEnd-1] == '\r' {
		lineEnd--
	}

	winStart := start - margin
	if winStart < lineStart {
		winStart = lineStart
	}
	for winStart < start && !utf8.RuneStart(text[winStart]) {
		winStart++
	}
	winEnd := end + margin
	if winEnd > lineEnd {
		winEnd = lineEnd
	}
	for winEnd > end && winEnd < len(text) && !utf8.RuneStart(text[winEnd]) {
		winEnd--
	}

	// Scan a wider slice on the same line so a secret partially clipped at
	// winStart or winEnd is still recognised and redacted completely.
	scanStart := winStart - scanPad
	if scanStart < lineStart {
		scanStart = lineStart
	}
	scanEnd := winEnd + scanPad
	if scanEnd > lineEnd {
		scanEnd = lineEnd
	}
	wide := text[scanStart:scanEnd]

	rawSpans := [][2]int{{start - scanStart, end - scanStart}}
	for _, m := range sc.Find(wide, "") {
		rawSpans = append(rawSpans, [2]int{m.Start, m.End})
	}
	if alt := replacePathDelims(wide); alt != wide {
		for _, m := range sc.Find(alt, "") {
			rawSpans = append(rawSpans, [2]int{m.Start, m.End})
		}
	}

	winOff := winStart - scanStart
	winLen := winEnd - winStart
	var spans [][2]int
	for _, sp := range rawSpans {
		s, e := sp[0]-winOff, sp[1]-winOff
		if e <= 0 || s >= winLen {
			continue
		}
		if s < 0 {
			s = 0
		}
		if e > winLen {
			e = winLen
		}
		spans = append(spans, [2]int{s, e})
	}

	snippet := cutWith(text[winStart:winEnd], spans, "[REDACTED]")
	snippet = collapseSnippetWhitespace(snippet)
	if winStart > lineStart {
		snippet = "…" + snippet
	}
	if winEnd < lineEnd {
		snippet += "…"
	}
	return snippet
}

func cutWith(s string, spans [][2]int, repl string) string {
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	at := 0
	for i, sp := range spans {
		if i == 0 || sp[0] > at {
			b.WriteString(s[at:sp[0]])
			b.WriteString(repl)
		}
		if sp[1] > at {
			at = sp[1]
		}
	}
	b.WriteString(s[at:])
	return b.String()
}

func collapseSnippetWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == ' ' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteByte(c)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}
