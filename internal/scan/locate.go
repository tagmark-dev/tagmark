package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/transcript"
)

// MinLocatePrefix is the shortest fingerprint prefix accepted by Locate.
const MinLocatePrefix = 6

// LocateReport holds the transcript file and line locations for a queried
// fingerprint prefix. It carries metadata only: never a secret value or text
// excerpt.
type LocateReport struct {
	SchemaVersion int                `json:"schema_version"`
	Tool          ToolInfo           `json:"tool"`
	Fingerprint   KeyInfo            `json:"fingerprint"`
	Query         string             `json:"query"`
	Matched       []string           `json:"matched_fingerprints"`
	Locations     []Location         `json:"locations"`
	NotEvaluated  LocateNotEvaluated `json:"not_evaluated"`
}

// LocateNotEvaluated lists what Locate could not inspect.
type LocateNotEvaluated struct {
	UnparseableLines   int  `json:"unparseable_lines"`
	UnreadableFiles    int  `json:"unreadable_files"`
	UnreadableFolders  int  `json:"unreadable_folders"`
	UnreadableSettings bool `json:"unreadable_settings,omitempty"`
}

// Location is one file and 1-based line number where a fingerprinted secret
// appeared.
type Location struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Public      bool   `json:"public,omitempty"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	SessionID   string `json:"session_id,omitempty"`
	Source      string `json:"source"`
	FilePath    string `json:"file_path,omitempty"`
	MCPServer   string `json:"mcp_server,omitempty"`
	Occurrences int    `json:"occurrences"`
	Time        string `json:"time,omitempty"`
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
// .claude/settings.local.json when opts.RepoDir is set) matching a fingerprint
// prefix, without printing or storing any secret value.
func Locate(ctx context.Context, opts Options, prefix string) (*LocateReport, error) {
	if opts.Rules == nil {
		return nil, fmt.Errorf("locate: no rules")
	}
	q, err := ValidFingerprintPrefix(prefix)
	if err != nil {
		return nil, fmt.Errorf("locate: %w", err)
	}
	disc, err := transcript.Discover(opts.Root)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Errorf("locate: read %s: %w", newRedactor(opts.Rules.NewScanner()).label(opts.Root), err)
	}

	type ljob struct {
		projIdx   int
		sessionID string
		path      string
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
				jobs = append(jobs, ljob{projIdx: pi, sessionID: s.ID, path: f})
			}
		}
	}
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
				locs, stats, scanErr := locateFile(j.path, j.sessionID, q, sc, opts.Key, pathOK)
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

	mergeOne := func(rl rawLoc) {
		l := rl.loc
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
		}
		cur.addType(l.Type, rl.rank, l.Public)
	}

	for pi, p := range disc.Projects {
		if len(projLocs[pi]) == 0 {
			continue
		}
		safeFolder := ""
		if p.Folder != "" {
			safeFolder = clean.folder(p.Folder, projCWDs[pi])
		}
		for _, rl := range projLocs[pi] {
			rl.loc.File = redactProjectFilePath(rl.loc.File, opts.Root, safeRoot, p.Folder, safeFolder, opts.Home, clean)
			rl.loc.SessionID = clean.label(rl.loc.SessionID)
			rl.loc.MCPServer = clean.label(rl.loc.MCPServer)
			mergeOne(rl)
		}
	}

	if opts.RepoDir != "" {
		settingsLocs, unreadable := locateLocalSettings(opts, q, opts.Rules.NewScanner(), clean)
		notEval.UnreadableSettings = unreadable
		for _, rl := range settingsLocs {
			mergeOne(rl)
		}
	}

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
		SchemaVersion: SchemaVersion,
		Tool:          makeToolInfo(opts),
		Fingerprint:   KeyInfo{Scheme: fingerprint.Scheme, KeyID: opts.Key.ID()},
		Query:         q,
		Matched:       matched.sorted(),
		Locations:     locs,
		NotEvaluated:  notEval,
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

func locateFile(filePath, sessionID, prefix string, sc *rules.Scanner, key fingerprint.Key, pathOK map[string]bool) ([]rawLoc, transcript.FileStats, error) {
	var out []rawLoc
	stats, err := transcript.ScanFile(filePath, func(u transcript.Unit) {
		ms := sc.Find(u.Text, u.FilePath)
		forEachGroupedMatch(ms, u.Text, key, func(fp string, p rules.Match, _ []rules.Match) {
			if !strings.HasPrefix(fp, prefix) {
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
