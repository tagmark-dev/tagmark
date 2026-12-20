// Package scan runs the near-miss scan: it reads transcripts, fingerprints
// every secret found, and groups the unique secrets by repo.
//
// A secret value exists only as a substring of transcript text inside a
// worker; it is hashed at once and nothing but the hash is kept.
package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/transcript"
)

// Options configures Run.
type Options struct {
	Root      string
	CodexRoot string
	Key       fingerprint.Key
	Rules   *rules.Set
	Workers int       // 0 means one per CPU
	Now     time.Time // zero means time.Now()
	Version string
	// Home, when set, is shown as "~" in repo names.
	Home string
	// RepoDir, when set, checks <RepoDir>/.claude/settings.local.json (or
	// the enclosing git working tree root) and repo agent/MCP configs.
	RepoDir string
	// ClaudeConfigDir and CodexHome override the default user config
	// directories (~/.claude and ~/.codex) when set.
	ClaudeConfigDir string
	CodexHome       string
	// Context, when true during Locate, includes a single-line redacted
	// context snippet around each match and allowlisted JWT structural claims.
	Context bool
	// Ignore lists auditable fingerprints to exclude from near-miss counts
	// unless IncludeIgnored is true.
	Ignore *IgnoreList
	// IncludeIgnored bypasses Ignore so every finding is reported.
	IncludeIgnored bool
}

// Rules that wrap another credential (a curl command carrying a token). When
// one overlaps a provider-specific match, the specific one names the finding.
var wrapperRules = map[string]bool{"curl-auth-header": true, "curl-auth-user": true}

type set map[string]struct{}

func (s set) add(v string) {
	if v != "" {
		s[v] = struct{}{}
	}
}

func (s set) sorted() []string {
	out := make([]string, 0, len(s))
	for v := range s {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// hit accumulates everything known about one fingerprint. Merging is
// order-independent, so results do not depend on worker scheduling.
type hit struct {
	typ     string
	typRank int
	// pubTyp names the key where it was public by design; typ names it
	// everywhere else. private is set once any occurrence was not public.
	pubTyp   string
	pubRank  int
	private  bool
	rules    set
	sources  set
	files    set
	servers  set
	sessions set
	occ      int
	first    time.Time
	last     time.Time
	jwt      bool
	jwtOK    bool
	jwtExp   int64
}

func newHit() *hit {
	return &hit{typRank: 99, pubRank: 99, rules: set{}, sources: set{}, files: set{}, servers: set{}, sessions: set{}}
}

// setType records what one occurrence was called. A name that says "public"
// is kept apart, so it never labels a near miss.
func (h *hit) setType(typ string, rank int, public bool) {
	if public {
		if rank < h.pubRank || (rank == h.pubRank && typ < h.pubTyp) {
			h.pubTyp, h.pubRank = typ, rank
		}
		return
	}
	h.private = true
	if rank < h.typRank || (rank == h.typRank && typ < h.typ) {
		h.typ, h.typRank = typ, rank
	}
}

// public reports whether every occurrence was public by design. Some keys
// are public only in context (a Google API key inside a Firebase web
// config). One copy found anywhere else is a near miss: the context that
// excused the first copy says nothing about why the second is there.
func (h *hit) public() bool { return !h.private }

// name is the type to report.
func (h *hit) name() string {
	if h.private {
		return h.typ
	}
	return h.pubTyp
}

func (h *hit) seen(t time.Time) {
	if t.IsZero() {
		return
	}
	if h.first.IsZero() || t.Before(h.first) {
		h.first = t
	}
	if t.After(h.last) {
		h.last = t
	}
}

func (h *hit) merge(o *hit) {
	if o.pubTyp != "" {
		h.setType(o.pubTyp, o.pubRank, true)
	}
	if o.private {
		h.setType(o.typ, o.typRank, false)
	}
	for _, pair := range [][2]set{{h.rules, o.rules}, {h.sources, o.sources}, {h.files, o.files}, {h.servers, o.servers}, {h.sessions, o.sessions}} {
		for v := range pair[1] {
			pair[0][v] = struct{}{}
		}
	}
	h.occ += o.occ
	h.seen(o.first)
	h.seen(o.last)
	if o.jwt {
		h.jwt, h.jwtOK, h.jwtExp = true, o.jwtOK, o.jwtExp
	}
}

type job struct {
	proj, sess int
	path       string
	size       int64
}

type fileResult struct {
	job   job
	stats transcript.FileStats
	err   error
	hits  map[string]*hit
	units map[transcript.Source]int
}

// Run scans every session under opts.Root.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Rules == nil {
		return nil, fmt.Errorf("scan: no rules")
	}
	start := time.Now()
	now := opts.Now
	if now.IsZero() {
		now = start
	}
	disc, _, agentLabel, rootLabel, err := discoverAll(opts)
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}

	var jobs []job
	for pi, p := range disc.Projects {
		for si, s := range p.Sessions {
			for _, f := range s.Files {
				var sz int64
				if info, err := os.Stat(f); err == nil {
					sz = info.Size()
				}
				jobs = append(jobs, job{proj: pi, sess: si, path: f, size: sz})
			}
		}
	}
	// Schedule largest transcripts first (LPT) so one giant session does not
	// stall the worker pool tail after smaller files finish.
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

	jobCh := make(chan job)
	resCh := make(chan fileResult, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := opts.Rules.NewScanner()
			pathOK := map[string]bool{}
			for j := range jobCh {
				resCh <- scanFile(j, sc, opts.Key, pathOK)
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

	type repoAgg struct {
		hits    map[string]*hit
		cwds    map[string]int
		text    []int // per session: units tied to a tool call or typed input
		uses    []int // per session: tool calls recognised
		results []int // per session: tool results recognised
	}
	aggs := make([]repoAgg, len(disc.Projects))
	for i := range aggs {
		aggs[i] = repoAgg{hits: map[string]*hit{}, cwds: map[string]int{}, text: make([]int, len(disc.Projects[i].Sessions)),
			uses: make([]int, len(disc.Projects[i].Sessions)), results: make([]int, len(disc.Projects[i].Sessions))}
	}
	clean := newRedactor(opts.Rules.NewScanner())
	notEvalNote := "Sessions already deleted by Claude Code's transcript retention (cleanupPeriodDays, 30 days by default) " +
		"and sessions on other machines were not evaluated. Whether a secret is still live was not checked."
	switch agentLabel {
	case "codex":
		notEvalNote = "Deleted Codex sessions and sessions on other machines were not evaluated. Whether a secret is still live was not checked."
	case "claude-code, codex":
		notEvalNote = "Sessions already deleted by transcript retention (such as Claude Code's 30-day default) " +
			"and sessions on other machines were not evaluated. Whether a secret is still live was not checked."
	}
	rep := &Report{
		SchemaVersion: SchemaVersion,
		Tool:          makeToolInfo(opts),
		Fingerprint:   KeyInfo{Scheme: fingerprint.Scheme, KeyID: opts.Key.ID()},
		Scanned:       Scanned{Agent: agentLabel, Root: clean.label(rootLabel), Repos: len(disc.Projects), TextUnits: map[string]int{}, ToolCallsWithoutResult: map[string]int{}},
		NotEvaluated: NotEvaluated{
			UnreadableFolders: disc.Unreadable,
			SetAsideCopies:    disc.SetAside,
			Note:              notEvalNote,
		},
		Summary: Summary{Liveness: "not_checked"},
		Repos:   []Repo{},
	}

	var first, last time.Time
	for r := range resCh {
		rep.Scanned.Files++
		if r.err != nil {
			rep.NotEvaluated.UnreadableFiles++
		}
		rep.Scanned.Bytes += r.stats.Bytes
		rep.NotEvaluated.UnparseableLines += r.stats.BadLines
		if t := r.stats.First; !t.IsZero() && (first.IsZero() || t.Before(first)) {
			first = t
		}
		if t := r.stats.Last; t.After(last) {
			last = t
		}
		a := &aggs[r.job.proj]
		a.uses[r.job.sess] += r.stats.ToolUses
		a.results[r.job.sess] += r.stats.ToolResults
		rep.Scanned.ToolCalls += r.stats.ToolUses
		rep.Scanned.ToolResults += r.stats.ToolResults
		rep.Scanned.ToolResultsUnattributed += r.stats.ToolResultsUnmatched
		for name, n := range r.stats.Unanswered {
			rep.Scanned.ToolCallsWithoutResult[clean.label(name)] += n
		}
		for src, n := range r.units {
			rep.Scanned.TextUnits[string(src)] += n
			if src != transcript.Other {
				a.text[r.job.sess] += n
			}
		}
		if r.stats.Cwd != "" {
			a.cwds[r.stats.Cwd]++
		}
		sessionID := disc.Projects[r.job.proj].Sessions[r.job.sess].ID
		for fp, h := range r.hits {
			h.sessions.add(sessionID)
			if cur := a.hits[fp]; cur != nil {
				cur.merge(h)
			} else {
				a.hits[fp] = h
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !first.IsZero() {
		rep.Scanned.First, rep.Scanned.Last = &first, &last
	}

	type rollupGroup struct {
		name           string
		folders        set
		hits           map[string]*hit
		affected       set
		sessionsTotal  int
		withoutText    int
		missingResults int
	}
	groups := map[string]*rollupGroup{}
	var groupOrder []string

	for pi, p := range disc.Projects {
		a := &aggs[pi]
		cwd := mostCommon(a.cwds)
		folder := clean.folder(p.Folder, a.cwds)
		key, name, workTree, mainRoot := repoGroup(cwd, folder, opts.Home, clean)

		g := groups[key]
		if g == nil {
			g = &rollupGroup{name: name, folders: set{}, hits: map[string]*hit{}, affected: set{}}
			groups[key] = g
			groupOrder = append(groupOrder, key)
		}
		g.folders.add(folder)
		g.sessionsTotal += len(p.Sessions)
		rep.Scanned.Sessions += len(p.Sessions)
		for si, n := range a.text {
			switch {
			case n == 0:
				g.withoutText++
			case a.uses[si] > 0 && a.results[si] == 0:
				g.missingResults++
			}
		}
		for fp, h := range a.hits {
			normalizeFiles(h, workTree, mainRoot, cwd)
			if cur := g.hits[fp]; cur != nil {
				cur.merge(h)
			} else {
				g.hits[fp] = h
			}
		}
	}

	type ignoredAcc struct {
		entry IgnoreEntry
		typ   string
		repos set
		occ   int
	}
	ignoredByFP := map[string]*ignoredAcc{}
	recordIgnored := func(fp, typ, repoName string, occ int, entry *IgnoreEntry) {
		acc := ignoredByFP[fp]
		if acc == nil {
			acc = &ignoredAcc{entry: *entry, typ: typ, repos: set{}}
			ignoredByFP[fp] = acc
		}
		if acc.typ == "" {
			acc.typ = typ
		}
		acc.repos.add(repoName)
		acc.occ += occ
	}
	keyID := opts.Key.ID()
	activeIgnore := opts.Ignore
	if opts.IncludeIgnored {
		activeIgnore = nil
	}

	unique, affectedAll := set{}, 0
	for _, key := range groupOrder {
		g := groups[key]
		folders := g.folders.sorted()
		repo := Repo{
			Name:                       g.name,
			Folder:                     folders[0],
			SessionsTotal:              g.sessionsTotal,
			SessionsWithoutText:        g.withoutText,
			SessionsMissingToolResults: g.missingResults,
			NearMisses:                 []Finding{},
			PublicByDesign:             []Finding{},
		}
		if len(folders) > 1 {
			repo.Folders = folders
		}
		rep.NotEvaluated.SessionsMissingToolResults += repo.SessionsMissingToolResults
		rep.NotEvaluated.SessionsWithoutText += repo.SessionsWithoutText
		for fp, h := range g.hits {
			f := finding(fp, h, now, clean)
			if h.public() {
				repo.PublicByDesign = append(repo.PublicByDesign, f)
				rep.Summary.PublicByDesign++
				continue
			}
			if entry := activeIgnore.Match(fp, keyID); entry != nil {
				recordIgnored(fp, f.Type, repo.Name, h.occ, entry)
				continue
			}
			repo.NearMisses = append(repo.NearMisses, f)
			unique.add(fp)
			rep.Summary.Occurrences += h.occ
			for s := range h.sessions {
				g.affected.add(s)
			}
		}
		byRecency := func(fs []Finding) {
			sort.Slice(fs, func(i, j int) bool {
				if fs[i].Sessions != fs[j].Sessions {
					return fs[i].Sessions > fs[j].Sessions
				}
				return fs[i].Fingerprint < fs[j].Fingerprint
			})
		}
		byRecency(repo.NearMisses)
		byRecency(repo.PublicByDesign)
		repo.SessionsAffected = len(g.affected)
		affectedAll += len(g.affected)
		repo.Fix = chooseFix(repo.NearMisses)
		rep.Repos = append(rep.Repos, repo)
	}
	rep.Scanned.Repos = len(rep.Repos)
	sort.SliceStable(rep.Repos, func(i, j int) bool {
		a, b := rep.Repos[i], rep.Repos[j]
		if len(a.NearMisses) != len(b.NearMisses) {
			return len(a.NearMisses) > len(b.NearMisses)
		}
		return a.Name < b.Name
	})
	rep.Summary.UniqueSecrets = len(unique)
	rep.Summary.SessionsAffected = affectedAll
	rep.Summary.SessionsTotal = rep.Scanned.Sessions
	rep.Summary.SessionsEvaluated = rep.Scanned.Sessions - rep.NotEvaluated.SessionsWithoutText - rep.NotEvaluated.SessionsMissingToolResults

	if opts.RepoDir != "" && len(unique) > 0 {
		nearMissFPs := make(map[string]string, len(unique))
		for _, r := range rep.Repos {
			for _, nm := range r.NearMisses {
				nearMissFPs[nm.Fingerprint] = nm.Type
			}
		}
		c2c, err := scanContextToCode(ctx, opts, nearMissFPs, clean)
		if err != nil {
			return nil, err
		}
		rep.ContextToCode = c2c
	}
	if opts.RepoDir != "" {
		rep.LocalSettings = scanLocalSettings(opts, now, clean)
		if rep.LocalSettings != nil && activeIgnore != nil && len(rep.LocalSettings.NearMisses) > 0 {
			kept := make([]SettingsFinding, 0, len(rep.LocalSettings.NearMisses))
			for _, sf := range rep.LocalSettings.NearMisses {
				if entry := activeIgnore.Match(sf.Fingerprint, keyID); entry != nil {
					recordIgnored(sf.Fingerprint, sf.Type, rep.LocalSettings.Path, sf.Occurrences, entry)
					continue
				}
				kept = append(kept, sf)
			}
			rep.LocalSettings.NearMisses = kept
			if len(kept) == 0 {
				rep.LocalSettings.Fix = nil
			}
		}
	}
	rep.Posture = scanPosture(opts, now, clean, activeIgnore, keyID, recordIgnored)
	if len(ignoredByFP) > 0 {
		rep.Ignored = make([]IgnoredFinding, 0, len(ignoredByFP))
		for fp, acc := range ignoredByFP {
			rep.Ignored = append(rep.Ignored, IgnoredFinding{
				Fingerprint: fp,
				Type:        acc.typ,
				Reason:      clean.label(acc.entry.Reason),
				AddedAt:     acc.entry.AddedAt,
				Repos:       acc.repos.sorted(),
				Occurrences: acc.occ,
			})
		}
		sort.Slice(rep.Ignored, func(i, j int) bool {
			return rep.Ignored[i].Fingerprint < rep.Ignored[j].Fingerprint
		})
		rep.Summary.Ignored = len(rep.Ignored)
		rep.NotEvaluated.IgnoredSecrets = len(rep.Ignored)
	}
	rep.Scanned.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// discoverAll combines Claude Code transcripts (opts.Root) and Codex
// transcripts (opts.CodexRoot). At least one root must be provided.
func discoverAll(opts Options) (disc transcript.Discovery, claudeProjects int, agentLabel, rootLabel string, err error) {
	if opts.Root == "" && opts.CodexRoot == "" {
		return disc, 0, "", "", fmt.Errorf("no transcript root specified")
	}
	var agents []string
	var roots []string
	if opts.Root != "" {
		d, err := transcript.Discover(opts.Root)
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return disc, 0, "", "", fmt.Errorf("read %s: %w", newRedactor(opts.Rules.NewScanner()).label(opts.Root), err)
		}
		disc.Projects = append(disc.Projects, d.Projects...)
		disc.SetAside += d.SetAside
		disc.Unreadable += d.Unreadable
		claudeProjects = len(d.Projects)
		agents = append(agents, "claude-code")
		roots = append(roots, opts.Root)
	}
	if opts.CodexRoot != "" {
		d, err := transcript.DiscoverCodex(opts.CodexRoot)
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return disc, 0, "", "", fmt.Errorf("read %s: %w", newRedactor(opts.Rules.NewScanner()).label(opts.CodexRoot), err)
		}
		disc.Projects = append(disc.Projects, d.Projects...)
		disc.SetAside += d.SetAside
		disc.Unreadable += d.Unreadable
		agents = append(agents, "codex")
		roots = append(roots, opts.CodexRoot)
	}
	return disc, claudeProjects, strings.Join(agents, ", "), strings.Join(roots, ", "), nil
}

// scanFile scans one transcript. pathOK caches, per worker, whether a file
// path is safe to show (it does not itself look like a secret).
func scanFile(j job, sc *rules.Scanner, key fingerprint.Key, pathOK map[string]bool) fileResult {
	res := fileResult{job: j, hits: map[string]*hit{}, units: map[transcript.Source]int{}}
	res.stats, res.err = transcript.ScanFile(j.path, func(u transcript.Unit) {
		res.units[u.Source]++
		ms := sc.Find(u.Text, u.FilePath)
		forEachGroupedMatch(ms, u.Text, key, func(fp string, p rules.Match, group []rules.Match) {
			h := res.hits[fp]
			if h == nil {
				h = newHit()
				res.hits[fp] = h
			}
			h.occ++
			h.setType(p.Type, typeRank(p), p.Public)
			for _, m := range group {
				h.rules.add(m.RuleID)
			}
			h.sources.add(string(u.Source))
			h.servers.add(u.MCPServer)
			if u.FilePath != "" {
				ok, known := pathOK[u.FilePath]
				if !known {
					ok = isPathSafe(sc, u.FilePath)
					pathOK[u.FilePath] = ok
				}
				if ok {
					h.files.add(u.FilePath)
				}
			}
			h.seen(u.Time)
			if p.JWT != nil {
				h.jwt, h.jwtOK, h.jwtExp = true, p.JWT.Parsed, p.JWT.Exp
			}
		})
	})
	return res
}

// forEachGroupedMatch sorts matches, merges overlapping spans into one
// credential, picks the primary match, computes its canonical fingerprint, and
// invokes fn once per group.
func forEachGroupedMatch(ms []rules.Match, text string, key fingerprint.Key, fn func(fp string, p rules.Match, group []rules.Match)) {
	if len(ms) == 0 {
		return
	}
	sort.Slice(ms, func(a, b int) bool {
		if ms[a].Start != ms[b].Start {
			return ms[a].Start < ms[b].Start
		}
		return ms[a].End > ms[b].End
	})
	var group []rules.Match
	flush := func() {
		if len(group) == 0 {
			return
		}
		p := primary(group)
		fp := key.Sum(rules.Canonical(p.RuleID, text[p.Start:p.End]))
		fn(fp, p, group)
		group = group[:0]
	}
	end := -1
	for _, m := range ms {
		if m.Start >= end {
			flush()
		}
		group = append(group, m)
		if m.End > end {
			end = m.End
		}
	}
	flush()
}

func makeToolInfo(opts Options) ToolInfo {
	return ToolInfo{
		Name:      "tagmark scan",
		Version:   opts.Version,
		Rules:     "gitleaks-" + rules.UpstreamVersion + " without generic-api-key, plus tagmark rules",
		RuleCount: len(opts.Rules.IDs()),
	}
}

func jwtExpiry(parsed bool, exp int64, now time.Time) string {
	switch {
	case !parsed:
		return "unknown"
	case exp == 0:
		return "no_expiry"
	case time.Unix(exp, 0).Before(now):
		return "expired"
	default:
		return "not_expired"
	}
}

func typeRank(m rules.Match) int {
	switch {
	case m.Type != m.RuleID:
		return 0 // refined by a classifier
	case !wrapperRules[m.RuleID]:
		return 1
	}
	return 2
}

// primary picks the match that names an overlapping group: the most
// specific rule, then the tightest span.
func primary(group []rules.Match) rules.Match {
	best := group[0]
	for _, m := range group[1:] {
		rb, rm := typeRank(best), typeRank(m)
		lb, lm := best.End-best.Start, m.End-m.Start
		if rm < rb || (rm == rb && (lm < lb || (lm == lb && m.RuleID < best.RuleID))) {
			best = m
		}
	}
	return best
}

func mostCommon(counts map[string]int) string {
	best, n := "", 0
	for v, c := range counts {
		if c > n || (c == n && v < best) {
			best, n = v, c
		}
	}
	return best
}

// redacted stands in a label for anything a rule matched there.
const redacted = "[redacted]"

// redactor makes the names a report takes from transcripts safe to print:
// the working directory, the project folder, tool and MCP server names and
// session IDs. Any of them can hold a credential (a token in a folder name,
// a key pasted where a server name goes), and a report never shows one.
// File paths are handled in scanFile: a path that matches is left out.
type redactor struct {
	sc   *rules.Scanner
	done map[string]string
}

func newRedactor(sc *rules.Scanner) *redactor {
	return &redactor{sc: sc, done: map[string]string{}}
}

// label returns s with every span a rule matches replaced.
func (r *redactor) label(s string) string {
	if s == "" {
		return s
	}
	if out, ok := r.done[s]; ok {
		return out
	}
	out := cut(s, r.spans(s))
	r.done[s] = out
	return out
}

// replacePathDelims replaces path and JSON-path punctuation with spaces
// (preserving exact byte offsets) so rules whose regex requires a trailing
// whitespace/quote/end-of-line delimiter still match secrets embedded inside
// file paths, filenames, or JSON key paths (for example "/work/sk_live_.../a"
// or "sk-ant-api03-...AA.jsonl").
func replacePathDelims(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		switch c {
		case '/', '\\', '.', '[', ']', ':':
			b[i] = ' '
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isPathSafe(sc *rules.Scanner, p string) bool {
	if len(sc.Find(p, "")) > 0 {
		return false
	}
	if alt := replacePathDelims(p); alt != p && len(sc.Find(alt, "")) > 0 {
		return false
	}
	return true
}

func (r *redactor) spans(s string) [][2]int {
	var out [][2]int
	for _, m := range r.sc.Find(s, "") {
		out = append(out, [2]int{m.Start, m.End})
	}
	if alt := replacePathDelims(s); alt != s {
		for _, m := range r.sc.Find(alt, "") {
			out = append(out, [2]int{m.Start, m.End})
		}
	}
	return out
}

// folder cleans a project folder name. Claude Code names the folder after
// the working directory with every character that is not a letter or digit
// turned into "-", so a credential in the directory name is in the folder
// name too, in a spelling no rule matches. The folder is therefore also
// read with its dashes as "_" and as ".", and whatever a rule matches in a
// working directory the folder was named after is removed from the folder
// at the same place.
func (r *redactor) folder(name string, cwds map[string]int) string {
	spans := r.spans(name)
	for _, sep := range []string{"_", "."} {
		spans = append(spans, r.spans(strings.ReplaceAll(name, "-", sep))...)
	}
	for cwd := range cwds {
		if namedAfter(name, cwd) {
			spans = append(spans, r.spans(cwd)...)
		}
	}
	return cut(name, spans)
}

// namedAfter reports whether folder is cwd with some bytes turned into "-",
// so that a position in one is the same position in the other.
func namedAfter(folder, cwd string) bool {
	if len(folder) != len(cwd) {
		return false
	}
	for i := 0; i < len(cwd); i++ {
		if folder[i] != cwd[i] && folder[i] != '-' {
			return false
		}
	}
	return true
}

// cut replaces the given spans of s, which may overlap.
func cut(s string, spans [][2]int) string {
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	at := 0
	for i, sp := range spans {
		if i == 0 || sp[0] > at {
			b.WriteString(s[at:sp[0]])
			b.WriteString(redacted)
		}
		if sp[1] > at {
			at = sp[1]
		}
	}
	b.WriteString(s[at:])
	return b.String()
}

// cleaned returns the labels of s, redacted and sorted.
func cleaned(s set, clean *redactor) []string {
	out := set{}
	for v := range s {
		out.add(clean.label(v))
	}
	return out.sorted()
}

// repoGroup resolves a project's working directory to a canonical rollup key,
// display name, and git working-tree roots. Worktrees and subfolders of the
// same git repository on disk roll up into one repo; directories no longer on
// disk keep their recorded working directory or transcript folder.
func repoGroup(cwd, folder, home string, clean *redactor) (key, name, workTree, mainRoot string) {
	if cwd != "" {
		info := route.InspectGit(cwd)
		if id := route.RepoIdentifier(info.Origin); id != "" {
			safe := clean.label(id)
			return "git:" + safe, safe, info.WorkTree, info.MainRoot
		}
		if info.MainRoot != "" {
			return "root:" + info.MainRoot, clean.label(tilde(info.MainRoot, home)), info.WorkTree, info.MainRoot
		}
		return "cwd:" + cwd, clean.label(tilde(cwd, home)), "", ""
	}
	return "folder:" + folder, folder, "", ""
}

// normalizeFiles rewrites file paths inside h relative to the enclosing git
// working tree (or main repo root) when in a git repository, or relative to
// cwd otherwise, so reads of the same file from a subfolder, worktree, and
// main repo collapse to one consistent repo-relative path.
func normalizeFiles(h *hit, workTree, mainRoot, cwd string) {
	if len(h.files) == 0 || (workTree == "" && mainRoot == "" && cwd == "") {
		return
	}
	norm := func(p string) string {
		return strings.TrimRight(strings.ReplaceAll(filepath.ToSlash(p), `\`, "/"), "/")
	}
	// Prefer git roots (workTree first for linked worktrees, then mainRoot)
	// over cwd so a session started inside a subfolder keeps repo-relative
	// paths like "packages/api/.env" instead of collapsing to ".env".
	var dirs []string
	if workTree != "" || mainRoot != "" {
		dirs = []string{workTree, mainRoot}
	} else {
		dirs = []string{cwd}
	}
	prefixes := make([]string, 0, len(dirs)*2)
	addPref := func(dir string) {
		if n := norm(dir); n != "" {
			prefixes = append(prefixes, n+"/")
		}
	}
	for _, dir := range dirs {
		addPref(dir)
		if dir != "" {
			if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
				addPref(real)
			}
		}
	}
	strip := func(s string) (string, bool) {
		for _, pref := range prefixes {
			if rest, ok := trimPathPrefix(s, pref); ok {
				return rest, true
			}
		}
		return s, false
	}
	out := set{}
	for p := range h.files {
		np := strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
		if rel, ok := strip(np); ok {
			out.add(rel)
			continue
		}
		if dir := filepath.Dir(p); dir != "." && dir != p {
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				resolved := strings.ReplaceAll(filepath.ToSlash(filepath.Join(real, filepath.Base(p))), `\`, "/")
				if rel, ok := strip(resolved); ok {
					out.add(rel)
					continue
				}
			}
		}
		out.add(np)
	}
	h.files = out
}

// trimPathPrefix removes pref from s, matching Windows drive letters
// case-insensitively ("C:/..." vs "c:/...").
func trimPathPrefix(s, pref string) (string, bool) {
	if strings.HasPrefix(s, pref) {
		return s[len(pref):], true
	}
	if len(s) >= len(pref) && len(pref) >= 3 && pref[1] == ':' && s[1] == ':' &&
		strings.EqualFold(s[:1], pref[:1]) && strings.HasPrefix(s[1:], pref[1:]) {
		return s[len(pref):], true
	}
	return s, false
}

func tilde(path, home string) string {
	if home == "" {
		return path
	}
	np := strings.ReplaceAll(filepath.ToSlash(path), `\`, "/")
	nh := strings.TrimRight(strings.ReplaceAll(filepath.ToSlash(home), `\`, "/"), "/")
	if np == nh || (len(np) == len(nh) && len(nh) >= 2 && nh[1] == ':' && strings.EqualFold(np[:1], nh[:1]) && np[1:] == nh[1:]) {
		return "~"
	}
	if rest, ok := trimPathPrefix(np, nh+"/"); ok {
		return "~/" + rest
	}
	return path
}

func finding(fp string, h *hit, now time.Time, clean *redactor) Finding {
	f := Finding{
		Fingerprint: fp,
		Type:        h.name(),
		Rules:       h.rules.sorted(),
		Sources:     sortSources(h.sources),
		MCPServers:  cleaned(h.servers, clean),
		Sessions:    len(h.sessions),
		SessionIDs:  cleaned(h.sessions, clean),
		Occurrences: h.occ,
		Files:       h.files.sorted(),
	}
	if !h.first.IsZero() {
		f.FirstSeen = h.first.UTC().Format("2006-01-02")
		f.LastSeen = h.last.UTC().Format("2006-01-02")
	}
	if h.jwt {
		f.Expiry = jwtExpiry(h.jwtOK, h.jwtExp, now)
	}
	return f
}
