package scan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

const (
	settingsMaxBytes = 4 << 20  // 4 MB cap for .claude/settings.local.json
	gitIndexMaxBytes = 32 << 20 // 32 MB cap for .git/index
	maxJSONDepth     = 64
	maxKeyPathLen    = 512
	maxGitIndexPath  = 4096
)

type localSettingsFile struct {
	path      string
	isSymlink bool
}

// findLocalSettings looks for .claude/settings.local.json in repoDir, or at
// the enclosing git working tree root if repoDir is a subfolder of a git repo.
// It never walks outside the enclosing git repo and flags symlinks so an
// untrusted repo cannot point .claude/settings.local.json at files outside it.
func findLocalSettings(repoDir string) *localSettingsFile {
	if repoDir == "" {
		return nil
	}
	abs, err := filepath.Abs(repoDir)
	if err != nil {
		return nil
	}
	checkDir := func(base string) *localSettingsFile {
		claudeDir := filepath.Join(base, ".claude")
		cInfo, err := os.Lstat(claudeDir)
		if err != nil {
			return nil
		}
		candidate := filepath.Join(claudeDir, "settings.local.json")
		if cInfo.Mode()&os.ModeSymlink != 0 {
			// Do not traverse a symlinked .claude directory; if the target
			// has settings.local.json, surface it as unreadable rather than
			// silently skipping or leaking out-of-repo contents.
			if _, err := os.Stat(candidate); err == nil {
				return &localSettingsFile{path: candidate, isSymlink: true}
			}
			return nil
		}
		fInfo, err := os.Lstat(candidate)
		if err != nil {
			return nil
		}
		return &localSettingsFile{
			path:      candidate,
			isSymlink: fInfo.Mode()&os.ModeSymlink != 0,
		}
	}
	if found := checkDir(abs); found != nil {
		return found
	}
	// If repoDir is a subfolder inside a git working tree, also check the
	// working tree root (where .git lives), without walking past it.
	gitInfo := route.InspectGit(abs)
	if gitInfo.WorkTree != "" {
		realAbs := abs
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			realAbs = r
		}
		if gitInfo.WorkTree != realAbs {
			return checkDir(gitInfo.WorkTree)
		}
	}
	return nil
}

// scanLocalSettings inspects .claude/settings.local.json under opts.RepoDir
// when present. Returns nil when no .claude/settings.local.json exists.
func scanLocalSettings(opts Options, now time.Time, clean *redactor) *SettingsReport {
	found := findLocalSettings(opts.RepoDir)
	if found == nil {
		return nil
	}
	rep := &SettingsReport{
		Path:           clean.label(tilde(found.path, opts.Home)),
		GitStatus:      gitTrackingStatus(found.path),
		NearMisses:     []SettingsFinding{},
		PublicByDesign: []SettingsFinding{},
	}
	if found.isSymlink {
		rep.Unreadable = true
		return rep
	}

	data, ok := route.ReadRegularBounded(found.path, settingsMaxBytes)
	if !ok {
		rep.Unreadable = true
		return rep
	}

	strs, err := extractSettingsStrings(data)
	if err != nil {
		rep.Unparseable = true
		// Still scan raw lines so a secret in a malformed settings file is
		// not missed silently.
		strs = rawLineStrings(data)
	}

	sc := opts.Rules.NewScanner()
	hits := map[string]*hit{}
	keysByFP := map[string]set{}
	scanSettingsEntries(strs, sc, opts.Key, func(fp string, p rules.Match, group []rules.Match, entry settingsString) {
		h := hits[fp]
		if h == nil {
			h = newHit()
			hits[fp] = h
		}
		h.occ++
		h.setType(p.Type, typeRank(p), p.Public)
		for _, m := range group {
			h.rules.add(m.RuleID)
		}
		if p.JWT != nil {
			h.jwt, h.jwtOK, h.jwtExp = true, p.JWT.Parsed, p.JWT.Exp
		}
		if keysByFP[fp] == nil {
			keysByFP[fp] = set{}
		}
		keysByFP[fp].add(clean.label(entry.keyPath))
	})

	for fp, h := range hits {
		sf := SettingsFinding{
			Fingerprint: fp,
			Type:        h.name(),
			Rules:       h.rules.sorted(),
			Keys:        keysByFP[fp].sorted(),
			Occurrences: h.occ,
		}
		if h.jwt {
			sf.Expiry = jwtExpiry(h.jwtOK, h.jwtExp, now)
		}
		if h.public() {
			rep.PublicByDesign = append(rep.PublicByDesign, sf)
		} else {
			rep.NearMisses = append(rep.NearMisses, sf)
		}
	}

	sortSettingsFindings := func(fs []SettingsFinding) {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].Occurrences != fs[j].Occurrences {
				return fs[i].Occurrences > fs[j].Occurrences
			}
			return fs[i].Fingerprint < fs[j].Fingerprint
		})
	}
	sortSettingsFindings(rep.NearMisses)
	sortSettingsFindings(rep.PublicByDesign)

	if len(rep.NearMisses) > 0 {
		if rep.GitStatus == "tracked" {
			rep.Fix = &Fix{
				ID:   "untrack-local-settings",
				Text: "Remove hardcoded secrets from .claude/settings.local.json, untrack it (git rm --cached .claude/settings.local.json), and add it to .gitignore. Rotate any key that was committed or pushed.",
			}
		} else {
			rep.Fix = &Fix{
				ID:   "scrub-local-settings",
				Text: "Remove hardcoded secrets from .claude/settings.local.json (for example, tokens pasted into permissions.allow Bash rules or env), keep it in .gitignore, and rotate any key that was pushed or sent to a model.",
			}
		}
	}
	return rep
}

// locateLocalSettings returns any locations in .claude/settings.local.json
// matching filter, plus whether the file existed but could not be read.
func locateLocalSettings(opts Options, filter locateFilter, now time.Time, sc *rules.Scanner, clean *redactor) ([]rawLoc, bool) {
	found := findLocalSettings(opts.RepoDir)
	if found == nil {
		return nil, false
	}
	if found.isSymlink {
		return nil, true
	}
	data, ok := route.ReadRegularBounded(found.path, settingsMaxBytes)
	if !ok {
		return nil, true
	}
	strs, err := extractSettingsStrings(data)
	if err != nil {
		strs = rawLineStrings(data)
	}
	safeFile := clean.label(tilde(found.path, opts.Home))
	var out []rawLoc
	scanSettingsEntries(strs, sc, opts.Key, func(fp string, p rules.Match, _ []rules.Match, entry settingsString) {
		if !filter.match(fp) {
			return
		}
		loc := Location{
			Fingerprint: fp,
			Type:        p.Type,
			Public:      p.Public,
			File:        safeFile,
			Line:        entry.line,
			Source:      "settings_local",
			FilePath:    clean.label(entry.keyPath),
			Occurrences: 1,
		}
		if p.JWT != nil {
			loc.Expiry = jwtExpiry(p.JWT.Parsed, p.JWT.Exp, now)
			if opts.Context {
				loc.Claims = rules.SafeJWTClaims(entry.text[p.Start:p.End], now)
			}
		}
		if opts.Context {
			loc.Context = extractRedactedContext(entry.text, p.Start, p.End, sc)
		}
		out = append(out, rawLoc{
			loc:  loc,
			rank: typeRank(p),
		})
	})
	return out, false
}

type settingsString struct {
	keyPath       string
	text          string
	minMatchStart int // ignore matches starting before this offset (property key prefix)
	line          int
}

func scanSettingsEntries(entries []settingsString, sc *rules.Scanner, key fingerprint.Key, emit func(fp string, p rules.Match, group []rules.Match, entry settingsString)) {
	for _, entry := range entries {
		ms := sc.Find(entry.text, ".claude/settings.local.json")
		if len(ms) == 0 {
			continue
		}
		if entry.minMatchStart > 0 {
			filtered := ms[:0]
			for _, m := range ms {
				if m.Start >= entry.minMatchStart {
					filtered = append(filtered, m)
				}
			}
			ms = filtered
		}
		forEachGroupedMatch(ms, entry.text, key, func(fp string, p rules.Match, group []rules.Match) {
			emit(fp, p, group, entry)
		})
	}
}

func rawLineStrings(data []byte) []settingsString {
	lines := strings.Split(string(data), "\n")
	out := make([]settingsString, 0, len(lines))
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, settingsString{keyPath: "raw", text: l, line: i + 1})
	}
	return out
}

func extractSettingsStrings(data []byte) ([]settingsString, error) {
	type frame struct {
		kind      byte // '{' or '['
		expectKey bool
		key       string
		index     int
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []frame
	var out []settingsString
	rootValues := 0

	formatPath := func() string {
		if len(stack) == 0 {
			return "(root)"
		}
		var b strings.Builder
		for _, f := range stack {
			if b.Len() >= maxKeyPathLen {
				b.WriteString("...")
				break
			}
			if f.kind == '{' {
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				rem := maxKeyPathLen - b.Len()
				if len(f.key) > rem {
					b.WriteString(f.key[:rem])
					b.WriteString("...")
					break
				}
				b.WriteString(f.key)
			} else {
				fmt.Fprintf(&b, "[%d]", f.index)
			}
		}
		return b.String()
	}
	advanceParent := func() {
		if len(stack) == 0 {
			rootValues++
			return
		}
		top := &stack[len(stack)-1]
		if top.kind == '{' {
			top.expectKey = true
		} else {
			top.index++
		}
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if rootValues > 0 {
			return nil, fmt.Errorf("trailing tokens after JSON document")
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				if len(stack) >= maxJSONDepth {
					return nil, fmt.Errorf("JSON nesting exceeds %d levels", maxJSONDepth)
				}
				stack = append(stack, frame{kind: '{', expectKey: true})
			case '[':
				if len(stack) >= maxJSONDepth {
					return nil, fmt.Errorf("JSON nesting exceeds %d levels", maxJSONDepth)
				}
				stack = append(stack, frame{kind: '[', index: 0})
			case '}', ']':
				if len(stack) == 0 {
					return nil, fmt.Errorf("unexpected %q", v)
				}
				stack = stack[:len(stack)-1]
				advanceParent()
			}
		case string:
			line := lineAtOffset(data, dec.InputOffset())
			if len(stack) > 0 && stack[len(stack)-1].kind == '{' && stack[len(stack)-1].expectKey {
				stack[len(stack)-1].key = v
				stack[len(stack)-1].expectKey = false
				// Also scan keys in case a secret was placed as an object key.
				out = append(out, settingsString{keyPath: formatPath(), text: v, line: line})
			} else {
				kp := formatPath()
				// For object property values (e.g. env.HEROKU_API_KEY), prepend
				// "<key>=" so label-dependent rules match, while filtering out
				// matches that fall inside the key prefix (already scanned above).
				if len(stack) > 0 && stack[len(stack)-1].kind == '{' {
					propKey := stack[len(stack)-1].key
					if propKey != "" && len(propKey) <= 256 {
						out = append(out, settingsString{
							keyPath:       kp,
							text:          propKey + "=" + v,
							minMatchStart: len(propKey) + 1,
							line:          line,
						})
					} else {
						out = append(out, settingsString{keyPath: kp, text: v, line: line})
					}
				} else {
					out = append(out, settingsString{keyPath: kp, text: v, line: line})
				}
				advanceParent()
			}
		default:
			advanceParent()
		}
	}
	if len(stack) != 0 || rootValues == 0 {
		return nil, fmt.Errorf("incomplete JSON document")
	}
	return out, nil
}

func lineAtOffset(data []byte, offset int64) int {
	if offset < 0 {
		return 1
	}
	if int(offset) > len(data) {
		offset = int64(len(data))
	}
	return bytes.Count(data[:offset], []byte{'\n'}) + 1
}

// gitTrackingStatus reports whether path is tracked in its enclosing git
// repository's index, without spawning a git subprocess.
func gitTrackingStatus(path string) string {
	for _, kv := range os.Environ() {
		if name, value, _ := strings.Cut(kv, "="); value != "" &&
			(name == "GIT_DIR" || name == "GIT_COMMON_DIR" || name == "GIT_INDEX_FILE" || name == "GIT_WORK_TREE") {
			return "unknown"
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "unknown"
	}
	realFile := abs
	if realDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		realFile = filepath.Join(realDir, filepath.Base(abs))
	}
	info := route.InspectGit(filepath.Dir(realFile))
	if info.EnvOverride {
		return "unknown"
	}
	if info.WorkTree == "" {
		return "not_git"
	}
	if info.GitDir == "" || info.SHA256 {
		return "unknown"
	}
	rel, err := filepath.Rel(info.WorkTree, realFile)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "unknown"
	}
	target := filepath.ToSlash(rel)

	indexPath := filepath.Join(info.GitDir, "index")
	if _, err := os.Stat(indexPath); os.IsNotExist(err) {
		// InspectGit already verified GitDir exists and has HEAD.
		return "untracked"
	}
	data, ok := route.ReadRegularBounded(indexPath, gitIndexMaxBytes)
	if !ok {
		return "unknown"
	}
	return indexContains(data, target)
}

// indexContains parses git index v2, v3, and v4 entries (SHA-1) and checks
// whether target is tracked. Returns "tracked", "untracked", or "unknown".
func indexContains(data []byte, target string) string {
	if len(data) < 12 || string(data[0:4]) != "DIRC" {
		return "unknown"
	}
	ver := binary.BigEndian.Uint32(data[4:8])
	count := binary.BigEndian.Uint32(data[8:12])
	if ver < 2 || ver > 4 {
		return "unknown"
	}
	pos := 12
	prev := ""
	for i := uint32(0); i < count; i++ {
		entryStart := pos
		if pos+62 > len(data) {
			return "unknown"
		}
		flags := binary.BigEndian.Uint16(data[pos+60 : pos+62])
		pos += 62
		if ver >= 3 && (flags&0x4000) != 0 {
			if pos+2 > len(data) {
				return "unknown"
			}
			pos += 2
		}
		var name string
		if ver == 4 {
			if pos >= len(data) {
				return "unknown"
			}
			c := data[pos]
			pos++
			strip := uint64(c & 0x7f)
			for (c & 0x80) != 0 {
				if strip >= (math.MaxUint64>>7) || pos >= len(data) {
					return "unknown"
				}
				strip++
				c = data[pos]
				pos++
				strip = (strip << 7) | uint64(c&0x7f)
				if strip > uint64(len(prev)) {
					return "unknown"
				}
			}
			if strip > uint64(len(prev)) {
				return "unknown"
			}
			nul := bytes.IndexByte(data[pos:], 0)
			if nul < 0 {
				return "unknown"
			}
			keep := len(prev) - int(strip)
			if keep+nul > maxGitIndexPath {
				return "unknown"
			}
			name = prev[:keep] + string(data[pos:pos+nul])
			pos += nul + 1
			prev = name
		} else {
			nul := bytes.IndexByte(data[pos:], 0)
			if nul < 0 || nul > maxGitIndexPath {
				return "unknown"
			}
			name = string(data[pos : pos+nul])
			pos += nul + 1
			if rem := (pos - entryStart) % 8; rem != 0 {
				pos += 8 - rem
			}
		}
		if name == target {
			return "tracked"
		}
	}
	// Verify trailing extensions and 20-byte SHA-1 checksum. If a split-index
	// ("link") or sparse-index ("sdir") extension is present, tracked files may
	// live outside this index, so return "unknown" rather than "untracked".
	if len(data)-pos < 20 {
		return "unknown"
	}
	end := len(data) - 20
	for pos < end {
		if pos+8 > end {
			return "unknown"
		}
		sig := data[pos : pos+4]
		for _, b := range sig {
			if b < 0x20 || b > 0x7e {
				return "unknown"
			}
		}
		if string(sig) == "link" || string(sig) == "sdir" {
			return "unknown"
		}
		extLen := binary.BigEndian.Uint32(data[pos+4 : pos+8])
		if uint64(pos)+8+uint64(extLen) > uint64(end) {
			return "unknown"
		}
		pos += 8 + int(extLen)
	}
	if pos != end {
		return "unknown"
	}
	return "untracked"
}
