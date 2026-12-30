package clientaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

var (
	anthropicHosts = []string{"anthropic.com", "claude.ai", "claude.com", "claude.dev"}
	cursorHosts    = []string{"cursor.sh", "cursor.com", "anysphere.co", "anysphere.inc", "cursor-cdn.com"}
	openaiHosts    = []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"}
)

type knownClientSpec struct {
	ID              string
	DisplayName     string
	AppPathsDarwin  []string
	AppPathsLinux   []string
	CLIBinaries     []string
	NPMPackageHints []string
	FirstPartyHosts []string
}

var knownClients = []knownClientSpec{
	{
		ID:              "claude-desktop",
		DisplayName:     "Claude Desktop",
		AppPathsDarwin:  []string{"/Applications/Claude.app", "~/Applications/Claude.app"},
		FirstPartyHosts: anthropicHosts,
	},
	{
		ID:              "claude-code",
		DisplayName:     "Claude Code",
		CLIBinaries:     []string{"claude"},
		NPMPackageHints: []string{"@anthropic-ai/claude-code"},
		FirstPartyHosts: anthropicHosts,
	},
	{
		ID:              "cursor",
		DisplayName:     "Cursor",
		AppPathsDarwin:  []string{"/Applications/Cursor.app", "~/Applications/Cursor.app"},
		AppPathsLinux:   []string{"/usr/share/cursor", "/opt/cursor", "~/.local/share/cursor"},
		FirstPartyHosts: cursorHosts,
	},
	{
		ID:              "chatgpt-desktop",
		DisplayName:     "ChatGPT Desktop",
		AppPathsDarwin:  []string{"/Applications/ChatGPT.app", "~/Applications/ChatGPT.app"},
		FirstPartyHosts: openaiHosts,
	},
	{
		ID:              "codex-cli",
		DisplayName:     "Codex CLI",
		CLIBinaries:     []string{"codex"},
		NPMPackageHints: []string{"@openai/codex"},
		FirstPartyHosts: openaiHosts,
	},
}

// KnownClientIDs returns the sorted list of built-in client IDs.
func KnownClientIDs() []string {
	out := make([]string, 0, len(knownClients))
	for _, k := range knownClients {
		out = append(out, k.ID)
	}
	sort.Strings(out)
	return out
}

// FirstPartyHostsFor returns the built-in first-party vendor domains for a
// known client ID, or nil if unknown.
func FirstPartyHostsFor(clientID string) []string {
	for _, k := range knownClients {
		if k.ID == clientID {
			return append([]string(nil), k.FirstPartyHosts...)
		}
	}
	return nil
}

// DisplayNameFor returns the human-readable display name for a known client ID
// (or clientID itself if unknown).
func DisplayNameFor(clientID string) string {
	for _, k := range knownClients {
		if k.ID == clientID {
			return k.DisplayName
		}
	}
	return clientID
}

// ParseClientFilter validates a comma-separated --client flag value against
// built-in client IDs and display names (plus "all"). Returns canonical client
// IDs (empty slice when "all" is given) or an error for unknown/blank tokens.
func ParseClientFilter(raw string) (ids []string, all bool, err error) {
	parts := strings.Split(raw, ",")
	seen := map[string]bool{}
	for _, p := range parts {
		norm := normalizeID(p)
		if norm == "" {
			return nil, false, fmt.Errorf("empty client name in %q (valid: %s, all)", raw, strings.Join(KnownClientIDs(), ", "))
		}
		if norm == "all" {
			all = true
			continue
		}
		matched := ""
		for _, spec := range knownClients {
			if norm == spec.ID || norm == normalizeID(spec.DisplayName) {
				matched = spec.ID
				break
			}
		}
		if matched == "" {
			return nil, false, fmt.Errorf("unknown client %q (valid: %s, all)", strings.TrimSpace(p), strings.Join(KnownClientIDs(), ", "))
		}
		if !seen[matched] {
			seen[matched] = true
			ids = append(ids, matched)
		}
	}
	if all {
		return nil, true, nil
	}
	return ids, false, nil
}

// DiscoverOptions controls which AI clients are located on the machine.
type DiscoverOptions struct {
	Home         string
	OS           string                       // defaults to runtime.GOOS
	LookPath     func(string) (string, error) // defaults to exec.LookPath
	Rules        *rules.Set                   // used to ensure custom Target IDs never embed secrets
	ClientFilter []string                     // canonical client IDs (empty = all)
	CustomPaths  []string                     // explicit --path entries
	SkipAuto     bool                         // when true, inspect only CustomPaths
}

// Discover locates installed AI desktop apps, CLIs, and any custom paths.
func Discover(opts DiscoverOptions) ([]Target, error) {
	goos := opts.OS
	if goos == "" {
		goos = runtime.GOOS
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	filter := map[string]bool{}
	for _, f := range opts.ClientFilter {
		norm := normalizeID(f)
		if norm != "" {
			filter[norm] = true
		}
	}

	var targets []Target
	seenCanonical := map[string]bool{}

	if !opts.SkipAuto {
		for _, spec := range knownClients {
			if len(filter) > 0 && !filter[spec.ID] && !filter[normalizeID(spec.DisplayName)] {
				continue
			}
			if t, ok := discoverKnown(spec, goos, opts.Home, lookPath); ok {
				if !seenCanonical[t.ResolvedPath] {
					seenCanonical[t.ResolvedPath] = true
					targets = append(targets, t)
				}
			}
		}
	}

	for _, raw := range opts.CustomPaths {
		if strings.TrimSpace(raw) == "" {
			return nil, errors.New("custom --path cannot be empty")
		}
		t, err := TargetFromPath(raw, opts.Home, opts.Rules)
		if err != nil {
			return nil, err
		}
		if seenCanonical[t.ResolvedPath] {
			continue
		}
		seenCanonical[t.ResolvedPath] = true
		targets = append(targets, t)
	}

	return targets, nil
}

func discoverKnown(spec knownClientSpec, goos, home string, lookPath func(string) (string, error)) (Target, bool) {
	var candidates []string
	switch goos {
	case "darwin":
		candidates = spec.AppPathsDarwin
	case "linux":
		candidates = spec.AppPathsLinux
	}
	for _, cand := range candidates {
		p, err := expandHome(cand, home)
		if err != nil || p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || !info.IsDir() {
			continue
		}
		resolved := resolvePath(p)
		kind := KindDirectory
		if isAppBundle(resolved) {
			kind = KindAppBundle
		}
		return Target{
			ID:              spec.ID,
			DisplayName:     spec.DisplayName,
			Kind:            kind,
			Path:            p,
			ResolvedPath:    resolved,
			FirstPartyHosts: spec.FirstPartyHosts,
		}, true
	}

	for _, bin := range spec.CLIBinaries {
		found, err := lookPath(bin)
		if err != nil || found == "" {
			continue
		}
		resolved := resolvePath(found)
		info, err := os.Stat(resolved)
		if err != nil {
			continue
		}
		if pkgRoot := findCLIPackageRoot(resolved, spec.NPMPackageHints); pkgRoot != "" {
			return Target{
				ID:              spec.ID,
				DisplayName:     spec.DisplayName,
				Kind:            KindCLIPackage,
				Path:            pkgRoot,
				ResolvedPath:    pkgRoot,
				FirstPartyHosts: spec.FirstPartyHosts,
			}, true
		}
		if info.Mode().IsRegular() {
			return Target{
				ID:              spec.ID,
				DisplayName:     spec.DisplayName,
				Kind:            KindCLIBinary,
				Path:            found,
				ResolvedPath:    resolved,
				FirstPartyHosts: spec.FirstPartyHosts,
			}, true
		}
	}
	return Target{}, false
}

// TargetFromPath builds an audit target from an explicit filesystem path.
// If rawPath matches a known built-in client path, it reuses that client's ID;
// otherwise it derives a secret-safe custom ID hashed from the stable absolute
// path (so symlinked Homebrew/version upgrades keep baseline continuity).
func TargetFromPath(rawPath, home string, ruleSet *rules.Set) (Target, error) {
	ep := newEndpointCollector(ruleSet)
	safeErrPath := func(p string) string {
		return ep.redactPath(tildePath(p, home))
	}

	p, err := expandHome(strings.TrimSpace(rawPath), home)
	if err != nil {
		return Target{}, fmt.Errorf("custom path %q: %w", safeErrPath(rawPath), err)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return Target{}, fmt.Errorf("custom path %q: invalid path", safeErrPath(rawPath))
	}
	info, err := os.Stat(abs)
	if err != nil {
		return Target{}, fmt.Errorf("custom path %q: not accessible", safeErrPath(abs))
	}
	resolved := resolvePath(abs)

	// Reuse built-in ID when --path points at a known built-in app bundle.
	if spec, ok := matchKnownAppPath(resolved, home); ok {
		kind := KindDirectory
		if isAppBundle(resolved) {
			kind = KindAppBundle
		}
		return Target{
			ID:              spec.ID,
			DisplayName:     spec.DisplayName,
			Kind:            kind,
			Path:            abs,
			ResolvedPath:    resolved,
			FirstPartyHosts: spec.FirstPartyHosts,
		}, nil
	}

	kind := KindCLIBinary
	targetResolved := resolved
	if info.IsDir() {
		switch {
		case isAppBundle(resolved):
			kind = KindAppBundle
		case fileExists(filepath.Join(resolved, "package.json")):
			kind = KindCLIPackage
		default:
			kind = KindDirectory
		}
	} else if info.Mode().IsRegular() {
		if pkgRoot := findCLIPackageRoot(resolved, nil); pkgRoot != "" {
			kind = KindCLIPackage
			targetResolved = pkgRoot
		}
	} else {
		return Target{}, fmt.Errorf("custom path %q is not a regular file or directory", safeErrPath(abs))
	}

	base := filepath.Base(abs)
	display := strings.TrimSuffix(base, ".app")
	if display == "" || display == "." || display == string(filepath.Separator) {
		display = "custom"
	}

	// Scrub any secret-shaped substring from display before deriving ClientID
	// so Rule 1 holds for directory names and baseline JSON client_id fields.
	safeDisplay := ep.redactPath(display)
	slugSource := safeDisplay
	if strings.Contains(safeDisplay, "[redacted]") {
		slugSource = strings.ReplaceAll(safeDisplay, "[redacted]", "")
	}
	slug := normalizeID(slugSource)
	if slug == "" {
		slug = "target"
	}
	if len(slug) > 32 {
		slug = slug[:32]
	}
	// Hash stable absolute path (not resolved symlink target) so upgrades of
	// symlinked installs (e.g. Homebrew Cellar) diff against the same baseline.
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	id := fmt.Sprintf("custom-%s-%s", slug, hex.EncodeToString(sum[:4]))

	var firstParty []string
	lowerBase := strings.ToLower(base)
	switch {
	case strings.Contains(lowerBase, "claude"):
		firstParty = anthropicHosts
	case strings.Contains(lowerBase, "cursor"):
		firstParty = cursorHosts
	case strings.Contains(lowerBase, "chatgpt") || strings.Contains(lowerBase, "codex"):
		firstParty = openaiHosts
	}

	return Target{
		ID:              id,
		DisplayName:     safeDisplay,
		Kind:            kind,
		Path:            abs,
		ResolvedPath:    targetResolved,
		FirstPartyHosts: firstParty,
	}, nil
}

func matchKnownAppPath(resolved, home string) (knownClientSpec, bool) {
	for _, spec := range knownClients {
		for _, cand := range append(append([]string(nil), spec.AppPathsDarwin...), spec.AppPathsLinux...) {
			p, err := expandHome(cand, home)
			if err != nil || p == "" {
				continue
			}
			if resolvePath(p) == resolved {
				return spec, true
			}
		}
	}
	return knownClientSpec{}, false
}

func isAppBundle(dir string) bool {
	if strings.HasSuffix(strings.ToLower(dir), ".app") {
		return true
	}
	return fileExists(filepath.Join(dir, "Contents", "Info.plist"))
}

// findCLIPackageRoot walks up from a symlink-resolved CLI entrypoint to find
// its npm/JS package root (directory containing package.json), stopping once
// it matches a hint or hits node_modules / filesystem root.
func findCLIPackageRoot(resolvedFile string, hints []string) string {
	slash := filepath.ToSlash(resolvedFile)
	hasHint := false
	for _, h := range hints {
		if strings.Contains(slash, h) {
			hasHint = true
			break
		}
	}
	if !hasHint {
		ext := strings.ToLower(filepath.Ext(resolvedFile))
		if ext != ".js" && ext != ".mjs" && ext != ".cjs" {
			return ""
		}
		if !strings.Contains(slash, "/node_modules/") {
			return ""
		}
	}
	cur := filepath.Dir(resolvedFile)
	for i := 0; i < 6; i++ {
		if fileExists(filepath.Join(cur, "package.json")) {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur || filepath.Base(parent) == "node_modules" {
			break
		}
		cur = parent
	}
	return ""
}

func expandHome(p, home string) (string, error) {
	if p == "~" {
		if home == "" {
			return "", errors.New("cannot expand ~: home directory is unknown")
		}
		return home, nil
	}
	if strings.HasPrefix(p, "~/") {
		if home == "" {
			return "", errors.New("cannot expand ~/: home directory is unknown")
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func resolvePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	return abs
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

func normalizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if c == '-' || c == '_' || c == ' ' || c == '.' {
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.TrimRight(b.String(), "-")
}
