// Package rules holds Tagmark's secret-detection rules and the matcher
// that applies them to decoded text.
//
// The rule set is the Gitleaks default configuration at a pinned version,
// minus generic-api-key, plus a few Tagmark rules and the list of key types
// that are public by design. The matcher follows Gitleaks' semantics
// (keywords, regex, secret group, entropy, allowlists) so results stay
// comparable; TestParityWithGitleaks checks that against the real binary.
package rules

import (
	_ "embed"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
)

// UpstreamVersion is the Gitleaks release the vendored rules come from.
const UpstreamVersion = "8.30.1"

// bannedRule must never be loaded: on real transcripts generic high-entropy
// matching produces tens of thousands of false-positive hits.
const bannedRule = "generic-api-key"

//go:embed data/gitleaks-8.30.1.toml
var gitleaksTOML string

//go:embed data/tagmark.toml
var tagmarkTOML string

//go:embed data/overrides.toml
var overridesTOML string

// overrides is data/overrides.toml; the file explains each list.
type overrides struct {
	NotSecrets    []string `toml:"not_secrets"`
	LabelGuard    []string `toml:"label_must_name_credential"`
	ValueSpecific []string `toml:"value_is_specific"`
}

// labelThenValue is the fragment shared by every Gitleaks rule that accepts
// a value after a label containing the provider's name.
const labelThenValue = `{0,3}(?:=|>|:{1,3}=`

//go:embed data/public-by-design.toml
var publicTOML string

type fileConfig struct {
	Allowlist allowlistConfig `toml:"allowlist"`
	Rules     []ruleConfig    `toml:"rules"`
}

type ruleConfig struct {
	ID          string            `toml:"id"`
	Regex       string            `toml:"regex"`
	SecretGroup int               `toml:"secretGroup"`
	Entropy     float64           `toml:"entropy"`
	Keywords    []string          `toml:"keywords"`
	Path        string            `toml:"path"`
	Allowlists  []allowlistConfig `toml:"allowlists"`
}

type allowlistConfig struct {
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
	Regexes     []string `toml:"regexes"`
	Paths       []string `toml:"paths"`
	Stopwords   []string `toml:"stopwords"`
}

// lazyRE compiles on first use, so starting the binary does not pay for
// two hundred regexes it may never run.
type lazyRE struct {
	src  string
	once sync.Once
	re   *regexp.Regexp
	err  error
}

func (l *lazyRE) get() *regexp.Regexp {
	l.once.Do(func() { l.re, l.err = regexp.Compile(l.src) })
	return l.re
}

func lazyList(srcs []string) []*lazyRE {
	out := make([]*lazyRE, len(srcs))
	for i, s := range srcs {
		out[i] = &lazyRE{src: s}
	}
	return out
}

type allowlist struct {
	and       bool
	target    string // "secret" (default), "match" or "line"
	regexes   []*lazyRE
	paths     []*lazyRE
	stopwords []string
}

func newAllowlist(c allowlistConfig) allowlist {
	a := allowlist{
		and:     strings.EqualFold(c.Condition, "AND"),
		target:  strings.ToLower(c.RegexTarget),
		regexes: lazyList(c.Regexes),
		paths:   lazyList(c.Paths),
	}
	for _, s := range c.Stopwords {
		a.stopwords = append(a.stopwords, strings.ToLower(s))
	}
	return a
}

func anyMatch(res []*lazyRE, s string) bool {
	for _, l := range res {
		if re := l.get(); re != nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

// allows reports whether the allowlist suppresses a match. line is computed
// only when a rule asks for it.
func (a *allowlist) allows(secret, match, path string, line func() string) bool {
	checks, hits := 0, 0
	if len(a.regexes) > 0 {
		checks++
		target := secret
		switch a.target {
		case "match":
			target = match
		case "line":
			target = line()
		}
		if anyMatch(a.regexes, target) {
			hits++
		}
	}
	if len(a.paths) > 0 {
		checks++
		if path != "" && anyMatch(a.paths, path) {
			hits++
		}
	}
	if len(a.stopwords) > 0 {
		checks++
		lower := strings.ToLower(secret)
		for _, w := range a.stopwords {
			if strings.Contains(lower, w) {
				hits++
				break
			}
		}
	}
	if checks == 0 {
		return false
	}
	if a.and {
		return hits == checks
	}
	return hits > 0
}

type rule struct {
	id          string
	re          *lazyRE
	secretGroup int
	entropy     float64
	path        *lazyRE
	allowlists  []allowlist
	public      bool // a public-by-design detector, not a secret rule
	labelGuard  bool // the label before the value must name a credential
}

// Set is a loaded rule set. It is safe for concurrent use; each goroutine
// takes its own Scanner.
type Set struct {
	rules    []*rule
	global   allowlist
	keywords *acMatcher
	kwRules  [][]int32 // keyword index -> rule indexes
	public   []publicDef
}

var (
	defaultOnce sync.Once
	defaultSet  *Set
	defaultErr  error
)

// Default returns the embedded rule set.
func Default() (*Set, error) {
	defaultOnce.Do(func() {
		defaultSet, defaultErr = load(true, gitleaksTOML, tagmarkTOML)
	})
	return defaultSet, defaultErr
}

// load builds a Set from one or more Gitleaks-format TOML documents. The
// first document supplies the global allowlist. With filter set, the banned
// generic rule is dropped whatever the documents say.
func load(filter bool, docs ...string) (*Set, error) {
	s := &Set{}
	var keywords []string
	kwIndex := map[string]int{}
	addRule := func(r *rule, kws []string) {
		idx := int32(len(s.rules))
		s.rules = append(s.rules, r)
		for _, kw := range kws {
			kw = strings.ToLower(kw)
			if kw == "" {
				continue
			}
			i, ok := kwIndex[kw]
			if !ok {
				i = len(keywords)
				kwIndex[kw] = i
				keywords = append(keywords, kw)
				s.kwRules = append(s.kwRules, nil)
			}
			s.kwRules[i] = append(s.kwRules[i], idx)
		}
	}

	var ov overrides
	if filter {
		if _, err := toml.Decode(overridesTOML, &ov); err != nil {
			return nil, fmt.Errorf("rules: parse overrides: %w", err)
		}
	}
	notSecret, guarded := map[string]bool{}, map[string]bool{}
	for _, id := range ov.NotSecrets {
		notSecret[id] = true
	}
	for _, id := range ov.LabelGuard {
		guarded[id] = true
	}

	seen := map[string]bool{}
	for i, doc := range docs {
		var cfg fileConfig
		if _, err := toml.Decode(doc, &cfg); err != nil {
			return nil, fmt.Errorf("rules: parse document %d: %w", i, err)
		}
		if i == 0 {
			s.global = newAllowlist(cfg.Allowlist)
		}
		for _, rc := range cfg.Rules {
			if filter && rc.ID == bannedRule {
				continue
			}
			if rc.ID == "" || seen[rc.ID] {
				return nil, fmt.Errorf("rules: missing or duplicate rule id %q", rc.ID)
			}
			seen[rc.ID] = true
			// Rules without a regex match on file path alone, and rules
			// without keywords would run on every string. Transcript text
			// gives neither a use.
			if rc.Regex == "" || len(rc.Keywords) == 0 || notSecret[rc.ID] {
				continue
			}
			r := &rule{
				id:          rc.ID,
				re:          &lazyRE{src: rc.Regex},
				secretGroup: rc.SecretGroup,
				entropy:     rc.Entropy,
				labelGuard:  guarded[rc.ID],
			}
			if rc.Path != "" {
				r.path = &lazyRE{src: rc.Path}
			}
			for _, ac := range rc.Allowlists {
				r.allowlists = append(r.allowlists, newAllowlist(ac))
			}
			addRule(r, rc.Keywords)
		}
	}

	var pub publicConfig
	if _, err := toml.Decode(publicTOML, &pub); err != nil {
		return nil, fmt.Errorf("rules: parse public-by-design list: %w", err)
	}
	for _, def := range pub.Public {
		if def.ID == "" || seen[def.ID] {
			return nil, fmt.Errorf("rules: missing or duplicate public id %q", def.ID)
		}
		seen[def.ID] = true
		if def.Regex != "" {
			addRule(&rule{id: def.ID, re: &lazyRE{src: def.Regex}, entropy: def.Entropy, public: true}, def.Keywords)
			continue
		}
		for i := range def.Context {
			def.Context[i] = strings.ToLower(def.Context[i])
		}
		if len(def.Context) > 0 {
			// Markers alone would make every key near a config public.
			if def.KeyLabel == "" || def.EnvLabel == "" || def.ContextWindow <= 0 {
				return nil, fmt.Errorf("rules: public id %q has context but no key_label, env_label or context_window", def.ID)
			}
			var err error
			if def.keyLabel, err = regexp.Compile(def.KeyLabel); err != nil {
				return nil, fmt.Errorf("rules: public id %q: key_label: %w", def.ID, err)
			}
			if def.envLabel, err = regexp.Compile(def.EnvLabel); err != nil {
				return nil, fmt.Errorf("rules: public id %q: env_label: %w", def.ID, err)
			}
		}
		s.public = append(s.public, def)
	}

	s.keywords = newAC(keywords)
	return s, nil
}

// IDs returns the IDs of all loaded rules, sorted.
func (s *Set) IDs() []string {
	ids := make([]string, 0, len(s.rules))
	for _, r := range s.rules {
		ids = append(ids, r.id)
	}
	sort.Strings(ids)
	return ids
}

// Validate compiles every regex and returns the first error. Normal use
// compiles lazily and skips a rule that fails; tests call this.
func (s *Set) Validate() error {
	check := func(owner string, l *lazyRE) error {
		if l == nil {
			return nil
		}
		if l.get() == nil {
			return fmt.Errorf("rule %s: %w", owner, l.err)
		}
		return nil
	}
	lists := func(owner string, as []allowlist) error {
		for i := range as {
			for _, l := range append(append([]*lazyRE{}, as[i].regexes...), as[i].paths...) {
				if err := check(owner, l); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := lists("global allowlist", []allowlist{s.global}); err != nil {
		return err
	}
	for _, r := range s.rules {
		if err := check(r.id, r.re); err != nil {
			return err
		}
		if err := check(r.id, r.path); err != nil {
			return err
		}
		if err := lists(r.id, r.allowlists); err != nil {
			return err
		}
	}
	return nil
}

// Match is one detected value. It carries the position of the secret, never
// the secret itself: callers fingerprint text[Start:End] and drop it.
type Match struct {
	RuleID string
	// Type is the name to show. It equals RuleID unless a classifier
	// refined it (for example jwt to supabase-anon-key).
	Type       string
	Start, End int
	// Public marks a key that is public by design.
	Public bool
	JWT    *JWTInfo
}

// Scanner applies a Set to text. Not safe for concurrent use.
type Scanner struct {
	set      *Set
	kwSeen   []bool
	ruleSeen []bool
	todo     []int32
}

// NewScanner returns a scanner with its own scratch space.
func (s *Set) NewScanner() *Scanner {
	return &Scanner{
		set:      s,
		kwSeen:   make([]bool, len(s.kwRules)),
		ruleSeen: make([]bool, len(s.rules)),
	}
}

// minLen is shorter than any credential a rule can match.
const minLen = 8

// Find returns the matches in text. path is the file the text came from when
// known (a file read), or empty; path-scoped rules and allowlists use it.
func (sc *Scanner) Find(text, path string) []Match {
	if len(text) < minLen {
		return nil
	}
	s := sc.set
	if !s.keywords.scan(text, sc.kwSeen) {
		return nil
	}
	sc.todo = sc.todo[:0]
	for kw, seen := range sc.kwSeen {
		if !seen {
			continue
		}
		sc.kwSeen[kw] = false
		for _, ri := range s.kwRules[kw] {
			if !sc.ruleSeen[ri] {
				sc.ruleSeen[ri] = true
				sc.todo = append(sc.todo, ri)
			}
		}
	}
	if path != "" && anyMatch(s.global.paths, path) {
		for _, ri := range sc.todo {
			sc.ruleSeen[ri] = false
		}
		return nil
	}

	var out []Match
	for _, ri := range sc.todo {
		sc.ruleSeen[ri] = false
		r := s.rules[ri]
		if r.path != nil {
			if re := r.path.get(); path == "" || re == nil || !re.MatchString(path) {
				continue
			}
		}
		re := r.re.get()
		if re == nil {
			continue
		}
		var locs [][]int
		if r.id == "curl-auth-user" {
			locs = findPerCommand(re, text)
		} else {
			locs = re.FindAllStringSubmatchIndex(text, -1)
		}
		for _, loc := range locs {
			ss, se := secretSpan(loc, r.secretGroup)
			if se <= ss {
				continue
			}
			secret := text[ss:se]
			// A match that starts at the value has no label to judge.
			if r.labelGuard && ss > loc[0] && !keyLabel.MatchString(text[loc[0]:ss]) {
				continue
			}
			if r.entropy > 0 && shannon(secret) <= r.entropy {
				continue
			}
			match := text[loc[0]:loc[1]]
			line := func() string { return lineAround(text, loc[0], loc[1]) }
			if !r.public && s.allowed(r, secret, match, path, line) {
				continue
			}
			m := Match{RuleID: r.id, Type: r.id, Start: ss, End: se, Public: r.public}
			if !r.public {
				s.classify(&m, text)
			}
			out = append(out, m)
		}
	}
	return out
}

func (s *Set) allowed(r *rule, secret, match, path string, line func() string) bool {
	// The global path list was applied up front.
	g := s.global
	g.paths = nil
	if g.allows(secret, match, path, line) {
		return true
	}
	for i := range r.allowlists {
		if r.allowlists[i].allows(secret, match, path, line) {
			return true
		}
	}
	return false
}

// secretSpan picks the secret within a regex match the way Gitleaks does:
// the configured group, otherwise the first non-empty capture group,
// otherwise the whole match.
func secretSpan(loc []int, group int) (int, int) {
	if group > 0 && 2*group+1 < len(loc) && loc[2*group] >= 0 {
		return loc[2*group], loc[2*group+1]
	}
	if group == 0 {
		for g := 1; 2*g+1 < len(loc); g++ {
			if loc[2*g] >= 0 && loc[2*g+1] > loc[2*g] {
				return loc[2*g], loc[2*g+1]
			}
		}
	}
	return loc[0], loc[1]
}

func lineAround(text string, start, end int) string {
	ls := strings.LastIndexByte(text[:start], '\n') + 1
	le := strings.IndexByte(text[end:], '\n')
	if le < 0 {
		return text[ls:]
	}
	return text[ls : end+le]
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var e float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}

// findPerCommand runs re on each shell command in text that names curl, and
// returns the matches with their positions in text.
//
// Gitleaks runs curl-auth-user on the whole text and lets it span five
// lines. That pairs a curl with the --user of a later docker command, and
// its greedy match from the first curl hides a login given to a second one.
// One command at a time, a match cannot leave its command.
func findPerCommand(re *regexp.Regexp, text string) [][]int {
	var out [][]int
	for _, c := range commands(text) {
		cmd := text[c[0]:c[1]]
		if !strings.Contains(cmd, "curl") {
			continue
		}
		for _, loc := range re.FindAllStringSubmatchIndex(cmd, -1) {
			for i := range loc {
				if loc[i] >= 0 {
					loc[i] += c[0]
				}
			}
			out = append(out, loc)
		}
	}
	return out
}

// commands splits text the way a shell splits a script into commands: at
// ";", "|", "&&" and line ends. A separator inside single or double quotes
// is part of an argument, and a backslash before a line end continues the
// command. A quote that is never closed is an ordinary character (the text
// may be prose, where an apostrophe is common), so it cannot join everything
// after it into one command.
func commands(text string) [][2]int {
	var out [][2]int
	start := 0
	cut := func(end, next int) {
		if end > start {
			out = append(out, [2]int{start, end})
		}
		start = next
	}
	noSingle, noDouble := false, false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			// The next character is taken as it is: an escaped quote or
			// separator, or a line end that continues the command.
			if i+2 < len(text) && text[i+1] == '\r' && text[i+2] == '\n' {
				i++
			}
			i++
		case '\'':
			if noSingle {
				continue
			}
			if n := strings.IndexByte(text[i+1:], '\''); n >= 0 {
				i += n + 1
			} else {
				noSingle = true
			}
		case '"':
			if noDouble {
				continue
			}
			if n := closingQuote(text[i+1:]); n >= 0 {
				i += n + 1
			} else {
				noDouble = true
			}
		case ';', '|', '\n':
			cut(i, i+1)
		case '&':
			if i+1 < len(text) && text[i+1] == '&' {
				cut(i, i+2)
				i++
			}
		}
	}
	cut(len(text), len(text))
	return out
}

// closingQuote returns the position in s of the double quote that closes a
// string opened just before s, or -1. A backslash escapes the next character.
func closingQuote(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// keyLabel matches a label that names a credential. Many Gitleaks rules
// accept a shapeless value (a UUID, hex, letters and digits) after any label
// containing the provider's name. On real transcripts heroku-api-key reported
// 30 app and request IDs and no keys, so for those rules the label must also
// say it is a credential. data/overrides.toml lists them.
var keyLabel = regexp.MustCompile(`(?i)key|token|auth|secret|pass|pwd|cred|bearer`)

// Canonical returns the form of a matched secret to fingerprint. Rules whose
// capture includes shell quoting would otherwise give one credential several
// fingerprints: curl-auth-user captures "user:pass", 'user:pass', user:pass
// and "user":"pass" each as written.
func Canonical(ruleID, secret string) string {
	if ruleID != "curl-auth-user" {
		return secret
	}
	if in, ok := unquote(secret); ok {
		return in
	}
	user, rest := secret, ""
	if secret != "" && (secret[0] == '"' || secret[0] == '\'') {
		if i := strings.IndexByte(secret[1:], secret[0]); i >= 0 {
			user, rest = secret[1:i+1], secret[i+2:]
		}
	} else if i := strings.IndexByte(secret, ':'); i >= 0 {
		user, rest = secret[:i], secret[i:]
	}
	if !strings.HasPrefix(rest, ":") {
		return secret
	}
	pass := rest[1:]
	if in, ok := unquote(pass); ok {
		pass = in
	}
	return user + ":" + pass
}

// unquote strips one pair of matching quotes that wraps all of s.
func unquote(s string) (string, bool) {
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') || s[len(s)-1] != s[0] {
		return s, false
	}
	in := s[1 : len(s)-1]
	if strings.IndexByte(in, s[0]) >= 0 {
		return s, false
	}
	return in, true
}
