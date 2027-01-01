package rules

import (
	"regexp"
	"strings"
	"unicode"
)

// Rule IDs of the config-only detectors below.
const (
	ConfigCredentialRule = "config-credential"
	URLPasswordRule      = "url-password"
	URLKeyRule           = "url-key"
)

// ConfigOnly reports whether id is one of the config-only detectors.
func ConfigOnly(id string) bool {
	return id == ConfigCredentialRule || id == URLPasswordRule || id == URLKeyRule
}

// ConfigEntry is one string value in an agent or MCP config file.
type ConfigEntry struct {
	// Label is the setting's own name (an env variable, a header, "url"),
	// or "" for a list element.
	Label string
	// Named is true when Label was chosen to name a value of its own: an
	// env variable or a header, not a field of the config format.
	Named bool
	// Prev is the list element before this one: the flag in
	// ["--api-key", "…"].
	Prev  string
	Value string
}

// FindConfig returns the credentials in one config value that no provider's
// rule knows by shape: a password or a key in a URL, an Authorization header,
// a value whose name says it is a credential. Offsets are into e.Value.
//
// It is for config files only. There a name is next to its value and
// belongs to it, so the name can be trusted; in transcripts the same test is
// the generic matching this package bans. References (${VAR}), placeholders
// and stock local passwords are not reported.
func FindConfig(e ConfigEntry) []Match {
	var out []Match
	v := e.Value
	add := func(id string, start, end int) {
		for _, m := range out {
			if start < m.End && m.Start < end {
				return // the first, more specific one stands
			}
		}
		out = append(out, Match{RuleID: id, Type: id, Start: start, End: end})
	}

	var urlSpans [][2]int
	for _, u := range urlRE.FindAllStringSubmatchIndex(v, -1) {
		urlSpans = append(urlSpans, [2]int{u[0], u[1]})
		// A key in the path counts only where the URL is the whole setting,
		// not one in a permission rule or a command.
		whole := u[0] == 0 && u[1] == len(v)
		urlSecrets(v, u, whole && (e.Label == "" || urlLabel(e.Label)), add)
	}
	inURL := func(start, end int) bool {
		for _, sp := range urlSpans {
			if start < sp[1] && sp[0] < end {
				return true
			}
		}
		return false
	}
	for _, m := range authRE.FindAllStringSubmatchIndex(v, -1) {
		if inURL(m[0], m[1]) {
			continue
		}
		val := trimRuleSuffix(v, m[4], v[m[4]:m[5]])
		// After a scheme that is not a standard one ("ApiKey …"), the next
		// word must look like a key: this may be a sentence.
		standard := m[2] < 0 || schemeWord.MatchString(v[m[2]:m[3]])
		if literal(val, 8) && (standard || (len(val) >= 12 && !wordy(val))) {
			add(ConfigCredentialRule, m[4], m[4]+len(val))
		}
	}
	for _, m := range assignRE.FindAllStringSubmatchIndex(v, -1) {
		if inURL(m[0], m[1]) {
			continue
		}
		valStart, valEnd, quoted := captureVal(m, 4, 6, 8)
		val := v[valStart:valEnd]
		if !quoted {
			val = trimRuleSuffix(v, valStart, val)
			// "npm run auth:integration-tests" is a script's name, not a setting.
			if valStart > 0 && v[valStart-1] == ':' && v[m[3]] == ':' && (len(val) < 16 || wordy(val)) {
				continue
			}
		}
		if CredentialLabel(v[m[2]:m[3]]) && literalFor(v[m[2]:m[3]], val) {
			add(ConfigCredentialRule, valStart, valStart+len(val))
		}
	}
	for _, m := range flagRE.FindAllStringSubmatchIndex(v, -1) {
		if inURL(m[0], m[1]) {
			continue
		}
		flag := v[m[2]:m[3]]
		if switchFlag(flag) || !CredentialLabel(flag) {
			continue
		}
		valStart, valEnd, quoted := captureVal(m, 4, 6, 8)
		val := v[valStart:valEnd]
		if !quoted {
			val = trimRuleSuffix(v, valStart, val)
		}
		if !strings.HasPrefix(val, "-") && !packageRE.MatchString(val) && literalFor(flag, val) {
			add(ConfigCredentialRule, valStart, valStart+len(val))
		}
	}

	label := ""
	switch {
	case e.Named || ownCredentialFields[e.Label]:
		label = e.Label
	case strings.HasPrefix(e.Prev, "-") && !strings.ContainsAny(e.Prev, "= ") &&
		!switchFlag(e.Prev) && !strings.HasPrefix(v, "-") && !packageRE.MatchString(v):
		label = strings.TrimLeft(e.Prev, "-")
	}
	if label != "" && CredentialLabel(label) && !strings.Contains(v, "://") {
		start, end := 0, len(v)
		if m := schemeWord.FindStringIndex(v); m != nil {
			start = m[1]
		}
		if literalFor(label, v[start:end]) {
			add(ConfigCredentialRule, start, end)
		}
	}
	return out
}

// Fields of the agents' own config formats that hold a key as it is.
var ownCredentialFields = map[string]bool{
	"primaryApiKey":             true, // ~/.claude.json
	"experimental_bearer_token": true, // Codex model_providers
}

var (
	// scheme, userinfo, host, path, query
	urlRE = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,20})://(?:([^\s/?#"'<>]*)@)?([^\s/?#"'<>@]*)([^\s?#"'<>]*)(\?[^\s#"'<>]*)?`)
	// An Authorization header written out, as in `--header "Authorization: Bearer …"`.
	authRE = regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?([A-Za-z][\w-]*\s+)?([^\s"',;]+)`)
	// name=value or "name": value inside a longer string (a flag, a shell
	// command, a line of a file that does not parse).
	assignRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.-]*)["']?\s*[:=]\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"',;&]+))`)
	// --flag value inside a shell command or permission rule. Exclude bare
	// values starting with '-' so a switch like "--verbose --api-key KEY"
	// cannot consume "--api-key" as its value.
	flagRE = regexp.MustCompile(`(?:^|[\s(])--([A-Za-z][A-Za-z0-9_-]*)\s+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"',;&-][^\s"',;&]*))`)
	schemeWord = regexp.MustCompile(`(?i)^\s*(?:bearer|basic|token)\s+`)
	packageRE  = regexp.MustCompile(`^@[a-z0-9._-]+/[a-z0-9._-]+(@[\w.^~-]+)?$`)
	wordRE     = regexp.MustCompile(`^(?:[a-z]+[0-9]{0,2}|[A-Z][a-z]+|[0-9]{1,2}|e2e)$`)
	uuidRE     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	envNameRE  = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)
	pathRE     = regexp.MustCompile(`^(~|\.{1,2})?/[a-z.][A-Za-z0-9_.-]*/|^(~|\.{1,2})/|^[A-Za-z]:\\`)
	holderRE   = regexp.MustCompile(`(?i)your|example|change.?me|placeholder|x{4}|redacted|dummy|insert|replace|\*{3}|\.{3}|…`)
)

func trimRuleSuffix(full string, valStart int, val string) string {
	// The end of a Claude permission rule, "Bash(…:*)", is not part of the value.
	val = strings.TrimSuffix(val, ":*)")
	// Only trim a trailing ')' when an unmatched '(' precedes the value in the
	// surrounding rule (e.g. "Bash(TOKEN=val)"), not in standalone URLs.
	if !strings.Contains(val, "(") && strings.Contains(full[:valStart], "(") {
		val = strings.TrimRight(val, ")")
	}
	return val
}

func captureVal(m []int, dq, sq, bare int) (start, end int, quoted bool) {
	if m[dq] >= 0 {
		return m[dq], m[dq+1], true
	}
	if m[sq] >= 0 {
		return m[sq], m[sq+1], true
	}
	return m[bare], m[bare+1], false
}

func urlSecrets(v string, u []int, pathCounts bool, add func(string, int, int)) {
	scheme := strings.ToLower(v[u[2]:u[3]])
	host := strings.ToLower(trimRuleSuffix(v, u[6], v[u[6]:u[7]]))
	if u[4] >= 0 {
		info := v[u[4]:u[5]]
		if user, pass, ok := strings.Cut(info, ":"); ok {
			if literal(pass, 4) && !(localOrExampleHost(host) && stockPassword(user, pass)) {
				add(URLPasswordRule, u[4]+len(user)+1, u[5])
			}
		} else if len(info) >= 20 && mixed(info) && literal(info, 20) && !strings.Contains(host, "sentry") {
			// A token given as the user. (A Sentry DSN has its public key there.)
			add(URLKeyRule, u[4], u[5])
		}
	}
	if u[10] >= 0 {
		at := u[10] + 1
		for _, kv := range strings.Split(v[at:u[11]], "&") {
			name, val, hasEq := strings.Cut(kv, "=")
			if hasEq {
				valStart := at + len(name) + 1
				val = trimRuleSuffix(v, valStart, val)
				low := strings.ToLower(name)
				if (CredentialLabel(name) || low == "key" || low == "sig") && literal(val, 12) {
					add(URLKeyRule, valStart, valStart+len(val))
				}
			}
			at += len(kv) + 1
		}
	}
	// A hosted server's address often is the credential: the key is a path
	// segment. Only a long segment of mixed letters and digits is taken for one.
	// A Google document's ID looks the same and is not one.
	if pathCounts && !strings.HasSuffix(host, ".google.com") && (scheme == "https" || scheme == "http" || scheme == "wss") {
		at := u[8]
		for _, seg := range strings.Split(v[u[8]:u[9]], "/") {
			clean := trimRuleSuffix(v, at, seg)
			if len(clean) >= 24 && randomLooking(clean) && literal(clean, 24) {
				add(URLKeyRule, at, at+len(clean))
			}
			at += len(seg) + 1
		}
	}
}

func localOrExampleHost(host string) bool {
	h := host
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return true
	}
	if strings.Contains(h, ":") {
		// IPv6 literal: only loopback/unspecified is local.
		return h == "::1" || h == "::"
	}
	if !strings.Contains(h, ".") {
		return true
	}
	switch h {
	case "127.0.0.1", "0.0.0.0", "example.com", "example.org", "example.net":
		return true
	}
	for _, suf := range []string{".localhost", ".local", ".test", ".example"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func urlLabel(label string) bool {
	w := labelWords(label)
	return len(w) > 0 && (w[len(w)-1] == "url" || w[len(w)-1] == "endpoint" || w[len(w)-1] == "uri")
}

// literalFor is literal with the shortest value that label's kind allows: a
// password can be short, a key or token cannot.
func literalFor(label, v string) bool {
	min := 12
	if passwordLabel(label) {
		min = 6
	} else if w := labelWords(label); len(w) > 0 && w[len(w)-1] == "auth" && wordy(strings.TrimSpace(v)) {
		return false // auth = "oauth-client-credentials" is a mode
	}
	return literal(v, min)
}

// literal reports whether v is a value written out, not a reference to one
// kept elsewhere, a placeholder or a path.
func literal(v string, min int) bool {
	v = strings.TrimSpace(v)
	switch {
	case len(v) < min,
		strings.HasPrefix(v, "$"), strings.Contains(v, "${"), strings.Contains(v, "$("),
		strings.Contains(v, "{{"), strings.HasPrefix(v, "{"), strings.HasPrefix(v, "<"),
		strings.HasPrefix(v, "%") && strings.HasSuffix(v, "%"),
		strings.Contains(v, "://"), // op://…, vault://…; URLs have their own test
		envNameRE.MatchString(v),
		pathRE.MatchString(v),
		holderRE.MatchString(v):
		return false
	}
	return strings.Trim(v, v[:1]) != "" // not one character repeated
}

// stockPassword is a password that protects nothing: the defaults that
// local databases come with, or the user name again.
func stockPassword(user, pass string) bool {
	switch p := strings.ToLower(pass); p {
	case "postgres", "password", "root", "admin", "test", "secret", "guest", "mysql", "redis", "user", "pass", "minioadmin":
		return true
	default:
		return p == strings.ToLower(user)
	}
}

// switchFlag reports whether a flag turns something on or off, so what
// follows it is the next argument and not its value.
func switchFlag(flag string) bool {
	for _, w := range labelWords(flag) {
		switch w {
		case "no", "omit", "skip", "disable", "without", "allow", "enable", "require", "ignore":
			return true
		}
	}
	return false
}

// wordy reports whether v is words joined by separators: integration-tests.
func wordy(v string) bool {
	for _, w := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("-_:./", r) }) {
		if !wordRE.MatchString(w) {
			return false
		}
	}
	return true
}

func mixed(s string) bool {
	return strings.ContainsFunc(s, unicode.IsDigit) && strings.ContainsFunc(s, unicode.IsLetter)
}

func randomLooking(s string) bool {
	if uuidRE.MatchString(s) || !strings.ContainsFunc(s, unicode.IsDigit) || shannon(s) < 3.5 {
		return false
	}
	return strings.ContainsFunc(s, unicode.IsUpper) && strings.ContainsFunc(s, unicode.IsLower)
}

// CredentialLabel reports whether a setting's name says its value is a
// credential: DB_PASSWORD, X-Api-Key, clientSecret, Authorization. A name
// that says it holds something about one (…_FILE, …_ENV_VAR, …_ID, MAX_TOKENS)
// is not.
func CredentialLabel(name string) bool {
	if passwordLabel(name) {
		return true
	}
	w := labelWords(name)
	if len(w) == 0 {
		return false
	}
	switch w[len(w)-1] {
	case "secret", "token", "apikey", "credential", "credentials", "authorization", "pat", "bearer", "cookie":
		return true
	case "auth":
		return true
	case "key":
		if len(w) == 1 {
			return false
		}
		switch w[len(w)-2] {
		case "public", "publishable", "anon", "sort", "partition", "primary", "foreign", "cache", "idempotency":
			return false
		}
		return true
	}
	return false
}

func passwordLabel(name string) bool {
	w := labelWords(name)
	if len(w) == 0 {
		return false
	}
	switch w[len(w)-1] {
	case "password", "passwd", "pwd", "pass", "passphrase", "pgpassword":
		// PWD on its own is the shell's working directory.
		return len(w) > 1 || w[0] != "pwd"
	}
	return false
}

// labelWords splits DB_PASSWORD, x-api-key and clientSecret into lower-case
// words, without a number at the end (API_KEY_2).
func labelWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range name {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
		prev = r
	}
	flush()
	for len(words) > 1 && strings.Trim(words[len(words)-1], "0123456789") == "" {
		words = words[:len(words)-1]
	}
	return words
}
