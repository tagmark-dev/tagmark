package clientaudit

import (
	"regexp"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

const (
	maxEndpointScanBytes    = 16 << 20 // 16 MiB per text/JS file
	maxBinaryScanBytes      = 32 << 20 // 32 MiB per standalone CLI binary
	maxSourcesPerEndpoint   = 5
	maxEndpointsPerSnapshot = 5000
	endpointChunkBytes      = 1 << 20 // 1 MiB streaming scan chunk
	endpointChunkOverlap    = 512     // overlap to avoid splitting URLs/paths across chunks
)

var (
	// Linear-time RE2 URL extractor for absolute http(s)/ws(s) URLs.
	// Excludes JS/JSON delimiters (quotes, parens, commas, semicolons, braces)
	// so minified single-quoted bundles don't merge adjacent URLs.
	urlRE = regexp.MustCompile(`(?:https?|wss?)://[A-Za-z0-9._:@\[\]-]+(?:/[A-Za-z0-9._~:/?#@!$&*+=%-]*)?`)

	// Quoted relative API-like paths in JS/TS/JSON literals (e.g. "/device_check_token", "/api/v1/telemetry").
	// Uses unbounded `{3,}` instead of `{3,118}` to avoid RE2 NFA state expansion;
	// normalizeRelPath enforces the 120-char upper bound.
	relPathRE = regexp.MustCompile(`["'` + "`" + `](/[A-Za-z0-9._~/@-]{3,})["'` + "`" + `]`)

	// Unquoted newline-delimited API paths extracted from null-terminated strings
	// inside native Mach-O/ELF CLI binaries.
	binRelPathRE = regexp.MustCompile(`(?m)^(/[A-Za-z0-9._~/@-]{3,})$`)
)

// noisyHosts are static specification, schema, license, and documentation hosts
// commonly embedded in JS/npm/Electron dependencies. Filtering them keeps
// baseline snapshots compact and diffs high-signal.
var noisyHosts = map[string]bool{
	"w3.org":                     true,
	"www.w3.org":                 true,
	"schemas.openxmlformats.org": true,
	"schemas.microsoft.com":      true,
	"schemas.xmlsoap.org":        true,
	"json-schema.org":            true,
	"spdx.org":                   true,
	"opensource.org":             true,
	"apache.org":                 true,
	"www.apache.org":             true,
	"mozilla.org":                true,
	"developer.mozilla.org":      true,
	"ecma-international.org":     true,
	"tc39.es":                    true,
	"reactjs.org":                true,
	"react.dev":                  true,
	"legacy.reactjs.org":         true,
	"electronjs.org":             true,
	"www.electronjs.org":         true,
	"nodejs.org":                 true,
	"npmjs.org":                  true,
	"www.npmjs.org":              true,
	"yarnpkg.com":                true,
	"webpack.js.org":             true,
	"babeljs.io":                 true,
	"typescriptlang.org":         true,
	"www.typescriptlang.org":     true,
	"example.com":                true,
	"example.org":                true,
	"example.net":                true,
	"en.wikipedia.org":           true,
	"tools.ietf.org":             true,
	"datatracker.ietf.org":       true,
	"rfc-editor.org":             true,
	"www.rfc-editor.org":         true,
	"unicode.org":                true,
	"www.unicode.org":            true,
	"creativecommons.org":        true,
	"gnu.org":                    true,
	"www.gnu.org":                true,
	"purl.org":                   true,
	"ns.adobe.com":               true,
	"xml.org":                    true,
	"apple.com":                  true,
	"www.apple.com":              true,
}

var apiPathPrefixes = []string{
	"/api/", "/v1/", "/v2/", "/v3/", "/v4/",
	"/oauth/", "/auth/", "/rpc/", "/graphql",
	"/internal/", "/telemetry", "/metrics", "/analytics",
	"/attest", "/device_", "/device-", "/checkin",
	"/heartbeat", "/beacon", "/collect", "/ingest",
	"/upload", "/_/", "/sessions/", "/session/",
}

var highSignalPathKeywords = []string{
	"device_check", "device-check", "devicecheck",
	"attest", "keychain", "fingerprint", "keylog",
	"telemetry", "exfil", "screen_capture",
	"check_token", "device_token",
}

var nonEndpointExtensions = []string{
	".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".css", ".scss", ".less",
	".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".icns",
	".lottie", ".avif", ".bmp",
	".woff", ".woff2", ".ttf", ".otf", ".eot", ".html", ".htm", ".xml",
	".md", ".txt", ".json", ".node", ".wasm", ".dylib", ".so", ".dll", ".exe",
	".mp3", ".mp4", ".wav", ".ogg", ".pdf", ".zip", ".gz",
}

type endpointCollector struct {
	scanner   *rules.Scanner
	items     map[string]*endpointEntry
	cleanSeen map[string]struct{} // caches clean (secret-free) strings only; never pins raw secrets
	truncated bool
}

type endpointEntry struct {
	ep      Endpoint
	sources map[string]struct{}
}

func newEndpointCollector(ruleSet *rules.Set) *endpointCollector {
	var sc *rules.Scanner
	if ruleSet != nil {
		sc = ruleSet.NewScanner()
	}
	return &endpointCollector{
		scanner:   sc,
		items:     map[string]*endpointEntry{},
		cleanSeen: map[string]struct{}{},
	}
}

func (c *endpointCollector) isFull() bool {
	return len(c.items) >= maxEndpointsPerSnapshot
}

func (c *endpointCollector) scanBytes(data []byte, source string) {
	if c.isFull() {
		c.truncated = true
		return
	}
	safeSource := c.redactPath(source)

	// Scan in bounded chunks with overlap to avoid allocating a full string
	// copy or giant match slices on multi-megabyte minified JS files.
	for off := 0; off < len(data); {
		if c.isFull() {
			c.truncated = true
			return
		}
		end := off + endpointChunkBytes
		if end > len(data) {
			end = len(data)
		}
		c.scanChunk(data[off:end], safeSource)
		if end == len(data) {
			break
		}
		next := end - endpointChunkOverlap
		if next <= off {
			next = end
		}
		off = next
	}
}

func (c *endpointCollector) scanText(text, source string) {
	c.scanBytes([]byte(text), source)
}

// scanBinaryBytes scans newline-delimited printable ASCII runs extracted from a
// native binary for both absolute URLs and null-terminated relative API paths.
func (c *endpointCollector) scanBinaryBytes(data []byte, source string) {
	if c.isFull() {
		c.truncated = true
		return
	}
	safeSource := c.redactPath(source)
	c.scanChunk(data, safeSource)
	if c.isFull() {
		return
	}
	pos := 0
	for pos < len(data) {
		loc := binRelPathRE.FindSubmatchIndex(data[pos:])
		if loc == nil {
			break
		}
		rawPath := string(data[pos+loc[2] : pos+loc[3]])
		pos += loc[1]
		p := normalizeRelPath(rawPath)
		if p == "" {
			continue
		}
		p = c.redact(p)
		if !c.add("path", p, "", safeSource) {
			return
		}
	}
}

func (c *endpointCollector) scanChunk(chunk []byte, safeSource string) {
	// 1. Absolute URLs (iterated via FindIndex to avoid allocating a slice of all matches).
	pos := 0
	for pos < len(chunk) {
		loc := urlRE.FindIndex(chunk[pos:])
		if loc == nil {
			break
		}
		raw := trimURLTrailing(string(chunk[pos+loc[0] : pos+loc[1]]))
		pos += loc[1]
		if strings.Contains(raw, "${") || strings.Contains(raw, "{{") {
			continue
		}
		clean := route.CleanURL(raw, true)
		if clean == "" || len(clean) > 220 {
			continue
		}
		host := extractHost(clean)
		if host == "" || !isValidEndpointHost(host) || noisyHosts[host] {
			continue
		}
		clean = c.redact(clean)
		host = extractHost(clean)
		if host == "" {
			continue
		}
		host = c.redact(host)
		if !c.add("url", clean, host, safeSource) {
			return
		}
	}

	// 2. Quoted relative API-like paths.
	pos = 0
	for pos < len(chunk) {
		loc := relPathRE.FindSubmatchIndex(chunk[pos:])
		if loc == nil {
			break
		}
		rawPath := string(chunk[pos+loc[2] : pos+loc[3]])
		// Advance past the opening quote + inner match so adjacent quotes can still match.
		if loc[3] > loc[0] {
			pos += loc[3]
		} else {
			pos += loc[1]
		}
		p := normalizeRelPath(rawPath)
		if p == "" {
			continue
		}
		p = c.redact(p)
		if !c.add("path", p, "", safeSource) {
			return
		}
	}
}

func (c *endpointCollector) add(kind, value, host, safeSource string) bool {
	key := kind + "\x00" + value
	entry := c.items[key]
	if entry == nil {
		if len(c.items) >= maxEndpointsPerSnapshot {
			c.truncated = true
			return false
		}
		entry = &endpointEntry{
			ep:      Endpoint{Value: value, Kind: kind, Host: host},
			sources: map[string]struct{}{},
		}
		c.items[key] = entry
	}
	if safeSource != "" && len(entry.sources) < maxSourcesPerEndpoint {
		entry.sources[safeSource] = struct{}{}
	}
	return true
}

// redactPath scrubs secrets that may be bounded by filesystem path delimiters
// (such as `/` or `\`, which some Gitleaks rules don't treat as whitespace).
func (c *endpointCollector) redactPath(s string) string {
	if c.scanner == nil || s == "" {
		return s
	}
	s = c.redact(s)
	// Also test with path delimiters replaced by spaces so rules requiring
	// whitespace/word boundaries catch secrets embedded in path segments.
	alt := replacePathDelims(s)
	if alt != s && len(c.scanner.Find(alt, "")) > 0 {
		return redactSpans(s, c.scanner.Find(alt, ""))
	}
	return s
}

func replacePathDelims(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', ':', '-', '_':
			return ' '
		default:
			return r
		}
	}, s)
}

func (c *endpointCollector) redact(s string) string {
	if c.scanner == nil || s == "" {
		return s
	}
	if _, ok := c.cleanSeen[s]; ok {
		return s
	}
	matches := c.scanner.Find(s, "")
	if len(matches) == 0 {
		if len(c.cleanSeen) < 20000 {
			c.cleanSeen[s] = struct{}{}
		}
		return s
	}
	return redactSpans(s, matches)
}

// redactSpans merges overlapping or touching match intervals and replaces each
// merged span with "[redacted]" so overlapping rule matches never leak tail bytes.
func redactSpans(s string, matches []rules.Match) string {
	type span struct{ start, end int }
	spans := make([]span, 0, len(matches))
	for _, m := range matches {
		if m.Start >= 0 && m.End > m.Start && m.End <= len(s) {
			spans = append(spans, span{m.Start, m.End})
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
		} else if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}

	var b strings.Builder
	cursor := 0
	for _, sp := range merged {
		b.WriteString(s[cursor:sp.start])
		b.WriteString("[redacted]")
		cursor = sp.end
	}
	b.WriteString(s[cursor:])
	return b.String()
}

func (c *endpointCollector) sorted() []Endpoint {
	out := make([]Endpoint, 0, len(c.items))
	for _, entry := range c.items {
		ep := entry.ep
		if len(entry.sources) > 0 {
			ep.Sources = make([]string, 0, len(entry.sources))
			for s := range entry.sources {
				ep.Sources = append(ep.Sources, s)
			}
			sort.Strings(ep.Sources)
		}
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func trimURLTrailing(s string) string {
	for len(s) > 0 {
		last := s[len(s)-1]
		switch last {
		case '.', ',', ';', ':', ')', ']', '}', '\'', '"', '`', '\\':
			s = s[:len(s)-1]
		default:
			return s
		}
	}
	return s
}

func extractHost(cleanURL string) string {
	idx := strings.Index(cleanURL, "://")
	if idx < 0 {
		return ""
	}
	rest := cleanURL[idx+3:]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		rest = rest[:j]
	}
	if strings.HasPrefix(rest, "[") {
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			return rest[:j+1]
		}
		return rest
	}
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		return rest[:j]
	}
	return rest
}

func isValidEndpointHost(host string) bool {
	if host == "" {
		return false
	}
	if host == "localhost" || host == "127.0.0.1" || host == "[::1]" {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	return true
}

func normalizeRelPath(p string) string {
	if len(p) < 4 || len(p) > 120 {
		return ""
	}
	if strings.HasPrefix(p, "//") || strings.Contains(p, "..") || strings.Contains(p, "//") {
		return ""
	}
	lower := strings.ToLower(p)
	for _, ext := range nonEndpointExtensions {
		if strings.HasSuffix(lower, ext) {
			return ""
		}
	}
	matched := false
	for _, pref := range apiPathPrefixes {
		if strings.HasPrefix(lower, pref) {
			matched = true
			break
		}
	}
	if !matched {
		for _, kw := range highSignalPathKeywords {
			if strings.Contains(lower, kw) {
				matched = true
				break
			}
		}
	}
	if !matched {
		return ""
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/api" || p == "/v1" || p == "/v2" || p == "/v3" {
		return ""
	}
	return p
}

// isHighSignalPath reports whether a URL path or relative endpoint matches
// high-risk device/attestation/telemetry keywords (e.g. /device_check_token).
// Static media/font assets and documentation URLs are excluded.
func isHighSignalPath(v string) bool {
	lower := strings.ToLower(v)
	if strings.Contains(lower, "/docs/") || strings.Contains(lower, "/help/") {
		return false
	}
	for _, ext := range nonEndpointExtensions {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	for _, kw := range highSignalPathKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isFirstPartyHost(host string, firstParty []string) bool {
	host = strings.ToLower(host)
	for _, fp := range firstParty {
		fp = strings.ToLower(strings.TrimSpace(fp))
		if fp == "" {
			continue
		}
		if host == fp || strings.HasSuffix(host, "."+fp) {
			return true
		}
	}
	return false
}

func isBenignThirdPartyHost(host string) bool {
	host = strings.ToLower(host)
	for _, suffix := range []string{
		"github.com", "githubusercontent.com", "npmjs.com", "unpkg.com",
		"cdnjs.cloudflare.com", "fonts.googleapis.com", "fonts.gstatic.com",
		"cdn.jsdelivr.net", "registry.npmjs.org", "pypi.org",
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}
