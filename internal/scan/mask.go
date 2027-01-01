package scan

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

// The rules know providers' formats. Text beside a finding can hold secrets
// they do not know (a database password, a key with no prefix), so --context
// does not print what is around a match unless it reads as plain words:
// everything else becomes "***". Losing a file name or a version is the price.
//
// What this cannot catch is a secret that reads like ordinary words with
// nothing beside it that says what it is.

const (
	shown byte = iota
	masked
	matched // part of a rule match, printed as [REDACTED]
)

var (
	// runRE is text without spaces, quotes, brackets or the separators that
	// the = / : pass and valueAfter handle.
	runRE  = regexp.MustCompile("[^\\s\"'`()\\[\\]{}<>,;|\\\\:=]+")
	atomRE = regexp.MustCompile(`[\pL\pN_-]+`)
	// partRE is one word of an identifier: lower, UPPER, Capital, camelCase.
	partRE = regexp.MustCompile(`^(?:[a-z]{1,16}|[A-Z]{1,16}|[A-Z]?[a-z]{2,15}(?:[A-Z][a-z]{2,15}|[A-Z]{2,5}){0,4}|[0-9]{1,4})$`)
	// userinfoRE is what stands before the @ in a URL.
	userinfoRE = regexp.MustCompile(`://([^\s"'<>]*)@`)
	// shortFlagRE is a password given as -pVALUE, -p VALUE, or -a VALUE (e.g. mysql, redis-cli).
	shortFlagRE = regexp.MustCompile(`(?:^|\s)(?:-p\s*|-a\s+)([^\s"'-][^\s]*|"[^"]*"?|'[^']*'?)`)
	// digitsRE is a code written in groups: 4821-9937-1205, 4821 9937.
	digitsRE = regexp.MustCompile(`[0-9]{3,}(?:[ -][0-9]{3,})+`)
	dateRE   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	// settingRE is the start of the next name=value or "name": value.
	settingRE = regexp.MustCompile(`[\s,;&{|]+[\\"']*[A-Za-z][A-Za-z0-9_.-]{2,}[\\"']*\s*[=:]`)
	// clusterRE is more consonants in a row than words have.
	clusterRE = regexp.MustCompile(`(?i)[bcdfghjklmnpqrstvwxz]{5}`)
	versionRE = regexp.MustCompile(`^[a-z]{1,10}[0-9]{1,3}$`)
	// subIdentRE matches short alphanumeric sub-tokens in hyphenated/underscored
	// identifiers like s3-bucket, ec2-prod, v2-api.
	subIdentRE  = regexp.MustCompile(`^[a-z]{1,4}[0-9]{1,2}$`)
	smallNumRE  = regexp.MustCompile(`^[0-9]{1,6}$`)
	allDigitsRE = regexp.MustCompile(`^[0-9]+$`)
	ipv4LikeRE  = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){2,3}$`)
	hexRE       = regexp.MustCompile(`(?i)^[0-9a-f-]+$`)
)

// maskClasses says, for each byte of s, whether --context may show it. found
// are the spans the rules matched.
func maskClasses(s string, found [][2]int) []byte {
	class := make([]byte, len(s))
	for _, sp := range found {
		for i := sp[0]; i < sp[1]; i++ {
			class[i] = matched
		}
	}
	mask := func(start, end int) {
		for i := start; i < end && i < len(s); i++ {
			if class[i] == shown {
				class[i] = masked
			}
		}
	}
	// An unquoted value the rules matched is known to its end; only what is
	// stuck to it is hidden with it. A quoted value keeps its closing quote as
	// the end so any words after the matched prefix stay masked too.
	maskValue := func(start, end int, quoted bool) {
		if !quoted && !quotedAt(s, start-1) && start < len(s) && class[start] == matched {
			for start < len(s) && class[start] == matched {
				start++
			}
			end = start
			for end < len(s) && strings.IndexByte(" \t\r\n", s[end]) < 0 {
				end++
			}
		}
		mask(start, end)
	}

	// Anything that is not plain words.
	for _, r := range runRE.FindAllStringIndex(s, -1) {
		run := s[r[0]:r[1]]
		path := strings.HasPrefix(run, "//") || strings.HasPrefix(run, "/") ||
			strings.HasPrefix(run, "./") || strings.HasPrefix(run, "../") || strings.HasPrefix(run, "~/")
		if !path {
			if !plainRun(run) {
				mask(r[0], r[1])
			}
			continue
		}
		body := strings.TrimPrefix(run, "~/")
		if strings.ContainsAny(body, "!@#$%^&*+?~") {
			mask(r[0], r[1])
			continue
		}
		atoms := atomRE.FindAllStringIndex(run, -1)
		if len(atoms) == 0 {
			if len(run) > 2 {
				mask(r[0], r[1])
			}
			continue
		}
		for _, a := range atoms {
			if !plainAtom(run[a[0]:a[1]]) {
				mask(r[0]+a[0], r[0]+a[1])
			}
		}
	}

	// A value after = or :, whatever it looks like.
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '=':
			start, end := valueAfter(s, i+1)
			maskValue(start, end, false)
		case s[i] == ':' && !strings.HasPrefix(s[i:], "://"):
			start, end := valueAfter(s, i+1)
			enclosed := false
			if start == i+1 {
				if qStart := quoteBeforeWord(s, i); qStart >= 0 {
					if _, qEnd := valueAfter(s, qStart); qEnd > end {
						end = qEnd
						enclosed = true
					}
				}
			}
			// In prose ("Note: the build") a colon says nothing, unless the
			// word before it does.
			if start == i+1 || quotedAt(s, start-1) || credentialWord(wordBefore(s, i)) {
				if !authScheme(s[start:end]) {
					maskValue(start, end, enclosed)
				}
			}
		}
	}
	for _, m := range userinfoRE.FindAllStringSubmatchIndex(s, -1) {
		mask(m[2], m[3])
	}
	for _, m := range shortFlagRE.FindAllStringSubmatchIndex(s, -1) {
		mask(m[2], m[3])
	}

	for _, m := range digitsRE.FindAllStringIndex(s, -1) {
		mask(m[0], m[1])
	}

	// What follows "password", "token", "Bearer". Without quotes nothing says
	// where it ends (a passphrase has spaces), so it runs to the next setting
	// or the end of the line.
	eachCredentialValue(s, func(_ string, start, end int) {
		if !quotedAt(s, start-1) {
			end = len(s)
			if next := settingRE.FindStringIndex(s[start:]); next != nil {
				end = start + next[0]
			}
		}
		maskValue(start, end, false)
	})
	return class
}

func plainRun(run string) bool {
	trimmed := run
	if n := len(trimmed); n > 1 && strings.IndexByte(".?!", trimmed[n-1]) >= 0 {
		trimmed = trimmed[:n-1]
	}
	if trimmed == "" || ipv4LikeRE.MatchString(trimmed) {
		return false
	}
	atoms := atomRE.FindAllStringIndex(trimmed, -1)
	if len(atoms) == 0 {
		return len(run) == 1 && strings.IndexByte(".?!-/", run[0]) >= 0
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x80 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	for _, a := range atoms {
		if !plainAtom(trimmed[a[0]:a[1]]) {
			return false
		}
	}
	return true
}

// eachCredentialValue calls fn for what follows each word that names a
// credential: "password is x", "--token x", "Bearer x", "| secret | x |".
func eachCredentialValue(s string, fn func(glue string, start, end int)) {
	for _, a := range atomRE.FindAllStringIndex(s, -1) {
		if !credentialWord(s[a[0]:a[1]]) {
			continue
		}
		at := a[1]
		for {
			from := at
			for at < len(s) && !quotedAt(s, at) && strings.IndexByte(" \t:=|>*`()]", s[at]) >= 0 {
				at++
			}
			// A quote that closes the name itself: "password": "x".
			if at < len(s) && from == a[1] && at == from && quotedAt(s, at) {
				at += quoteLen(s, at)
				continue
			}
			w := atomRE.FindStringIndex(s[at:])
			if w == nil || w[0] != 0 {
				break
			}
			if word := s[at : at+w[1]]; !linkWord(word) && !authScheme(word) {
				break
			}
			at += w[1]
		}
		if start, end := valueAfter(s, at); start < end && at > a[1] {
			fn(s[a[1]:start], start, end)
		}
	}
}

// valueAfter returns the span of the value that starts at or after at: to
// its closing quote when it is quoted, to the next space otherwise (a quote
// in the middle of a word is part of it).
func valueAfter(s string, at int) (int, int) {
	for at < len(s) && (s[at] == ' ' || s[at] == '\t' || s[at] == '=') {
		at++
	}
	if !quotedAt(s, at) {
		end := at
		for end < len(s) && strings.IndexByte(" \t\r\n", s[end]) < 0 {
			end++
		}
		return at, end
	}
	open := s[at : at+quoteLen(s, at)]
	start := at + len(open)
	bsWant := len(open) - 1
	qChar := open[bsWant]
	for i := start; i < len(s); i++ {
		if s[i] == '\\' {
			bs := 0
			for i+bs < len(s) && s[i+bs] == '\\' {
				bs++
			}
			if i+bs < len(s) && s[i+bs] == qChar {
				if bsWant == 0 && bs%2 == 0 {
					return start, i + bs
				}
				if bsWant > 0 && bs == bsWant {
					return start, i
				}
				i += bs // skip escaped quote (loop adds 1)
				continue
			}
			i += bs - 1
			continue
		}
		if bsWant == 0 && s[i] == qChar {
			return start, i
		}
	}
	return start, len(s)
}

// quoteLen is the length of the quote at s[at], with the backslashes before
// it (JSON inside a string), or 0.
func quoteLen(s string, at int) int {
	if at < 0 {
		return 0
	}
	i := at
	for i < len(s) && s[i] == '\\' {
		i++
	}
	if i < len(s) && strings.IndexByte("\"'`", s[i]) >= 0 {
		return i + 1 - at
	}
	return 0
}

func quotedAt(s string, at int) bool { return quoteLen(s, at) > 0 }

// quoteBeforeWord returns the start of the opening quote immediately before
// the username ending at at (e.g. "admin:pass", "alice@example.com:pass"), or -1.
func quoteBeforeWord(s string, at int) int {
	start := at
	for start > 0 {
		c := s[start-1]
		if strings.IndexByte(" \t\r\n\"'`\\:", c) >= 0 {
			break
		}
		start--
	}
	if start == at || start == 0 {
		return -1
	}
	q := start - 1
	if strings.IndexByte("\"'`", s[q]) < 0 {
		return -1
	}
	for q > 0 && s[q-1] == '\\' {
		q--
	}
	return q
}

func wordBefore(s string, at int) string {
	end := at
	for end > 0 && strings.IndexByte("\"'`\\ \t*", s[end-1]) >= 0 {
		end--
	}
	start := end
	for start > 0 {
		r, n := utf8.DecodeLastRuneInString(s[:start])
		if !atomRE.MatchString(string(r)) {
			break
		}
		start -= n
	}
	return s[start:end]
}

func trimPlural(w string) string {
	if len(w) > 1 && (w[len(w)-1] == 's' || w[len(w)-1] == 'S') {
		return w[:len(w)-1]
	}
	return w
}

func credentialWord(w string) bool {
	if rules.CredentialLabel(w) || rules.CredentialLabel(trimPlural(w)) {
		return true
	}
	switch strings.TrimSuffix(strings.ToLower(strings.TrimLeft(w, "-")), "s") {
	case "key", "pas", "pin", "passcode", "basic", "login", "otp":
		return true
	}
	return false
}

func linkWord(w string) bool {
	switch strings.ToLower(w) {
	case "is", "was", "are", "to", "as", "be", "of", "should", "for", "the", "a", "my", "our", "your", "this", "that", "here", "s":
		return true
	}
	return false
}

func authScheme(w string) bool {
	return strings.EqualFold(w, "bearer") || strings.EqualFold(w, "basic")
}

func plainAtom(a string) bool {
	if len(a) > 40 {
		return false
	}
	if strings.Trim(a, "0123456789-_") == "" && len(a) > 4 {
		return dateRE.MatchString(a)
	}
	for _, part := range strings.FieldsFunc(a, func(r rune) bool { return r == '_' || r == '-' }) {
		if !partRE.MatchString(part) || (len(part) > 5 && clusterRE.MatchString(part)) {
			return false
		}
	}
	return true
}

// renderMasked prints s[from:to] with what maskClasses and the rule matches
// hide replaced. A hidden stretch that holds any of a match is [REDACTED].
func renderMasked(s string, class []byte, from, to int) string {
	var b strings.Builder
	for i := from; i < to; {
		if class[i] == shown {
			b.WriteByte(s[i])
			i++
			continue
		}
		repl := "***"
		for ; i < to && class[i] != shown; i++ {
			if class[i] == matched {
				repl = "[REDACTED]"
			}
		}
		b.WriteString(repl)
	}
	return b.String()
}

// ReasonHoldsSecret reports whether a note a person typed (e.g. for
// `tagmark ignore --reason` or `tagmark client allow --reason`) seems to have
// a credential in it. Unlabelled hex is let through: commit and fingerprint
// prefixes are what such notes usually cite.
func ReasonHoldsSecret(s string, sc *rules.Scanner) bool {
	if len(sc.NameSpans(s)) > 0 {
		return true
	}
	for _, m := range rules.FindConfig(rules.ConfigEntry{Value: s}) {
		if m.RuleID != rules.ConfigCredentialRule { // "password: rotated in May" is a note
			return true
		}
	}
	odd := func(v string, min int, allowHex, afterFor bool) bool {
		if len(v) < min {
			return false
		}
		if hexRE.MatchString(v) {
			if allowHex || dateRE.MatchString(v) {
				return false
			}
			if allDigitsRE.MatchString(v) {
				return len(v) >= 8
			}
			if digitsRE.MatchString(v) {
				return true
			}
			return len(v) >= 16
		}
		// A host, a path or a file name is words joined by these.
		parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("./:@", r) })
		hasAlphaPart := false
		for _, p := range parts {
			if strings.ContainsAny(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
				hasAlphaPart = true
				break
			}
		}
		for _, p := range parts {
			if plainAtom(p) {
				continue
			}
			if len(parts) > 1 && hasAlphaPart && (versionRE.MatchString(p) || smallNumRE.MatchString(p)) {
				continue
			}
			if afterFor && len(p) <= 6 && versionRE.MatchString(p) {
				continue
			}
			subs := strings.FieldsFunc(p, func(r rune) bool { return r == '_' || r == '-' })
			if len(subs) > 1 {
				subOK := true
				for _, sub := range subs {
					if !plainAtom(sub) && !subIdentRE.MatchString(sub) {
						subOK = false
						break
					}
				}
				if subOK {
					continue
				}
			}
			return true
		}
		return false
	}
	found := false
	eachCredentialValue(s, func(glue string, start, end int) {
		v := strings.TrimRight(s[start:end], ".,;:)")
		afterFor := strings.Contains(strings.ToLower(glue), "for") && !strings.ContainsAny(glue, "=:")
		found = found || odd(v, 6, false, afterFor) || (strings.Contains(glue, "=") && len(v) >= 4)
	})
	for _, r := range runRE.FindAllString(s, -1) {
		found = found || (odd(r, 20, true, false) && strings.ContainsAny(r, "0123456789"))
	}
	return found
}
