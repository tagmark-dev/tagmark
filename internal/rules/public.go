package rules

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

type publicConfig struct {
	Public []publicDef `toml:"public"`
}

// publicDef is one entry of data/public-by-design.toml.
type publicDef struct {
	ID       string   `toml:"id"`
	Regex    string   `toml:"regex"`
	Keywords []string `toml:"keywords"`
	Entropy  float64  `toml:"entropy"`

	FromRule        string   `toml:"from_rule"`
	JWTRole         string   `toml:"jwt_role"`
	JWTIssuerPrefix string   `toml:"jwt_issuer_prefix"`
	Context         []string `toml:"context"`
	ContextWindow   int      `toml:"context_window"`
	// KeyLabel and EnvLabel name the key inside the config (see inConfig).
	// Both are needed with Context; each is matched just before the value.
	KeyLabel string `toml:"key_label"`
	EnvLabel string `toml:"env_label"`

	keyLabel, envLabel *regexp.Regexp
}

// JWTInfo is what can be said about a JSON Web Token offline. It holds no
// claim values beyond the expiry time.
type JWTInfo struct {
	// Parsed is false when the payload could not be decoded.
	Parsed    bool
	HasIssuer bool
	// Exp is the expiry as Unix seconds, or 0 when the token has none.
	Exp int64
}

type jwtClaims struct {
	Iss  string  `json:"iss"`
	Role string  `json:"role"`
	Aud  any     `json:"aud"`
	Exp  float64 `json:"exp"`
}

var emailClaimRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// SafeJWTClaims returns a short human-readable summary of allowlisted
// structural claims (iss, role, aud, exp) from a JWT payload for local triage.
// It never includes sub, email, name, ref, or arbitrary custom claims, and
// scrubs credentials, URL userinfo/queries, and emails before truncating.
func SafeJWTClaims(token string, now time.Time) string {
	info, c := parseJWT(token)
	if !info.Parsed {
		return ""
	}
	var sc *Scanner
	if set, err := Default(); err == nil {
		sc = set.NewScanner()
	}
	cleanClaim := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		// Strip URL userinfo, query strings, and fragments before checking
		// for secrets so credentials in issuer/audience URLs never print.
		if u := urlRE.FindStringSubmatchIndex(s); u != nil && u[0] == 0 && (u[1] == len(s) || s[u[1]] == '#') {
			var b strings.Builder
			b.WriteString(s[u[2]:u[3]])
			b.WriteString("://")
			b.WriteString(s[u[6]:u[7]])
			b.WriteString(s[u[8]:u[9]])
			s = b.String()
		}
		var spans [][2]int
		if sc != nil {
			spans = append(spans, sc.NameSpans(s)...)
		}
		for _, m := range FindConfig(ConfigEntry{Value: s}) {
			spans = append(spans, [2]int{m.Start, m.End})
		}
		for _, loc := range emailClaimRE.FindAllStringIndex(s, -1) {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
		s = Cut(s, spans)
		if len(s) > 48 {
			return s[:45] + "..."
		}
		return s
	}
	var parts []string
	if s := cleanClaim(c.Iss); s != "" {
		parts = append(parts, "iss="+s)
	}
	if s := cleanClaim(c.Role); s != "" {
		parts = append(parts, "role="+s)
	}
	switch a := c.Aud.(type) {
	case string:
		if s := cleanClaim(a); s != "" {
			parts = append(parts, "aud="+s)
		}
	case []any:
		var vals []string
		for _, item := range a {
			if s, ok := item.(string); ok {
				if t := cleanClaim(s); t != "" {
					vals = append(vals, t)
					if len(vals) == 2 {
						break
					}
				}
			}
		}
		if len(vals) > 0 {
			parts = append(parts, "aud="+strings.Join(vals, ","))
		}
	}
	if info.Exp == 0 {
		parts = append(parts, "exp=none")
	} else {
		expTime := time.Unix(info.Exp, 0).UTC()
		label := "exp=" + expTime.Format("2006-01-02")
		if !now.IsZero() && expTime.Before(now) {
			label += " (expired)"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, " · ")
}

func parseJWT(token string) (JWTInfo, jwtClaims) {
	var claims jwtClaims
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return JWTInfo{}, claims
	}
	seg := strings.TrimRight(parts[1], "=")
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(seg); err != nil {
			return JWTInfo{}, claims
		}
	}
	if json.Unmarshal(raw, &claims) != nil {
		return JWTInfo{}, claims
	}
	return JWTInfo{Parsed: true, HasIssuer: claims.Iss != "", Exp: int64(claims.Exp)}, claims
}

// classify refines a secret-rule match: it attaches JWT facts, renames
// well-known token kinds, and marks keys that are public by design.
func (s *Set) classify(m *Match, text string) {
	var claims jwtClaims
	if m.RuleID == "jwt" {
		info, c := parseJWT(text[m.Start:m.End])
		m.JWT, claims = &info, c
		if info.Parsed && c.Role == "service_role" && strings.HasPrefix(c.Iss, "supabase") {
			m.Type = "supabase-service-role-key"
		}
	}
	for i := range s.public {
		def := &s.public[i]
		if def.FromRule != m.RuleID {
			continue
		}
		if def.JWTRole != "" {
			if m.JWT == nil || !m.JWT.Parsed || claims.Role != def.JWTRole ||
				!strings.HasPrefix(claims.Iss, def.JWTIssuerPrefix) {
				continue
			}
		}
		if len(def.Context) > 0 && !inConfig(text, m.Start, m.End, def) {
			continue
		}
		m.Public = true
		m.Type = def.ID
		return
	}
}

// inConfig reports whether the match is the public key of the config that
// def describes, not merely a key near one. Two spellings count:
//
//   - a property named by def.KeyLabel (apiKey: "...") of an object that
//     also holds one of def.Context's markers. The object is the nearest
//     one around the match, so a key in another object, in a nested object
//     or under another property name is not covered.
//   - a variable whose name carries def.EnvLabel (FIREBASE_API_KEY=...) with
//     a marker within def.ContextWindow bytes.
//
// Only def.ContextWindow bytes each way are looked at.
func inConfig(text string, start, end int, def *publicDef) bool {
	lo, hi := start-def.ContextWindow, end+def.ContextWindow
	if lo < 0 {
		lo = 0
	}
	if hi > len(text) {
		hi = len(text)
	}
	label := text[lo:start]
	if len(label) > 80 {
		label = label[len(label)-80:]
	}
	if def.envLabel != nil && def.envLabel.MatchString(label) {
		return hasMarker(text[lo:hi], def.Context)
	}
	if def.keyLabel == nil || !def.keyLabel.MatchString(label) {
		return false
	}
	// The nearest "{" still open at the match, and the "}" that closes it.
	open, depth := -1, 0
	for i := start - 1; i >= lo && open < 0; i-- {
		switch text[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				open = i
			} else {
				depth--
			}
		}
	}
	if open < 0 {
		return false
	}
	closing, depth := hi, 0
	for i := end; i < hi; i++ {
		if text[i] == '{' {
			depth++
		} else if text[i] == '}' {
			if depth == 0 {
				closing = i
				break
			}
			depth--
		}
	}
	// The object's own properties only. A config nested inside it describes
	// the nested object's key, not this one.
	var own strings.Builder
	depth = 0
	for i := open + 1; i < closing; i++ {
		switch c := text[i]; {
		case c == '{':
			if depth == 0 {
				// Its name goes with it: "firebaseConfig: {" names the
				// nested object, and says nothing about this one.
				kept := own.String()
				own.Reset()
				own.WriteString(kept[:strings.LastIndexAny(kept, ",;\n")+1])
			}
			depth++
		case c == '}':
			depth--
		case depth == 0:
			own.WriteByte(c)
		}
	}
	return hasMarker(own.String(), def.Context)
}

// hasMarker reports whether any marker (already lowercase) occurs in s.
func hasMarker(s string, markers []string) bool {
	s = strings.ToLower(s)
	for _, marker := range markers {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}
