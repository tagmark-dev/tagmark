package rules

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Known failure: a key joined to other words with _ or - was not found in a
// name, and was sent.
func TestRedactNameFindsJoinedKeys(t *testing.T) {
	set, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	sc := set.NewScanner()
	b62 := strings.Repeat("aB3dE5fG7hJ9kL2m", 8)
	// High-entropy 80-char xAI body with 11 underscores (12 parts > old cap of 10).
	xaiBody := "aB3dE5_fG7hJ9_kL2mN4_pQ6rS8_tU0vW2_xY4zA6_bC8dE0_fG2hI4_jK6lM8_nO0pQ2_rS4tU6_vW8"
	for _, key := range []string{
		"sk_" + "live_" + b62[:24],
		"gsk_" + b62[:52],
		"sk-" + "ant-api03-" + b62[:40] + "-" + b62[:26] + "_" + b62[:25] + "AA",
		"ghp_" + b62[:36],
		"SG." + b62[:22] + "." + b62[:43],
		"xai-" + xaiBody,
	} {
		for _, form := range []string{
			"%", "fix/%_old", "fix/%-old", "work_%", "work-%", "a_b-%_c-d", "x/%/y", "x.%.git",
			"stripe (%)", "fix/%@prod", "fix/%,v2", "stripe (work_%_old)",
		} {
			got := sc.RedactName(strings.Replace(form, "%", key, 1))
			if want := strings.Replace(form, "%", Redacted, 1); got != want {
				t.Errorf("%s with %s…: got %q", form, key[:7], got)
			}
		}
	}
	for _, plain := range []string{
		"main", "launch-readiness-fixes", "26-12/task_force-desk_top", "github.com/acme/payments-service",
		"feature/3f2b8c1e-9d47-4a65-b0e2-7c5d1f8a9b34", "revert-6ee4f78a1b2c3d4e5f60718293a4b5c6d7e8f901",
	} {
		if got := sc.RedactName(plain); got != plain {
			t.Errorf("%q became %q", plain, got)
		}
	}
	// Long delimiter-rich names (with and without keywords) must stay fast.
	for _, long := range []string{
		strings.Repeat("a-", 2000),
		"re_" + strings.Repeat("a-", 1000),
		strings.Repeat("re_a-", 400),
	} {
		start := time.Now()
		sc.RedactName(long)
		if d := time.Since(start); d > time.Second {
			t.Errorf("long name (%d bytes) took %v", len(long), d)
		}
	}
}

func TestSafeJWTClaimsRedactsSecretsAndEmails(t *testing.T) {
	makeJWT := func(claims map[string]any) string {
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		b, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		pay := base64.RawURLEncoding.EncodeToString(b)
		return hdr + "." + pay + ".signature"
	}
	pat := "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
	pathKey := "vN8mK5jH2gF9dS6aQ3wE7rT4"
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

	leaky := makeJWT(map[string]any{
		"iss":  "https://user:rl63XykWZeiNNCiia3an@auth.example.com/s/" + pathKey + "?api_key=Xn9k3ksu9mI4ROnl89Sm995ytbxAk7jq#frag",
		"role": "admin_" + pat,
		"aud":  []string{"alice@example.com", "prefix-padding-to-cross-48-bytes-" + pat},
		"exp":  float64(now.Add(24 * time.Hour).Unix()),
	})
	got := SafeJWTClaims(leaky, now)
	for _, secret := range []string{"rl63XykW", pathKey[:8], "Xn9k3ksu", pat[:8], "alice@example.com", "#frag"} {
		if strings.Contains(got, secret) {
			t.Errorf("SafeJWTClaims leaked %q in %q", secret, got)
		}
	}

	plain := makeJWT(map[string]any{
		"iss":  "https://auth.acme.internal",
		"role": "service_role",
		"aud":  "authenticated",
		"exp":  float64(now.Add(24 * time.Hour).Unix()),
	})
	gotPlain := SafeJWTClaims(plain, now)
	for _, want := range []string{"iss=https://auth.acme.internal", "role=service_role", "aud=authenticated", "exp=2027-01-01"} {
		if !strings.Contains(gotPlain, want) {
			t.Errorf("SafeJWTClaims dropped %q from %q", want, gotPlain)
		}
	}
}
