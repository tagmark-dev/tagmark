package rules_test

import (
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

// body makes n characters that look random and are the same every run. Built
// here, so no key-shaped string is in the source.
func body(alphabet string, n int) string {
	var b strings.Builder
	x := uint32(2463534242)
	for i := 0; i < n; i++ {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b.WriteByte(alphabet[x%uint32(len(alphabet))])
	}
	return b.String()
}

// Every rule in tagmark.toml has a known pass and a known failure here.
func TestOwnProviderRules(t *testing.T) {
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const hex = "0123456789abcdef"
	set := defaultSet(t)
	cases := map[string]struct{ secret, harmless []string }{
		"supabase-secret-key": {
			[]string{"sb_secret_" + body(alnum, 31)},
			[]string{"sb_secret_your_key", "sb_publishable_" + body(alnum, 31)},
		},
		"openrouter-api-key": {
			[]string{"sk-or-v1-" + body(hex, 64)},
			[]string{"sk-or-v1-" + strings.Repeat("x", 64), "sk-or-v1-" + strings.Repeat("0", 64), "sk-or-v1-..."},
		},
		"groq-api-key": {
			[]string{"gsk_" + body(alnum, 52)},
			[]string{"gsk_your_api_key_here", "gsk_" + strings.Repeat("x", 52)},
		},
		"xai-api-key": {
			[]string{"xai-" + body(alnum, 80), "xai-" + body(alnum, 39) + "_" + body(alnum, 40)},
			[]string{"xai-grok-code-fast-1", "xai-" + strings.Repeat("X", 80)},
		},
		"replicate-api-token": {
			[]string{"r8_" + body(alnum, 37), "r8_" + body(alnum, 18) + "-" + body(alnum, 10) + "_" + body(alnum, 7)},
			[]string{"r8_unorm_srgb_texture_format", "r8_" + strings.Repeat("*", 37), "r8_" + body(alnum, 60), "r8_" + body(alnum, 37) + "-extra"},
		},
		"resend-api-key": {
			[]string{"re_" + body(alnum, 8) + "_" + body(alnum, 24)},
			[]string{"re_xxxxxxxx_" + strings.Repeat("x", 24), "re_compiled_pattern_for_matching", "re_render_component"},
		},
		"vercel-token": {
			[]string{
				"vcp_" + body(alnum, 56), "vck_" + body(alnum, 56), "vci_" + body(alnum, 24),
				"vca_" + body(alnum, 32), "vcr_" + body(alnum, 32),
			},
			[]string{"vcp_token", "vcx_" + body(alnum, 56), "vcp_" + strings.Repeat("x", 56)},
		},
		"tailscale-key": {
			[]string{
				"tskey-auth-" + body(alnum, 12) + "CNTRL-" + body(alnum, 32),
				"tskey-api-" + body(alnum, 9) + "-" + body(alnum, 20),
				"tskey-client-" + body(alnum, 10) + "-" + body(alnum, 24),
				"tskey-scim-" + body(alnum, 10) + "-" + body(alnum, 24),
				"tskey-webhook-" + body(alnum, 10) + "-" + body(alnum, 24),
			},
			[]string{"tskey-auth-xxxxxxCNTRL-xxxx", "tskey-auth-", "tskey-example-" + body(alnum, 12) + "-" + body(alnum, 32)},
		},
	}
	own := rules.OwnRules()
	if len(own) != len(cases) {
		t.Fatalf("OwnRules() returned %d rules %v, want %d", len(own), own, len(cases))
	}
	for _, id := range own {
		c, ok := cases[id]
		if !ok {
			t.Errorf("%s has no case", id)
			continue
		}
		sc := set.NewScanner()
		for _, s := range c.secret {
			for _, text := range []string{s, "KEY=" + s, `{"k":"` + s + `"}`, "export K='" + s + "'\nnext", "https://x.example/?k=" + s + "&b=1"} {
				found := false
				for _, m := range sc.Find(text, "") {
					found = found || (m.RuleID == id && !m.Public && text[m.Start:m.End] == s)
				}
				if !found {
					t.Errorf("%s: %q not found whole", id, text)
				}
			}
		}
		for _, s := range c.harmless {
			for _, m := range sc.Find("KEY="+s, "") {
				if m.RuleID == id {
					t.Errorf("%s: harmless %q reported", id, s)
				}
			}
		}
	}
}
