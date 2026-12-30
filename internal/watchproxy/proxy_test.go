package watchproxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/clientwatch"
)

func TestValidateLoopbackAddr(t *testing.T) {
	valid := []struct {
		in     string
		wantIP string
	}{
		{"", "127.0.0.1"},
		{"127.0.0.1:0", "127.0.0.1"},
		{"127.0.0.1:8888", "127.0.0.1"},
		{"localhost:8080", "127.0.0.1"},
		{"[::1]:0", "::1"},
		{"[::1]:8443", "::1"},
	}
	for _, tc := range valid {
		_, ip, err := ValidateLoopbackAddr(tc.in)
		if err != nil {
			t.Errorf("ValidateLoopbackAddr(%q) failed: %v", tc.in, err)
			continue
		}
		if ip.String() != tc.wantIP {
			t.Errorf("ValidateLoopbackAddr(%q) ip = %s, want %s", tc.in, ip, tc.wantIP)
		}
	}

	invalid := []string{
		"0.0.0.0:8080",
		"[::]:8080",
		"192.168.1.5:8080",
		"10.0.0.1:8080",
		"example.com:8080",
		"127.0.0.1:99999",
		"127.0.0.1:-1",
		"not-an-addr",
	}
	for _, in := range invalid {
		if _, _, err := ValidateLoopbackAddr(in); err == nil {
			t.Errorf("ValidateLoopbackAddr(%q) succeeded, want error (must refuse non-loopback/invalid)", in)
		}
	}
}

func TestParseTargetHostPortStrict(t *testing.T) {
	host, port, addr, err := parseTargetHostPort("API.Anthropic.com:443", 443)
	if err != nil || host != "api.anthropic.com" || port != 443 || addr != "api.anthropic.com:443" {
		t.Errorf("got (%q, %d, %q, %v)", host, port, addr, err)
	}
	host, port, _, err = parseTargetHostPort("[::1]:8443", 443)
	if err != nil || host != "::1" || port != 8443 {
		t.Errorf("ipv6 got (%q, %d, %v)", host, port, err)
	}
	host, port, _, err = parseTargetHostPort("example.com", 80)
	if err != nil || host != "example.com" || port != 80 {
		t.Errorf("bare host got (%q, %d, %v)", host, port, err)
	}
	// Userinfo in malformed Host header must be stripped (Rule 1).
	host, port, _, err = parseTargetHostPort("user:supersecret@api.example.test:443", 443)
	if err != nil || host != "api.example.test" || port != 443 {
		t.Errorf("userinfo strip got (%q, %d, %v)", host, port, err)
	}

	// Reject query strings, wildcards, multi-colons, paths, spaces, bad ports.
	for _, bad := range []string{
		"",
		"bad host:443",
		"evil.com/path:443",
		"evil.com?token=secret:443",
		"evil.com#frag:443",
		"*.anthropic.com:443",
		"evil.com:443:80",
		"evil.com:0",
		"evil.com:70000",
	} {
		if _, _, _, err := parseTargetHostPort(bad, 443); err == nil {
			t.Errorf("parseTargetHostPort(%q) succeeded, want error", bad)
		}
	}
}

func TestServeHTTPGuardsAndHopByHop(t *testing.T) {
	// Test ServeHTTP directly via httptest.ResponseRecorder (no loopback socket needed).
	s := &Server{
		bindIP:      netip.MustParseAddr("127.0.0.1"),
		port:        8888,
		addr:        "127.0.0.1:8888",
		authHeader:  "Basic dGFnbWFyazpzZWNyZXQ=",
		events:      make(chan clientwatch.ProxyConnect, 16),
		sem:         make(chan struct{}, 8),
		activeConns: map[net.Conn]struct{}{},
	}

	// 1. Missing Proxy-Authorization -> 407 Proxy Authentication Required.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://api.anthropic.com:443", nil)
	req.Host = "api.anthropic.com:443"
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusProxyAuthRequired {
		t.Errorf("unauthenticated request status = %d, want 407", rec.Code)
	}

	// Helper adding valid Proxy-Authorization.
	authed := func(r *http.Request) *http.Request {
		r.Header.Set("Proxy-Authorization", s.authHeader)
		return r
	}

	// 2. Origin-form HTTP request (no scheme/host) -> 400 (prevents self-recursion).
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, authed(httptest.NewRequest(http.MethodGet, "/direct", nil)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("origin-form HTTP request status = %d, want 400", rec.Code)
	}

	// 3. Plain HTTP request trying to upgrade to https:// -> 400.
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, authed(httptest.NewRequest(http.MethodGet, "https://evil.test/v1/secret", nil)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("https:// non-CONNECT request status = %d, want 400", rec.Code)
	}

	// 4. Host header desync (domain fronting attempt) -> 400.
	rec = httptest.NewRecorder()
	r := authed(httptest.NewRequest(http.MethodGet, "http://api.anthropic.com/v1", nil))
	r.Host = "attacker.example"
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("Host-header mismatch status = %d, want 400", rec.Code)
	}

	// 5. Self-referential CONNECT targeting proxy's own port -> 400.
	rec = httptest.NewRecorder()
	r = authed(httptest.NewRequest(http.MethodConnect, "http://127.0.0.1:8888", nil))
	r.Host = "127.0.0.1:8888"
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("self-referential CONNECT status = %d, want 400", rec.Code)
	}

	// None of the rejected requests should have emitted any proxy metadata events.
	if len(s.events) != 0 {
		t.Errorf("rejected requests emitted %d events, want 0", len(s.events))
	}

	// 6. RFC 9110 Connection-nominated hop-by-hop headers are stripped.
	h := http.Header{
		"Connection":          {"keep-alive, X-Proxy-Secret, X-Hop-Only"},
		"X-Proxy-Secret":      {"secret-value"},
		"X-Hop-Only":          {"hop"},
		"Proxy-Authorization": {"Basic secret"},
		"X-Normal":            {"keep-me"},
	}
	stripHopByHop(h)
	for _, gone := range []string{"Connection", "X-Proxy-Secret", "X-Hop-Only", "Proxy-Authorization"} {
		if h.Get(gone) != "" {
			t.Errorf("stripHopByHop left %q header intact", gone)
		}
	}
	if h.Get("X-Normal") != "keep-me" {
		t.Errorf("stripHopByHop deleted normal header X-Normal")
	}
}
