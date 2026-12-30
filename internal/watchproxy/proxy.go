// Package watchproxy implements a strictly loopback-only HTTP CONNECT forward
// proxy for `tagmark client watch --proxy`.
//
// Design guarantees:
//   - Refuses to bind any non-loopback address (127.0.0.1 / ::1 only).
//   - Performs NO TLS interception (no root CA, no MITM). CONNECT tunnels copy
//     opaque encrypted bytes verbatim.
//   - Emits metadata only: timestamp, host, port, and method — never HTTP
//     paths, query strings, headers, or payloads.
package watchproxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tagmark-dev/tagmark/internal/clientwatch"
)

const (
	dialTimeout     = 15 * time.Second
	maxActiveTunnel = 256
)

// Options configures optional proxy behavior.
type Options struct {
	// RequireAuth, when true, generates a random per-run Basic Proxy-Authorization
	// credential so only processes given AuthURL() can use the loopback proxy.
	RequireAuth bool
}

// Server is a loopback-only HTTP CONNECT metadata proxy.
type Server struct {
	ln          net.Listener
	srv         *http.Server
	tr          *http.Transport
	baseCtx     context.Context
	baseCancel  context.CancelFunc
	bindIP      netip.Addr
	port        uint16
	addr        string
	authHeader  string // expected "Basic <b64>" when RequireAuth is true
	authUser    string
	authPass    string
	events      chan clientwatch.ProxyConnect
	dropped     atomic.Int64
	sem         chan struct{}
	closeMu     sync.Mutex
	closed      bool
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

// ValidateLoopbackAddr validates that addr is a loopback host:port (127.0.0.1,
// ::1, or localhost) and returns the normalized bind string and IP.
func ValidateLoopbackAddr(addr string) (bindAddr string, ip netip.Addr, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("invalid proxy address %q (expected loopback host:port such as 127.0.0.1:0): %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return "", netip.Addr{}, fmt.Errorf("invalid proxy port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("proxy host %q must be a loopback IP (127.0.0.1 or ::1)", host)
	}
	parsed = parsed.Unmap()
	if !parsed.IsLoopback() {
		return "", netip.Addr{}, fmt.Errorf("refusing to bind non-loopback proxy address %q (must be 127.0.0.1 or ::1)", host)
	}
	return net.JoinHostPort(parsed.String(), strconv.Itoa(portNum)), parsed, nil
}

// Start binds the loopback proxy without authentication (for manual HTTPS_PROXY use).
func Start(listenAddr string) (*Server, error) {
	return StartWithOptions(listenAddr, Options{})
}

// StartWithOptions binds the loopback proxy with opts and starts serving in the
// background. Call Close to shut down cleanly.
func StartWithOptions(listenAddr string, opts Options) (*Server, error) {
	bindAddr, ip, err := ValidateLoopbackAddr(listenAddr)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", bindAddr, err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		ln.Close()
		return nil, errors.New("watchproxy: unexpected listener address type")
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	tr := &http.Transport{
		Proxy:                 nil, // never recurse into HTTPS_PROXY
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          32,
	}

	s := &Server{
		ln:          ln,
		tr:          tr,
		baseCtx:     baseCtx,
		baseCancel:  baseCancel,
		bindIP:      ip,
		port:        uint16(tcpAddr.Port),
		addr:        ln.Addr().String(),
		events:      make(chan clientwatch.ProxyConnect, 256),
		sem:         make(chan struct{}, maxActiveTunnel),
		activeConns: map[net.Conn]struct{}{},
	}

	if opts.RequireAuth {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			ln.Close()
			baseCancel()
			return nil, fmt.Errorf("generate proxy auth token: %w", err)
		}
		s.authUser = "tagmark"
		s.authPass = hex.EncodeToString(rnd[:])
		s.authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(s.authUser+":"+s.authPass))
	}

	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return s, nil
}

// Addr returns the bound loopback address (e.g. "127.0.0.1:54321").
func (s *Server) Addr() string { return s.addr }

// URL returns the credential-free HTTP proxy URL (safe for display/reports).
func (s *Server) URL() string { return "http://" + s.addr }

// AuthURL returns the proxy URL including per-run credentials when RequireAuth
// was enabled (for passing via env to a wrapped child process only; never log).
func (s *Server) AuthURL() string {
	if s.authHeader == "" {
		return s.URL()
	}
	return fmt.Sprintf("http://%s:%s@%s", s.authUser, s.authPass, s.addr)
}

// Port returns the bound TCP port.
func (s *Server) Port() uint16 { return s.port }

// BindIP returns the bound loopback IP.
func (s *Server) BindIP() netip.Addr { return s.bindIP }

// Events returns the read-only channel of metadata-only ProxyConnect events.
func (s *Server) Events() <-chan clientwatch.ProxyConnect { return s.events }

// Dropped returns the number of proxy events dropped due to a full channel.
func (s *Server) Dropped() int64 { return s.dropped.Load() }

// Close stops accepting new connections, cancels in-flight upstream dials,
// closes any active hijacked CONNECT tunnels, and closes the event channel.
func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.closeMu.Unlock()

	s.baseCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.srv.Shutdown(ctx)
	if err != nil {
		// Force-abort any handlers that outlived the graceful shutdown window.
		_ = s.srv.Close()
	}
	_ = s.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	s.tr.CloseIdleConnections()
	s.wg.Wait()
	close(s.events)
	return err
}

// registerTunnel atomically verifies the server is open, registers both tunnel
// connections for Close(), and increments s.wg while holding s.closeMu so
// Close() can never race with s.wg.Add(1).
func (s *Server) registerTunnel(c1, c2 net.Conn) bool {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return false
	}
	s.activeConns[c1] = struct{}{}
	s.activeConns[c2] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *Server) unregisterTunnel(c1, c2 net.Conn) {
	s.closeMu.Lock()
	delete(s.activeConns, c1)
	delete(s.activeConns, c2)
	s.closeMu.Unlock()
	s.wg.Done()
}

func (s *Server) emit(ev clientwatch.ProxyConnect) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return
	}
	select {
	case s.events <- ev:
	default:
		s.dropped.Add(1)
	}
}

func (s *Server) isSelfTarget(host string, port uint16) bool {
	if port != s.port {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func (s *Server) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.authHeader == "" {
		return true
	}
	got := r.Header.Get("Proxy-Authorization")
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.authHeader)) == 1 {
		return true
	}
	w.Header().Set("Proxy-Authenticate", `Basic realm="tagmark"`)
	http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
	return false
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(w, r) {
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		http.Error(w, "too many concurrent proxy tunnels", http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rawTarget := r.URL.Host
	if rawTarget == "" {
		rawTarget = r.Host
	}
	host, port, targetAddr, err := parseTargetHostPort(rawTarget, 443)
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	// Reject mismatched Host header vs authority-form request target.
	if r.Host != "" && r.URL.Host != "" {
		h2, p2, _, err2 := parseTargetHostPort(r.Host, 443)
		if err2 != nil || h2 != host || p2 != port {
			http.Error(w, "mismatched CONNECT Host header", http.StatusBadRequest)
			return
		}
	}
	if s.isSelfTarget(host, port) {
		http.Error(w, "refusing self-referential proxy target", http.StatusBadRequest)
		return
	}

	s.emit(clientwatch.ProxyConnect{
		At:     start,
		Host:   host,
		Port:   port,
		Method: "CONNECT",
	})

	dialer := &net.Dialer{Timeout: dialTimeout}
	upstream, err := dialer.DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if !s.registerTunnel(clientConn, upstream) {
		return
	}
	defer s.unregisterTunnel(clientConn, upstream)

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Preserve any client bytes already buffered in bufrw.Reader (e.g. pipelined TLS ClientHello).
	var clientReader io.Reader = clientConn
	if bufrw != nil && bufrw.Reader != nil && bufrw.Reader.Buffered() > 0 {
		clientReader = bufrw.Reader
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Forward proxy only: reject direct origin-form requests and non-http schemes
	// (prevents self-recursion and plaintext-to-TLS gateway upgrades).
	if !r.URL.IsAbs() || r.URL.Host == "" {
		http.Error(w, "absolute-form HTTP proxy request required", http.StatusBadRequest)
		return
	}
	if !strings.EqualFold(r.URL.Scheme, "http") {
		http.Error(w, "only plain http:// or CONNECT requests are supported", http.StatusBadRequest)
		return
	}

	host, port, targetAddr, err := parseTargetHostPort(r.URL.Host, 80)
	if err != nil {
		http.Error(w, "invalid HTTP proxy target", http.StatusBadRequest)
		return
	}
	if r.Host != "" {
		h2, p2, _, err2 := parseTargetHostPort(r.Host, 80)
		if err2 != nil || h2 != host || p2 != port {
			http.Error(w, "mismatched Host header", http.StatusBadRequest)
			return
		}
	}
	if s.isSelfTarget(host, port) {
		http.Error(w, "refusing self-referential proxy target", http.StatusBadRequest)
		return
	}

	// Emit host:port metadata only — never path, query, headers, or body.
	s.emit(clientwatch.ProxyConnect{
		At:     start,
		Host:   host,
		Port:   port,
		Method: "HTTP",
	})

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.User = nil
	outReq.URL.Host = targetAddr
	outReq.Host = targetAddr
	stripHopByHop(outReq.Header)

	resp, err := s.tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopByHop(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// parseTargetHostPort strictly parses a proxy authority ("host:port" or bare
// "host"), stripping any accidental userinfo and rejecting query strings,
// fragments, wildcards, control chars, or invalid hostnames so untrusted
// secrets or malformed tokens never enter metadata.
func parseTargetHostPort(raw string, defaultPort uint16) (host string, port uint16, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, "", errors.New("empty host")
	}
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		raw = raw[at+1:]
	}

	var h string
	var p uint16
	if strings.HasPrefix(raw, "[") {
		hStr, pStr, splitErr := net.SplitHostPort(raw)
		if splitErr != nil {
			if strings.HasSuffix(raw, "]") {
				h = raw[1 : len(raw)-1]
				p = defaultPort
			} else {
				return "", 0, "", errors.New("invalid bracketed IPv6 host")
			}
		} else {
			h = hStr
			p64, err := strconv.ParseUint(pStr, 10, 16)
			if err != nil || p64 == 0 {
				return "", 0, "", errors.New("invalid port")
			}
			p = uint16(p64)
		}
	} else if strings.Contains(raw, ":") {
		hStr, pStr, splitErr := net.SplitHostPort(raw)
		if splitErr != nil {
			return "", 0, "", errors.New("invalid host:port")
		}
		p64, err := strconv.ParseUint(pStr, 10, 16)
		if err != nil || p64 == 0 {
			return "", 0, "", errors.New("invalid port")
		}
		h = hStr
		p = uint16(p64)
	} else {
		h = raw
		p = defaultPort
	}

	h = strings.ToLower(strings.TrimSpace(h))
	if !isValidTargetHost(h) {
		return "", 0, "", errors.New("invalid hostname or IP")
	}
	return h, p, net.JoinHostPort(h, strconv.Itoa(int(p))), nil
}

func isValidTargetHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Zone() == ""
	}
	if strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return !strings.Contains(h, "..")
}

// stripHopByHop removes RFC 9110 §7.6.1 Connection-nominated headers as well as
// the standard hop-by-hop header set.
func stripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}
