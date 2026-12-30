package clientwatch

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/clientaudit"
)

// Allowlist matches expected hostnames and IP/CIDR ranges for watched clients.
type Allowlist struct {
	UserHosts   []string
	ClientHosts map[string][]string // clientID -> allowlisted hosts (from watch-allowlist.toml & MCP configs)
	UserCIDRs   []netip.Prefix
	ClientCIDRs map[string][]netip.Prefix
}

// NewAllowlist parses hostnames and CIDR/IP strings into an Allowlist.
func NewAllowlist(hosts, cidrs []string) (*Allowlist, error) {
	al := &Allowlist{}
	for _, raw := range hosts {
		h := normalizeAllowPattern(raw)
		if h == "" {
			continue
		}
		al.UserHosts = append(al.UserHosts, h)
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid --allow-cidr %q: %w", raw, err)
			}
			al.UserCIDRs = append(al.UserCIDRs, normalizePrefix(p))
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid --allow-cidr IP %q: %w", raw, err)
		}
		addr = addr.Unmap()
		al.UserCIDRs = append(al.UserCIDRs, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return al, nil
}

// normalizePrefix unmaps IPv4-mapped IPv6 prefixes (e.g. ::ffff:198.51.100.0/120
// -> 198.51.100.0/24) so MatchIP works consistently with unmapped addresses.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// AddSaved merges entries from watch-allowlist.toml into a.
func (a *Allowlist) AddSaved(af *AllowlistFile) int {
	if a == nil || af == nil {
		return 0
	}
	added := 0
	for _, e := range af.Entries {
		if e.Host != "" {
			h := normalizeAllowPattern(e.Host)
			if h == "" {
				continue
			}
			if e.Client == "" {
				a.UserHosts = append(a.UserHosts, h)
			} else {
				if a.ClientHosts == nil {
					a.ClientHosts = map[string][]string{}
				}
				a.ClientHosts[e.Client] = append(a.ClientHosts[e.Client], h)
			}
			added++
		} else if e.CIDR != "" {
			p, err := netip.ParsePrefix(e.CIDR)
			if err != nil {
				continue
			}
			p = normalizePrefix(p)
			if e.Client == "" {
				a.UserCIDRs = append(a.UserCIDRs, p)
			} else {
				if a.ClientCIDRs == nil {
					a.ClientCIDRs = map[string][]netip.Prefix{}
				}
				a.ClientCIDRs[e.Client] = append(a.ClientCIDRs[e.Client], p)
			}
			added++
		}
	}
	return added
}

// AddConfigHosts merges auto-discovered MCP/route hosts into a.
func (a *Allowlist) AddConfigHosts(hosts []ConfigHost) int {
	if a == nil || len(hosts) == 0 {
		return 0
	}
	added := 0
	for _, ch := range hosts {
		h := normalizeAllowPattern(ch.Host)
		if h == "" {
			continue
		}
		if ch.Client == "" {
			a.UserHosts = append(a.UserHosts, h)
		} else {
			if a.ClientHosts == nil {
				a.ClientHosts = map[string][]string{}
			}
			a.ClientHosts[ch.Client] = append(a.ClientHosts[ch.Client], h)
		}
		added++
	}
	return added
}

// MatchHost reports whether an observed host is allowlisted for clientID
// (via built-in first-party domains, saved watch-allowlist.toml, MCP configs,
// or user-provided --allow-host entries).
func (a *Allowlist) MatchHost(clientID, host string) bool {
	host = normalizeObservedHost(host)
	if host == "" {
		return false
	}
	for _, fp := range clientaudit.FirstPartyHostsFor(clientID) {
		if hostMatchesDomain(host, fp) {
			return true
		}
	}
	if a != nil {
		for _, uh := range a.UserHosts {
			if hostMatchesDomain(host, uh) {
				return true
			}
		}
		for _, ch := range a.ClientHosts[clientID] {
			if hostMatchesDomain(host, ch) {
				return true
			}
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if a.MatchIPFor(clientID, addr) {
				return true
			}
		}
	}
	return false
}

// MatchIP reports whether addr matches any global user-configured --allow-cidr prefix.
func (a *Allowlist) MatchIP(addr netip.Addr) bool {
	return a.MatchIPFor("", addr)
}

// MatchIPFor reports whether addr matches any global or client-scoped CIDR prefix.
func (a *Allowlist) MatchIPFor(clientID string, addr netip.Addr) bool {
	if a == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range a.UserCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	if clientID != "" {
		for _, p := range a.ClientCIDRs[clientID] {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// normalizeAllowPattern normalizes user-configured --allow-host patterns,
// permitting leading wildcard prefixes like "*.corp.internal".
func normalizeAllowPattern(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimPrefix(h, ".")
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// normalizeObservedHost normalizes an untrusted observed hostname without
// stripping wildcard characters, rejecting malformed/wildcard hosts so
// "*.anthropic.com" can never match "anthropic.com".
func normalizeObservedHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "" || strings.HasPrefix(h, ".") || strings.ContainsAny(h, "*?#/ \t\r\n") {
		return ""
	}
	return h
}

func hostMatchesDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func isLoopbackHost(host string) bool {
	h := normalizeObservedHost(host)
	// RFC 6761: localhost and *.localhost resolve to loopback.
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

var wellKnownDNSResolvers = map[netip.Addr]bool{
	netip.MustParseAddr("1.1.1.1"):              true,
	netip.MustParseAddr("1.0.0.1"):              true,
	netip.MustParseAddr("8.8.8.8"):              true,
	netip.MustParseAddr("8.8.4.4"):              true,
	netip.MustParseAddr("9.9.9.9"):              true,
	netip.MustParseAddr("149.112.112.112"):      true,
	netip.MustParseAddr("2606:4700:4700::1111"): true,
	netip.MustParseAddr("2606:4700:4700::1001"): true,
	netip.MustParseAddr("2001:4860:4860::8888"): true,
	netip.MustParseAddr("2001:4860:4860::8844"): true,
}

func isRoutineDNSResolver(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || wellKnownDNSResolvers[addr]
}
