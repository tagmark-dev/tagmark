package clientwatch

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
)

const watchAllowlistFile = "watch-allowlist.toml"

// AllowEntry is one auditable entry in ~/.config/tagmark/watch-allowlist.toml.
// Exactly one of Host or CIDR is populated. Never stores secrets or URLs.
type AllowEntry struct {
	Host    string `toml:"host,omitempty" json:"host,omitempty"`
	CIDR    string `toml:"cidr,omitempty" json:"cidr,omitempty"`
	Client  string `toml:"client,omitempty" json:"client,omitempty"`
	Reason  string `toml:"reason,omitempty" json:"reason,omitempty"`
	AddedAt string `toml:"added_at" json:"added_at"`
}

// AllowlistFile is the persisted auditable watch allowlist.
type AllowlistFile struct {
	Entries []AllowEntry `toml:"entries" json:"entries"`
}

// AllowlistPath returns the path to watch-allowlist.toml inside stateDir.
func AllowlistPath(stateDir string) string {
	return filepath.Join(stateDir, watchAllowlistFile)
}

// LoadAllowlistFile loads watch-allowlist.toml from stateDir. A missing file
// returns an empty AllowlistFile with nil error.
func LoadAllowlistFile(stateDir string) (*AllowlistFile, error) {
	p := AllowlistPath(stateDir)
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return &AllowlistFile{Entries: []AllowEntry{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	var af AllowlistFile
	if err := toml.Unmarshal(b, &af); err != nil {
		return nil, fmt.Errorf("parse %s: %w", watchAllowlistFile, err)
	}
	if af.Entries == nil {
		af.Entries = []AllowEntry{}
	}
	for i := range af.Entries {
		e := &af.Entries[i]
		if (e.Host == "") == (e.CIDR == "") {
			return nil, fmt.Errorf("%s entry %d: must set exactly one of host or cidr", watchAllowlistFile, i+1)
		}
		if e.Host != "" {
			norm, err := ValidateAllowHost(e.Host)
			if err != nil {
				return nil, fmt.Errorf("%s entry %d: %w", watchAllowlistFile, i+1, err)
			}
			e.Host = norm
		}
		if e.CIDR != "" {
			norm, err := ValidateAllowCIDR(e.CIDR)
			if err != nil {
				return nil, fmt.Errorf("%s entry %d: %w", watchAllowlistFile, i+1, err)
			}
			e.CIDR = norm
		}
	}
	return &af, nil
}

// SaveAllowlistFile writes watch-allowlist.toml atomically with 0600 permissions.
func SaveAllowlistFile(stateDir string, af *AllowlistFile) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	entries := append([]AllowEntry(nil), af.Entries...)
	sort.Slice(entries, func(i, j int) bool {
		ki := entrySortKey(entries[i])
		kj := entrySortKey(entries[j])
		return ki < kj
	})
	var b strings.Builder
	b.WriteString("# Auditable host/CIDR allowlist for `tagmark client watch`.\n")
	b.WriteString("# Inspect with `tagmark client allow` or bypass with `tagmark client watch --no-allowlist`.\n")
	for _, e := range entries {
		b.WriteString("\n[[entries]]\n")
		if e.Host != "" {
			fmt.Fprintf(&b, "host = %q\n", e.Host)
		}
		if e.CIDR != "" {
			fmt.Fprintf(&b, "cidr = %q\n", e.CIDR)
		}
		if e.Client != "" {
			fmt.Fprintf(&b, "client = %q\n", e.Client)
		}
		if e.Reason != "" {
			fmt.Fprintf(&b, "reason = %q\n", e.Reason)
		}
		fmt.Fprintf(&b, "added_at = %q\n", e.AddedAt)
	}

	p := AllowlistPath(stateDir)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(stateDir, ".watch-allowlist-"+hex.EncodeToString(rnd[:])+".tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func entrySortKey(e AllowEntry) string {
	val := e.Host
	kind := "0"
	if e.CIDR != "" {
		val = e.CIDR
		kind = "1"
	}
	return kind + "|" + e.Client + "|" + val
}

// ValidateAllowReason rejects reasons that look like they contain a secret
// value (Rule 1: never store secret values on disk).
func ValidateAllowReason(reason string, set *rules.Set) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil
	}
	if len(reason) > 240 {
		return errors.New("reason must be 240 characters or fewer")
	}
	if set != nil {
		sc := set.NewScanner()
		if scan.ReasonHoldsSecret(reason, sc) {
			return errors.New("reason looks like it contains a secret value; describe the host without pasting credentials")
		}
	}
	return nil
}

// ParseAllowTarget classifies a CLI positional argument as either a CIDR/IP
// (isCIDR=true) or a hostname/domain pattern (isCIDR=false).
func ParseAllowTarget(raw string) (normalized string, isCIDR bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, errors.New("allow target cannot be empty")
	}
	// Try CIDR or bare IP first.
	if strings.Contains(s, "/") {
		norm, err := ValidateAllowCIDR(s)
		return norm, true, err
	}
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		norm, err := ValidateAllowCIDR(unbracketed)
		return norm, true, err
	}
	norm, err := ValidateAllowHost(s)
	return norm, false, err
}

// ValidateAllowHost validates a hostname or suffix pattern (rejecting schemes,
// paths, ports, query strings, wildcards beyond leading "*.", and spaces).
func ValidateAllowHost(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("host cannot be empty")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#:@ \t\r\n") {
		return "", fmt.Errorf("invalid host %q (pass hostname only, e.g. api.github.com — no scheme, port, or path)", raw)
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || strings.Contains(s, "*") || strings.Contains(s, "..") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	if !strings.Contains(s, ".") && s != "localhost" {
		return "", fmt.Errorf("invalid host %q (expected a domain name such as api.github.com)", raw)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return "", fmt.Errorf("invalid host %q", raw)
		}
	}
	if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	return s, nil
}

// ValidateAllowCIDR validates a CIDR prefix or bare IP (normalized to canonical
// masked prefix notation).
func ValidateAllowCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("cidr cannot be empty")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return normalizePrefix(p).String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

// Add inserts or updates targets in the allowlist file.
func (af *AllowlistFile) Add(targets []string, clientID, reason string, now time.Time) (added, updated int, err error) {
	reason = strings.TrimSpace(reason)
	stamp := now.UTC().Format(time.RFC3339)
	for _, raw := range targets {
		norm, isCIDR, err := ParseAllowTarget(raw)
		if err != nil {
			return 0, 0, err
		}
		found := -1
		for i, e := range af.Entries {
			if e.Client != clientID {
				continue
			}
			if isCIDR && e.CIDR == norm {
				found = i
				break
			}
			if !isCIDR && e.Host == norm {
				found = i
				break
			}
		}
		if found >= 0 {
			if reason != "" {
				af.Entries[found].Reason = reason
			}
			af.Entries[found].AddedAt = stamp
			updated++
			continue
		}
		entry := AllowEntry{
			Client:  clientID,
			Reason:  reason,
			AddedAt: stamp,
		}
		if isCIDR {
			entry.CIDR = norm
		} else {
			entry.Host = norm
		}
		af.Entries = append(af.Entries, entry)
		added++
	}
	return added, updated, nil
}

// Remove deletes matching host/CIDR entries (optionally scoped to clientID).
func (af *AllowlistFile) Remove(targets []string, clientID string) (removed int, err error) {
	type key struct {
		isCIDR bool
		val    string
	}
	want := map[key]bool{}
	for _, raw := range targets {
		norm, isCIDR, err := ParseAllowTarget(raw)
		if err != nil {
			return 0, err
		}
		want[key{isCIDR: isCIDR, val: norm}] = true
	}
	kept := af.Entries[:0]
	for _, e := range af.Entries {
		clientMatch := clientID == "" || e.Client == clientID
		k := key{isCIDR: e.CIDR != "", val: e.Host}
		if k.isCIDR {
			k.val = e.CIDR
		}
		if clientMatch && want[k] {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	af.Entries = kept
	return removed, nil
}
