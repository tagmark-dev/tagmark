package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

const ignoreFileName = "ignore.toml"

// IgnoreEntry is one auditable entry in ~/.config/tagmark/ignore.toml.
// It stores a fingerprint (or prefix) and optional human audit metadata,
// never a secret value.
type IgnoreEntry struct {
	Fingerprint string `toml:"fingerprint" json:"fingerprint"`
	Reason      string `toml:"reason,omitempty" json:"reason,omitempty"`
	AddedAt     string `toml:"added_at" json:"added_at"`
}

// IgnoreList is the persisted auditable ignore file.
type IgnoreList struct {
	KeyID   string        `toml:"key_id" json:"key_id"`
	Entries []IgnoreEntry `toml:"entries" json:"entries"`
}

// IgnorePath returns the path to ignore.toml inside the tagmark config dir.
func IgnorePath(configDir string) string {
	return filepath.Join(configDir, ignoreFileName)
}

// LoadIgnoreList reads ignore.toml from configDir. A missing file returns an
// empty list with nil error.
func LoadIgnoreList(configDir string) (*IgnoreList, error) {
	p := IgnorePath(configDir)
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return &IgnoreList{Entries: []IgnoreEntry{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	var list IgnoreList
	if err := toml.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	if list.Entries == nil {
		list.Entries = []IgnoreEntry{}
	}
	for i := range list.Entries {
		fp, err := ValidFingerprintPrefix(list.Entries[i].Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("%s entry %d: %w", ignoreFileName, i+1, err)
		}
		list.Entries[i].Fingerprint = fp
	}
	return &list, nil
}

// SaveIgnoreList writes ignore.toml atomically with 0600 permissions.
func SaveIgnoreList(configDir string, list *IgnoreList) error {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	entries := append([]IgnoreEntry(nil), list.Entries...)
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	var b strings.Builder
	b.WriteString("# Auditable ignore list for tagmark scan. Fingerprints only — never secret values.\n")
	b.WriteString("# Inspect with `tagmark ignore` or bypass with `tagmark scan --include-ignored`.\n")
	fmt.Fprintf(&b, "key_id = %q\n", list.KeyID)
	for _, e := range entries {
		b.WriteString("\n[[entries]]\n")
		fmt.Fprintf(&b, "fingerprint = %q\n", e.Fingerprint)
		if e.Reason != "" {
			fmt.Fprintf(&b, "reason = %q\n", e.Reason)
		}
		fmt.Fprintf(&b, "added_at = %q\n", e.AddedAt)
	}
	p := IgnorePath(configDir)
	tmp := filepath.Join(configDir, ".ignore.toml.tmp")
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ValidateIgnoreReason checks that a user-supplied reason does not contain a
// credential-shaped string (Rule 1: never store secret values on disk).
func ValidateIgnoreReason(reason string, set *rules.Set) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil
	}
	if len(reason) > 240 {
		return fmt.Errorf("reason must be 240 characters or fewer")
	}
	if set != nil {
		sc := set.NewScanner()
		if len(sc.Find(reason, "")) > 0 || (replacePathDelims(reason) != reason && len(sc.Find(replacePathDelims(reason), "")) > 0) {
			return fmt.Errorf("reason looks like it contains a secret value; describe the context without pasting the credential")
		}
	}
	return nil
}

// Add adds or updates fingerprint prefixes in list, returning the number of
// entries newly added and updated.
func (l *IgnoreList) Add(keyID string, prefixes []string, reason string, now time.Time) (added, updated int, err error) {
	if l.KeyID != "" && keyID != "" && l.KeyID != keyID && len(l.Entries) > 0 {
		return 0, 0, fmt.Errorf("ignore list belongs to fingerprint key %s, but this machine uses key %s", l.KeyID, keyID)
	}
	if keyID != "" {
		l.KeyID = keyID
	}
	reason = strings.TrimSpace(reason)
	ts := now.UTC().Format(time.RFC3339)
	byFP := map[string]int{}
	for i, e := range l.Entries {
		byFP[e.Fingerprint] = i
	}
	for _, raw := range prefixes {
		fp, err := ValidFingerprintPrefix(raw)
		if err != nil {
			return 0, 0, err
		}
		if idx, exists := byFP[fp]; exists {
			if reason != "" {
				l.Entries[idx].Reason = reason
			}
			l.Entries[idx].AddedAt = ts
			updated++
		} else {
			l.Entries = append(l.Entries, IgnoreEntry{
				Fingerprint: fp,
				Reason:      reason,
				AddedAt:     ts,
			})
			byFP[fp] = len(l.Entries) - 1
			added++
		}
	}
	return added, updated, nil
}

// Remove deletes any entries matching prefix (exact match or prefix of a
// stored longer fingerprint). Returns the removed entries.
func (l *IgnoreList) Remove(prefixes []string) ([]IgnoreEntry, error) {
	var parsed []string
	for _, raw := range prefixes {
		fp, err := ValidFingerprintPrefix(raw)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, fp)
	}
	var kept, removed []IgnoreEntry
	for _, e := range l.Entries {
		hit := false
		for _, p := range parsed {
			if e.Fingerprint == p || strings.HasPrefix(e.Fingerprint, p) || strings.HasPrefix(p, e.Fingerprint) {
				hit = true
				break
			}
		}
		if hit {
			removed = append(removed, e)
		} else {
			kept = append(kept, e)
		}
	}
	l.Entries = kept
	return removed, nil
}

// Match returns the matching IgnoreEntry for full fingerprint fp (when the
// list's key matches keyID or is unset), or nil if not ignored.
func (l *IgnoreList) Match(fp, keyID string) *IgnoreEntry {
	if l == nil || len(l.Entries) == 0 {
		return nil
	}
	if l.KeyID != "" && keyID != "" && l.KeyID != keyID {
		return nil
	}
	for i := range l.Entries {
		if strings.HasPrefix(fp, l.Entries[i].Fingerprint) {
			return &l.Entries[i]
		}
	}
	return nil
}
