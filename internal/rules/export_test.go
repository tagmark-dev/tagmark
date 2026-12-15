package rules

import (
	"strings"

	"github.com/BurntSushi/toml"
)

// LoadForTest exposes the loader to tests. With filter false it is the only
// way to get a Set that contains the banned generic rule.
func LoadForTest(filter bool, docs ...string) (*Set, error) { return load(filter, docs...) }

// EmbeddedGitleaksTOML is the vendored rules document.
func EmbeddedGitleaksTOML() string { return gitleaksTOML }

// IsPublicDetector reports whether id is a Tagmark-only detector, which
// the parity test leaves out of the comparison with Gitleaks.
func (s *Set) IsTagmarkOnly(id string) bool {
	for _, r := range s.rules {
		if r.id == id {
			return r.public || id == "supabase-secret-key"
		}
	}
	return false
}

// Overrides returns the three lists in data/overrides.toml.
func Overrides() (notSecrets, labelGuard, valueSpecific []string, err error) {
	var ov overrides
	_, err = toml.Decode(overridesTOML, &ov)
	return ov.NotSecrets, ov.LabelGuard, ov.ValueSpecific, err
}

// LabelThenValueRules returns the IDs of vendored rules that accept a value
// after a label containing the provider's name.
func LabelThenValueRules() ([]string, error) {
	var cfg fileConfig
	if _, err := toml.Decode(gitleaksTOML, &cfg); err != nil {
		return nil, err
	}
	var ids []string
	for _, rc := range cfg.Rules {
		if rc.ID != bannedRule && strings.Contains(rc.Regex, labelThenValue) {
			ids = append(ids, rc.ID)
		}
	}
	return ids, nil
}
