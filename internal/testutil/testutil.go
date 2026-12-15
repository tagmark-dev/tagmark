// Package testutil provides deterministic synthetic fixtures for tests.
// Fixtures are generated on the fly in a temp directory so no credential-shaped
// strings sit in git. Nothing outside tests imports it.
package testutil

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/fingerprint"
)

// Secret is one fake credential generated for the synthetic fixtures.
type Secret struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Public bool   `json:"public"`
}

// Dir returns the absolute path of client/testdata (static rule files).
func Dir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata")
}

// Projects returns the generated fixture transcripts root, or one project under it.
func Projects(project ...string) string {
	ensureFixtures()
	return filepath.Join(append([]string{fixRoot, "projects"}, project...)...)
}

// RepoFile returns a path inside the generated fixture repos directory.
func RepoFile(elem ...string) string {
	ensureFixtures()
	return filepath.Join(append([]string{fixRoot, "repos"}, elem...)...)
}

// Secrets returns a copy of the synthetic fixture secrets map, keyed by name.
func Secrets(t testing.TB) map[string]Secret {
	t.Helper()
	ensureFixtures()
	out := make(map[string]Secret, len(fixSecrets))
	for k, v := range fixSecrets {
		out[k] = v
	}
	return out
}

// Key is a fixed fingerprint key for tests.
func Key() fingerprint.Key {
	return fingerprint.NewKey([]byte("tagmark-test-key-0123456789abcdef"))
}

// fragment is the window size used when looking for leaked secrets: any 8
// consecutive characters of a secret count as a leak.
const fragment = 8

// Leaks returns the names of fixture secrets that appear, whole or as any
// 8-character fragment, in text.
func Leaks(secrets map[string]Secret, text string) []string {
	var out []string
	for name, s := range secrets {
		// A vendor prefix such as "sb_publishable_" is public and shared by
		// every key of that type (and by rule names), so windows that lie
		// wholly inside it are not evidence of a leak.
		head := s.Value
		if len(head) > 16 {
			head = head[:16]
		}
		prefix := strings.LastIndexByte(head, '_') + 1
		for i := 0; i+fragment <= len(s.Value); i++ {
			if i+fragment <= prefix {
				continue
			}
			if strings.Contains(text, s.Value[i:i+fragment]) {
				out = append(out, name)
				break
			}
		}
	}
	return out
}
