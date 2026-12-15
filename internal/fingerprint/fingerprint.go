// Package fingerprint turns a secret into a keyed hash that identifies it
// without revealing it.
//
// The key never leaves the machine. Without it, a fingerprint cannot be used
// to test guesses, which matters for short or low-entropy secrets.
package fingerprint

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Scheme names the construction, so a later change is visible in reports.
const Scheme = "hmac-sha256/v1"

const (
	domain   = "tagmark/near-miss/v1\x00"
	keyFile  = "fingerprint.key"
	keyBytes = 32
)

// Key is the per-machine fingerprint key.
type Key struct{ b []byte }

// NewKey wraps raw key material. It is meant for tests.
func NewKey(b []byte) Key { return Key{b: append([]byte(nil), b...)} }

// Sum returns the fingerprint of secret as hex. The rule that found the
// secret is not an input, so the same secret found by two rules has one
// fingerprint.
func (k Key) Sum(secret string) string {
	mac := hmac.New(sha256.New, k.b)
	mac.Write([]byte(domain))
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// ID identifies the key without revealing it. Fingerprints are comparable
// only between reports with the same key ID.
func (k Key) ID() string {
	sum := sha256.Sum256(append([]byte("tagmark/key-id/v1\x00"), k.b...))
	return hex.EncodeToString(sum[:4])
}

// DefaultDir is where the key lives: $TAGMARK_HOME, or ~/.config/tagmark.
func DefaultDir() (string, error) {
	if dir := os.Getenv("TAGMARK_HOME"); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("fingerprint: find home directory: %w", err)
	}
	return filepath.Join(home, ".config", "tagmark"), nil
}

// LoadOrCreate reads the key from dir, creating it on first use. The file is
// private to the user; a key that others can read is refused.
func LoadOrCreate(dir string) (Key, error) {
	path := filepath.Join(dir, keyFile)
	if k, err := read(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return k, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Key{}, fmt.Errorf("fingerprint: create %s: %w", dir, err)
	}
	b := make([]byte, keyBytes)
	if _, err := rand.Read(b); err != nil {
		return Key{}, fmt.Errorf("fingerprint: generate key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		// Another process created it first; use theirs.
		return read(path)
	}
	if err != nil {
		return Key{}, fmt.Errorf("fingerprint: create key file: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(b) + "\n"); err != nil {
		f.Close()
		os.Remove(path)
		return Key{}, fmt.Errorf("fingerprint: write key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return Key{}, fmt.Errorf("fingerprint: write key file: %w", err)
	}
	return Key{b: b}, nil
}

func read(path string) (Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Key{}, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return Key{}, fmt.Errorf("fingerprint: %s is readable by other users (mode %04o); run: chmod 600 %s",
			path, info.Mode().Perm(), path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != keyBytes {
		return Key{}, fmt.Errorf("fingerprint: %s is not a valid key file; move it aside to create a new key (fingerprints will change)", path)
	}
	return Key{b: b}, nil
}
