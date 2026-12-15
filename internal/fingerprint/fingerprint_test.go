package fingerprint

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSum(t *testing.T) {
	a, b := NewKey([]byte("key-a")), NewKey([]byte("key-b"))
	if a.Sum("value") != a.Sum("value") {
		t.Error("the same key and secret gave two fingerprints")
	}
	if len(a.Sum("value")) != 64 {
		t.Errorf("fingerprint length %d, want 64 hex characters", len(a.Sum("value")))
	}
	if a.Sum("value") == a.Sum("value2") {
		t.Error("two secrets gave one fingerprint")
	}
	// The key matters: without it a fingerprint cannot be recomputed.
	if a.Sum("value") == b.Sum("value") {
		t.Error("two keys gave the same fingerprint")
	}
	if a.ID() == b.ID() || len(a.ID()) != 8 {
		t.Errorf("key IDs %q and %q", a.ID(), b.ID())
	}
}

func TestLoadOrCreate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tagmark")
	k1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, keyFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %04o, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), k1.ID()) {
		t.Error("the key ID appears in the key")
	}
	k2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if k1.Sum("x") != k2.Sum("x") {
		t.Error("the second load returned a different key")
	}
	other, err := LoadOrCreate(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	if other.Sum("x") == k1.Sum("x") {
		t.Error("two machines got the same key")
	}
}

func TestRefusesExposedOrBrokenKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not checked on Windows")
	}
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, keyFile)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Error("a world-readable key file was accepted")
	}
	if err := os.WriteFile(path, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Error("a malformed key file was accepted")
	}
}
