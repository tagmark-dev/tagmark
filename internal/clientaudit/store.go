package clientaudit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"
)

const (
	clientsSubdir    = "clients"
	baselineFile     = "baseline.json"
	historySubdir    = "history"
	maxHistoryKeep   = 10
	maxBaselineBytes = 64 << 20 // 64 MiB cap on baseline.json reads
)

// Store manages local client audit baselines under $TAGMARK_HOME/clients/.
type Store struct {
	Root string // e.g. ~/.config/tagmark/clients
}

// NewStore returns a Store under tagmarkHome/clients.
func NewStore(tagmarkHome string) Store {
	return Store{Root: filepath.Join(tagmarkHome, clientsSubdir)}
}

func validClientID(id string) bool {
	if id == "" || len(id) > 80 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
		if i == 0 && (c == '.' || c == '-') {
			return false
		}
	}
	return !strings.Contains(id, "..")
}

func (s Store) clientDir(clientID string) (string, error) {
	if !validClientID(clientID) {
		return "", fmt.Errorf("invalid client id %q", clientID)
	}
	return filepath.Join(s.Root, clientID), nil
}

// BaselinePath returns the baseline.json path for clientID.
func (s Store) BaselinePath(clientID string) (string, error) {
	dir, err := s.clientDir(clientID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, baselineFile), nil
}

// LoadBaseline loads the saved baseline for clientID. Returns (nil, nil) if no
// baseline exists yet.
func (s Store) LoadBaseline(clientID string) (*Snapshot, error) {
	p, err := s.BaselinePath(clientID)
	if err != nil {
		return nil, err
	}
	b, err := readRegularBounded(p, maxBaselineBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read baseline for %s: %w", clientID, err)
	}
	var snap Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("parse baseline for %s: invalid JSON (remove %s or re-run with --update-baseline to rebuild)", clientID, baselineFile)
	}
	if snap.SchemaVersion == 0 || snap.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf("baseline for %s has unsupported schema_version %d (supported: 1..%d)", clientID, snap.SchemaVersion, SchemaVersion)
	}
	return &snap, nil
}

// SaveBaseline writes snap atomically to baseline.json under a short per-client
// lock. If archivePrevious is true and an older baseline exists, it is archived
// under history/ before the new baseline replaces it.
func (s Store) SaveBaseline(snap *Snapshot, archivePrevious bool, now time.Time) error {
	dir, err := s.clientDir(snap.ClientID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if unlock, ok := acquireLock(filepath.Join(dir, ".baseline.lock")); ok {
		defer unlock()
	}

	baselinePath := filepath.Join(dir, baselineFile)
	if archivePrevious {
		if oldBytes, err := readRegularBounded(baselinePath, maxBaselineBytes); err == nil && len(oldBytes) > 0 {
			histDir := filepath.Join(dir, historySubdir)
			if err := os.MkdirAll(histDir, 0o700); err != nil {
				return fmt.Errorf("create history dir: %w", err)
			}
			sum := sha256.Sum256(oldBytes)
			stamp := now.UTC().Format("20060102T150405Z")
			histPath := filepath.Join(histDir, fmt.Sprintf("%s-%s.json", stamp, hex.EncodeToString(sum[:4])))
			if err := writeAtomic(histPath, oldBytes); err != nil {
				return fmt.Errorf("archive previous baseline: %w", err)
			}
			pruneHistory(histDir, maxHistoryKeep)
		}
	}

	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeAtomic(baselinePath, b)
}

// snapshotsEquivalent reports whether two snapshots represent the same client
// state (ignoring capture timestamps), so --update-baseline does not rewrite or
// archive genuinely unchanged clients.
func snapshotsEquivalent(a, b *Snapshot) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Version == b.Version &&
		a.Kind == b.Kind &&
		reflect.DeepEqual(a.Signature, b.Signature) &&
		reflect.DeepEqual(a.PlistPrivacy, b.PlistPrivacy) &&
		reflect.DeepEqual(a.Artifacts, b.Artifacts) &&
		reflect.DeepEqual(a.Endpoints, b.Endpoints)
}

func pruneHistory(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // timestamp-prefixed: oldest first
	for i := 0; i < len(names)-keep; i++ {
		_ = os.Remove(filepath.Join(dir, names[i]))
	}
}

func acquireLock(lockPath string) (func(), bool) {
	for attempt := 0; attempt < 250; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { _ = os.Remove(lockPath) }, true
		}
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > 10*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil, false
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("random temp name: %w", err)
	}
	tmp := filepath.Join(dir, ".tmp-"+hex.EncodeToString(rnd[:]))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
