package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func TestIgnoreListRoundTripAndScanIntegration(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	lin := secrets["linear"].Value
	gh := secrets["github_typed"].Value
	linFP := testutil.Key().Sum(lin)
	keyID := testutil.Key().ID()

	// Rule 1: ValidateIgnoreReason rejects pasted secrets (including boundary-delimited ones).
	if err := scan.ValidateIgnoreReason("pasted "+gh+" here", set); err == nil {
		t.Error("ValidateIgnoreReason accepted a GitHub PAT in reason")
	}
	stripeKey := "sk_" + "live_" + "9X4mK2pQ7vR8wN3bT6yJ1cL5dF0hG2"
	if err := scan.ValidateIgnoreReason("path/"+stripeKey+"/test", set); err == nil {
		t.Error("ValidateIgnoreReason accepted a boundary-delimited Stripe key in reason")
	}
	if err := scan.ValidateIgnoreReason("synthetic test fixture in rules_test.go", set); err != nil {
		t.Errorf("ValidateIgnoreReason rejected normal reason: %v", err)
	}

	// Save & load round-trip.
	cfgDir := t.TempDir()
	list, err := scan.LoadIgnoreList(cfgDir)
	if err != nil || len(list.Entries) != 0 {
		t.Fatalf("empty load: %+v %v", list, err)
	}
	added, updated, err := list.Add(keyID, []string{linFP[:8]}, "unit test Linear fixture", time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	if err != nil || added != 1 || updated != 0 {
		t.Fatalf("Add: added=%d updated=%d err=%v", added, updated, err)
	}
	if err := scan.SaveIgnoreList(cfgDir, list); err != nil {
		t.Fatalf("SaveIgnoreList: %v", err)
	}
	loaded, err := scan.LoadIgnoreList(cfgDir)
	if err != nil || loaded.KeyID != keyID || len(loaded.Entries) != 1 || loaded.Entries[0].Reason != "unit test Linear fixture" {
		t.Fatalf("reloaded ignore list: %+v %v", loaded, err)
	}

	// Scan with ignore list excludes linear from near misses and records it under Ignored + NotEvaluated.
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".claude", "settings.local.json"), []byte(`{"env":{"LINEAR_API_KEY":"`+lin+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		RepoDir: repoDir,
		Key:     testutil.Key(),
		Rules:   set,
		Ignore:  loaded,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UniqueSecrets != 10 {
		t.Errorf("UniqueSecrets = %d, want 10 (11 minus 1 ignored)", rep.Summary.UniqueSecrets)
	}
	if rep.Summary.Ignored != 1 || rep.NotEvaluated.IgnoredSecrets != 1 || len(rep.Ignored) != 1 {
		t.Fatalf("Ignored audit: summary=%d notEval=%d list=%+v", rep.Summary.Ignored, rep.NotEvaluated.IgnoredSecrets, rep.Ignored)
	}
	if rep.Ignored[0].Fingerprint != linFP || rep.Ignored[0].Reason != "unit test Linear fixture" {
		t.Errorf("Ignored[0] = %+v", rep.Ignored[0])
	}
	if rep.LocalSettings == nil || len(rep.LocalSettings.NearMisses) != 0 || rep.LocalSettings.Fix != nil {
		t.Errorf("LocalSettings should have ignored linear: %+v", rep.LocalSettings)
	}

	// IncludeIgnored bypasses ignore.toml completely.
	fullRep, err := scan.Run(context.Background(), scan.Options{
		Root:           testutil.Projects(),
		RepoDir:        repoDir,
		Key:            testutil.Key(),
		Rules:          set,
		Ignore:         loaded,
		IncludeIgnored: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fullRep.Summary.UniqueSecrets != 11 || fullRep.Summary.Ignored != 0 || len(fullRep.LocalSettings.NearMisses) != 1 {
		t.Errorf("IncludeIgnored failed: unique=%d ignored=%d settings=%d", fullRep.Summary.UniqueSecrets, fullRep.Summary.Ignored, len(fullRep.LocalSettings.NearMisses))
	}

	// Mismatched key_id never hides secrets.
	wrongKey := &scan.IgnoreList{KeyID: "00000000", Entries: loaded.Entries}
	if wrongKey.Match(linFP, keyID) != nil {
		t.Error("mismatched key_id ignore list matched fingerprint")
	}

	// Locate "all" skips ignored (and counts IgnoredSecrets), while explicit prefix still locates it.
	locAll, err := scan.Locate(context.Background(), scan.Options{
		Root:   testutil.Projects(),
		Key:    testutil.Key(),
		Rules:  set,
		Ignore: loaded,
	}, "all")
	if err != nil {
		t.Fatal(err)
	}
	if locAll.NotEvaluated.IgnoredSecrets != 1 {
		t.Errorf("Locate all NotEvaluated.IgnoredSecrets = %d, want 1", locAll.NotEvaluated.IgnoredSecrets)
	}
	for _, fp := range locAll.Matched {
		if fp == linFP {
			t.Error("Locate all included an ignored fingerprint")
		}
	}
	locOne, err := scan.Locate(context.Background(), scan.Options{
		Root:   testutil.Projects(),
		Key:    testutil.Key(),
		Rules:  set,
		Ignore: loaded,
	}, linFP[:8])
	if err != nil {
		t.Fatal(err)
	}
	if len(locOne.Locations) == 0 {
		t.Error("explicit --locate <ignored-fp> must still return locations for auditing")
	}

	// Remove deletes matching entries.
	removed, err := loaded.Remove([]string{linFP[:8]})
	if err != nil || len(removed) != 1 || len(loaded.Entries) != 0 {
		t.Errorf("Remove: removed=%+v remaining=%+v err=%v", removed, loaded.Entries, err)
	}
	if err := scan.SaveIgnoreList(cfgDir, loaded); err != nil {
		t.Fatal(err)
	}
	rawFile, _ := os.ReadFile(scan.IgnorePath(cfgDir))
	if strings.Contains(string(rawFile), lin[8:20]) {
		t.Error("ignore.toml contains secret value fragment")
	}
}
