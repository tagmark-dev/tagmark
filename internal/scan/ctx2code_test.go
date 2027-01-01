package scan_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/report"
	"github.com/tagmark-dev/tagmark/internal/rules"
	"github.com/tagmark-dev/tagmark/internal/scan"
	"github.com/tagmark-dev/tagmark/internal/testutil"
)

func TestContextToCodeMatchesTranscriptSecretInRepo(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)
	repoDir := filepath.Dir(testutil.RepoFile("deploy-scripts", "release.sh"))

	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		RepoDir: repoDir,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ContextToCode == nil {
		t.Fatal("expected ContextToCode report for deploy-scripts fixture, got nil")
	}
	if len(rep.ContextToCode.Findings) != 1 {
		t.Fatalf("expected 1 context-to-code finding, got %+v", rep.ContextToCode.Findings)
	}
	f := rep.ContextToCode.Findings[0]
	wantFP := testutil.Key().Sum(secrets["github_ctx"].Value)
	if f.Fingerprint != wantFP {
		t.Errorf("fingerprint = %q, want %q", f.Fingerprint, wantFP)
	}
	if f.File != "release.sh" || f.Line < 1 {
		t.Errorf("unexpected file/line: %+v", f)
	}
	if rep.ContextToCode.Fix == nil {
		t.Error("expected a Fix on ContextToCode report")
	}

	// Render text & JSON and verify zero secret leakage and zero banned words.
	var textBuf, jsonBuf bytes.Buffer
	if err := report.Text(&textBuf, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.JSON(&jsonBuf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "Context to code") || !strings.Contains(textBuf.String(), "release.sh:") {
		t.Errorf("text report missing context-to-code section:\n%s", textBuf.String())
	}
	if leaked := testutil.Leaks(secrets, textBuf.String()+jsonBuf.String()); len(leaked) > 0 {
		t.Fatalf("context-to-code output leaked secret fragments: %v", leaked)
	}
}

func TestContextToCodeSkipsUntrackedDotEnvAndUnrelatedSecrets(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)

	repo := t.TempDir()
	// Untracked .env carrying a secret that WAS in transcripts -> skipped as local source.
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("LINEAR_API_KEY="+secrets["linear"].Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Code file carrying a secret that was NOT in transcripts -> skipped (zero extra noise).
	unrelated := "ghp_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("const tok = \""+unrelated+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		RepoDir: repo,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ContextToCode != nil {
		t.Errorf("expected nil ContextToCode for untracked .env and unrelated repo secret, got %+v", rep.ContextToCode)
	}
}

func TestContextToCodeSkipsNonGitHomeAndFlagsEnvExample(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secrets := testutil.Secrets(t)

	// 1. Running from non-git $HOME must NOT walk $HOME as a repository.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "notes.txt"), []byte("tok="+secrets["linear"].Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	homeRep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		RepoDir: home,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if homeRep.ContextToCode != nil {
		t.Errorf("expected nil ContextToCode when scanning non-git $HOME, got %+v", homeRep.ContextToCode)
	}

	// 2. .env.example carrying a real transcript secret IS flagged even when untracked,
	//    and symlinked repo root still descends while internal symlinks are skipped.
	realRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(realRepo, ".env.example"), []byte("LINEAR_API_KEY="+secrets["linear"].Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("GH="+secrets["github_ctx"].Value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(realRepo, "leak-link.txt")); err != nil {
		t.Fatal(err)
	}
	linkRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRepo, linkRepo); err != nil {
		t.Fatal(err)
	}

	rep, err := scan.Run(context.Background(), scan.Options{
		Root:    testutil.Projects(),
		RepoDir: linkRepo,
		Home:    home,
		Key:     testutil.Key(),
		Rules:   set,
		Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ContextToCode == nil || len(rep.ContextToCode.Findings) != 1 || rep.ContextToCode.Findings[0].File != ".env.example" {
		t.Fatalf("expected only .env.example in ContextToCode, got %+v", rep.ContextToCode)
	}
}

// Known failure: a secret in a build folder or a big file was not looked for,
// and the report did not say so.
func TestContextToCodeSaysWhatItSkipped(t *testing.T) {
	set, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	secret := "KEY=" + testutil.Secrets(t)["linear"].Value + "\n"
	repo := t.TempDir()
	for name, body := range map[string]string{
		"dist/app.js":         secret,
		"web/dist/app.js":     secret,
		"node_modules/pkg.js": secret,
		".git/config":         secret,
		"big.sql":             strings.Repeat("-- row\n", 200_000) + secret,
		"main.go":             "package main\n",
	} {
		p := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := scan.Run(context.Background(), scan.Options{
		Root: testutil.Projects(), RepoDir: repo, Key: testutil.Key(), Rules: set, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := rep.ContextToCode
	if c == nil || c.LargeFiles != 1 || strings.Join(c.SkippedFolders, ",") != "dist,node_modules" || len(c.Findings) != 0 {
		t.Fatalf("got %+v", c)
	}
	var text bytes.Buffer
	if err := report.Text(&text, rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"No matches in 1 repo file checked.",
		"Not evaluated: 1 file over 1 MB, folders named dist, node_modules",
	} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("report does not say %q:\n%s", want, text.String())
		}
	}
	var js bytes.Buffer
	if err := report.JSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"large_files": 1`, `"skipped_folders"`, `"dist"`, `"node_modules"`} {
		if !strings.Contains(js.String(), want) {
			t.Errorf("JSON report missing %s:\n%s", want, js.String())
		}
	}

	// Independent skip reasons: large-file-only and folder-only repos both report.
	for _, tc := range []struct {
		name string
		file string
		body string
		want func(*scan.ContextToCodeReport) bool
	}{
		{"large only", "huge.sql", strings.Repeat("-- row\n", 200_000), func(r *scan.ContextToCodeReport) bool { return r != nil && r.LargeFiles == 1 && len(r.SkippedFolders) == 0 }},
		{"folder only", "vendor/a.go", "package a\n", func(r *scan.ContextToCodeReport) bool { return r != nil && r.LargeFiles == 0 && strings.Join(r.SkippedFolders, ",") == "vendor" }},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, tc.file)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := scan.Run(context.Background(), scan.Options{
			Root: testutil.Projects(), RepoDir: dir, Key: testutil.Key(), Rules: set, Version: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !tc.want(r.ContextToCode) {
			t.Errorf("%s: got %+v", tc.name, r.ContextToCode)
		}
	}
}
