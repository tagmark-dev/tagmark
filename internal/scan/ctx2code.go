package scan

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tagmark-dev/tagmark/internal/route"
	"github.com/tagmark-dev/tagmark/internal/rules"
)

const (
	ctx2CodeMaxFileBytes  = 1 << 20  // 1 MB per repo file
	ctx2CodeMaxTotalBytes = 64 << 20 // 64 MB total read cap
	ctx2CodeMaxFiles      = 5000     // file count cap
)

var ctx2CodeSkipDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	".claude":      true,
	".codex":       true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".next":        true,
	".nuxt":        true,
	".cache":       true,
	"__pycache__":  true,
}

// ctx2CodeOwnDirs are skipped folders omitted from SkippedFolders: VCS
// metadata and agent folders (whose settings files the posture audit reads).
// The report names every other skipped dependency or build folder.
var ctx2CodeOwnDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".claude": true, ".codex": true,
}

func isLocalEnvFile(name string) bool {
	low := strings.ToLower(name)
	if low == ".env" {
		return true
	}
	if !strings.HasPrefix(low, ".env.") {
		return false
	}
	for _, tmpl := range []string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(low, tmpl) {
			return false
		}
	}
	return true
}

func isLikelyBinary(b []byte) bool {
	n := len(b)
	if n > 512 {
		n = 512
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// scanContextToCode walks opts.RepoDir (or its enclosing git worktree) and
// flags files that contain any near-miss secret fingerprint already observed
// in agent transcripts. Because only previously matched transcript
// fingerprints are kept, it introduces zero unrelated repository false
// positives. Untracked .env files are skipped when confirmed untracked/not_git,
// since local .env files are usually the original credential source rather
// than code. Never walks $HOME when run from $HOME outside a git repo.
func scanContextToCode(ctx context.Context, opts Options, transcriptNearMisses map[string]string, clean *redactor) (*ContextToCodeReport, error) {
	if opts.RepoDir == "" || len(transcriptNearMisses) == 0 {
		return nil, nil
	}
	repoRoot := resolveRepoRoot(opts.RepoDir)
	if repoRoot == "" {
		return nil, nil
	}
	// Do not walk $HOME as a repository when tagmark scan is invoked from $HOME
	// (default --repo .) outside any git working tree.
	if opts.Home != "" && sameCanonicalPath(repoRoot, opts.Home) && route.InspectGit(repoRoot).WorkTree == "" {
		return nil, nil
	}
	// Resolve a symlinked root directory itself so WalkDir descends into it,
	// while still refusing symlinks *inside* the repository.
	walkRoot := repoRoot
	if realRoot, err := filepath.EvalSymlinks(repoRoot); err == nil {
		walkRoot = realRoot
	}

	sc := opts.Rules.NewScanner()
	var findings []ContextToCodeFinding
	type seenKey struct {
		fp   string
		file string
		line int
	}
	seen := map[seenKey]bool{}

	filesScanned := 0
	unreadableFiles := 0
	var totalBytes int64
	truncated := false
	largeFiles := 0
	skippedDirs := map[string]bool{}
	anyTracked := false

	walkErr := filepath.WalkDir(walkRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			unreadableFiles++
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if path != walkRoot && ctx2CodeSkipDirs[d.Name()] {
				if !ctx2CodeOwnDirs[d.Name()] {
					skippedDirs[d.Name()] = true
				}
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if filesScanned >= ctx2CodeMaxFiles || totalBytes >= ctx2CodeMaxTotalBytes {
			truncated = true
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			unreadableFiles++
			return nil
		}
		if info.Size() == 0 {
			return nil
		}
		if info.Size() > ctx2CodeMaxFileBytes {
			largeFiles++
			return nil
		}
		data, ok := route.ReadRegularBounded(path, ctx2CodeMaxFileBytes)
		if !ok {
			unreadableFiles++
			return nil
		}
		if len(data) == 0 || isLikelyBinary(data) {
			return nil
		}
		filesScanned++
		totalBytes += int64(len(data))

		rel, err := filepath.Rel(walkRoot, path)
		if err != nil {
			rel = d.Name()
		}
		relSlash := filepath.ToSlash(rel)
		text := string(data)
		ms := sc.Find(text, relSlash)
		if len(ms) == 0 {
			return nil
		}

		gitStat := ""
		forEachGroupedMatch(ms, text, opts.Key, func(fp string, p rules.Match, _ []rules.Match) {
			typ, want := transcriptNearMisses[fp]
			if !want {
				return
			}
			if gitStat == "" {
				gitStat = gitTrackingStatus(path)
			}
			// Skip local .env only when confirmed untracked or outside git;
			// keep both "tracked" and "unknown" (Rule 5).
			if isLocalEnvFile(d.Name()) && (gitStat == "untracked" || gitStat == "not_git") {
				return
			}
			line := 1 + strings.Count(text[:p.Start], "\n")
			sk := seenKey{fp: fp, file: relSlash, line: line}
			if seen[sk] {
				return
			}
			seen[sk] = true
			if gitStat == "tracked" {
				anyTracked = true
			}
			if typ == "" {
				typ = p.Type
			}
			findings = append(findings, ContextToCodeFinding{
				Fingerprint: fp,
				Type:        typ,
				File:        clean.label(relSlash),
				Line:        line,
				GitStatus:   gitStat,
			})
		})
		return nil
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if walkErr != nil && walkErr != filepath.SkipAll {
		unreadableFiles++
	}

	if len(findings) == 0 && !truncated && unreadableFiles == 0 && largeFiles == 0 && len(skippedDirs) == 0 {
		return nil, nil
	}

	var skipped []string
	for name := range skippedDirs {
		skipped = append(skipped, name)
	}
	sort.Strings(skipped)
	sort.Slice(findings, func(i, j int) bool {
		ti := findings[i].GitStatus == "tracked"
		tj := findings[j].GitStatus == "tracked"
		if ti != tj {
			return ti
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})

	var fix *Fix
	if len(findings) > 0 {
		if anyTracked {
			fix = &Fix{
				ID:   "scrub-context-to-code-tracked",
				Text: "Remove these secrets from tracked repository files, rotate them immediately, and scrub git history if they were pushed.",
			}
		} else {
			fix = &Fix{
				ID:   "scrub-context-to-code-untracked",
				Text: "Remove these secrets from uncommitted repository files before committing, and rotate them since they already entered agent context.",
			}
		}
	}

	return &ContextToCodeReport{
		RepoPath:        clean.label(tilde(repoRoot, opts.Home)),
		FilesScanned:    filesScanned,
		UnreadableFiles: unreadableFiles,
		LargeFiles:      largeFiles,
		SkippedFolders:  skipped,
		Truncated:       truncated,
		Findings:        findings,
		Fix:             fix,
	}, nil
}
