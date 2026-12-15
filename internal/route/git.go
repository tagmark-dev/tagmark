package route

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

const gitConfigMaxBytes = 256 << 10

// GitInfo describes the git repository containing a directory, inspected
// directly from .git metadata without starting a git subprocess.
type GitInfo struct {
	// WorkTree is the working tree root containing the inspected directory
	// (for a linked worktree, this is the worktree's own root, not MainRoot).
	WorkTree string
	// MainRoot is the main repository working tree (the parent of the shared
	// ".git" directory when it is named ".git", else WorkTree).
	MainRoot string
	// GitDir is the per-worktree git directory (where the worktree's index lives).
	GitDir string
	// CommonDir is the shared git directory (where config and remotes live).
	CommonDir string
	// Origin is remote.origin.url from the shared config, or "" when absent
	// or when an include/per-worktree config means the file alone cannot decide.
	Origin string
	// SHA256 reports whether the repository config declares extensions.objectformat = sha256.
	SHA256 bool
	// EnvOverride is true when GIT_DIR, GIT_COMMON_DIR, GIT_WORK_TREE, or
	// GIT_CONFIG* is set in the environment so on-disk inspection is skipped.
	EnvOverride bool
}

// InspectGit inspects the git repository containing dir without starting a git
// process.
func InspectGit(dir string) GitInfo {
	if dir == "" {
		return GitInfo{}
	}
	// Where git would look somewhere else, leave the answer to git.
	// (GIT_DIR, GIT_COMMON_DIR, GIT_CONFIG and its relatives: any of them
	// can point git at another repository or another config.)
	for _, kv := range os.Environ() {
		if name, value, _ := strings.Cut(kv, "="); value != "" &&
			(name == "GIT_DIR" || name == "GIT_COMMON_DIR" || name == "GIT_WORK_TREE" || strings.HasPrefix(name, "GIT_CONFIG")) {
			return GitInfo{EnvOverride: true}
		}
	}
	// git walks the real folders, not the names a symlink gives them.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	gitDir := ""
	workTree := ""
	for d, i := filepath.Clean(dir), 0; i < 40; d, i = filepath.Dir(d), i+1 {
		p := filepath.Join(d, ".git")
		if info, err := os.Stat(p); err == nil { // Stat: .git may be a link to a folder
			workTree = d
			if info.IsDir() {
				gitDir = p
			} else if b, ok := ReadRegularBounded(p, gitConfigMaxBytes); ok {
				first := strings.SplitN(string(b), "\n", 2)[0]
				if strings.HasPrefix(first, "gitdir:") {
					gd := strings.TrimSpace(strings.TrimPrefix(first, "gitdir:"))
					if gd != "" {
						if !filepath.IsAbs(gd) {
							gd = filepath.Join(d, gd)
						}
						gd = filepath.Clean(gd)
						if gdInfo, err := os.Stat(gd); err == nil && gdInfo.IsDir() {
							// Require at least one standard gitdir marker so a
							// broken or non-git path isn't mistaken for a gitdir.
							if _, err := os.Stat(filepath.Join(gd, "HEAD")); err == nil {
								gitDir = gd
							} else if _, err := os.Stat(filepath.Join(gd, "commondir")); err == nil {
								gitDir = gd
							} else if _, err := os.Stat(filepath.Join(gd, "config")); err == nil {
								gitDir = gd
							}
						}
					}
				}
			}
			break
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	if workTree == "" {
		return GitInfo{}
	}
	if gitDir == "" {
		return GitInfo{WorkTree: workTree}
	}
	if real, err := filepath.EvalSymlinks(gitDir); err == nil {
		gitDir = real
	}
	commonDir := gitDir
	// A worktree keeps its remotes in the main repository's folder.
	if b, ok := ReadRegularBounded(filepath.Join(gitDir, "commondir"), gitConfigMaxBytes); ok {
		common := strings.TrimSpace(string(b))
		if common != "" {
			if filepath.IsAbs(common) {
				commonDir = filepath.Clean(common)
			} else {
				commonDir = filepath.Clean(filepath.Join(gitDir, common))
			}
			if real, err := filepath.EvalSymlinks(commonDir); err == nil {
				commonDir = real
			}
		}
	}
	mainRoot := workTree
	if filepath.Base(commonDir) == ".git" {
		mainRoot = filepath.Dir(commonDir)
	}

	out := GitInfo{
		WorkTree:  workTree,
		MainRoot:  mainRoot,
		GitDir:    gitDir,
		CommonDir: commonDir,
	}
	b, ok := ReadRegularBounded(filepath.Join(commonDir, "config"), gitConfigMaxBytes)
	if !ok {
		return out
	}
	cfg := string(b)
	out.SHA256 = isSHA256Config(cfg)
	// An included file or a per-worktree config can set the URL again.
	if lower := strings.ToLower(cfg); strings.Contains(lower, "[include") || strings.Contains(lower, "worktreeconfig") {
		return out
	}
	out.Origin = parseOriginURL(cfg)
	return out
}

// GitRepo returns the main repository root and origin URL for dir, or ("", "")
// if dir is not in a git repository.
func GitRepo(dir string) (root, origin string) {
	info := InspectGit(dir)
	return info.MainRoot, info.Origin
}

// OriginURL reads remote.origin.url from the config file of the repository
// that dir is in; "" if there is none or it cannot be read.
func OriginURL(dir string) string {
	return InspectGit(dir).Origin
}

func isSHA256Config(configText string) bool {
	inExt := false
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]")
			if end < 0 {
				inExt = false
				continue
			}
			inExt = strings.EqualFold(strings.TrimSpace(line[1:end]), "extensions")
			line = strings.TrimSpace(line[end+1:])
		}
		key, value, ok := strings.Cut(line, "=")
		if !inExt || !ok || !strings.EqualFold(strings.TrimSpace(key), "objectformat") {
			continue
		}
		if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = value[:i]
		}
		if strings.EqualFold(strings.Trim(strings.TrimSpace(value), `"`), "sha256") {
			return true
		}
	}
	return false
}

func parseOriginURL(configText string) string {
	url, inOrigin := "", false
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			end := strings.Index(line, "]")
			if end < 0 {
				inOrigin = false
				continue
			}
			name, sub, _ := strings.Cut(line[1:end], " ")
			inOrigin = strings.EqualFold(strings.TrimSpace(name), "remote") && strings.TrimSpace(sub) == `"origin"`
			line = strings.TrimSpace(line[end+1:]) // "[section] key = value" on one line
		}
		key, value, ok := strings.Cut(line, "=")
		if !inOrigin || !ok || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, `"`) {
			if end := strings.Index(value[1:], `"`); end >= 0 {
				value = value[1 : 1+end]
			}
		} else if i := strings.IndexAny(value, "#;"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		url = value // the last one wins, as in git
	}
	return url
}

// ReadRegularBounded reads a regular file of at most limit bytes. It checks
// the open descriptor with f.Stat() as well as os.Stat(path) so a swapped file
// or pipe cannot bypass the regular-file check.
func ReadRegularBounded(path string, limit int64) ([]byte, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || finfo.Size() > limit {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, false
	}
	return b, true
}
