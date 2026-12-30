package clientwatch

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// matchClientProcesses filters user-owned processes to those belonging to
// supported AI clients (or explicit PIDs) and expands each root to include all
// descendant child processes (such as Electron Network/Renderer helpers and
// spawned MCP stdio servers).
//
// When a more-specific AI CLI (e.g. Claude Code or Codex) runs as a descendant
// of another AI client (such as Cursor's integrated terminal), the child root
// retains its own client identity rather than being swallowed by the parent.
func matchClientProcesses(all []ProcessInfo, selfPID int, clientFilter []string, includeAllClients bool, extraPIDs []int) []ProcessInfo {
	filterSet := map[string]bool{}
	for _, f := range clientFilter {
		if f != "" {
			filterSet[f] = true
		}
	}
	extraSet := map[int]bool{}
	for _, pid := range extraPIDs {
		if pid > 0 {
			extraSet[pid] = true
		}
	}

	byPID := make(map[int]ProcessInfo, len(all))
	children := make(map[int][]int, len(all))
	for _, p := range all {
		if p.PID <= 0 || p.PID == selfPID {
			continue
		}
		byPID[p.PID] = p
		if p.PPID > 0 {
			children[p.PPID] = append(children[p.PPID], p.PID)
		}
	}

	type rootMatch struct {
		pid         int
		clientID    string
		displayName string
	}
	var roots []rootMatch
	rootPIDs := map[int]bool{}
	for _, p := range all {
		if p.PID <= 0 || p.PID == selfPID {
			continue
		}
		if extraSet[p.PID] {
			cid, dname := classifyProcess(p)
			if cid == "" {
				cid = fmt.Sprintf("pid-%d", p.PID)
				base := filepath.Base(p.Comm)
				if base == "" || base == "." {
					dname = fmt.Sprintf("PID %d", p.PID)
				} else {
					dname = fmt.Sprintf("%s (PID %d)", base, p.PID)
				}
			}
			roots = append(roots, rootMatch{pid: p.PID, clientID: cid, displayName: dname})
			rootPIDs[p.PID] = true
			continue
		}
		// When explicit --pid is passed without --client (and not --client all),
		// watch only the explicit PIDs and their descendants.
		if len(extraSet) > 0 && len(filterSet) == 0 && !includeAllClients {
			continue
		}
		cid, dname := classifyProcess(p)
		if cid == "" {
			continue
		}
		if len(filterSet) > 0 && !filterSet[cid] {
			continue
		}
		roots = append(roots, rootMatch{pid: p.PID, clientID: cid, displayName: dname})
		rootPIDs[p.PID] = true
	}

	// Deterministic BFS from each root down to its descendants, stopping at any
	// child that is itself a distinct matched root (e.g. Claude Code launched
	// inside Cursor's terminal keeps client_id="claude-code").
	sort.Slice(roots, func(i, j int) bool { return roots[i].pid < roots[j].pid })
	matched := map[int]ProcessInfo{}
	for _, r := range roots {
		queue := []int{r.pid}
		for len(queue) > 0 {
			pid := queue[0]
			queue = queue[1:]
			if pid != r.pid && rootPIDs[pid] {
				continue
			}
			if _, seen := matched[pid]; seen {
				continue
			}
			p, ok := byPID[pid]
			if !ok {
				continue
			}
			p.ClientID = r.clientID
			p.DisplayName = r.displayName
			matched[pid] = p
			for _, childPID := range children[pid] {
				if childPID != selfPID {
					queue = append(queue, childPID)
				}
			}
		}
	}

	out := make([]ProcessInfo, 0, len(matched))
	for _, p := range matched {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func classifyProcess(p ProcessInfo) (clientID, displayName string) {
	comm := p.Comm
	args := p.Args
	lowerComm := strings.ToLower(comm)
	lowerArgs := strings.ToLower(args)
	base := strings.ToLower(filepath.Base(comm))

	// Extract argv[0] basename from Args too (catches symlinked native Linux
	// binaries where /proc/<pid>/exe resolves to a versioned filename).
	argv0Base := ""
	if f := strings.Fields(args); len(f) > 0 {
		argv0Base = strings.ToLower(filepath.Base(f[0]))
	}

	switch {
	case strings.Contains(lowerComm, "/claude.app/") || base == "claude.app":
		return "claude-desktop", "Claude Desktop"
	case strings.Contains(lowerComm, "/cursor.app/") || strings.Contains(lowerComm, "/usr/share/cursor/") || strings.Contains(lowerComm, "/opt/cursor/") || base == "cursor" || argv0Base == "cursor":
		return "cursor", "Cursor"
	case strings.Contains(lowerComm, "/chatgpt.app/") || base == "chatgpt" || argv0Base == "chatgpt":
		return "chatgpt-desktop", "ChatGPT Desktop"
	case (base == "claude" || argv0Base == "claude") && !strings.Contains(lowerComm, "/claude.app/"):
		return "claude-code", "Claude Code"
	case strings.Contains(lowerArgs, "@anthropic-ai/claude-code") || strings.Contains(lowerComm, "@anthropic-ai/claude-code"):
		return "claude-code", "Claude Code"
	case base == "codex" || argv0Base == "codex":
		return "codex-cli", "Codex CLI"
	case strings.Contains(lowerArgs, "@openai/codex") || strings.Contains(lowerComm, "@openai/codex"):
		return "codex-cli", "Codex CLI"
	}
	return "", ""
}
