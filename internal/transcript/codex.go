package transcript

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiscoverCodex walks root (normally ~/.codex/sessions) recursively and
// returns one Project per Codex rollout JSONL file. Each session's working
// directory is recorded inside its session_meta/turn_context lines, so scan
// rolls Codex sessions up into the same repositories as Claude Code sessions.
func DiscoverCodex(root string) (Discovery, error) {
	var d Discovery
	info, err := os.Stat(root)
	if err != nil {
		return d, err
	}
	if !info.IsDir() {
		return d, &os.PathError{Op: "readdir", Path: root, Err: fs.ErrInvalid}
	}
	// Resolve a symlinked root directory itself so WalkDir descends into it,
	// while still refusing symlinks *inside* root.
	walkRoot := root
	if realRoot, err := filepath.EvalSymlinks(root); err == nil {
		walkRoot = realRoot
	}

	var files []string
	err = filepath.WalkDir(walkRoot, func(path string, de fs.DirEntry, err error) error {
		if err != nil {
			d.Unreadable++
			if de != nil && de.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if de.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !de.Type().IsRegular() {
			return nil
		}
		if strings.HasSuffix(de.Name(), ext) {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		d.Unreadable++
	}
	sort.Strings(files)

	// Use basename as Session.ID when unique; disambiguate with relative path
	// if two date folders happen to share a filename.
	baseCounts := map[string]int{}
	for _, f := range files {
		baseCounts[strings.TrimSuffix(filepath.Base(f), ext)]++
	}
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ext)
		if baseCounts[id] > 1 {
			if rel, err := filepath.Rel(walkRoot, f); err == nil {
				id = strings.TrimSuffix(filepath.ToSlash(rel), ext)
			}
		}
		d.Projects = append(d.Projects, Project{
			// Constant folder label so Codex sessions roll up cleanly into
			// their repo without bloating Repo.Folders, and sessions lacking
			// cwd aggregate into one "codex" bucket instead of N fake repos.
			Folder: "codex",
			Sessions: []Session{{
				ID:    id,
				Files: []string{f},
			}},
		})
	}
	return d, nil
}

// codexLine parses one Codex CLI rollout JSONL record when obj has the
// {"type": "...", "payload": {...}} envelope. Returns true if handled as a
// Codex record, false so the caller falls through to Claude Code parsing.
func (p *parser) codexLine(obj map[string]any, st *FileStats) bool {
	typ, _ := obj["type"].(string)
	payload, ok := obj["payload"].(map[string]any)
	if !ok {
		return false
	}
	switch typ {
	case "session_meta", "turn_context":
		if cwd, _ := payload["cwd"].(string); cwd != "" {
			st.Cwd = cwd
		}
		for k, v := range payload {
			if k == "cwd" || k == "id" || k == "timestamp" || k == "cli_version" || k == "originator" || k == "source" || k == "model_provider" {
				continue
			}
			p.walk(k, v, Unit{Source: Other})
		}
		return true

	case "response_item":
		p.codexResponseItem(payload)
		return true

	case "event_msg":
		p.codexEventMsg(payload)
		return true

	default:
		return false
	}
}

func extractCodexFilePath(m map[string]any) string {
	for _, key := range []string{"file_path", "path", "target_file"} {
		if fp, _ := m[key].(string); fp != "" {
			return fp
		}
	}
	return ""
}

func (p *parser) codexResponseItem(payload map[string]any) {
	itemType, _ := payload["type"].(string)
	switch itemType {
	case "message":
		role, _ := payload["role"].(string)
		src := Other
		if role == "user" {
			src = Typed
		}
		p.codexContent(payload["content"], src)

	case "function_call", "custom_tool_call":
		name, _ := payload["name"].(string)
		callID, _ := payload["call_id"].(string)
		if _, seen := p.tools[callID]; !seen || callID == "" {
			p.st.ToolUses++
		}
		ref := toolRef{name: name, answered: p.tools[callID].answered}
		argsRaw := payload["arguments"]
		if argsRaw == nil {
			argsRaw = payload["input"]
		}
		if s, ok := argsRaw.(string); ok {
			var decoded any
			if json.Unmarshal([]byte(s), &decoded) == nil {
				if m, ok := decoded.(map[string]any); ok {
					ref.path = extractCodexFilePath(m)
				}
				p.walk("", decoded, Unit{Source: AgentCommand, Tool: name})
			} else {
				p.emit(s, Unit{Source: AgentCommand, Tool: name})
			}
		} else if argsRaw != nil {
			if m, ok := argsRaw.(map[string]any); ok {
				ref.path = extractCodexFilePath(m)
			}
			p.walk("", argsRaw, Unit{Source: AgentCommand, Tool: name})
		}
		if callID != "" {
			p.tools[callID] = ref
		}

	case "local_shell_call":
		callID, _ := payload["call_id"].(string)
		if _, seen := p.tools[callID]; !seen || callID == "" {
			p.st.ToolUses++
		}
		if callID != "" {
			p.tools[callID] = toolRef{name: "local_shell", answered: p.tools[callID].answered}
		}
		p.walk("", payload["action"], Unit{Source: AgentCommand, Tool: "local_shell"})

	case "function_call_output", "custom_tool_call_output", "local_shell_call_output":
		callID, _ := payload["call_id"].(string)
		ref, known := p.tools[callID]
		if !known {
			p.st.ToolResults++
			p.st.ToolResultsUnmatched++
		} else if !ref.answered {
			p.st.ToolResults++
			ref.answered = true
			p.tools[callID] = ref
		}
		u := codexToolResultUnit(ref)
		out := payload["output"]
		if s, ok := out.(string); ok {
			// Unwrap Codex's {"output":"...","metadata":{...}} envelope ONLY,
			// preserving raw JSON strings returned by tools (such as secrets
			// files or API responses) so label-dependent rules keep JSON keys.
			if inner, wrapped := unwrapCodexOutputEnvelope(s); wrapped {
				p.emit(inner, u)
			} else {
				p.emit(s, u)
			}
		} else {
			p.walk("", out, u)
		}

	default:
		p.walk("", payload, Unit{Source: Other})
	}
}

func unwrapCodexOutputEnvelope(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return "", false
	}
	var obj map[string]any
	if json.Unmarshal([]byte(trimmed), &obj) != nil {
		return "", false
	}
	inner, ok := obj["output"].(string)
	if !ok {
		return "", false
	}
	for k := range obj {
		if k != "output" && k != "metadata" {
			return "", false
		}
	}
	return inner, true
}

func (p *parser) codexContent(c any, textSource Source) {
	switch c := c.(type) {
	case string:
		p.emit(c, Unit{Source: textSource})
	case []any:
		for _, item := range c {
			block, ok := item.(map[string]any)
			if !ok {
				p.walk("", item, Unit{Source: Other})
				continue
			}
			switch typ, _ := block["type"].(string); typ {
			case "input_text", "output_text", "text":
				if text, _ := block["text"].(string); text != "" {
					p.emit(text, Unit{Source: textSource})
				}
			default:
				p.walk("", block, Unit{Source: Other})
			}
		}
	default:
		p.walk("", c, Unit{Source: Other})
	}
}

func (p *parser) codexEventMsg(payload map[string]any) {
	evType, _ := payload["type"].(string)
	switch evType {
	case "user_message":
		if msg, _ := payload["message"].(string); msg != "" {
			p.emit(msg, Unit{Source: Typed})
		}
	case "exec_command_end":
		// Prefer aggregated_output when present because it already combines
		// stdout and stderr; fall back to stdout/stderr only when empty.
		if out, _ := payload["aggregated_output"].(string); out != "" {
			p.emit(out, Unit{Source: ShellOutput, Tool: "exec_command"})
			return
		}
		if out, _ := payload["stdout"].(string); out != "" {
			p.emit(out, Unit{Source: ShellOutput, Tool: "exec_command"})
		}
		if out, _ := payload["stderr"].(string); out != "" {
			p.emit(out, Unit{Source: ShellOutput, Tool: "exec_command"})
		}
	default:
		p.walk("", payload, Unit{Source: Other})
	}
}

func codexToolResultUnit(ref toolRef) Unit {
	u := Unit{Source: Other, Tool: ref.name}
	name := strings.ToLower(ref.name)
	switch {
	case name == "shell" || name == "shell_command" || name == "exec_command" ||
		name == "local_shell" || name == "container.exec" || name == "bash" || name == "write_stdin":
		u.Source = ShellOutput
	case name == "read_file" || name == "view_file" || name == "read" || name == "grep" || name == "rg":
		u.Source = FileRead
		u.FilePath = ref.path
	case strings.HasPrefix(ref.name, "mcp__"):
		u.Source = MCPResult
		u.MCPServer = MCPServer(ref.name)
	}
	return u
}
