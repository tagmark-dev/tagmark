package transcript

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Source says how a piece of text reached the agent's context.
type Source string

const (
	FileRead     Source = "file_read"     // result of reading a file
	ShellOutput  Source = "shell_output"  // output of a shell command
	MCPResult    Source = "mcp_result"    // result returned by an MCP server
	Typed        Source = "typed"         // typed or pasted by the person
	AgentCommand Source = "agent_command" // the agent put it in a tool call
	Other        Source = "other"         // anything else, including unknown shapes
)

// Unit is one decoded string from a transcript. Each JSON string is its own
// unit, so a pattern can never match across two strings.
type Unit struct {
	Text   string
	Source Source
	// Tool is the tool involved, when there is one.
	Tool string
	// MCPServer is set for MCP results.
	MCPServer string
	// FilePath is the file that was read, for file reads.
	FilePath string
	// Time is the line's timestamp, or zero.
	Time time.Time
	// Line is the 1-based line number in the transcript file.
	Line int
}

// FileStats describes one transcript file after scanning.
type FileStats struct {
	// Structure counts, used to tell whether the parser understood the
	// file. ToolResultsUnmatched are results whose tool call was not seen,
	// so their source is unknown.
	ToolUses, ToolResults, ToolResultsUnmatched int
	// Unanswered counts tool calls with no recognised result, by tool
	// name (MCP tools by server). Names only, never arguments.
	Unanswered map[string]int

	Lines    int
	BadLines int // lines that are not valid JSON objects; not evaluated
	Bytes    int64
	Cwd      string // last working directory recorded
	First    time.Time
	Last     time.Time
}

// Keys whose values are identifiers or binary data, never text the model
// was asked to read.
var skipKeys = map[string]bool{
	"uuid": true, "parentUuid": true, "sessionId": true, "timestamp": true,
	"requestId": true, "signature": true, "leafUuid": true, "messageId": true,
}

// Top-level keys that hold local bookkeeping rather than model context.
// toolUseResult is the app's own structured copy of a tool result (it can
// hold whole original files that were never sent); the model saw
// message.content, which is scanned.
var localKeys = map[string]bool{"toolUseResult": true, "message": true}

type toolRef struct {
	name     string
	path     string
	answered bool
}

// savedOutput reports whether path is a tool output that Claude Code saved
// to disk because it was too long, and the agent then read back. The secret
// came from the original tool, not from a file in the repo.
func savedOutput(path string) bool {
	s := strings.ReplaceAll(filepath.ToSlash(path), `\`, "/")
	return strings.Contains(s, "/.claude/") && strings.Contains(s, "/tool-results/")
}

// ScanFile reads one transcript and calls fn for every text unit. A line that
// cannot be parsed is counted and skipped. The Unit's Text is only valid
// during the call.
func ScanFile(path string, fn func(Unit)) (FileStats, error) {
	var st FileStats
	f, err := os.Open(path)
	if err != nil {
		return st, err
	}
	defer f.Close()

	p := &parser{fn: fn, tools: map[string]toolRef{}, st: &st}
	r := bufio.NewReaderSize(f, 1<<20)
	fileLine := 0
	for {
		// ReadBytes has no line-length limit: lines with pasted images
		// run to megabytes.
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			fileLine++
		}
		st.Bytes += int64(len(line))
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			st.Lines++
			p.lineNo = fileLine
			if !p.line(trimmed, &st) {
				st.BadLines++
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				for _, ref := range p.tools {
					if !ref.answered {
						if st.Unanswered == nil {
							st.Unanswered = map[string]int{}
						}
						name := ref.name
						if s := MCPServer(name); s != "" {
							name = "mcp__" + s
						}
						st.Unanswered[name]++
					}
				}
				return st, nil
			}
			return st, err
		}
	}
}

type parser struct {
	fn     func(Unit)
	tools  map[string]toolRef
	now    time.Time
	lineNo int
	st     *FileStats
}

func (p *parser) line(raw []byte, st *FileStats) bool {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return false
	}
	p.now = time.Time{}
	if ts, _ := obj["timestamp"].(string); ts != "" {
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			p.now = t
			if st.First.IsZero() || t.Before(st.First) {
				st.First = t
			}
			if t.After(st.Last) {
				st.Last = t
			}
		}
	}
	if cwd, _ := obj["cwd"].(string); cwd != "" {
		st.Cwd = cwd
	}
	if p.codexLine(obj, st) {
		return true
	}

	if msg, ok := obj["message"].(map[string]any); ok {
		role, _ := msg["role"].(string)
		// Text the app injected (meta lines, compaction summaries) sits in
		// user messages but nobody typed it.
		injected := truthy(obj["isMeta"]) || truthy(obj["isCompactSummary"]) || truthy(obj["isVisibleInTranscriptOnly"])
		textSource := Other
		if role == "user" && !injected {
			textSource = Typed
		}
		p.content(msg["content"], textSource)
	}
	for k, v := range obj {
		if !localKeys[k] {
			p.walk(k, v, Unit{Source: Other})
		}
	}
	return true
}

func truthy(v any) bool { b, _ := v.(bool); return b }

func (p *parser) content(c any, textSource Source) {
	switch c := c.(type) {
	case string:
		p.emit(c, Unit{Source: textSource})
	case []any:
		for _, b := range c {
			block, ok := b.(map[string]any)
			if !ok {
				p.walk("", b, Unit{Source: Other})
				continue
			}
			switch typ, _ := block["type"].(string); typ {
			case "text":
				text, _ := block["text"].(string)
				p.emit(text, Unit{Source: textSource})
			case "tool_use":
				p.toolUse(block)
			case "tool_result":
				p.toolResult(block)
			default:
				p.walk("", block, Unit{Source: Other})
			}
		}
	default:
		p.walk("", c, Unit{Source: Other})
	}
}

func (p *parser) toolUse(block map[string]any) {
	name, _ := block["name"].(string)
	id, _ := block["id"].(string)
	// A call can be written more than once (a resumed or forked session
	// repeats earlier lines); count it once.
	if _, seen := p.tools[id]; !seen || id == "" {
		p.st.ToolUses++
	}
	ref := toolRef{name: name, answered: p.tools[id].answered}
	if in, ok := block["input"].(map[string]any); ok {
		for _, key := range []string{"file_path", "notebook_path", "path"} {
			if s, _ := in[key].(string); s != "" {
				ref.path = s
				break
			}
		}
	}
	if id != "" {
		p.tools[id] = ref
	}
	p.walk("", block["input"], Unit{Source: AgentCommand, Tool: name})
}

func (p *parser) toolResult(block map[string]any) {
	id, _ := block["tool_use_id"].(string)
	ref, known := p.tools[id]
	if !known {
		p.st.ToolResults++
		p.st.ToolResultsUnmatched++
	} else if !ref.answered {
		p.st.ToolResults++
		ref.answered = true
		p.tools[id] = ref
	}
	u := Unit{Source: Other, Tool: ref.name}
	switch {
	case ref.name == "Read" && savedOutput(ref.path):
		// Source unknown: the tool that produced the output is not named.
	case ref.name == "Read" || ref.name == "NotebookRead":
		u.Source, u.FilePath = FileRead, ref.path
	case ref.name == "Grep":
		// Grep prints file contents but not from one known file.
		u.Source = FileRead
	case ref.name == "Bash" || ref.name == "BashOutput":
		u.Source = ShellOutput
	case strings.HasPrefix(ref.name, "mcp__"):
		u.Source = MCPResult
		u.MCPServer = MCPServer(ref.name)
	}
	p.walk("", block["content"], u)
}

// MCPServer returns the server part of an MCP tool name
// (mcp__<server>__<tool>), or "" if the name is not one.
func MCPServer(tool string) string {
	rest, ok := strings.CutPrefix(tool, "mcp__")
	if !ok {
		return ""
	}
	if i := strings.Index(rest, "__"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// walk emits every string under v. Map keys are not scanned.
func (p *parser) walk(key string, v any, u Unit) {
	switch v := v.(type) {
	case string:
		if !skipKeys[key] {
			p.emit(v, u)
		}
	case []any:
		for _, x := range v {
			p.walk(key, x, u)
		}
	case map[string]any:
		// Inline images and documents: {"type":"base64","data":"..."}.
		binary := v["type"] == "base64"
		for k, x := range v {
			if binary && k == "data" {
				continue
			}
			p.walk(k, x, u)
		}
	}
}

func (p *parser) emit(text string, u Unit) {
	if text == "" {
		return
	}
	u.Text = text
	u.Time = p.now
	u.Line = p.lineNo
	p.fn(u)
}
