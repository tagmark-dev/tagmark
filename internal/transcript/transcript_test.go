package transcript_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tagmark-dev/tagmark/internal/testutil"
	"github.com/tagmark-dev/tagmark/internal/transcript"
)

func discover(t *testing.T, root string) transcript.Discovery {
	t.Helper()
	d, err := transcript.Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func project(t *testing.T, d transcript.Discovery, folder string) transcript.Project {
	t.Helper()
	for _, p := range d.Projects {
		if p.Folder == folder {
			return p
		}
	}
	t.Fatalf("project %s not found", folder)
	return transcript.Project{}
}

func TestDiscover(t *testing.T) {
	d := discover(t, testutil.Projects())
	if len(d.Projects) != 7 {
		t.Errorf("found %d projects, want 7", len(d.Projects))
	}
	if n := len(project(t, d, "-Users-dev-work-payments-service").Sessions); n != 4 {
		t.Errorf("payments-service has %d sessions, want 4", n)
	}
	// The subagent transcript belongs to its parent session, and the
	// set-aside copy is not a session.
	edge := project(t, d, "-Users-dev-work-edge-cases")
	if len(edge.Sessions) != 1 {
		t.Fatalf("edge-cases has %d sessions, want 1", len(edge.Sessions))
	}
	if n := len(edge.Sessions[0].Files); n != 2 {
		t.Errorf("edge-cases session has %d files, want 2 (main + subagent)", n)
	}
	if d.SetAside != 1 {
		t.Errorf("set-aside copies = %d, want 1", d.SetAside)
	}
	// A project folder passed directly is one project.
	single := discover(t, testutil.Projects("-Users-dev-work-payments-service"))
	if len(single.Projects) != 1 || len(single.Projects[0].Sessions) != 4 {
		t.Errorf("project folder as root: %+v", single.Projects)
	}
}

func TestSourceAttribution(t *testing.T) {
	secrets := testutil.Secrets(t)
	d := discover(t, testutil.Projects())
	p := project(t, d, "-Users-dev-work-integrations")
	found := map[string]transcript.Unit{}
	for _, f := range p.Sessions[0].Files {
		st, err := transcript.ScanFile(f, func(u transcript.Unit) {
			for name, s := range secrets {
				if strings.Contains(u.Text, s.Value) {
					u.Text = ""
					found[name] = u
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if st.Cwd != "/Users/dev/work/integrations" || st.First.IsZero() || st.BadLines != 0 {
			t.Errorf("stats: %+v", st)
		}
	}
	cases := []struct {
		secret string
		want   transcript.Unit
	}{
		{"npm_file", transcript.Unit{Source: transcript.FileRead, Tool: "Read", FilePath: "/Users/dev/work/integrations/.npmrc", Line: 3}},
		{"gitlab_shell", transcript.Unit{Source: transcript.ShellOutput, Tool: "Bash", Line: 5}},
		{"digitalocean_mcp", transcript.Unit{Source: transcript.MCPResult, Tool: "mcp__vault__read_secret", MCPServer: "vault", Line: 7}},
		{"huggingface_typed", transcript.Unit{Source: transcript.Typed, Line: 1}},
		{"doppler_command", transcript.Unit{Source: transcript.AgentCommand, Tool: "Bash", Line: 8}},
	}
	for _, c := range cases {
		got, ok := found[c.secret]
		if !ok {
			t.Errorf("%s: not seen in any unit", c.secret)
			continue
		}
		if got.Time.IsZero() {
			t.Errorf("%s: no timestamp", c.secret)
		}
		got.Time = c.want.Time
		if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.secret, got, c.want)
		}
	}
	if len(found) != len(cases) {
		t.Errorf("secrets seen: %d, want %d (each exactly one source)", len(found), len(cases))
	}
}

func TestMCPServer(t *testing.T) {
	for in, want := range map[string]string{
		"mcp__vault__read_secret":             "vault",
		"mcp__plugin_acme_tracker__get_issue": "plugin_acme_tracker",
		"Bash":                                "",
	} {
		if got := transcript.MCPServer(in); got != want {
			t.Errorf("MCPServer(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMalformedAndUnknownLines(t *testing.T) {
	secrets := testutil.Secrets(t)
	d := discover(t, testutil.Projects())
	s := project(t, d, "-Users-dev-work-edge-cases").Sessions[0]
	bad := 0
	var unknown *transcript.Unit
	for _, f := range s.Files {
		st, err := transcript.ScanFile(f, func(u transcript.Unit) {
			if strings.Contains(u.Text, secrets["gitlab_unknown_line"].Value) {
				u := u
				unknown = &u
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		bad += st.BadLines
	}
	if bad != 1 {
		t.Errorf("unparseable lines = %d, want 1 (the cut-off line; blank lines do not count)", bad)
	}
	// An unknown line type is still scanned, with no source claimed.
	if unknown == nil {
		t.Fatal("the secret in an unknown line type was not scanned")
	}
	if unknown.Source != transcript.Other {
		t.Errorf("unknown line source = %s, want other", unknown.Source)
	}
}

// What the model saw is message.content. The app's structured copy of a
// tool result (toolUseResult) and injected meta text are not "typed".
func TestLocalCopiesAndMetaText(t *testing.T) {
	const marker = "MARKER-0123456789"
	lines := []any{
		map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "visible " + marker}}},
			"toolUseResult": map[string]any{"originalFile": "local only " + marker}},
		map[string]any{"type": "user", "isMeta": true, "message": map[string]any{"role": "user", "content": "meta " + marker}},
		map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": []any{
			map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": "binary" + marker}}}}},
	}
	path := filepath.Join(t.TempDir(), "s.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, l := range lines {
		if err := enc.Encode(l); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	var got []transcript.Unit
	if _, err := transcript.ScanFile(path, func(u transcript.Unit) {
		if strings.Contains(u.Text, marker) {
			got = append(got, u)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("units with the marker: %d, want 2 (tool result and meta text)", len(got))
	}
	for _, u := range got {
		if strings.HasPrefix(u.Text, "local only") || strings.HasPrefix(u.Text, "binary") {
			t.Errorf("scanned text that never reached the model: %q", u.Text[:10])
		}
		if u.Source != transcript.Other {
			t.Errorf("%q: source %s, want other", u.Text[:7], u.Source)
		}
	}
}

// Lines with pasted images run to megabytes; nothing may be cut off.
func TestHugeLine(t *testing.T) {
	const marker = "MARKER-AFTER-THE-BIG-LINE"
	big := strings.Repeat("0123456789abcdef", 6<<20/16) // 6 MB
	path := filepath.Join(t.TempDir(), "s.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	enc.Encode(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": big + " " + marker}})
	enc.Encode(map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": marker}})
	f.Close()

	seen := 0
	st, err := transcript.ScanFile(path, func(u transcript.Unit) {
		if strings.HasSuffix(u.Text, marker) {
			seen++
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 || st.Lines != 2 || st.BadLines != 0 {
		t.Errorf("seen=%d lines=%d bad=%d, want 2, 2, 0", seen, st.Lines, st.BadLines)
	}
}
