package testutil

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	alnum      = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	lowerAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlpha = "abcdefghijklmnopqrstuvwxyz"
	letters    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	hexChars   = "0123456789abcdef"
)

var (
	fixOnce    sync.Once
	fixRoot    string
	fixSecrets map[string]Secret
	fixErr     error
)

func ensureFixtures() {
	fixOnce.Do(func() {
		dir, err := os.MkdirTemp("", "tagmark-fixtures-*")
		if err != nil {
			fixErr = err
			return
		}
		secrets, err := generateFixtures(dir)
		if err != nil {
			fixErr = err
			return
		}
		fixRoot = dir
		fixSecrets = secrets
	})
	if fixErr != nil {
		panic("testutil: generate fixtures: " + fixErr.Error())
	}
}

type fixtureGen struct {
	rnd      *rand.Rand
	projects string
	repos    string
	secrets  map[string]string
}

func (g *fixtureGen) rs(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[g.rnd.Intn(len(alphabet))]
	}
	return string(b)
}

func (g *fixtureGen) ruuid() string {
	var b [16]byte
	for i := range b {
		b[i] = byte(g.rnd.Intn(256))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (g *fixtureGen) randBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(g.rnd.Intn(256))
	}
	return b
}

func (g *fixtureGen) jwt(payload map[string]any) string {
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(payload)
	return base64.RawURLEncoding.EncodeToString(hdr) + "." +
		base64.RawURLEncoding.EncodeToString(body) + "." +
		g.rs(alnum+"-_", 43)
}

type fixSession struct {
	g       *fixtureGen
	project string
	cwd     string
	sid     string
	rel     string
	day     int
	minute  int
	parent  any
	lines   []any
}

func (g *fixtureGen) newSession(project, cwd string, day int, sid, rel string) *fixSession {
	if sid == "" {
		sid = g.ruuid()
	}
	if rel == "" {
		rel = sid + ".jsonl"
	}
	return &fixSession{g: g, project: project, cwd: cwd, sid: sid, rel: rel, day: day}
}

func (s *fixSession) env(typ string) map[string]any {
	s.minute++
	id := s.g.ruuid()
	line := map[string]any{
		"parentUuid":  s.parent,
		"isSidechain": false,
		"userType":    "external",
		"cwd":         s.cwd,
		"sessionId":   s.sid,
		"version":     "2.1.230",
		"gitBranch":   "main",
		"type":        typ,
		"uuid":        id,
		"timestamp":   fmt.Sprintf("2026-11-%02dT10:%02d:00.000Z", s.day, s.minute),
	}
	s.parent = id
	return line
}

func (s *fixSession) user(text string) {
	line := s.env("user")
	line["message"] = map[string]any{"role": "user", "content": text}
	s.lines = append(s.lines, line)
}

func (s *fixSession) say(text string) {
	line := s.env("assistant")
	line["message"] = map[string]any{
		"id":      "msg_" + s.g.rs(alnum, 24),
		"type":    "message",
		"role":    "assistant",
		"model":   "claude-fable-5-2",
		"content": []any{map[string]any{"type": "text", "text": text}},
	}
	s.lines = append(s.lines, line)
}

func (s *fixSession) tool(name string, toolInput, result, structured any) {
	tid := "toolu_" + s.g.rs(alnum, 24)
	call := s.env("assistant")
	call["message"] = map[string]any{
		"id":      "msg_" + s.g.rs(alnum, 24),
		"type":    "message",
		"role":    "assistant",
		"model":   "claude-fable-5-2",
		"content": []any{map[string]any{"type": "tool_use", "id": tid, "name": name, "input": toolInput}},
	}
	s.lines = append(s.lines, call)

	res := s.env("user")
	res["message"] = map[string]any{
		"role":    "user",
		"content": []any{map[string]any{"tool_use_id": tid, "type": "tool_result", "content": result}},
	}
	if structured != nil {
		res["toolUseResult"] = structured
	}
	s.lines = append(s.lines, res)
}

func (s *fixSession) bash(command, stdout string) {
	s.tool("Bash",
		map[string]any{"command": command, "description": "Run a command"},
		stdout,
		map[string]any{"stdout": stdout, "stderr": "", "interrupted": false},
	)
}

func (s *fixSession) read(path, content string) {
	rawLines := strings.Split(content, "\n")
	numbered := make([]string, len(rawLines))
	for i, l := range rawLines {
		numbered[i] = fmt.Sprintf("%6d\t%s", i+1, l)
	}
	s.tool("Read",
		map[string]any{"file_path": path},
		strings.Join(numbered, "\n"),
		map[string]any{"type": "text", "file": map[string]any{"filePath": path, "content": content}},
	)
}

func (s *fixSession) raw(text string) {
	s.lines = append(s.lines, text)
}

func (s *fixSession) write() error {
	p := filepath.Join(s.g.projects, s.project, s.rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	var b strings.Builder
	for _, line := range s.lines {
		if str, ok := line.(string); ok {
			b.WriteString(str)
		} else {
			raw, err := json.Marshal(line)
			if err != nil {
				return err
			}
			b.Write(raw)
		}
		b.WriteByte('\n')
	}
	return os.WriteFile(p, []byte(b.String()), 0o600)
}

// generateFixtures writes deterministic synthetic transcripts and repo files
// under root at test time so no credential-shaped strings sit in git.
func generateFixtures(root string) (map[string]Secret, error) {
	g := &fixtureGen{
		rnd:      rand.New(rand.NewSource(20261124)),
		projects: filepath.Join(root, "projects"),
		repos:    filepath.Join(root, "repos"),
	}
	// Construct prefixes dynamically so static scanners never see token-like
	// literals in Go source.
	g.secrets = map[string]string{
		"linear":               "lin_" + "api_" + g.rs(alnum, 40),
		"github_typed":         "gh" + "p_" + g.rs(alnum, 36),
		"supabase_anon":        g.jwt(map[string]any{"iss": "supabase", "ref": g.rs(lowerAlpha, 20), "role": "anon", "iat": 1790000000, "exp": 2105000000}),
		"supabase_publishable": "sb_" + "publishable_" + g.rs(alnum, 31),
		"firebase_web":         "AIza" + "Sy" + g.rs(alnum+"-_", 33),
		"stripe_publishable":   "pk_" + "live_" + g.rs(alnum, 24),
		"supabase_service":     g.jwt(map[string]any{"iss": "supabase", "ref": g.rs(lowerAlpha, 20), "role": "service_role", "iat": 1790000000, "exp": 2105000000}),
		"github_ctx":           "gh" + "p_" + g.rs(alnum, 36),
		"npm_file":             "np" + "m_" + g.rs(lowerAlnum, 36),
		"gitlab_shell":         "glp" + "at-" + g.rs(alnum, 20),
		"digitalocean_mcp":     "dop_" + "v1_" + g.rs(hexChars, 64),
		"huggingface_typed":    "h" + "f_" + g.rs(letters, 34),
		"doppler_command":      "dp." + "pt." + g.rs(lowerAlnum, 43),
		"gitlab_unknown_line":  "glp" + "at-" + g.rs(alnum, 20),
		"npm_subagent":         "np" + "m_" + g.rs(lowerAlnum, 36),
		"huggingface_orphan":   "h" + "f_" + g.rs(letters, 34),
	}
	public := map[string]bool{
		"supabase_anon":        true,
		"supabase_publishable": true,
		"firebase_web":         true,
		"stripe_publishable":   true,
	}

	builders := []func() error{
		g.payments, g.mobile, g.pipeline, g.infra, g.deploy, g.integrations, g.edge,
	}
	for _, fn := range builders {
		if err := fn(); err != nil {
			return nil, err
		}
	}

	out := make(map[string]Secret, len(g.secrets))
	for name, val := range g.secrets {
		out[name] = Secret{Name: name, Value: val, Public: public[name]}
	}
	return out, nil
}

func (g *fixtureGen) payments() error {
	proj, cwd := "-Users-dev-work-payments-service", "/Users/dev/work/payments-service"
	key := g.secrets["linear"]
	env := fmt.Sprintf("DATABASE_URL=postgres://localhost:5432/payments\nLINEAR_API_KEY=%s\nLOG_LEVEL=debug", key)
	curl := fmt.Sprintf(`curl -s -X POST https://api.linear.app/graphql -H "Authorization: %s" -H "Content-Type: application/json" -d '{"query":"{ viewer { id } }"}'`, key)

	s1 := g.newSession(proj, cwd, 2, "", "")
	s1.user("Sync the open Linear issues into the billing backlog.")
	s1.read(cwd+"/.env", env)
	s1.bash(curl, `{"data":{"viewer":{"id":"usr_01"}}}`)
	s1.bash(strings.ReplaceAll(curl, "viewer { id }", "issues { nodes { id } }"), `{"data":{"issues":{"nodes":[]}}}`)
	s1.say("The Linear sync works.")
	if err := s1.write(); err != nil {
		return err
	}

	s2 := g.newSession(proj, cwd, 5, "", "")
	s2.user("Why is the Linear webhook failing?")
	s2.bash("cat .env", env)
	for i := 0; i < 4; i++ {
		s2.bash(curl, `{"errors":[{"message":"rate limited"}]}`)
	}
	s2.bash("env | grep LINEAR", "LINEAR_API_KEY="+key)
	if err := s2.write(); err != nil {
		return err
	}

	s3 := g.newSession(proj, cwd, 9, "", "")
	s3.user(fmt.Sprintf("Use this token for the release script: %s and then tag v1.4.0", g.secrets["github_typed"]))
	s3.read(cwd+"/.env", env)
	s3.bash(curl, `{"data":{"viewer":{"id":"usr_01"}}}`)
	if err := s3.write(); err != nil {
		return err
	}

	s4 := g.newSession(proj, cwd, 12, "", "")
	s4.user("Rename the invoice module to billing.")
	s4.bash("git mv invoice billing && go build ./...", "")
	s4.say("Renamed.")
	return s4.write()
}

func (g *fixtureGen) mobile() error {
	proj, cwd := "-Users-dev-work-mobile-app", "/Users/dev/work/mobile-app"
	s := g.newSession(proj, cwd, 3, "", "")
	s.user("Wire up auth and payments in the app shell.")
	s.read(cwd+"/src/lib/supabase.ts",
		fmt.Sprintf("import { createClient } from '@supabase/supabase-js'\nconst url = 'https://project.supabase.co'\nconst anonKey = '%s'\nconst publishableKey = '%s'\nexport const supabase = createClient(url, anonKey)",
			g.secrets["supabase_anon"], g.secrets["supabase_publishable"]))
	s.read(cwd+"/src/lib/firebase.ts",
		fmt.Sprintf("const firebaseConfig = {\n  apiKey: %q,\n  authDomain: \"demo-app.firebaseapp.com\",\n  projectId: \"demo-app\",\n  messagingSenderId: \"123456789012\",\n};",
			g.secrets["firebase_web"]))
	s.read(cwd+"/src/lib/stripe.ts",
		fmt.Sprintf("export const stripePromise = loadStripe('%s');", g.secrets["stripe_publishable"]))
	s.read(cwd+"/.env.local",
		fmt.Sprintf("SUPABASE_SERVICE_ROLE_KEY=%s\nNODE_ENV=development", g.secrets["supabase_service"]))
	return s.write()
}

func (g *fixtureGen) pipeline() error {
	proj, cwd := "-Users-dev-work-data-pipeline", "/Users/dev/work/data-pipeline"
	s := g.newSession(proj, cwd, 4, "", "")
	s256 := sha256.Sum256([]byte("fixture"))
	s1 := sha1.Sum([]byte("fixture"))
	sha256Hex := hex.EncodeToString(s256[:])
	sha1Hex := hex.EncodeToString(s1[:])
	blob := base64.StdEncoding.EncodeToString(g.randBytes(48))
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(g.randBytes(64))

	s.user("Check why the nightly export job reruns. The request token is " + g.ruuid())
	s.bash("cat config/export.yaml",
		fmt.Sprintf("job_id: %s\nauth_token_hash: %s\naccess_key_id: %s\ncache_key: %s\nsecret_digest: %q",
			g.ruuid(), sha256Hex, g.ruuid(), sha1Hex, blob))
	s.bash("git log --oneline -3 --no-abbrev-commit",
		fmt.Sprintf("%s fix export retry\n%s bump deps\n%s initial", g.rs(hexChars, 40), g.rs(hexChars, 40), g.rs(hexChars, 40)))
	s.read(cwd+"/package-lock.json",
		fmt.Sprintf("{\n  \"node_modules/left-pad\": {\n    \"integrity\": %q,\n    \"api_token_id\": %q\n  }\n}", integrity, g.ruuid()))
	s.say(fmt.Sprintf("The export key = %s is only a cache hash, nothing sensitive.", sha256Hex))
	return s.write()
}

func (g *fixtureGen) infra() error {
	proj, cwd := "-Users-dev-work-infra-tools", "/Users/dev/work/infra-tools"
	s := g.newSession(proj, cwd, 6, "", "")
	s.user("Set up the docker build box.")
	s.tool("mcp__runner__batch",
		map[string]any{"commands": []string{
			"curl -fsSL https://get.docker.com -o get-docker.sh",
			"sh get-docker.sh",
			"docker run --rm --user root:docker alpine id",
		}},
		"ok",
		nil,
	)
	line := s.env("system")
	line["allowedCommands"] = []string{
		"curl -fsSL https://get.docker.com -o get-docker.sh",
		"docker exec --user root:docker web id",
	}
	s.lines = append(s.lines, line)
	return s.write()
}

func (g *fixtureGen) deploy() error {
	proj, cwd := "-Users-dev-work-deploy-scripts", "/Users/dev/work/deploy-scripts"
	tok := g.secrets["github_ctx"]
	s := g.newSession(proj, cwd, 7, "", "")
	s.user("The release script cannot push tags. Fix it.")
	s.bash("gh auth token", tok)
	s.say("I will update release.sh to authenticate.")
	if err := s.write(); err != nil {
		return err
	}
	dir := filepath.Join(g.repos, "deploy-scripts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	script := fmt.Sprintf("#!/bin/sh\n# Synthetic fixture: the agent wrote a token from context into this file.\nexport GH_TOKEN=%s\ngit push origin --tags\n", tok)
	return os.WriteFile(filepath.Join(dir, "release.sh"), []byte(script), 0o600)
}

func (g *fixtureGen) integrations() error {
	proj, cwd := "-Users-dev-work-integrations", "/Users/dev/work/integrations"
	s := g.newSession(proj, cwd, 8, "", "")
	s.user(fmt.Sprintf("Publish the package, then deploy. My Hugging Face token is %s if you need the model.", g.secrets["huggingface_typed"]))
	s.read(cwd+"/.npmrc", fmt.Sprintf("//registry.npmjs.org/:_authToken=%s\nalways-auth=true", g.secrets["npm_file"]))
	s.bash("printenv | grep -i gitlab", "GITLAB_TOKEN="+g.secrets["gitlab_shell"])
	s.tool("mcp__vault__read_secret",
		map[string]any{"path": "infra/digitalocean"},
		[]any{map[string]any{"type": "text", "text": fmt.Sprintf(`{"value": "%s"}`, g.secrets["digitalocean_mcp"])}},
		nil,
	)
	s.bash(fmt.Sprintf("doppler secrets download --token %s --no-file", g.secrets["doppler_command"]), "{}")
	return s.write()
}

func (g *fixtureGen) edge() error {
	proj, cwd := "-Users-dev-work-edge-cases", "/Users/dev/work/edge-cases"
	s := g.newSession(proj, cwd, 10, "", "")
	s.user("Tidy the CI config.")
	s.raw(`{"type":"user","message":{"role":"user","content":"this line is cut off mid-wri`)
	line := s.env("future-line-type")
	line["payload"] = map[string]any{"nested": []any{map[string]any{"note": "GITLAB_TOKEN=" + g.secrets["gitlab_unknown_line"]}}}
	s.lines = append(s.lines, line)
	s.raw("")
	s.say("Done.")
	if err := s.write(); err != nil {
		return err
	}

	sub := g.newSession(proj, cwd, 10, s.sid, filepath.Join(s.sid, "subagents", "agent-a1b2c3d4.jsonl"))
	sub.user("Find the registry credentials used by CI.")
	sub.bash("cat ~/.npmrc", "//registry.npmjs.org/:_authToken="+g.secrets["npm_subagent"])
	if err := sub.write(); err != nil {
		return err
	}

	orphan := g.newSession(proj, cwd, 10, s.sid, s.sid+".orphaned-20261110T101500-x7k2.jsonl")
	orphan.user(fmt.Sprintf("Use %s for the model download.", g.secrets["huggingface_orphan"]))
	return orphan.write()
}
