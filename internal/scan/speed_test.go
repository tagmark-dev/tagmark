package scan_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestScanSpeed is the MVP-0 budget: about 1,000 sessions in under a minute,
// offline. It writes TAGMARK_SPEED_MB (default 500) of generated
// transcripts to a temp folder, so it is skipped under -short.
func TestScanSpeed(t *testing.T) {
	if testing.Short() {
		t.Skip("writes ~500 MB of generated transcripts")
	}
	const sessions = 1000
	totalMB := 500
	if v := os.Getenv("TAGMARK_SPEED_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("TAGMARK_SPEED_MB=%q", v)
		}
		totalMB = n
	}
	root := t.TempDir()
	rng := rand.New(rand.NewSource(1))

	// Text that looks like source and shell output, dense with the words
	// that wake rules up, so the regexes really run.
	words := strings.Fields(`func return if err != nil token := os.Getenv key secret password curl -H Authorization Bearer
		https://api.example.com/v1 eyebrow keyboard config.yaml import const let var export default async await
		{ } ( ) [ ] = == : ; . , "id" "name" "value" 0x1f 404 200 ok failed retry timeout user admin github gitlab
		npm install aws s3 bucket region us-east-1 select from where insert update // TODO test passed`)
	text := func(n int) string {
		var b strings.Builder
		for b.Len() < n {
			b.WriteString(words[rng.Intn(len(words))])
			if rng.Intn(12) == 0 {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		}
		return b.String()
	}
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	fake := func() string {
		b := []byte("ghp_")
		for i := 0; i < 36; i++ {
			b = append(b, alnum[rng.Intn(len(alnum))])
		}
		return string(b)
	}
	session := func(target int, secret string) []byte {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for i := 0; buf.Len() < target; i++ {
			id := fmt.Sprintf("toolu_%06d", i)
			ts := fmt.Sprintf("2026-11-01T10:%02d:%02d.000Z", i/60%60, i%60)
			out := text(6000)
			if secret != "" && i == 3 {
				out += "\nGH_TOKEN=" + secret + "\n"
			}
			enc.Encode(map[string]any{"type": "assistant", "cwd": "/work/app", "timestamp": ts, "uuid": id,
				"message": map[string]any{"role": "assistant", "content": []any{
					map[string]any{"type": "tool_use", "id": id, "name": "Bash", "input": map[string]any{"command": text(120)}}}}})
			enc.Encode(map[string]any{"type": "user", "cwd": "/work/app", "timestamp": ts, "uuid": id,
				"message": map[string]any{"role": "user", "content": []any{
					map[string]any{"type": "tool_result", "tool_use_id": id, "content": out}}},
				"toolUseResult": map[string]any{"stdout": out}})
		}
		return buf.Bytes()
	}

	perSession := totalMB << 20 / sessions
	plain := session(perSession, "")
	planted := 0
	for i := 0; i < sessions; i++ {
		dir := filepath.Join(root, fmt.Sprintf("-work-repo-%02d", i%20))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		data := plain
		if i%100 == 0 {
			data = session(perSession, fake())
			planted++
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("session-%04d.jsonl", i)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	rep := run(t, root)
	elapsed := time.Since(start)
	t.Logf("%d sessions, %d MB in %s", rep.Scanned.Sessions, rep.Scanned.Bytes>>20, elapsed.Round(time.Millisecond))

	if rep.Scanned.Sessions != sessions {
		t.Errorf("scanned %d sessions, want %d", rep.Scanned.Sessions, sessions)
	}
	// Known pass: the planted tokens are found, so the scan did real work.
	if rep.Summary.UniqueSecrets != planted {
		t.Errorf("found %d unique secrets, want the %d planted", rep.Summary.UniqueSecrets, planted)
	}
	if elapsed > time.Minute {
		t.Errorf("scan took %s, budget is one minute", elapsed.Round(time.Second))
	}
}
