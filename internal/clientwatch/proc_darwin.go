//go:build darwin

package clientwatch

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

const cmdTimeout = 5 * time.Second

type boundedBuf struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedBuf) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.overflow = true
		return 0, errors.New("output limit exceeded")
	}
	return b.buf.Write(p)
}

func listProcessesOS(ctx context.Context) ([]ProcessInfo, string) {
	if ctx.Err() != nil {
		return nil, ""
	}
	tctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// Use args= so Node-launched CLIs (@anthropic-ai/claude-code, @openai/codex)
	// are discovered alongside native binaries and .app bundles.
	cmd := exec.CommandContext(tctx, "/bin/ps", "-axo", "pid=,ppid=,uid=,args=")
	stdout := &boundedBuf{limit: 8 << 20}
	stderr := &boundedBuf{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ""
	}
	if stdout.overflow {
		return parsePSOutput(stdout.buf.String(), os.Getuid()), "macOS process list truncated at 8 MB"
	}
	if err != nil {
		return nil, "macOS process discovery unavailable (/bin/ps failed)"
	}
	return parsePSOutput(stdout.buf.String(), os.Getuid()), ""
}
