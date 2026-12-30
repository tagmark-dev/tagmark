//go:build darwin

package clientwatch

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
)

const maxLsofPIDsPerBatch = 128

func listSocketsOS(ctx context.Context, procs []ProcessInfo) ([]SocketConn, string) {
	if len(procs) == 0 || ctx.Err() != nil {
		return nil, ""
	}
	procByPID := make(map[int]ProcessInfo, len(procs))
	pidArgs := make([]string, 0, len(procs))
	for _, p := range procs {
		if p.PID > 0 {
			procByPID[p.PID] = p
			pidArgs = append(pidArgs, strconv.Itoa(p.PID))
		}
	}
	if len(pidArgs) == 0 {
		return nil, ""
	}

	var allConns []SocketConn
	var warnNote string
	for start := 0; start < len(pidArgs); start += maxLsofPIDsPerBatch {
		if ctx.Err() != nil {
			return nil, ""
		}
		end := start + maxLsofPIDsPerBatch
		if end > len(pidArgs) {
			end = len(pidArgs)
		}
		batch := pidArgs[start:end]

		tctx, cancel := context.WithTimeout(ctx, cmdTimeout)
		cmd := exec.CommandContext(tctx, "/usr/sbin/lsof", "-w", "-nP", "-iTCP", "-iUDP", "-F", "pcfnPT", "-a", "-p", strings.Join(batch, ","))
		stdout := &boundedBuf{limit: 8 << 20}
		stderr := &boundedBuf{limit: 64 << 10}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		timedOut := tctx.Err() != nil && ctx.Err() == nil
		cancel()

		if ctx.Err() != nil {
			return nil, ""
		}
		if stdout.overflow {
			allConns = append(allConns, parseLsofOutput(stdout.buf.String(), procByPID)...)
			warnNote = "macOS socket inspection truncated (lsof output exceeded 8 MB)"
			continue
		}
		if timedOut {
			allConns = append(allConns, parseLsofOutput(stdout.buf.String(), procByPID)...)
			warnNote = "macOS socket inspection timed out (lsof exceeded 5s)"
			continue
		}
		if err != nil {
			// lsof exits 1 with empty stdout (and either empty or mount-warning-only
			// stderr) when the selected PIDs simply hold no open TCP/UDP sockets.
			// Any real stderr error or non-1 exit code surfaces in NotEvaluated (Rule 5).
			if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 && stdout.buf.Len() == 0 && isLsofWarningOnly(stderr.buf.String()) {
				continue
			}
			allConns = append(allConns, parseLsofOutput(stdout.buf.String(), procByPID)...)
			warnNote = "macOS socket inspection unavailable (/usr/sbin/lsof failed)"
			continue
		}
		allConns = append(allConns, parseLsofOutput(stdout.buf.String(), procByPID)...)
	}
	return allConns, warnNote
}
