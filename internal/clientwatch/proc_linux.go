//go:build linux

package clientwatch

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func listProcessesOS(ctx context.Context) ([]ProcessInfo, string) {
	if ctx.Err() != nil {
		return nil, ""
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, "Linux process discovery unavailable (/proc unreadable)"
	}
	myUID := os.Getuid()
	var out []ProcessInfo
	for _, e := range entries {
		if ctx.Err() != nil {
			return nil, ""
		}
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		// Fast UID check via directory stat before opening /proc/<pid>/status
		// (avoids reading hundreds of root/system daemon files every tick).
		if fi, err := e.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != myUID {
				continue
			}
		}
		procDir := filepath.Join("/proc", e.Name())
		uid, ok := readProcUID(filepath.Join(procDir, "status"))
		if !ok || uid != myUID {
			continue
		}
		ppid, statComm := readProcStat(filepath.Join(procDir, "stat"))
		comm := statComm
		if exe, err := os.Readlink(filepath.Join(procDir, "exe")); err == nil && exe != "" {
			comm = strings.TrimSuffix(exe, " (deleted)")
		}
		args := statComm
		if rawCmd, err := os.ReadFile(filepath.Join(procDir, "cmdline")); err == nil && len(rawCmd) > 0 {
			args = strings.TrimSpace(strings.ReplaceAll(string(rawCmd), "\x00", " "))
		}
		out = append(out, ProcessInfo{
			PID:  pid,
			PPID: ppid,
			UID:  uid,
			Comm: comm,
			Args: args,
		})
	}
	return out, ""
}

func readProcUID(statusPath string) (int, bool) {
	b, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid, err := strconv.Atoi(fields[1])
				return uid, err == nil
			}
		}
	}
	return 0, false
}

func readProcStat(statPath string) (ppid int, comm string) {
	b, err := os.ReadFile(statPath)
	if err != nil {
		return 0, ""
	}
	s := string(b)
	l := strings.IndexByte(s, '(')
	r := strings.LastIndexByte(s, ')')
	if l < 0 || r <= l || r+2 >= len(s) {
		return 0, ""
	}
	comm = s[l+1 : r]
	fields := strings.Fields(s[r+2:])
	if len(fields) >= 2 {
		ppid, _ = strconv.Atoi(fields[1])
	}
	return ppid, comm
}
