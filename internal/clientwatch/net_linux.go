//go:build linux

package clientwatch

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func listSocketsOS(ctx context.Context, procs []ProcessInfo) ([]SocketConn, string) {
	if len(procs) == 0 || ctx.Err() != nil {
		return nil, ""
	}
	// Map socket inode -> all owning processes (handles forked/shared FDs).
	inodeToProcs := map[string][]ProcessInfo{}
	seenInodePID := map[string]struct{}{}
	permDenied := 0
	for _, p := range procs {
		if ctx.Err() != nil {
			return nil, ""
		}
		fdDir := filepath.Join("/proc", strconv.Itoa(p.PID), "fd")
		entries, err := os.ReadDir(fdDir)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				permDenied++
			}
			continue
		}
		for _, e := range entries {
			target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := target[len("socket:[") : len(target)-1]
				key := inode + "|" + strconv.Itoa(p.PID)
				if _, dup := seenInodePID[key]; !dup {
					seenInodePID[key] = struct{}{}
					inodeToProcs[inode] = append(inodeToProcs[inode], p)
				}
			}
		}
	}

	var note string
	if permDenied > 0 {
		note = fmt.Sprintf("Linux /proc/<pid>/fd permission denied on %d watched PID(s)", permDenied)
	}
	if len(inodeToProcs) == 0 {
		return nil, note
	}

	var out []SocketConn
	tables := []struct {
		path  string
		proto string
		ipv6  bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp", true},
	}
	anyRead := false
	for _, tbl := range tables {
		if ctx.Err() != nil {
			return nil, ""
		}
		f, err := os.Open(tbl.path)
		if err != nil {
			continue
		}
		anyRead = true
		entries := parseProcNetFiltered(f, tbl.proto, tbl.ipv6, inodeToProcs)
		_ = f.Close()
		for _, entry := range entries {
			for _, p := range inodeToProcs[entry.Inode] {
				out = append(out, SocketConn{
					PID:         p.PID,
					Command:     filepath.Base(p.Comm),
					ClientID:    p.ClientID,
					DisplayName: p.DisplayName,
					Proto:       entry.Proto,
					LocalIP:     entry.LocalIP,
					LocalPort:   entry.LocalPort,
					RemoteIP:    entry.RemoteIP,
					RemotePort:  entry.RemotePort,
					State:       entry.State,
				})
			}
		}
	}
	if !anyRead {
		return nil, "Linux socket tables unreadable (/proc/net/*)"
	}
	return out, note
}
