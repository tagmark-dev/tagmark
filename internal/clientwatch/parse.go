package clientwatch

import (
	"bufio"
	"encoding/hex"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// parsePSOutput parses macOS `/bin/ps -axo pid=,ppid=,uid=,args=` (or `comm=`)
// output. The first 3 whitespace columns are pid, ppid, uid; the remainder is
// preserved as Args, with Comm derived from the executable path (handling
// macOS `.app` paths containing spaces such as "Claude Helper (Network)").
func parsePSOutput(raw string, myUID int) []ProcessInfo {
	var out []ProcessInfo
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		pidStr, rest, ok := cutField(s)
		if !ok {
			continue
		}
		ppidStr, rest, ok := cutField(rest)
		if !ok {
			continue
		}
		uidStr, cmdline, ok := cutField(rest)
		if !ok {
			continue
		}
		pid, err1 := strconv.Atoi(pidStr)
		ppid, err2 := strconv.Atoi(ppidStr)
		uid, err3 := strconv.Atoi(uidStr)
		if err1 != nil || err2 != nil || err3 != nil || pid <= 0 {
			continue
		}
		if myUID >= 0 && uid != myUID {
			continue
		}
		cmdline = strings.TrimSpace(cmdline)
		if cmdline == "" {
			continue
		}
		comm := extractExecutableFromArgs(cmdline)
		out = append(out, ProcessInfo{
			PID:  pid,
			PPID: ppid,
			UID:  uid,
			Comm: comm,
			Args: cmdline,
		})
	}
	return out
}

// extractExecutableFromArgs extracts the executable path from a `ps args=`
// line, preserving macOS `.app/Contents/MacOS/...` paths with spaces while
// taking the first token for ordinary CLI commands (`node /path/to/cli.js`).
func extractExecutableFromArgs(cmdline string) string {
	if idx := strings.Index(cmdline, ".app/Contents/MacOS/"); idx >= 0 {
		// Executable ends before the first " -" flag or end of line.
		if fl := strings.Index(cmdline[idx:], " -"); fl >= 0 {
			return strings.TrimSpace(cmdline[:idx+fl])
		}
		return cmdline
	}
	if sp := strings.IndexAny(cmdline, " \t"); sp > 0 {
		return cmdline[:sp]
	}
	return cmdline
}

func cutField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, "", false
	}
	return s[:i], strings.TrimLeft(s[i:], " \t"), true
}

// parseLsofOutput parses `/usr/sbin/lsof -w -nP -iTCP -iUDP -F pcfnPT` output
// into SocketConn records enriched with client metadata from procByPID.
func parseLsofOutput(raw string, procByPID map[int]ProcessInfo) []SocketConn {
	var out []SocketConn
	var curPID int
	var curCmd string
	var curFD bool
	var curProto, curName, curState string

	flush := func() {
		if !curFD || curPID <= 0 || curName == "" {
			return
		}
		proto := strings.ToLower(curProto)
		if proto != "tcp" && proto != "udp" {
			return
		}
		localIP, localPort, remoteIP, remotePort, ok := parseLsofEndpoint(curName)
		if !ok {
			return
		}
		state := curState
		if proto == "udp" && remotePort == 0 && localPort > 0 && state == "" {
			state = "LISTEN"
		}
		p := procByPID[curPID]
		out = append(out, SocketConn{
			PID:         curPID,
			Command:     curCmd,
			ClientID:    p.ClientID,
			DisplayName: p.DisplayName,
			Proto:       proto,
			LocalIP:     localIP,
			LocalPort:   localPort,
			RemoteIP:    remoteIP,
			RemotePort:  remotePort,
			State:       state,
		})
	}

	for _, line := range strings.Split(raw, "\n") {
		if len(line) < 2 {
			continue
		}
		tag := line[0]
		val := strings.TrimRight(line[1:], "\r")
		switch tag {
		case 'p':
			flush()
			curFD = false
			curProto, curName, curState = "", "", ""
			curPID, _ = strconv.Atoi(val)
			curCmd = ""
		case 'c':
			curCmd = val
		case 'f':
			flush()
			curFD = true
			curProto, curName, curState = "", "", ""
		case 'P':
			curProto = val
		case 'n':
			curName = val
		case 'T':
			if strings.HasPrefix(val, "ST=") {
				curState = strings.TrimPrefix(val, "ST=")
			}
		}
	}
	flush()
	return out
}

func parseLsofEndpoint(name string) (localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, ok bool) {
	if i := strings.Index(name, "->"); i >= 0 {
		lIP, lPort, ok1 := parseHostPort(name[:i])
		rIP, rPort, ok2 := parseHostPort(name[i+2:])
		if !ok1 || !ok2 {
			return netip.Addr{}, 0, netip.Addr{}, 0, false
		}
		return lIP, lPort, rIP, rPort, true
	}
	lIP, lPort, ok1 := parseHostPort(name)
	if !ok1 {
		return netip.Addr{}, 0, netip.Addr{}, 0, false
	}
	return lIP, lPort, netip.Addr{}, 0, true
}

func parseHostPort(s string) (netip.Addr, uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*:*" {
		return netip.Addr{}, 0, false
	}
	if strings.HasPrefix(s, "*:") {
		port, err := strconv.ParseUint(s[2:], 10, 16)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		return netip.AddrFrom4([4]byte{}), uint16(port), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), ap.Port(), true
	}
	if strings.HasPrefix(s, "[") {
		if rb := strings.IndexByte(s, ']'); rb > 0 && rb+2 <= len(s) && s[rb+1] == ':' {
			ipPart := s[1:rb]
			if pct := strings.IndexByte(ipPart, '%'); pct >= 0 {
				ipPart = ipPart[:pct]
			}
			addr, err1 := netip.ParseAddr(ipPart)
			port, err2 := strconv.ParseUint(s[rb+2:], 10, 16)
			if err1 == nil && err2 == nil {
				return addr.Unmap(), uint16(port), true
			}
		}
	}
	return netip.Addr{}, 0, false
}

// procNetEntry is one parsed row from Linux /proc/net/{tcp,tcp6,udp,udp6}.
type procNetEntry struct {
	Proto      string
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	State      string
	Inode      string
}

var linuxTCPStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
}

// parseProcNet parses Linux /proc/net/{tcp,tcp6,udp,udp6} contents into entries.
func parseProcNet(raw, proto string, ipv6 bool) []procNetEntry {
	return parseProcNetFiltered(strings.NewReader(raw), proto, ipv6, nil)
}

// parseProcNetFiltered streams /proc/net/* line-by-line, checking wantInodes
// before hex-decoding IP addresses so hosts with thousands of unrelated sockets
// incur minimal CPU and allocation overhead. When wantInodes is nil, all rows
// are returned.
func parseProcNetFiltered(r io.Reader, proto string, ipv6 bool, wantInodes map[string][]ProcessInfo) []procNetEntry {
	var out []procNetEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header line
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		inode := fields[9]
		if inode == "" || inode == "0" {
			continue
		}
		if wantInodes != nil {
			if _, ok := wantInodes[inode]; !ok {
				continue
			}
		}
		lIP, lPort, ok1 := parseProcHexAddrPort(fields[1], ipv6)
		rIP, rPort, ok2 := parseProcHexAddrPort(fields[2], ipv6)
		if !ok1 || !ok2 {
			continue
		}
		state := linuxTCPStates[strings.ToUpper(fields[3])]
		if proto == "udp" && rPort == 0 && lPort > 0 && (state == "CLOSE" || state == "") {
			state = "LISTEN"
		}
		if state == "" {
			state = "ACTIVE"
		}
		out = append(out, procNetEntry{
			Proto:      proto,
			LocalIP:    lIP,
			LocalPort:  lPort,
			RemoteIP:   rIP,
			RemotePort: rPort,
			State:      state,
			Inode:      inode,
		})
	}
	return out
}

func parseProcHexAddrPort(field string, ipv6 bool) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	p64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !ipv6 {
		if len(b) != 4 {
			return netip.Addr{}, 0, false
		}
		// Little-endian 32-bit word on amd64/arm64 Linux.
		addr := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		return addr, uint16(p64), true
	}
	if len(b) != 16 {
		return netip.Addr{}, 0, false
	}
	var ip16 [16]byte
	for w := 0; w < 4; w++ {
		off := w * 4
		ip16[off+0] = b[off+3]
		ip16[off+1] = b[off+2]
		ip16[off+2] = b[off+1]
		ip16[off+3] = b[off+0]
	}
	return netip.AddrFrom16(ip16).Unmap(), uint16(p64), true
}

// isLsofWarningOnly reports whether lsof stderr contains only empty lines or
// benign mount-table warnings (e.g. `lsof: WARNING: can't stat() ...` and its
// indented continuation lines), with no fatal error lines.
func isLsofWarningOnly(stderr string) bool {
	inWarning := false
	for _, rawLine := range strings.Split(stderr, "\n") {
		if strings.TrimSpace(rawLine) == "" {
			continue
		}
		if strings.HasPrefix(rawLine, "lsof: WARNING:") {
			inWarning = true
			continue
		}
		if inWarning && (strings.HasPrefix(rawLine, " ") || strings.HasPrefix(rawLine, "\t")) {
			continue
		}
		return false
	}
	return true
}
