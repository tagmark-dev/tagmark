//go:build darwin

package clientaudit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	macCmdTimeout     = 10 * time.Second
	maxPlistReadBytes = 4 << 20 // 4 MiB cap on Info.plist
	maxCmdOutputBytes = 8 << 20 // 8 MiB cap on plutil/codesign stdout/stderr
)

// limitedBuffer caps captured command output so a crafted binary plist DAG
// bomb or hostile output cannot exhaust memory.
type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		l.overflow = true
		return 0, errors.New("output exceeds limit")
	}
	return l.buf.Write(p)
}

// readRegularBounded rejects symlinks and non-regular files (FIFOs/devices)
// and caps reads at limit bytes.
func readRegularBounded(filePath string, limit int64) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("refused symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("exceeds %s size limit", humanBytes(limit))
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("exceeds %s size limit", humanBytes(limit))
	}
	return data, nil
}

// readPlistFile reads a bounded XML or binary plist file. Binary plists
// (bplist00) are converted via /usr/bin/plutil reading from stdin (no TOCTOU or
// flag injection).
func readPlistFile(ctx context.Context, filePath string) (map[string]string, error) {
	raw, err := readRegularBounded(filePath, maxPlistReadBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 6 && string(raw[:6]) == "bplist" {
		tctx, cancel := context.WithTimeout(ctx, macCmdTimeout)
		defer cancel()
		cmd := exec.CommandContext(tctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", "-")
		cmd.Stdin = bytes.NewReader(raw)
		stdout := &limitedBuffer{limit: maxCmdOutputBytes}
		stderr := &limitedBuffer{limit: 64 << 10}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			if stdout.overflow {
				return nil, errors.New("plutil output exceeded size limit")
			}
			return nil, errors.New("plutil conversion failed")
		}
		raw = stdout.buf.Bytes()
	}
	return parseXMLPlist(raw)
}

// inspectCodeSignature invokes macOS's built-in /usr/bin/codesign once
// (read-only, zero-privilege) to extract signing identity, CDHash, flags, and
// entitlements in a single process spawn.
func inspectCodeSignature(ctx context.Context, targetPath string) (SignatureInfo, string) {
	info := SignatureInfo{}
	if !filepath.IsAbs(targetPath) {
		return info, "codesign skipped (non-absolute path)"
	}

	tctx, cancel := context.WithTimeout(ctx, macCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, "/usr/bin/codesign", "-dv", "--verbose=4", "--entitlements", "-", "--", targetPath)
	stdout := &limitedBuffer{limit: maxCmdOutputBytes}
	stderr := &limitedBuffer{limit: maxCmdOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	metaOut := stderr.buf.String()
	if err != nil {
		if strings.Contains(metaOut, "code object is not signed at all") {
			info.Evaluated = true
			info.Signed = false
			return info, ""
		}
		if stdout.overflow || stderr.overflow {
			return info, "codesign output exceeded size limit"
		}
		reason := firstReasonLine(metaOut)
		if reason != "" {
			return info, "codesign unavailable (" + reason + ")"
		}
		return info, fmt.Sprintf("codesign unavailable (%v)", err)
	}

	info.Evaluated = true
	info.Signed = true
	parseCodesignMeta(metaOut, &info)

	if stdout.buf.Len() > 0 {
		rawEnt := stdout.buf.Bytes()
		var ent map[string]string
		if bytes.Contains(rawEnt, []byte("<?xml")) || bytes.Contains(rawEnt, []byte("<plist")) {
			if parsed, parseErr := parseXMLPlist(rawEnt); parseErr == nil {
				ent = parsed
			}
		} else {
			ent = parseCodesignTextEntitlements(string(rawEnt))
		}
		if len(ent) == 0 {
			return info, "codesign entitlements output could not be parsed"
		}
		info.Entitlements = ent
	}
	return info, ""
}

func firstReasonLine(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Executable=") {
			continue
		}
		// Strip any leading path before ": " so raw filesystem paths don't leak.
		if idx := strings.Index(line, ": "); idx >= 0 && strings.HasPrefix(line, "/") {
			line = strings.TrimSpace(line[idx+2:])
		}
		return truncateRunes(line, 100)
	}
	return ""
}

func parseCodesignMeta(stderr string, info *SignatureInfo) {
	flagSet := map[string]struct{}{}
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Identifier="):
			info.Identifier = strings.TrimPrefix(line, "Identifier=")
		case strings.HasPrefix(line, "TeamIdentifier="):
			tid := strings.TrimPrefix(line, "TeamIdentifier=")
			if tid != "not set" {
				info.TeamID = tid
			}
		case strings.HasPrefix(line, "CDHash="):
			info.CDHash = strings.TrimPrefix(line, "CDHash=")
		case strings.HasPrefix(line, "CodeDirectory "):
			if idx := strings.Index(line, "flags="); idx >= 0 {
				rest := line[idx+len("flags="):]
				if sp := strings.IndexByte(rest, ' '); sp >= 0 {
					rest = rest[:sp]
				}
				if l := strings.IndexByte(rest, '('); l >= 0 {
					if r := strings.IndexByte(rest[l+1:], ')'); r >= 0 {
						for _, fl := range strings.Split(rest[l+1:l+1+r], ",") {
							fl = strings.TrimSpace(fl)
							if fl != "" {
								flagSet[fl] = struct{}{}
							}
						}
					}
				}
			}
		}
	}
	if len(flagSet) > 0 {
		info.Flags = make([]string, 0, len(flagSet))
		for fl := range flagSet {
			info.Flags = append(info.Flags, fl)
		}
		sort.Strings(info.Flags)
	}
}
