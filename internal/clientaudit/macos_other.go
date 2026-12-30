//go:build !darwin

package clientaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxPlistReadBytes = 4 << 20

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

func readPlistFile(_ context.Context, filePath string) (map[string]string, error) {
	raw, err := readRegularBounded(filePath, maxPlistReadBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) >= 6 && string(raw[:6]) == "bplist" {
		return nil, errors.New("binary plist decoding requires macOS plutil")
	}
	return parseXMLPlist(raw)
}

func inspectCodeSignature(_ context.Context, _ string) (SignatureInfo, string) {
	return SignatureInfo{Evaluated: false}, "macOS codesign entitlements (non-macOS host)"
}
