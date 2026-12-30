//go:build !darwin && !linux

package clientwatch

import (
	"context"
	"runtime"
)

func listSocketsOS(_ context.Context, _ []ProcessInfo) ([]SocketConn, string) {
	return nil, "passive socket inspection unsupported on " + runtime.GOOS + " (use --proxy mode)"
}
