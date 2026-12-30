//go:build !darwin && !linux

package clientwatch

import (
	"context"
	"runtime"
)

func listProcessesOS(_ context.Context) ([]ProcessInfo, string) {
	return nil, "passive process discovery unsupported on " + runtime.GOOS + " (use --proxy mode)"
}
