//go:build !windows

package hook

import (
	"os"
	"os/exec"
	"syscall"
)

// SpawnSender starts `tagmark send` in its own session and returns at
// once. The sender outlives the hook and holds none of its pipes.
func SpawnSender() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(self, "send", "--quiet")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() == nil {
		cmd.Process.Release()
	}
}
