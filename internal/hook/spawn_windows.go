package hook

import (
	"os"
	"os/exec"
	"syscall"
)

// SpawnSender starts `tagmark send` detached and returns at once.
func SpawnSender() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(self, "send", "--quiet")
	const detachedProcess, newProcessGroup = 0x00000008, 0x00000200
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | newProcessGroup, HideWindow: true}
	if cmd.Start() == nil {
		cmd.Process.Release()
	}
}
