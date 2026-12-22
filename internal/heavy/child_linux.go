//go:build linux && wirehound_openwrt

package heavy

import (
	"os/exec"
	"syscall"
)

// The private engine cannot survive an abrupt collector exit.
func protectChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
