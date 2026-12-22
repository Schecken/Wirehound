//go:build !freebsd && (!linux || !wirehound_openwrt)

package heavy

import "os/exec"

// The portable integration harness uses pipe closure on these hosts.
func protectChild(*exec.Cmd) {}
