package config

import (
	"golang.org/x/sys/unix"
	"strings"
)

func encryptedVolume(path string) bool {
	var fs unix.Statfs_t
	if unix.Statfs(path, &fs) != nil || unix.ByteSliceToString(fs.Fstypename[:]) != "ufs" {
		return false
	}
	source := unix.ByteSliceToString(fs.Mntfromname[:])
	name, ok := strings.CutPrefix(source, "/dev/")
	if !ok || !strings.HasSuffix(name, ".eli") {
		return false
	}
	tree, err := unix.Sysctl("kern.geom.conftxt")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(tree, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "ELI" && fields[2] == name {
			return true
		}
	}
	return false
}
