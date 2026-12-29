package config

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

// cryptsetup registers a DM UUID with the LUKS version and a 32-digit UUID.
// Look up the filesystem's device number instead of trusting /dev/mapper names.
var luksUUID = regexp.MustCompile(`^CRYPT-LUKS[12]-[0-9a-fA-F]{32}-.+$`)

func encryptedVolume(path string) bool {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return false
	}
	dev := uint64(st.Dev)
	f, err := os.Open(fmt.Sprintf("/sys/dev/block/%d:%d/dm/uuid", unix.Major(dev), unix.Minor(dev)))
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 257))
	return err == nil && len(b) <= 256 && luksUUID.MatchString(strings.TrimSuffix(string(b), "\n"))
}
