package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"wirehound/internal/whpsign"
)

// These pins must match internal/plugins/router_{ndpi,ids}.sha256.
func signedPlugin(name string) ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return readPlugin(filepath.Dir(exe), name)
}
func readPlugin(dir, name string) ([]byte, error) {
	const limit = 20 << 20
	var pin string
	switch name {
	case "ndpi":
		pin = "ebac378c9ef816b9ca7a87f21f39f87b86e96ec7e197a398824f110fb94d3cd3"
	case "suricata":
		pin = "33c2eb865335ae6ad27f73a4480e2964e9f25173b12f8c2f6eff444261e588d0"
	default:
		return nil, errors.New("unknown engine")
	}
	path := filepath.Join(dir, "wirehound-"+name+"-openwrt-arm64.whp")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("missing or invalid signed plugin")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, errors.New("cannot read plugin")
	}
	return whpsign.Verify(b, pin)
}
