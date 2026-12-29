package plugins

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"wirehound/internal/config"
	"wirehound/internal/heavy"
	"wirehound/internal/whpsign"
)

// Run with matching signed candidates on disposable native test directories.
func TestSignedEngines(t *testing.T) {
	target := "freebsd-amd64"
	if config.Router {
		target = "openwrt-arm64"
	}
	base := os.Getenv("WIREHOUND_SIGNED_FIXTURES")
	if base == "" {
		base = "."
	}
	dir := t.TempDir()
	catalog := t.TempDir()
	start := func() *Manager {
		m, e := openManager(catalog, dir, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil, func(context.Context, []heavy.Event) error { return nil }, false, false, config.Router)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(m.Close)
		return m
	}
	for _, name := range []string{"ndpi", "suricata"} {
		b, e := os.ReadFile(filepath.Join(base, "wirehound-"+name+"-"+target+".whp"))
		if os.IsNotExist(e) && base == "." && name == "ndpi" {
			t.Skip("no signed fixtures")
		}
		if e != nil {
			t.Fatal(e)
		}
		m := start()
		if len(b) <= 79 {
			t.Fatal("truncated fixture")
		}
		if m.Change(name, "install", bytes.NewReader(b[79:])) == nil {
			t.Fatal("accepted stripped engine")
		}
		b[20] ^= 1
		if m.Change(name, "install", bytes.NewReader(b)) == nil {
			t.Fatal("accepted damaged signature")
		}
		b[20] ^= 1
		if e = m.Change(name, "install", bytes.NewReader(b)); e != nil {
			t.Fatal(name, e)
		}
		if !verified(filepath.Join(m.root, name), name) || m.running(name) {
			t.Fatal("wrong installation state")
		}
		if config.Router || runtime.GOOS == "freebsd" {
			if err := m.Change(name, "enable", nil); err != nil {
				t.Fatal(name, err)
			}
			if !m.running(name) {
				t.Fatal("inactive engine", name)
			}
			if err := m.Change(name, "disable", nil); err != nil || m.running(name) {
				t.Fatal("disable", name, err)
			}
			t.Log(name, "enabled and disabled")
		}
		if e = m.Change(name, "remove", nil); e != nil {
			t.Fatal(e)
		}
		m.Close()
		if !config.Router {
			continue
		}
		pins, _, _ := manifest(name)
		digest := pin(pins, name+".whp")
		raw, e := whpsign.Verify(b, digest)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(catalog, name+".whp")
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path+".setup", []byte(digest+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
		m = start()
		if !verified(filepath.Join(m.root, name), name) || m.running(name) {
			t.Fatal("setup installation state")
		}
		if e = m.Change(name, "remove", nil); e != nil {
			t.Fatal(e)
		}
		m.Close()
		m = start()
		if _, e = os.Stat(filepath.Join(m.root, name)); !os.IsNotExist(e) {
			t.Fatal("removal reversed on restart")
		}
		m.Close()
	}
}
