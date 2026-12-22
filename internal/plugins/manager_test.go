package plugins

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"wirehound/internal/intel"
	"wirehound/internal/passive"
)

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	c, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := func() *Manager {
		m, err := Open(os.Getenv("WIREHOUND_PLUGIN_CATALOG"), dir, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, c, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Close)
		return m
	}
	m := start()
	for _, p := range m.List() {
		if p.Installed || p.Enabled {
			t.Fatal("unexpected default", p)
		}
	}
	for _, name := range []string{"athar", "suricata", "../x", "unknown"} {
		if m.Change(name, "install", bytes.NewReader([]byte("invalid"))) == nil {
			t.Fatal("untrusted archive")
		}
		if m.Change(name, "enable", nil) == nil {
			t.Fatal("enabled without installing")
		}
	}
	if os.Getenv("WIREHOUND_PLUGIN_CATALOG") == "" {
		return
	}
	apply := func(op string) {
		t.Helper()
		if err := m.Change("athar", op, nil); err != nil {
			t.Fatal(op, err)
		}
	}
	observe := func() string {
		l := passive.Labels{}
		body := "<title>Home Assistant</title>"
		m.EnrichHTTP(&l, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)))
		return l.Service
	}
	apply("install")
	if observe() != "" {
		t.Fatal("installation activated rules")
	}
	apply("enable")
	if m.Change("athar", "remove", nil) == nil {
		t.Fatal("removed active plugin")
	}
	if observe() != "Home Assistant" {
		t.Fatal("missing fingerprint")
	}
	m.Close()
	m = start()
	if observe() != "Home Assistant" {
		t.Fatal("lost enabled state")
	}
	apply("disable")
	if observe() != "" {
		t.Fatal("still enabled")
	}
	if err := os.WriteFile(filepath.Join(dir, "plugins", "athar", "athar.json"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.Change("athar", "enable", nil) == nil {
		t.Fatal("accepted changed plugin")
	}
	apply("remove")
	if m.List()[1].Installed {
		t.Fatal("still installed")
	}
}

func TestApplicationsOnly(t *testing.T) {
	catalog := os.Getenv("WIREHOUND_PLUGIN_CATALOG")
	if catalog == "" {
		t.Skip("requires staged offline packages")
	}
	dir := t.TempDir()
	c, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	start := func() *Manager {
		m, e := OpenCatalog(catalog, dir, nil, c, nil, true)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(m.Close)
		if v := m.List(); len(v) != 1 || v[0].ID != "apps" {
			t.Fatal(v)
		}
		return m
	}
	m := start()
	for _, id := range []string{"suricata", "athar"} {
		if m.Change(id, "install", nil) == nil {
			t.Fatal(id)
		}
	}
	change := func(action string) {
		t.Helper()
		if e := m.Change("apps", action, nil); e != nil {
			t.Fatal(action, e)
		}
	}
	check := func(want string) {
		t.Helper()
		o := passive.Observer{Directory: m}
		tcp := make([]byte, 20)
		tcp[12] = 0x50
		tcp = append(tcp, []byte("GET / HTTP/1.1\r\nHost: cdn.steamcontent.com\r\n\r\n")...)
		l := o.Observe(nil, tcp, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.1"), false, 0, 6, 50000, 80, time.Unix(1000, 0))
		if l.Service != want {
			t.Fatal(l)
		}
	}
	change("install")
	check("HTTP")
	change("enable")
	check("Steam")
	m.Close()
	m = start()
	check("Steam")
	change("disable")
	check("HTTP")
	if err := os.WriteFile(filepath.Join(dir, "plugins", "dns.conf"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	change("enable")
	check("Steam")
	if !m.Applications().FeedUnavailable {
		t.Fatal("missing feed warning")
	}
	change("disable")
	if err := os.WriteFile(filepath.Join(dir, "plugins", "apps", "apps.tsv"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if m.Change("apps", "enable", nil) == nil {
		t.Fatal("tampering accepted")
	}
	change("remove")
}

func TestRestrictedDPI(t *testing.T) {
	dir := t.TempDir()
	c, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	catalog := os.Getenv("WIREHOUND_PLUGIN_CATALOG")
	m, err := OpenRestricted(catalog, dir, nil, c, nil, false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	v := m.List()
	if len(v) != 2 || v[0].ID != "apps" || v[1].ID != "ndpi" {
		t.Fatal(v)
	}
	for _, id := range []string{"athar", "suricata", "missing"} {
		if m.Change(id, "install", nil) == nil {
			t.Fatal(id)
		}
	}
	if catalog == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(catalog, "ndpi.whp")); err != nil {
		t.Skip("prior catalog")
	}
	if err := m.Change("ndpi", "install", nil); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "freebsd" && runtime.GOARCH == "amd64" {
		for _, action := range []string{"enable", "disable"} {
			if err := m.Change("ndpi", action, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := m.Change("ndpi", "remove", nil); err != nil {
		t.Fatal(err)
	}
}
