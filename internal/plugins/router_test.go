//go:build wirehound_openwrt && linux

package plugins

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"testing"
	"time"
	"wirehound/internal/heavy"
	"wirehound/internal/intel"
	"wirehound/internal/passive"
	"wirehound/internal/testcapture"
)

func TestRouterCatalog(t *testing.T) {
	dir := t.TempDir()
	c, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	hits := make(chan int64, 4)
	sink := func(_ context.Context, batch []heavy.Event) error {
		for _, e := range batch {
			hits <- e.Alert.Alert.ID
		}
		return nil
	}
	src := os.Getenv("WIREHOUND_PLUGIN_CATALOG")
	m, err := OpenRouter(src, dir, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, c, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, p := range m.List() {
		if p.Enabled || p.Installed || m.Change(p.ID, "install", bytes.NewBufferString("bad")) == nil {
			t.Fatal("unsafe default", p.ID)
		}
	}
	if m.RouterIDS() || m.RouterHTTP() || m.RouterSampling() || m.Applications() == nil {
		t.Fatal("baseline")
	}
	if src == "" {
		t.Skip("requires offline router bundles")
	}
	for _, id := range []string{"apps", "ndpi", "athar", "suricata"} {
		if !m.allowed(id) {
			continue
		}
		for _, action := range []string{"install", "enable"} {
			if err = m.Change(id, action, nil); err != nil {
				t.Fatal(id, action, err)
			}
		}
		t.Log(id, "enabled", m.Status())
	}
	if !m.RouterHTTP() {
		t.Fatal("expected HTTP")
	}
	var label passive.Labels
	m.EnrichHTTP(&label, []byte("HTTP/1.1 200 OK\r\nContent-Length: 29\r\n\r\n<title>Home Assistant</title>"))
	if label.Service != "Home Assistant" {
		t.Fatal(label)
	}
	if m.allowed("suricata") {
		if !m.RouterIDS() || !m.RouterSampling() {
			t.Fatal("missing engine")
		}
		if err = m.Replace([]byte(`alert udp any any -> any any (msg:"Synthetic datagram"; sid:9900098; rev:1;)`)); err != nil {
			t.Fatal(err)
		}
		if m.Replace([]byte("not a rule")) == nil {
			t.Fatal("invalid update accepted")
		}
		p := testcapture.Classic(1)[40:]
		m.Submit(time.Now(), len(p), p)
		select {
		case id := <-hits:
			if id != 9900098 {
				t.Fatal(id)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("no alert", m.Status())
		}
	}
	for _, p := range m.List() {
		for _, op := range []string{"disable", "remove"} {
			if err = m.Change(p.ID, op, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if m.RouterIDS() || m.RouterHTTP() || m.RouterSampling() {
		t.Fatal("still enabled")
	}
}
