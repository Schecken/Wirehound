package intel

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"wirehound/internal/passive"
)

func TestSignedUpdates(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "updates.json"), []byte(`{"PublicKey":"`+hex.EncodeToString(pub)+`"}`), 0600); e != nil {
		t.Fatal(e)
	}
	m, e := Open(d)
	if e != nil {
		t.Fatal(e)
	}
	doc := `{"Version":1,"Published":"2026-01-01T00:00:00Z","Networks":{"2001:db8::/32":{"ASN":"AS64500","Country":"DE"},"198.51.100.0/24":{"Country":"US"}},"Devices":{"00:11:22:33:44:55":{"Name":"Kitchen"}},"Vendors":{"00:11:22":"Example"},"Titles":{"display":"Display"},"Domains":{"example.test":{"Category":"Video"}}}`
	first, e := Sign([]byte(doc), priv)
	if e != nil {
		t.Fatal(e)
	}
	second, e := Sign([]byte(strings.Replace(doc, "Version\":1", "Version\":2", 1)), priv)
	if e != nil {
		t.Fatal(e)
	}
	if m.Install(first, false) != nil || m.Install(second, false) != nil || m.Install(first, false) == nil {
		t.Fatal("version guard")
	}
	first[20] ^= 2
	if m.Install(first, false) == nil {
		t.Fatal("tamper accepted")
	}
	if e = m.Install(nil, true); e != nil {
		t.Fatal(e)
	}
	m, e = Open(d)
	if e != nil || m.active.Load().Version != 1 || len(m.Status().History) != 3 {
		t.Fatal(e)
	}
	l := passive.Labels{MAC: "00:11:22:33:44:55", Domain: "example.test", Reason: " HTTP Host"}
	m.Enrich(&l, netip.MustParseAddr("2001:db8::3"), "display screen")
	if l.Country != "DE" || l.ASN != "AS64500" || l.Name != "Kitchen" || l.Service != "Display" || l.Vendor != "Example" || l.Category != "Video" {
		t.Fatal(l)
	}
	if !strings.Contains(l.Reason, "HTTP Host") || !strings.Contains(l.Reason, "configured device") {
		t.Fatal("configured device hid the hostname source")
	}
}

func TestPassiveDirectory(t *testing.T) {
	raw, e := os.ReadFile("../../contracts/passive-example.yaml")
	if e != nil {
		t.Fatal(e)
	}
	doc, e := AddRules([]byte(`{"Version":1,"Published":"2025-01-01T00:00:00Z"}`), []string{string(raw)})
	if e != nil {
		t.Fatal(e)
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	pack, e := Sign(doc, key)
	if e != nil {
		t.Fatal(e)
	}
	c := Catalog{pub: pub, file: filepath.Join(t.TempDir(), "directory.json")}
	if e = c.Install(pack, false); e != nil {
		t.Fatal(e)
	}
	o := passive.Observer{Directory: &c}
	data := make([]byte, 20)
	data[12] = 80
	body := "<title>Kitchen &amp; Display</title>"
	data = append(data, fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: Sample/1\r\nContent-Length: %d\r\n\r\n%s", len(body), body)...)
	l := o.Observe(nil, data, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), false, 1, 6, 80, 39999, time.Now())
	if l.Service != "Sample Display" || !strings.Contains(l.Reason, "Wirehound fixtures") || l.Category != "display" {
		t.Fatal(l)
	}
}
