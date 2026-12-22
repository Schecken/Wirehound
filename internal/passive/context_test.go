package passive

import (
	"encoding/hex"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestMetadataIsolation(t *testing.T) {
	p := t.TempDir() + "/events"
	var e EVE
	b := []byte(`{"event_type":"tls","timestamp":"2026-01-01T00:00:00.000000+0000","src_ip":"10.0.0.1","src_port":1234,"dest_ip":"192.0.2.1","dest_port":443,"proto":"TCP","tls":{"sni":"www.example.org"}}`)
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)
	e.read(p, now)
	got := func(port int, at time.Time) string {
		return e.lookup(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("192.0.2.1"), 443, port, true, at)
	}
	if got(1234, now) != "www.example.org" || got(1235, now) != "" || got(1234, now.Add(time.Minute)) != "" {
		t.Fatal("tuple leak")
	}
}
func TestOffer(t *testing.T) {
	b := make([]byte, 44)
	b[0] = 22
	b[1] = 3
	b[5] = 1
	b[9] = 3
	tail, _ := hex.DecodeString("000213010100000400170000")
	b = append(b, tail...)
	b[4] = byte(len(b) - 5)
	a := offerProfile(b)
	b[20] = 42
	if a == "" || a != offerProfile(b) {
		t.Fatal("random in fingerprint")
	}
	b[47]++
	if offerProfile(b) == a {
		t.Fatal("unchanged cipher")
	}
	for i := range b {
		if offerProfile(b[:i]) != "" {
			t.Fatal("partial offer")
		}
	}
}
