//go:build linux && wirehound_openwrt

package source

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestAcceleratedCounters(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	line := "ipv4 2 tcp 6 10 ESTABLISHED src=192.0.2.7 dst=203.0.113.7 sport=4010 dport=443 packets=2 bytes=300 src=203.0.113.7 dst=198.51.100.1 sport=443 dport=6000 packets=1 bytes=80 [HW_OFFLOAD] mark=0\n"
	prev, a := scanCounters(strings.NewReader(line), nets, nil, OffloadStats{})
	if a.Hardware != 1 || a.Upload != 0 || a.Compared != 0 {
		t.Fatal(a)
	}
	grown := strings.NewReplacer("bytes=300", "bytes=500", "bytes=80", "bytes=160").Replace(line)
	next, b := scanCounters(strings.NewReader(grown), nets, prev, a)
	if b.Upload != 200 || b.Download != 80 || b.Compared != 1 {
		t.Fatal(b)
	}
	_, c := scanCounters(strings.NewReader(line), nets, next, b)
	if c.Upload != 200 || c.Download != 80 || c.Compared != 0 {
		t.Fatal(c)
	}
	for _, bad := range []string{line + line, strings.Repeat("x", 5000)} {
		n, v := scanCounters(strings.NewReader(bad), nets, prev, b)
		if n != nil || v.State != "limited" || v.Upload != 200 {
			t.Fatal(v)
		}
	}
	_, v := scanCounters(strings.NewReader(strings.ReplaceAll(line, "bytes=", "hidden=")), nets, nil, a)
	if v.Missing != 1 || v.Compared != 0 {
		t.Fatal(v)
	}
	incoming := strings.NewReplacer("192.0.2.7", "203.0.113.9", "203.0.113.7", "192.0.2.8", "HW_OFFLOAD", "OFFLOAD").Replace(line)
	p, s := scanCounters(strings.NewReader(incoming), nets, nil, a)
	_, s = scanCounters(strings.NewReader(strings.Replace(incoming, "bytes=300", "bytes=500", 1)), nets, p, s)
	if s.Software != 1 || s.Download != 200 || s.Upload != 0 {
		t.Fatal(s)
	}
}

func TestRouterOpening(t *testing.T) {
	b := make([]byte, 1200)
	b[12] = 8
	b[14] = 0x45
	b[23] = 6
	b[46] = 0x50
	copy(b[54:], "GET /")
	if !openingFrame(b, len(b)) {
		t.Fatal("missed HTTP")
	}
	copy(b[54:], "xxxxx")
	if openingFrame(b, len(b)) {
		t.Fatal("bulk")
	}
	copy(b[54:], []byte{22, 3, 1, 0, 9, 1})
	if !openingFrame(b, len(b)) || openingFrame(b, len(b)+1) {
		t.Fatal("TLS or truncated")
	}
	b[23] = 17
	b[36] = 1
	b[37] = 187
	b[42] = 0xc0
	b[46] = 1
	if !openingFrame(b, len(b)) {
		t.Fatal("QUIC")
	}
	b[42] = 0x40
	if openingFrame(b, len(b)) {
		t.Fatal("QUIC bulk")
	}
	b[36] = 0
	b[37] = 53
	if !openingFrame(b, len(b)) {
		t.Fatal("DNS")
	}
	b[20] = 0x20
	if openingFrame(b, len(b)) {
		t.Fatal("fragment")
	}
}

func BenchmarkAcceleratedSnapshot(b *testing.B) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	var lines strings.Builder
	for i := 0; i < 1024; i++ {
		fmt.Fprintf(&lines, "ipv4 2 udp 17 30 src=192.0.2.7 dst=203.0.113.7 sport=%d dport=443 packets=2 bytes=300 src=203.0.113.7 dst=198.51.100.1 sport=443 dport=%d packets=1 bytes=80 [HW_OFFLOAD] mark=0\n", 1000+i, 2000+i)
	}
	input := lines.String()
	prev, s := scanCounters(strings.NewReader(input), nets, nil, OffloadStats{})
	b.ReportAllocs()
	for b.Loop() {
		prev, s = scanCounters(strings.NewReader(input), nets, prev, s)
		if s.Compared != 1024 {
			b.Fatal(s)
		}
	}
}
