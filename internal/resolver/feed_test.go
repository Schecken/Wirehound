package resolver

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestEvidence(t *testing.T) {
	path := t.TempDir() + "/conf"
	raw := append([]byte("10.0.0.1 10.0.0.3\n"), make([]byte, 32)...)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	f := Feed{entries: make(map[pair]binding)}
	nets := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	t0 := time.Unix(1000, 0)
	a := Answer{netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("203.0.113.4"), "music.example"}
	packet := c.Seal(a, t0)
	bad := append([]byte(nil), packet...)
	bad[len(bad)-1] ^= 1
	f.accept(c, nets, bad, t0)
	f.accept(c, nets, packet, t0.Add(11*time.Second))
	f.accept(c, nets, packet, t0.Add(-3*time.Second))
	f.accept(c, nil, packet, t0)
	for n := range packet {
		f.accept(c, nets, packet[:n], t0)
	}
	if len(f.entries) != 0 {
		t.Fatal("untrusted input accepted")
	}
	f.accept(c, nets, packet, t0)
	if f.Lookup(a.Client, a.Peer, "a", t0) != a.Name || f.Lookup(a.Client, a.Peer, "b", t0) != "" || f.Lookup(a.Client, a.Peer, "a", t0.Add(30*time.Second)) != "" {
		t.Fatal("bad scope or expiry")
	}
	a.Name = "second.example"
	f.accept(c, nets, c.Seal(a, t0), t0)
	if f.Lookup(a.Client, a.Peer, "a", t0) != "" {
		t.Fatal("ambiguous name")
	}
	v6 := Answer{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("2001:db8::1"), "radio.example"}
	f.accept(c, []netip.Prefix{netip.MustParsePrefix("fd00::/64")}, c.Seal(v6, t0), t0)
	if f.Lookup(v6.Client, v6.Peer, "a", t0) != v6.Name || f.LastAnswer() != t0.Unix() {
		t.Fatal("IPv6 answer")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("public key material")
	}
}

// The socket test runs only in a network-enabled test environment. It uses
// two loopback addresses and synthetic evidence, never a household resolver.
func TestLoopback(t *testing.T) {
	if os.Getenv("WIREHOUND_TEST_LOOPBACK") != "1" {
		t.Skip("loopback unavailable by default")
	}
	path := t.TempDir() + "/conf"
	if err := os.WriteFile(path, append([]byte("10.0.0.1 10.0.0.3\n"), make([]byte, 32)...), 0600); err != nil {
		t.Fatal(err)
	}
	c, e := Load(path)
	if e != nil {
		t.Fatal(e)
	}
	c.Local = netip.MustParseAddr("127.0.0.1")
	c.Remote = netip.MustParseAddr("127.0.0.2")
	feed, e := Listen(c, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")})
	if e != nil {
		t.Fatal(e)
	}
	defer feed.Close()
	source, e := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Remote, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Local, Port)))
	if e != nil {
		t.Fatal(e)
	}
	defer source.Close()
	a := Answer{netip.MustParseAddr("10.0.0.9"), netip.MustParseAddr("203.0.113.6"), "test.example"}
	now := time.Now()
	if _, e = source.Write(c.Seal(a, now)); e != nil {
		t.Fatal(e)
	}
	for range 100 {
		if feed.Lookup(a.Client, a.Peer, "device", now) == a.Name {
			if feed.Lookup(a.Client, a.Peer, "device", now.Add(31*time.Second)) != "" {
				t.Fatal("stale after sender outage")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no local reply")
}
