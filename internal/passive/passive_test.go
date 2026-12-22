package passive

import (
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
	"time"
)

func TestBindings(t *testing.T) {
	var o Observer
	at := time.Unix(100, 0)
	a := netip.MustParseAddr("192.0.2.3")
	dns := netip.MustParseAddr("192.0.2.1")
	peer := netip.MustParseAddr("198.51.100.3")
	frame := []byte{2, 3, 4, 5, 6, 7, 2, 3, 4, 5, 6, 7}
	udp := func(b []byte) []byte {
		p := append(make([]byte, 8), b...)
		binary.BigEndian.PutUint16(p[4:], uint16(len(p)))
		return p
	}
	boot := make([]byte, 240)
	copy(boot, []byte{1, 1, 6})
	copy(boot[28:], frame[:6])
	copy(boot[236:], []byte{99, 130, 83, 99})
	boot = append(boot, 12, 2, 't', 'v', 255)
	if o.Observe(frame, udp(boot), a, dns, false, 1, 17, 68, 67, at).Name != "tv" {
		t.Fatal("DHCP label")
	}
	if o.Observe(frame, nil, a, dns, false, 2, 6, 1, 2, at).Name != "" {
		t.Fatal("DHCP name crossed VLANs")
	}
	name := dnsmessage.MustNewName("video.test.")
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 42}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	q, _ := m.Pack()
	m.Response = true
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 15}, Body: &dnsmessage.AResource{A: peer.As4()}}}
	ans, _ := m.Pack()
	lookup := func(ip netip.Addr, at time.Time) string {
		return o.Observe(frame, nil, ip, peer, false, 1, 6, 5, 443, at).Domain
	}
	o.Observe(frame, udp(ans), a, dns, true, 1, 17, 53, 5000, at)
	if lookup(a, at) != "" {
		t.Fatal("unsolicited DNS")
	}
	o.Observe(frame, udp(q), a, dns, false, 1, 17, 5000, 53, at)
	o.Observe(append(frame[:6:6], 0, 1, 2, 3, 4, 5), udp(ans), dns, a, false, 1, 17, 53, 5000, at)
	if lookup(a, at) != "video.test" || lookup(dns, at) != "" || lookup(a, at.Add(time.Minute)) != "" {
		t.Fatal("DNS scope or expiry")
	}

	alias := dnsmessage.MustNewName("cdn.test.")
	m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 2}, Body: &dnsmessage.CNAMEResource{CNAME: alias}}}
	for _, last := range []byte{4, 5} {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, last}}})
	}
	aliases, e := m.Pack()
	if e != nil {
		t.Fatal(e)
	}
	o.Observe(frame, udp(q), a, dns, false, 1, 17, 5000, 53, at)
	o.Observe(frame, udp(aliases), a, dns, true, 1, 17, 53, 5000, at)
	for _, addr := range []string{"198.51.100.4", "198.51.100.5"} {
		ip := netip.MustParseAddr(addr)
		if o.Observe(frame, nil, a, ip, false, 1, 6, 5, 443, at).Domain != "video.test" || o.Observe(frame, nil, a, ip, false, 1, 6, 5, 443, at.Add(2*time.Second)).Domain != "" {
			t.Fatal("alias expiry", addr)
		}
	}
	tcp := func(raw []byte) []byte {
		b := make([]byte, 22)
		b[12] = 0x50
		binary.BigEndian.PutUint16(b[20:], uint16(len(raw)))
		return append(b, raw...)
	}
	at = at.Add(time.Minute)
	o.Observe(frame, tcp(q), a, dns, false, 1, 6, 5010, 53, at)
	o.Observe(frame, udp(ans), a, dns, true, 1, 17, 53, 5010, at)
	if lookup(a, at) != "" {
		t.Fatal("matched across transports")
	}
	o.Observe(frame, tcp(ans), a, dns, true, 1, 6, 53, 5010, at)
	if lookup(a, at) != "video.test" {
		t.Fatal("TCP DNS")
	}
}
