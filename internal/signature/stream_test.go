package signature

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestStream(t *testing.T) {
	rules, err := Compile([]byte(`alert http any any -> any any (msg:"Example"; flow:established,to_server; http.method; content:"GET"; http.host; content:"fixture.test"; http.uri.raw; content:"/hello"; startswith; sid:21;)`), home)
	if err != nil {
		t.Fatal(err)
	}
	var tr Tracker
	n := 0
	send := func(reverse bool, seq, ack uint32, flags byte, data string) {
		a, b := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("198.51.100.4")
		x, y := 45000, 80
		if reverse {
			a, b = b, a
			x, y = y, x
		}
		h := make([]byte, 20)
		h[12] = 80
		h[13] = flags
		binary.BigEndian.PutUint32(h[4:], seq)
		binary.BigEndian.PutUint32(h[8:], ack)
		tr.Inspect(rules, Packet{a, b, 6, x, y, true, append(h, data...)}, 1, time.Unix(12345, 0), func(Hit) { n++ })
	}
	send(false, 100, 0, 2, "")
	send(true, 200, 101, 18, "")
	send(false, 101, 201, 16, "")
	send(false, 105, 201, 16, "/hello HTTP/1.1\r\nHost: Fixture.Test:80\r\n\r\n")
	if n != 0 {
		t.Fatal(n)
	}
	send(false, 101, 201, 16, "GET ")
	send(false, 101, 201, 16, "GET ")
	if n != 1 {
		t.Fatal(n)
	}
}
func TestMulti(t *testing.T) {
	s, e := Compile([]byte(`alert udp any any -> any any (msg:"Multiple"; content:"abc"; content:"def"; endswith; sid:25;)`), nil)
	if e != nil {
		t.Fatal(e)
	}
	n := 0
	for _, v := range []string{"abc123", "123def", "abcdef"} {
		b := make([]byte, 8)
		b[5] = 14
		s.Match(Packet{Protocol: 17, Ports: true, Transport: append(b, v...)}, func(Hit) { n++ })
	}
	if n != 1 {
		t.Fatal(n)
	}
}
