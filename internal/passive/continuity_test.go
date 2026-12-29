package passive

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestQUICInitialType(t *testing.T) {
	for _, tc := range []struct {
		version uint32
		first   byte
		want    bool
	}{
		{1, 0xc7, true}, {1, 0xd7, false}, {1, 0xe7, false}, {1, 0xf7, false},
		{0x6b3343cf, 0xc7, false}, {0x6b3343cf, 0xd7, true}, {0x6b3343cf, 0xe7, false}, {0x6b3343cf, 0xf7, false},
		{1, 0x40, false}, {1, 0x80, false}, {0x12340001, 0xd7, true},
	} {
		if got := QUICInitial(binary.BigEndian.AppendUint32([]byte{tc.first}, tc.version)); got != tc.want {
			t.Fatalf("version %x marker %x = %v", tc.version, tc.first, got)
		}
	}
	if QUICInitial(nil) || !QUICInitial([]byte{0xc1}) || !QUICInitial([]byte{0xdf}) {
		t.Fatal("short marker must invalidate without providing a name")
	}
}

func TestQUICInitialACK(t *testing.T) {
	const host = "ads.example.test"
	hello := fixtureHello(host)[5:]
	at := time.Unix(300, 0)
	cryptoPart := func(offset int, b []byte) []byte {
		return append([]byte{6, byte(offset), byte(len(b))}, b...)
	}
	for _, tc := range []struct {
		name  string
		frame []byte
		valid bool
	}{
		{"simple", []byte{2, 0, 0, 0, 0}, true},
		{"two ranges", []byte{2, 12, 0x7f, 0xff, 2, 0, 4, 1, 0, 3}, true},
		{"ECN", []byte{3, 2, 1, 0, 2, 0, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true},
		{"first range underflow", []byte{2, 1, 0, 0, 2}, false},
		{"gap underflow", []byte{2, 4, 0, 1, 1, 2, 0}, false},
		{"range underflow", []byte{2, 5, 0, 1, 1, 1, 2}, false},
		{"range limit", []byte{2, 0x40, 127, 0, 33, 0}, false},
		{"unknown", []byte{5, 0, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSessions()
			join := func(cid string, parts []initialPart) string {
				return a.initialParts(webKey{}, quicFlow{}, at, cid, parts)
			}
			if initialFrames(cryptoPart(0, hello[:40]), []byte("one"), join) != "" {
				t.Fatal("incomplete hello")
			}
			frames := slices.Concat(tc.frame, cryptoPart(40, hello[40:]))
			if got := initialFrames(frames, []byte("one"), join); tc.valid && got != host || !tc.valid && got != "" {
				t.Fatal("unexpected hostname", got)
			}
			if tc.valid {
				for i := 1; i < len(tc.frame); i++ {
					body := tc.frame[1:i]
					if skipInitialACK(&body, tc.frame[0] == 3) {
						t.Fatal("accepted truncated ACK", i)
					}
				}
			}
		})
	}
}

func TestValidatedInitialContinuation(t *testing.T) {
	const want = "assets.example.test"
	at := time.Unix(400, 0)
	old := quicFlow{entry: entry{want, at.Add(2 * time.Minute)}, connection: "same"}
	ack := []byte{2, 2, 0, 0, 1}
	tail := []byte{6, 45, 2, 17, 18}
	for _, tc := range []struct {
		name, cid string
		frame     []byte
		after     int
		expected  string
	}{
		{"ACK and padding", "same", slices.Concat(ack, []byte{0, 0}), 1, want},
		{"ECN", "same", []byte{3, 2, 0, 0, 1, 0, 0, 0}, 1, want},
		{"later part", "same", tail, 1, want},
		{"ACK and part", "same", slices.Concat(ack, tail), 1, want},
		{"changed ID", "other", ack, 1, ""},
		{"changed ID with part", "other", tail, 1, ""},
		{"expired", "same", ack, 120, ""},
		{"before", "same", ack, -1, ""},
		{"only padding", "same", []byte{0, 0}, 1, ""},
		{"only ping", "same", []byte{1}, 1, ""},
		{"invalid range", "same", []byte{2, 0, 0, 0, 1}, 1, ""},
		{"trailing partial", "same", slices.Concat(ack, []byte{6, 2}), 1, ""},
		{"trailing unsupported", "same", slices.Concat(tail, []byte{5}), 1, ""},
		{"contradiction", "same", slices.Concat(tail, []byte{6, 46, 1, 19}), 1, ""},
		{"offset zero", "same", slices.Concat(tail, []byte{6, 0, 1, 1}), 1, ""},
		{"too many parts", "same", slices.Repeat(tail, 33), 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSessions()
			receive := func(cid string, parts []initialPart) string {
				return a.initialParts(webKey{}, old, at.Add(time.Duration(tc.after)*time.Second), cid, parts)
			}
			if got := initialFrames(tc.frame, []byte(tc.cid), receive); got != tc.expected {
				t.Fatalf("got %q, want %q", got, tc.expected)
			}
		})
	}
}

func TestQUICPortReuse(t *testing.T) {
	const host = "previous.example.test"
	k := key{client: netip.MustParseAddr("192.0.2.9"), peer: netip.MustParseAddr("198.51.100.9")}
	id := webKey{k, 50001, 443}
	at := time.Unix(700, 0)
	for _, tc := range []struct {
		name               string
		version            uint32
		first              byte
		clipped, exhausted bool
		want               string
	}{
		{"v1 early data", 1, 0xd0, false, false, host},
		{"v1 clipped early data", 1, 0xd0, true, false, host},
		{"v2 clipped early data", 0x6b3343cf, 0xe0, true, false, host},
		{"v1 unreadable Initial", 1, 0xc3, false, false, ""},
		{"v2 unreadable Initial", 0x6b3343cf, 0xd3, false, false, ""},
		{"v1 clipped Initial", 1, 0xc3, true, false, ""},
		{"v2 clipped Initial", 0x6b3343cf, 0xd3, true, false, ""},
		{"over budget", 1, 0xc3, false, true, ""},
		{"unknown version", 0x00000101, 0xc3, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSessions()
			o := Observer{Directory: applicationDirectory{a}}
			a.flows[id] = quicFlow{entry: entry{host, at.Add(2 * time.Minute)}, connection: "prior"}
			if tc.exhausted {
				a.next = at.Add(time.Second)
			}
			b := make([]byte, 1208)
			binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
			b[8] = tc.first
			binary.BigEndian.PutUint32(b[9:], tc.version)
			var got Labels
			if tc.clipped {
				got = o.ObserveHeader(nil, b[:13], k.client, k.peer, false, 0, 17, id.local, id.remote, at)
			} else {
				got = o.Observe(nil, b, k.client, k.peer, false, 0, 17, id.local, id.remote, at)
			}
			if got.Domain != tc.want {
				t.Fatal("long header", got)
			}
			b[8] = 0x40
			if got = o.ObserveHeader(nil, b[:9], k.client, k.peer, true, 0, 17, id.remote, id.local, at.Add(time.Second)); got.Domain != tc.want || got.AdFields != 0 {
				t.Fatal("stale or missing short-header name", got)
			}
		})
	}
}

func TestQUICMetadataOrder(t *testing.T) {
	const want = "assets.example.test"
	b := fixtureHello(want)[5:]
	at := time.Unix(200, 0)
	k := fragmentKey{connection: "cid"}
	for _, tc := range []struct {
		name  string
		parts [][2]int
	}{
		{"tail first", [][2]int{{52, len(b)}, {0, 52}}},
		{"gap closed last", [][2]int{{0, 8}, {36, len(b)}, {8, 36}}},
		{"identical overlap", [][2]int{{18, len(b)}, {18, len(b)}, {0, 27}}},
		{"retransmit", [][2]int{{0, 24}, {0, 15}, {24, len(b)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSessions()
			for i, p := range tc.parts {
				got := a.prefix(k, p[0], b[p[0]:p[1]], 0, at.Add(time.Duration(i)*time.Millisecond))
				if i+1 == len(tc.parts) && got != want || i+1 < len(tc.parts) && got != "" {
					t.Fatalf("part %d produced %q", i, got)
				}
			}
			if len(a.pending) != 0 {
				t.Fatal("kept the completed prefix")
			}
		})
	}
}

func TestQUICMetadataIsolation(t *testing.T) {
	const want = "assets.example.test"
	b := fixtureHello(want)[5:]
	at := time.Unix(200, 0)
	k := fragmentKey{connection: "cid"}
	for _, tc := range []string{"conflict", "gap", "connection", "mac", "vlan", "port", "address", "expired", "before"} {
		t.Run(tc, func(t *testing.T) {
			a := NewSessions()
			a.prefix(k, 0, b[:21], 0, at)
			offset, when, id := 21, at.Add(time.Second), k
			switch tc {
			case "conflict":
				a.prefix(k, 18, []byte{b[18] ^ 1}, 0, at)
			case "gap":
				offset++
			case "connection":
				id.connection = "other"
			case "mac":
				id.mac = "02:00:00:00:00:01"
			case "vlan":
				id.vlan = 8
			case "port":
				id.local++
			case "address":
				id.client = netip.MustParseAddr("192.0.2.5")
			case "expired":
				when = at.Add(3 * time.Second)
			case "before":
				when = at.Add(-time.Millisecond)
			}
			if got := a.prefix(id, offset, b[offset:], 0, when); got != "" {
				t.Fatalf("wrong name %q", got)
			}
		})
	}
}

func TestQUICMetadataBounds(t *testing.T) {
	at := time.Unix(200, 0)
	a := NewSessions()
	k := fragmentKey{connection: "cid"}
	for _, pos := range []int{-1, 4095, 4096, int(^uint(0) >> 1)} {
		if got := a.prefix(k, pos, []byte{1, 2}, 0, at); got != "" || len(a.pending) != 0 {
			t.Fatal("out-of-range fragment retained", pos)
		}
	}
	for i := range 140 {
		k.local = i
		a.prefix(k, 25, []byte{1}, 0, at)
	}
	if len(a.pending) != 128 {
		t.Fatal("unexpected pending count", len(a.pending))
	}
	a.prefix(k, 25, []byte{1}, 0, at.Add(3*time.Second))
	if len(a.pending) != 1 {
		t.Fatal("expired entries retained")
	}
	for _, step := range []int{0, 2} {
		a := NewSessions()
		for i := 0; i <= 32; i++ {
			a.prefix(k, 11+i*step, []byte{0}, 0, at)
		}
		hello := fixtureHello("example.test")[5:]
		if !a.pending[k].blocked || a.prefix(k, 0, hello, 0, at) != "" {
			t.Fatalf("fragment limit did not block more parts, step %d", step)
		}
		if a.prefix(k, 0, hello, 0, at.Add(3*time.Second)) != "example.test" {
			t.Fatal("block outlived the expired prefix")
		}
	}
}

func TestClippedInitialCannotStartDNS(t *testing.T) {
	for _, n := range []int{9, 13} {
		k := key{client: netip.MustParseAddr("192.0.2.22"), peer: netip.MustParseAddr("198.51.100.22")}
		at := time.Unix(100, 0)
		a := NewSessions()
		o := Observer{Directory: applicationDirectory{a}}
		o.Observe(nil, nil, k.client, k.peer, false, 0, 17, 0, 0, at)
		o.dns[k] = dnsBinding{"name.example", at, at.Add(time.Second)}
		b := make([]byte, n)
		binary.BigEndian.PutUint16(b[4:], 1208)
		b[8] = 0xc0
		if n == 13 {
			b[12] = 1
		}
		o.ObserveHeader(nil, b, k.client, k.peer, false, 0, 17, 51000, 443, at)
		b[8] = 0x40
		got := o.ObserveHeader(nil, b[:9], k.client, k.peer, true, 0, 17, 443, 51000, at.Add(2*time.Second))
		if got.Domain != "" || len(a.udpNames) != 0 {
			t.Fatalf("%d-byte clipped header started an association: %+v", n, got)
		}
	}
}

// Only the public framing matters for a probable DNS link. This synthetic
// datagram deliberately has no valid direct server name.
func dnsInitialDatagram(version uint32, marker byte) []byte {
	b := make([]byte, 1208)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	payload := b[8:]
	payload[0] = marker
	binary.BigEndian.PutUint32(payload[1:], version)
	payload[5] = 8
	copy(payload[6:14], "abcdefgh")
	binary.BigEndian.PutUint16(payload[16:], 0x4000|uint16(len(payload)-18))
	return b
}

func TestRejectInvalidInitialDNS(t *testing.T) {
	at := time.Unix(600, 0)
	for _, tc := range []string{"marker only", "unknown version", "wrong v1 type", "wrong v2 type", "small", "short DCID", "long DCID", "long SCID", "token overrun", "packet overrun", "packet too small", "udp mismatch"} {
		t.Run(tc, func(t *testing.T) {
			b := dnsInitialDatagram(1, 0xc0)
			payload := b[8:]
			switch tc {
			case "marker only":
				b = b[:10]
				binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
			case "unknown version":
				payload[1] = 0xee
			case "wrong v1 type":
				payload[0] = 0xd0
			case "wrong v2 type":
				payload[0] = 0xc0
				binary.BigEndian.PutUint32(payload[1:], 0x6b3343cf)
			case "small":
				b = b[:1207]
				binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
			case "short DCID":
				payload[5] = 7
			case "long DCID":
				payload[5] = 21
			case "long SCID":
				payload[14] = 21
			case "token overrun":
				binary.BigEndian.PutUint16(payload[15:], 0x44ff)
			case "packet overrun":
				binary.BigEndian.PutUint16(payload[16:], 0x44ff)
			case "packet too small":
				binary.BigEndian.PutUint16(payload[16:], 0x4013)
			case "udp mismatch":
				b[4]++
			}
			a := NewSessions()
			var k key
			host := Labels{Domain: "dns.example.test", Reason: " DNS answer"}
			if QUICInitial(b[8:]) {
				a.udpDNS(&host, k, false, 50002, 443, dnsInitialDatagram(1, 0xc0), at, false)
			}
			a.udpDNS(&host, k, false, 50002, 443, b, at.Add(time.Second), false)
			if len(a.udpNames) != 0 || completeInitial(b) {
				t.Fatal("malformed Initial supplied or renewed a name")
			}
		})
	}
}

func TestQUICLongHeaderDNS(t *testing.T) {
	const want = "assets.example.test"
	for _, tc := range []struct {
		name          string
		version       uint32
		initial, next byte
		clipped       bool
	}{
		{"v1 handshake", 1, 0xc0, 0xe0, false},
		{"v1 early data", 1, 0xc0, 0xd0, false},
		{"v1 clipped early data", 1, 0xc0, 0xd0, true},
		{"v2 handshake", 0x6b3343cf, 0xd0, 0xf0, false},
		{"v2 early data", 0x6b3343cf, 0xd0, 0xe0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewSessions()
			o := Observer{Directory: applicationDirectory{a}}
			k := key{client: netip.MustParseAddr("192.0.2.22"), peer: netip.MustParseAddr("198.51.100.22")}
			at := time.Unix(100, 0)
			o.Observe(nil, nil, k.client, k.peer, false, 0, 17, 0, 0, at)
			o.dns[k] = dnsBinding{want, at, at.Add(time.Second)}
			body := dnsInitialDatagram(tc.version, tc.initial)
			o.Observe(nil, body, k.client, k.peer, false, 0, 17, 50000, 443, at)
			body[8] = tc.next
			var got Labels
			if tc.clipped {
				got = o.ObserveHeader(nil, body[:13], k.client, k.peer, false, 0, 17, 50000, 443, at.Add(2*time.Second))
			} else {
				got = o.Observe(nil, body, k.client, k.peer, false, 0, 17, 50000, 443, at.Add(2*time.Second))
			}
			if got.Domain != want || !strings.Contains(got.Reason, "DNS association · active UDP") || strings.Contains(got.Reason, "SNI") || got.AdFields != 0 {
				t.Fatalf("lost or upgraded the scoped DNS association: %+v", got)
			}
			body[8] = tc.initial
			o.ObserveHeader(nil, body[:13], k.client, k.peer, false, 0, 17, 50000, 443, at.Add(3*time.Second))
			body[8] = 0x40
			if got = o.ObserveHeader(nil, body[:9], k.client, k.peer, true, 0, 17, 443, 50000, at.Add(4*time.Second)); got.Domain != "" {
				t.Fatal("new clipped Initial inherited the old name", got)
			}
		})
	}
}

func TestTCPDNSMultipleMessages(t *testing.T) {
	at := time.Unix(600, 0)
	client, resolver := netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("198.51.100.3")
	tcp := func() []byte {
		header := make([]byte, 20)
		header[12] = 0x50
		return header
	}
	queries, replies := tcp(), tcp()
	add := func(buf, packet []byte, id uint16) []byte {
		binary.BigEndian.PutUint16(packet, id)
		return append(binary.BigEndian.AppendUint16(buf, uint16(len(packet))), packet...)
	}
	t.Run("segment budget", func(t *testing.T) {
		var o Observer
		b := tcp()
		for i := range 17 {
			b = add(b, dnsPacket(t, "one.example.", dnsmessage.TypeAAAA), uint16(i))
		}
		o.Observe(nil, b, client, resolver, false, 1, 6, 55000, 53, at)
		if len(o.requests) != 16 {
			t.Fatalf("retained %d outstanding requests", len(o.requests))
		}
	})
	for i, name := range []string{"first.test.", "second.test.", "third.test."} {
		queries = add(queries, dnsPacket(t, name, dnsmessage.TypeA), uint16(i))
		answer := dnsRecord(name, 3, &dnsmessage.AResource{A: [4]byte{203, 0, 113, byte(i + 1)}})
		replies = add(replies, dnsPacket(t, name, dnsmessage.TypeA, answer), uint16(i))
	}
	for _, tc := range []string{"complete", "short last frame", "wrong port", "wrong request", "wrong VLAN", "bad length"} {
		t.Run(tc, func(t *testing.T) {
			var o Observer
			o.Observe(nil, queries, client, resolver, false, 1, 6, 55000, 53, at)
			port, vlan, reply, want := 55000, 1, replies, 3
			switch tc {
			case "short last frame":
				reply, want = reply[:len(reply)-1], 2
			case "wrong port":
				port, want = 55001, 0
			case "wrong request":
				reply, want = append([]byte(nil), reply...), 2
				reply[22]++
			case "wrong VLAN":
				vlan, want = 2, 0
			case "bad length":
				reply, want = append([]byte(nil), reply...), 0
				reply[20], reply[21] = 0, 1
			}
			o.Observe(nil, reply, client, resolver, true, vlan, 6, 53, port, at)
			if len(o.dns) != want {
				t.Fatalf("cached %d, want %d", len(o.dns), want)
			}
			if want >= 2 {
				peer := netip.MustParseAddr("203.0.113.2")
				if got := o.Observe(nil, nil, client, peer, false, 1, 17, 51000, 443, at.Add(time.Second)); got.Domain != "second.test" {
					t.Fatal("missing second name", got)
				}
				if got := o.Observe(nil, nil, client, peer, false, 1, 17, 51000, 443, at.Add(3*time.Second)); got.Domain != "" {
					t.Fatal("expired name", got)
				}
			}
		})
	}
}

func TestQUICClientIDIsolation(t *testing.T) {
	at := time.Unix(401, 0)
	const want = "assets.example.test"
	hello := fixtureHello(want)[5:]
	a := NewSessions()
	part := func(client string, offset, end int) string {
		return a.initialParts(webKey{}, quicFlow{client: client}, at, "same-destination", []initialPart{{offset, hello[offset:end]}})
	}
	if part("client-one", 0, 21) != "" || part("client-two", 21, len(hello)) != "" || part("client-one", 21, len(hello)) != want {
		t.Fatal("ClientHello did not stay on the same pair of connection IDs")
	}
}
