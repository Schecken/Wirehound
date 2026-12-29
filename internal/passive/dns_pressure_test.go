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

// Build an independently matched question and reply. An alias can expire
// before its terminal address. A response never changes another station.
func pressureExchange(t *testing.T, o *Observer, k key, addr netip.Addr, name string, ttl uint32, asked, replied time.Time) {
	t.Helper()
	typ := dnsmessage.TypeA
	var body dnsmessage.ResourceBody
	if addr.Is4() {
		body = &dnsmessage.AResource{A: addr.As4()}
	} else {
		typ = dnsmessage.TypeAAAA
		body = &dnsmessage.AAAAResource{AAAA: addr.As16()}
	}
	const target = "shared.cdn.example."
	o.observeDNS(k, 5000, false, false, dnsPacket(t, name, typ), asked)
	o.observeDNS(k, 5000, false, true, dnsPacket(t, name, typ,
		dnsAlias(name, target, ttl), dnsRecord(target, 300, body)), replied)
}

func TestDNSRequestPressure(t *testing.T) {
	o, k, at := dnsFixture()
	const name = "query.example."
	q := dnsPacket(t, name, dnsmessage.TypeA)
	for i := range 1024 {
		o.observeDNS(k, 10000+i, false, false, q, at)
	}
	ask := func(ms int) {
		o.observeDNS(k, 5000, false, false, q, at.Add(time.Duration(ms)*time.Millisecond))
	}
	ask(14500)
	first := o.reqSweep
	ask(15000)
	if len(o.requests) != 1024 || !o.reqSweep.Equal(first) {
		t.Fatal("evicted live request or repeated pressure scan within a second")
	}
	if _, ok := o.requests[request{k, 72, 5000, false, dnsmessage.TypeA}]; ok {
		t.Fatal("admitted request over the limit")
	}
	ask(15500)
	if len(o.requests) != 1 {
		t.Fatalf("expired pending entries not reclaimed, count %d", len(o.requests))
	}
	address := &dnsmessage.AResource{A: [4]byte{203, 0, 113, 11}}
	reply := dnsPacket(t, name, dnsmessage.TypeA, dnsRecord(name, 10, address))
	o.observeDNS(k, 10000, false, true, reply, at.Add(16*time.Second))
	if len(o.dns) != 0 {
		t.Fatal("expired request came back to life")
	}
	o.observeDNS(k, 5000, false, true, reply, at.Add(16*time.Second))
	if len(o.dns) != 1 || len(o.requests) != 0 {
		t.Fatal("fresh reply not recorded")
	}
}

func TestDNSAnswerPressure(t *testing.T) {
	o, k, at := dnsFixture()
	for i := range 4096 {
		client := k
		client.peer = netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		ttl := 5 * time.Second
		if i == 0 {
			ttl = time.Minute
		}
		o.dns[client] = dnsBinding{"active.example", at, at.Add(ttl)}
	}
	newKey := k
	newKey.peer = netip.MustParseAddr("198.51.100.245")
	for _, ms := range []int{4500, 5000, 5500} {
		now := at.Add(time.Duration(ms) * time.Millisecond)
		pressureExchange(t, o, k, newKey.peer, "visible.example.", 5, now, now)
		if ms < 5500 && (len(o.dns) != 4096 || o.dns[newKey].name != "") {
			t.Fatal("limit exceeded or scan repeated too soon", len(o.dns))
		}
	}
	kept := k
	kept.peer = netip.MustParseAddr("198.18.0.0")
	if len(o.dns) != 2 || o.dns[kept].name != "active.example" || o.dns[newKey].name != "visible.example" {
		t.Fatal("pressure scan lost valid evidence or missed new answer")
	}
}

func TestDNSNegativeReplies(t *testing.T) {
	o, k, at := dnsFixture()
	peer := netip.MustParseAddr("203.0.113.1")
	pressureExchange(t, o, k, peer, "kept.example.", 30, at, at)
	q := dnsPacket(t, "absent.example.", dnsmessage.TypeA)
	o.observeDNS(k, 55001, false, false, q, at)
	nx := slices.Clone(q)
	nx[2], nx[3] = 0x80, 3
	for _, change := range []func([]byte){
		func(b []byte) { b[0]++ },
		func(b []byte) { b[2] |= 2 },
		func(b []byte) { b[3] = 2 },
		func(b []byte) { b[13] = 'b' },
		func(b []byte) { b[7] = 1 },
		func(b []byte) { b[9] = 1 },
		func(b []byte) { b[11] = 1 },
	} {
		b := slices.Clone(nx)
		change(b)
		o.observeDNS(k, 55001, false, true, b, at)
	}
	o.observeDNS(k, 55002, false, true, nx, at)
	if len(o.requests) != 1 {
		t.Fatal("unrelated or malformed negative consumed a request")
	}
	o.observeDNS(k, 55001, false, true, nx, at)
	k.peer = peer
	if len(o.requests) != 0 || len(o.dns) != 1 || o.dns[k].name != "kept.example" {
		t.Fatal("negative response not retired safely")
	}
}

func TestDNSPairRecovery(t *testing.T) {
	for _, addr := range []string{"203.0.113.9", "2001:db8:2::9"} {
		t.Run(addr, func(t *testing.T) {
			o, k, at := dnsFixture()
			o.Directory = applicationDirectory{NewSessions()}
			peer := netip.MustParseAddr(addr)
			if peer.Is6() {
				k.client, k.peer = netip.MustParseAddr("2001:db8:1::a"), netip.MustParseAddr("2001:db8:1::1")
			}
			frame := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 10}
			client := k
			client.peer = peer
			const name = "first.example."
			sec := func(n int) time.Time { return at.Add(time.Duration(n) * time.Second) }
			check := func(n, proto, port int, start bool, want string) {
				t.Helper()
				b := make([]byte, 20)
				if proto == 6 {
					b[12], b[13] = 0x50, 0x10
					if start {
						b[13] = 2
					}
				} else if start {
					b = dnsInitialDatagram(1, 0xc0)
				} else {
					binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
					b[8] = 0x40
				}
				got := o.Observe(frame, b, k.client, peer, false, k.vlan, proto, port, 443, sec(n))
				if got.Domain != want || got.AdFields != 0 || want != "" && !strings.Contains(got.Reason, " DNS ") {
					t.Fatalf("at %ds proto %d port %d start=%v got %+v, want %q", n, proto, port, start, got, want)
				}
			}
			pressureExchange(t, o, k, peer, name, 120, at, at)
			for _, proto := range []int{6, 17} {
				check(0, proto, 51000, true, "first.example")
			}
			pressureExchange(t, o, k, peer, "second.example.", 2, sec(1), sec(1))
			pressureExchange(t, o, k, peer, name, 120, sec(2), sec(2))
			for _, proto := range []int{6, 17} {
				check(2, proto, 51001, true, "")
			}
			// A pre-expiry query answered at the deadline cannot recover it.
			pressureExchange(t, o, k, peer, name, 120, sec(2), sec(3))
			if o.dns[client].name != "" {
				t.Fatal("stale question revived a conflicted name")
			}
			pressureExchange(t, o, k, peer, name, 3, sec(3), sec(3))
			for _, proto := range []int{6, 17} {
				check(3, proto, 51000, true, "") // Replayed start from the revoked association.
				check(3, proto, 51001, true, "") // Retransmission from the ambiguous period.
				check(3, proto, 51002, true, "first.example")
				check(4, proto, 51000, false, "") // Revoked before going quiet.
				check(4, proto, 51001, false, "") // Opened while ambiguous.
				check(4, proto, 51002, false, "first.example")
				check(6, proto, 51003, true, "") // Fresh alias TTL, no stale extension.
			}
		})
	}
}

func TestDNSComplexOrUnscopedCollision(t *testing.T) {
	for _, cause := range []string{"third name", "reversal", "no MAC", "different station", "different VLAN", "different client", "competitor refreshed"} {
		t.Run(cause, func(t *testing.T) {
			o, k, at := dnsFixture()
			if cause == "no MAC" {
				k.mac = ""
			}
			peer := netip.MustParseAddr("203.0.113.9")
			client := k
			client.peer = peer
			record := func(k key, name string, ttl uint32, second int) {
				now := at.Add(time.Duration(second) * time.Second)
				pressureExchange(t, o, k, peer, name, ttl, now, now)
			}
			record(k, "first.example.", 60, 0)
			record(k, "second.example.", 1, 2)
			switch cause {
			case "third name":
				record(k, "third.example.", 1, 2)
			case "reversal":
				record(k, "first.example.", 60, 1)
			case "different station":
				k.mac = "02:00:00:00:00:fe"
			case "different VLAN":
				k.vlan++
			case "different client":
				k.client = k.client.Next()
			case "competitor refreshed":
				record(k, "second.example.", 20, 3)
			}
			record(k, "first.example.", 60, 4)
			if v := o.dns[client]; v.name != "" || !v.until.After(at.Add(4*time.Second)) {
				t.Fatal("resolved an ambiguous address", v)
			}
		})
	}
}

func TestDNSPairLimit(t *testing.T) {
	o, k, at := dnsFixture()
	var peer netip.Addr
	for i := range 257 {
		peer = netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		pressureExchange(t, o, k, peer, "first.example.", 10, at, at)
		pressureExchange(t, o, k, peer, "second.example.", 1, at, at)
	}
	pressureExchange(t, o, k, peer, "first.example.", 4, at.Add(2*time.Second), at.Add(2*time.Second))
	k.peer = peer
	if len(o.dnsPairs) != 256 || o.dns[k].name != "" {
		t.Fatal("pair overflow must stay ambiguous")
	}
	o.sweepDNS(at.Add(10*time.Second), true)
	if len(o.dnsPairs) != 0 || len(o.dns) != 0 {
		t.Fatal("expired pair records retained")
	}
}
