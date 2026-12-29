package passive

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsRecord(owner string, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   body,
	}
}

func dnsAlias(owner, target string, ttl uint32) dnsmessage.Resource {
	return dnsRecord(owner, ttl, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
}

func dnsPacket(t *testing.T, name string, typ dnsmessage.Type, answers ...dnsmessage.Resource) []byte {
	t.Helper()
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 72, Response: len(answers) != 0},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
		Answers:   answers,
	}
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func dnsFixture() (*Observer, key, time.Time) {
	k := key{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.1"), "02:00:00:00:00:0a", 7}
	at := time.Unix(100, 0)
	var o Observer
	o.Observe(nil, nil, k.client, k.peer, false, k.vlan, 17, 0, 0, at)
	return &o, k, at
}

func TestDNSAliasOrderAndLifetime(t *testing.T) {
	peer4 := netip.MustParseAddr("198.51.100.5")
	peer6 := netip.MustParseAddr("2001:db8::5")
	for _, tc := range []struct {
		typ  dnsmessage.Type
		addr netip.Addr
		body dnsmessage.ResourceBody
	}{
		{dnsmessage.TypeA, peer4, &dnsmessage.AResource{A: peer4.As4()}},
		{dnsmessage.TypeAAAA, peer6, &dnsmessage.AAAAResource{AAAA: peer6.As16()}},
	} {
		answers := []dnsmessage.Resource{
			dnsAlias("video.test.", "proxy.test.", 50),
			dnsAlias("proxy.test.", "cdn.test.", 2),
			dnsRecord("cdn.test.", 60, tc.body),
		}
		for _, reverse := range []bool{false, true} {
			if reverse {
				slices.Reverse(answers)
			}
			o, k, at := dnsFixture()
			o.observeDNS(k, 5000, false, false, dnsPacket(t, "video.test.", tc.typ), at)
			o.observeDNS(k, 5000, false, true, dnsPacket(t, "video.test.", tc.typ, answers...), at)
			k.peer = tc.addr
			if got := o.dns[k]; got.name != "video.test" || !got.until.Equal(at.Add(2*time.Second)) {
				t.Errorf("%v reverse=%v got %+v", tc.typ, reverse, got)
			}
		}
	}
}

func TestDNSRejectsIncompleteOrAmbiguousAnswers(t *testing.T) {
	const name = "video.test."
	const typ = dnsmessage.TypeA
	address := &dnsmessage.AResource{A: [4]byte{198, 51, 100, 5}}
	direct := dnsRecord(name, 10, address)
	alias := dnsAlias(name, "cdn.test.", 30)
	end := dnsRecord("cdn.test.", 10, address)
	packet := func(rr ...dnsmessage.Resource) []byte { return dnsPacket(t, name, typ, rr...) }
	short := packet(direct, end)
	truncated := packet(direct)
	truncated[2] |= 2
	badLength := packet(direct)
	binary.BigEndian.PutUint16(badLength[len(badLength)-6:], 3)
	missingTail := packet(direct)
	binary.BigEndian.PutUint16(missingTail[10:], 1)
	badAlias := packet(end, alias)
	// The final CNAME is a two-byte pointer to the earlier owner.
	if badAlias[len(badAlias)-2]&0xc0 != 0xc0 {
		t.Fatal("expected compressed CNAME")
	}
	binary.BigEndian.PutUint16(badAlias[len(badAlias)-4:], 3)
	for label, reply := range map[string][]byte{
		"bad alias length":   badAlias,
		"closed cycle":       packet(alias, dnsAlias("cdn.test.", name, 10)),
		"partial answer":     short[:len(short)-1],
		"truncated flag":     truncated,
		"bad address length": badLength,
		"missing additional": missingTail,
		"too many answers":   packet(slices.Repeat([]dnsmessage.Resource{direct}, 33)...),
		"conflicting alias":  packet(alias, end, dnsAlias(name, "other.test.", 10)),
		"address and alias":  packet(direct, alias, end),
		"loop":               packet(alias, end, dnsAlias("cdn.test.", name, 10)),
		"expired alias":      packet(dnsAlias(name, "cdn.test.", 0), end),
		"expired address":    packet(alias, dnsRecord("cdn.test.", 0, address)),
		"unrelated address":  packet(end),
		"question type":      dnsPacket(t, name, dnsmessage.TypeAAAA, dnsRecord(name, 10, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::5").As16()})),
	} {
		t.Run(label, func(t *testing.T) {
			o, k, at := dnsFixture()
			o.observeDNS(k, 5000, false, false, dnsPacket(t, name, typ), at)
			o.observeDNS(k, 5000, false, true, reply, at)
			if len(o.dns) != 0 {
				t.Fatal(o.dns)
			}
		})
	}
}

func TestDNSReplyScopeAndDeadline(t *testing.T) {
	const name = "video.test."
	o, k, at := dnsFixture()
	answer := dnsRecord(name, 10, &dnsmessage.AResource{A: [4]byte{198, 51, 100, 5}})
	query := dnsPacket(t, name, dnsmessage.TypeA)
	reply := dnsPacket(t, name, dnsmessage.TypeA, answer)
	o.observeDNS(k, 5000, false, false, query, at)
	for _, change := range []func(*key){
		func(k *key) { k.vlan++ },
		func(k *key) { k.mac = "02:00:00:00:00:0b" },
		func(k *key) { k.client = k.client.Next() },
		func(k *key) { k.peer = k.peer.Next() },
	} {
		other := k
		change(&other)
		o.observeDNS(other, 5000, false, true, reply, at)
	}
	otherID := slices.Clone(reply)
	otherID[0]++
	o.observeDNS(k, 5000, false, true, otherID, at)
	o.observeDNS(k, 5001, false, true, reply, at)
	o.observeDNS(k, 5000, true, true, reply, at)
	o.observeDNS(k, 5000, false, true, reply, at.Add(15*time.Second))
	o.observeDNS(k, 5000, false, false, query, at)
	o.observeDNS(k, 5000, false, true, reply, at.Add(-time.Second))
	if len(o.dns) != 0 {
		t.Fatal("unmatched, expired or out-of-order reply was cached")
	}
}

func TestDNSDuplicateTTLAndDirectPriority(t *testing.T) {
	o, k, at := dnsFixture()
	peer := netip.MustParseAddr("198.51.100.5")
	frame := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 10}
	address := &dnsmessage.AResource{A: peer.As4()}
	const name = "video.test."
	answers := slices.Repeat([]dnsmessage.Resource{dnsAlias(name, "cdn.test.", 40)}, 30)
	answers = append(answers, dnsRecord("cdn.test.", 2, address), dnsRecord("cdn.test.", 10, address))
	for range 2 {
		o.observeDNS(k, 5000, false, false, dnsPacket(t, name, dnsmessage.TypeA), at)
		o.observeDNS(k, 5000, false, true, dnsPacket(t, name, dnsmessage.TypeA, answers...), at)
		if got := o.Observe(frame, nil, k.client, peer, false, k.vlan, 6, 5001, 80, at); got.Domain != "video.test" {
			t.Fatalf("missing name at 32 answers: %+v", got)
		}
		if got := o.Observe(frame, nil, k.client, peer, false, k.vlan, 6, 5001, 80, at.Add(2*time.Second)); got.Domain != "" {
			t.Fatalf("duplicate address extended its TTL: %+v", got)
		}
		slices.Reverse(answers)
	}
	request := make([]byte, 20)
	request[12] = 0x50
	request = append(request, "GET / HTTP/1.1\r\nHost: direct.test\r\n\r\n"...)
	if got := o.Observe(frame, request, k.client, peer, false, k.vlan, 6, 5002, 80, at); got.Domain != "direct.test" {
		t.Fatal("direct name lost priority", got)
	}
	o.observeDNS(k, 5000, false, false, dnsPacket(t, "other.test.", dnsmessage.TypeA), at)
	o.observeDNS(k, 5000, false, true, dnsPacket(t, "other.test.", dnsmessage.TypeA, dnsRecord("other.test.", 10, address)), at)
	if got := o.Observe(frame, nil, k.client, peer, false, k.vlan, 6, 5003, 80, at); got.Domain != "" {
		t.Fatal("shared address became unambiguous", got)
	}
}

func TestDNSBindingRequiresEarlierReply(t *testing.T) {
	o, k, at := dnsFixture()
	frame := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 10}
	peer := netip.MustParseAddr("198.51.100.5")
	record := dnsRecord("example.test.", 12, &dnsmessage.AResource{A: peer.As4()})
	o.observeDNS(k, 5000, false, false, dnsPacket(t, "example.test.", dnsmessage.TypeA), at)
	reply := at.Add(time.Second)
	o.observeDNS(k, 5000, false, true, dnsPacket(t, "example.test.", dnsmessage.TypeA, record), reply)
	lookup := func(stamp time.Time) string {
		return o.Observe(frame, nil, k.client, peer, false, k.vlan, 6, 5001, 443, stamp).Domain
	}
	if lookup(reply) != "example.test" || lookup(at) != "" || lookup(reply.Add(12*time.Second)) != "" {
		t.Fatal("name associated outside the reply interval")
	}
}
