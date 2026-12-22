package passive

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAnnouncedRole(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.10")
	target := dnsmessage.MustNewName("studio.local.")
	rr := dnsmessage.ResourceHeader{Name: target, Class: dnsmessage.ClassINET | 0x8000, TTL: 120}
	msg := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Additionals: []dnsmessage.Resource{{Header: rr, Body: &dnsmessage.AResource{A: a.As4()}}}}
	rr.Name = dnsmessage.MustNewName("Office._ipp._tcp.local.")
	msg.Answers = []dnsmessage.Resource{{Header: rr, Body: &dnsmessage.SRVResource{Port: 631, Target: target}}}
	raw, e := msg.Pack()
	if e != nil {
		t.Fatal(e)
	}
	udp := append(make([]byte, 8), raw...)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	var o Observer
	got := o.Observe(nil, udp, a, netip.MustParseAddr("224.0.0.251"), false, 1, 17, 5353, 5353, time.Now())
	if !strings.Contains(got.Reason, "mDNS · printer") {
		t.Fatal(got)
	}
	if announcedRole(raw[:len(raw)-1], a) != "" || announcedRole(raw, a.Next()) != "" {
		t.Fatal("incomplete or unrelated announcement")
	}
	rr.Name = dnsmessage.MustNewName("Other._smb._tcp.local.")
	msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: rr, Body: &dnsmessage.SRVResource{Port: 445, Target: target}})
	raw, e = msg.Pack()
	if e != nil || announcedRole(raw, a) != "" {
		t.Fatal("conflicting services")
	}
}
