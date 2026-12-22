package httpapi

import (
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"testing"
)

func TestDirectName(t *testing.T) {
	h := server{}
	h.settings.LocalNetworks = []netip.Prefix{netip.MustParsePrefix("192.168.5.0/24")}
	for _, ip := range []string{"192.168.5.0", "192.168.5.255", "192.168.6.8", "8.8.8.8"} {
		if h.directTarget(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	if !h.directTarget(netip.MustParseAddr("192.168.5.5")) {
		t.Fatal("LAN rejected")
	}
	q := dnsmessage.MustNewName("5.5.168.192.in-addr.arpa.")
	m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}}
	for i, n := range []string{"console.local.", "other.local."} {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(n)}})
		b, err := m.Pack()
		if err != nil || oneLocalName(b, q) != []string{"console", ""}[i] || oneLocalName(b, dnsmessage.MustNewName("wrong.local.")) != "" {
			t.Fatal(err)
		}
	}
}
