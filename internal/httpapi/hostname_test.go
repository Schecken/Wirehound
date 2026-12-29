package httpapi

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Rejection paths must not open a socket or consume a lookup slot.
func TestHostnameAvailability(t *testing.T) {
	now := time.Unix(12345, 0)
	h := server{now: func() time.Time { return now }}
	h.settings.LocalNetworks = []netip.Prefix{netip.MustParsePrefix("192.168.5.0/24")}
	h.rememberDevice("other", "192.168.6.15")
	h.rememberDevice("seen", "192.168.5.12")
	h.rememberDevice("public", "203.0.113.1")
	check := func(key, method string, want int) {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/v1/hostname?key="+key, nil)
		req.Header.Set("X-Wirehound-Lookup", method)
		res := httptest.NewRecorder()
		h.hostname(res, req)
		if res.Code != want || (want == 429) != (res.Header().Get("Retry-After") == "2") {
			t.Errorf("%s %s: got %d %s", method, key, res.Code, res.Body)
		}
	}
	check("seen", "", 403)
	check("missing", "mDNS", 409)
	check("public", "PTR", 409)
	check("other", "mDNS", 403)
	if !h.nextMDNS.IsZero() || !h.nextPTR.IsZero() {
		t.Fatal("unavailable device consumed a lookup slot")
	}
	h.nextMDNS, h.nextPTR = now.Add(time.Second), now.Add(time.Second)
	check("seen", "mDNS", 429)
	check("seen", "PTR", 429)
}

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
