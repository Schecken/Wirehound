package passive

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

type applicationDirectory struct{ a *Applications }

func (d applicationDirectory) Applications() *Applications        { return d.a }
func (d applicationDirectory) Enrich(*Labels, netip.Addr, string) {}

// Published client Initial from RFC 9369 Appendix A.2.
func TestQUICv2(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9369-a2.hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil || initialName(b) != "example.com" {
		t.Fatal(err, initialName(b))
	}
	b[len(b)-1] ^= 1
	if initialName(b) != "" {
		t.Fatal("accepted corrupt packet")
	}
}
func TestAppQUIC(t *testing.T) {
	// Published client Initial from RFC 9001 Appendix A.2.
	raw, err := os.ReadFile("testdata/rfc9001-a2.hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil || initialName(b) != "example.com" {
		t.Fatal(err, initialName(b))
	}
	for i := range b {
		if initialName(b[:i]) != "" {
			t.Fatal(i)
		}
	}
	a, err := NewApplications([]byte("Example\tMedia\texample.com"))
	if err != nil {
		t.Fatal(err)
	}
	o := Observer{Directory: applicationDirectory{a}}
	ip, peer := netip.MustParseAddr("192.0.2.42"), netip.MustParseAddr("198.51.100.9")
	at := time.Unix(1000, 0)
	packet := append(make([]byte, 8), b...)
	binary.BigEndian.PutUint16(packet[4:], uint16(len(packet)))
	if l := o.Observe(nil, packet, ip, peer, false, 4, 17, 50000, 443, at); l.Service != "Example" || l.Category != "Media" || l.Domain != "example.com" {
		t.Fatal(l)
	}
	for _, tc := range []struct {
		vlan, port, sec int
		want            string
	}{{4, 50000, 1, "Example"}, {5, 50000, 1, ""}, {4, 50001, 1, ""}, {4, 50000, 122, ""}} {
		if l := o.Observe(nil, nil, ip, peer, true, tc.vlan, 17, 443, tc.port, at.Add(time.Duration(tc.sec)*time.Second)); l.Service != tc.want {
			t.Fatal(tc, l)
		}
	}
	b[900] ^= 1
	if initialName(b) != "" {
		t.Fatal("bad authentication tag accepted")
	}
	for range 140 {
		o.Observe(nil, packet, ip, peer, false, 4, 17, 50000, 443, at.Add(123*time.Second))
	}
	if a.budget != 0 {
		t.Fatal(a.budget)
	}
}
func TestApplicationRules(t *testing.T) {
	raw, err := os.ReadFile("../../packaging/heavy/apps.tsv")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewApplications(raw)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"music.youtube.com": "YouTube Music", "cdn.steamcontent.com": "Steam", "fakegithub.com": "", "google.com.invalid": "", "shared.cloudfront.net": "", "meet.google.com": "Google Meet"} {
		l := Labels{Domain: host}
		a.classify(&l)
		if l.Service != want {
			t.Fatal(l)
		}
	}
	for _, v := range []string{"", "bad", "A\tB\tcom", "A\tB\ta.test a.test", "A\tB\t*.com"} {
		if _, err := NewApplications([]byte(v)); err == nil {
			t.Fatal(v)
		}
	}
}

func TestSessionDNS(t *testing.T) {
	a, err := NewApplications([]byte("Radio\tMusic\tradio.example"))
	if err != nil {
		t.Fatal(err)
	}
	o := Observer{Directory: applicationDirectory{a}}
	k := key{client: netip.MustParseAddr("192.0.2.5"), peer: netip.MustParseAddr("198.51.100.2")}
	at := time.Unix(1000, 0)
	observe := func(sec int, port int, flags byte, down bool) Labels {
		b := make([]byte, 20)
		b[12] = 0x50
		b[13] = flags
		src, dst := port, 443
		if down {
			src, dst = dst, src
		}
		return o.Observe(nil, b, k.client, k.peer, down, 0, 6, src, dst, at.Add(time.Duration(sec)*time.Second))
	}
	observe(0, 10001, 16, false)
	o.dns[k] = dnsBinding{"radio.example", at, at.Add(time.Second)}
	observe(0, 10001, 2, false)
	if observe(5, 10002, 16, true).Domain != "" {
		t.Fatal("leaked to another socket")
	}
	for _, s := range []int{45, 105, 165} {
		l := observe(s, 10001, 16, true)
		if l.Service != "Radio" || !strings.Contains(l.Reason, "DNS answer") {
			t.Fatal(l)
		}
	}
	if observe(-1, 10001, 16, true).Domain != "" {
		t.Fatal("TCP name used before the session began")
	}
	if observe(166, 10001, 2, false).Domain != "" || observe(167, 10001, 16, true).Domain != "" {
		t.Fatal("reused socket")
	}
	if rule, _ := a.Resolve("files.pythonhosted.org"); rule.Service != "PyPI" {
		t.Fatal(rule)
	}
	if rule, _ := a.Resolve("notpythonhosted.org"); rule.Service != "" {
		t.Fatal(rule)
	}
}

func TestScopedUDPName(t *testing.T) {
	a, _ := NewApplications([]byte("Radio\tMusic\tradio.example"))
	k := key{client: netip.MustParseAddr("192.0.2.8"), peer: netip.MustParseAddr("198.51.100.9")}
	at := time.Unix(900, 0)
	packet := dnsInitialDatagram(1, 0xc0)
	a.udpDNS(&Labels{Domain: "video.plex.direct", Reason: " DNS answer"}, k, false, 55001, 443, packet, at, false)
	packet[8] = 0x40
	check := func(port, sec int, amb bool) string {
		var l Labels
		a.udpDNS(&l, k, true, 443, port, packet, at.Add(time.Duration(sec)*time.Second), amb)
		a.classify(&l)
		return l.Service
	}
	if check(55001, -1, false) != "" || check(55002, 4, false) != "" || check(55001, 10, false) != "Plex" || check(55001, 11, true) != "" || check(55001, 12, false) != "" {
		t.Fatal("UDP name escaped tuple or ambiguity")
	}
}
