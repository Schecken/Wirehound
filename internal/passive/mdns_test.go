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
	frame := []byte{1, 0, 94, 0, 0, 251, 2, 0, 0, 0, 0, 1}
	var o Observer
	now := time.Unix(1000, 0)
	got := o.Observe(frame, udp, a, netip.MustParseAddr("224.0.0.251"), false, 1, 17, 5353, 5353, now)
	if !strings.Contains(got.Reason, "mDNS · printer") || got.Name != "studio.local" {
		t.Fatal(got)
	}
	// The same bridge can carry another client's packets on this VLAN.
	if other := o.Observe(frame, nil, a.Next(), a, false, 1, 17, 0, 0, now.Add(time.Second)); other.Name != "" {
		t.Fatalf("unrelated address inherited %q", other.Name)
	}
	for _, tc := range []struct {
		vlan int
		age  time.Duration
		want string
	}{{1, time.Minute, "studio.local"}, {2, time.Minute, ""}, {1, 5 * time.Minute, ""}} {
		got = o.Observe(frame, nil, a, a.Next(), false, tc.vlan, 17, 0, 0, now.Add(tc.age))
		if got.Name != tc.want {
			t.Fatalf("VLAN %d after %v: got %q, want %q", tc.vlan, tc.age, got.Name, tc.want)
		}
	}
	if role, host := announcedDevice(raw[:len(raw)-1], a); role != "" || host != "" {
		t.Fatal("incomplete announcement")
	}
	if role, host := announcedDevice(raw, a.Next()); role != "" || host != "" {
		t.Fatal("unrelated announcement")
	}
	rr.Name = dnsmessage.MustNewName("Other._smb._tcp.local.")
	msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: rr, Body: &dnsmessage.SRVResource{Port: 445, Target: target}})
	raw, e = msg.Pack()
	if role, host := announcedDevice(raw, a); e != nil || role != "" || host != "studio.local" {
		t.Fatal("conflicting services")
	}
}

func TestAnnouncedDeviceNames(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::7")
	address := func(name string) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 30},
			Body:   &dnsmessage.AAAAResource{AAAA: src.As16()},
		}
	}
	host := address("Studio.local.")
	other, expired := address("guest.local."), host
	expired.Header.TTL = 0
	srv := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("Clock._ntp._udp.local."), Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("studio.LOCAL."), Port: 123},
	}
	stale, offsite := srv, srv
	stale.Header.TTL = 0
	offsite.Header.Name = dnsmessage.MustNewName("Clock._ntp._udp.example.")
	for _, tc := range []struct {
		name        string
		answers     []dnsmessage.Resource
		additionals []dnsmessage.Resource
		want        string
	}{
		{"direct", []dnsmessage.Resource{host}, nil, "studio.local"},
		{"direct duplicate", []dnsmessage.Resource{host, address("STUDIO.LOCAL.")}, nil, "studio.local"},
		{"unknown service with local target", []dnsmessage.Resource{srv}, []dnsmessage.Resource{other, host}, "studio.local"},
		{"conflicting answer", []dnsmessage.Resource{host, other}, nil, ""},
		{"conflicting linked additional", []dnsmessage.Resource{other, srv}, []dnsmessage.Resource{host}, ""},
		{"unlinked additional", []dnsmessage.Resource{srv}, []dnsmessage.Resource{other}, ""},
		{"nonlocal service", []dnsmessage.Resource{offsite}, []dnsmessage.Resource{host}, ""},
		{"expired service", []dnsmessage.Resource{stale}, []dnsmessage.Resource{host}, ""},
		{"expired address", []dnsmessage.Resource{srv}, []dnsmessage.Resource{expired}, ""},
		{"external name", []dnsmessage.Resource{address("studio.example.")}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: tc.answers, Additionals: tc.additionals}
			raw, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			if role, name := announcedDevice(raw, src); role != "" || name != tc.want {
				t.Fatalf("got role %q and name %q, want no role and name %q", role, name, tc.want)
			}
		})
	}
}
