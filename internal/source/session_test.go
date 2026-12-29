package source

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"wirehound/internal/capture"

	"golang.org/x/net/dns/dnsmessage"
)

// Build the same clipped view as a 96-byte metadata snapshot. The monitor
// must retain the original IP length without treating the prefix as a packet.
func sessionFrame(proto, local, remote int, down bool, flags byte, payload []byte, clipped bool) capture.Frame {
	h := 8
	if proto == 6 {
		h = 20
	}
	b := make([]byte, 34+h+len(payload))
	b[12], b[14], b[23] = 8, 0x45, byte(proto)
	binary.BigEndian.PutUint16(b[16:], uint16(len(b)-14))
	client, peer := [4]byte{192, 0, 2, 10}, [4]byte{203, 0, 113, 1}
	if remote == 53 {
		peer = [4]byte{192, 0, 2, 1}
	}
	b[0], b[5], b[6], b[11] = 2, 1, 2, 10
	if down {
		b[5], b[11] = b[11], b[5]
		client, peer = peer, client
		local, remote = remote, local
	}
	copy(b[26:], client[:])
	copy(b[30:], peer[:])
	binary.BigEndian.PutUint16(b[34:], uint16(local))
	binary.BigEndian.PutUint16(b[36:], uint16(remote))
	if proto == 6 {
		b[46], b[47] = 0x50, flags
	} else {
		binary.BigEndian.PutUint16(b[38:], uint16(len(b)-34))
	}
	copy(b[34+h:], payload)
	f := capture.Frame{Link: 1, Original: len(b), Data: b}
	if clipped {
		f.Data = b[:96:96]
	}
	capture.Decode(&f, &capture.Stats{})
	return f
}

func sessionDNSAnswer(t *testing.T, m Monitor, w *window, host string, at time.Time) {
	t.Helper()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(host + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	d := dnsmessage.Message{Header: dnsmessage.Header{ID: 32}, Questions: []dnsmessage.Question{q}}
	for _, reply := range []bool{false, true} {
		if reply {
			d.Response = true
			d.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 1}},
			}}
		}
		body, err := d.Pack()
		if err != nil {
			t.Fatal(err)
		}
		m.add(w, sessionFrame(17, 50123, 53, reply, 0, body, false), at)
	}
}

// Discard only the flushed accounting window, keeping the monitor's caches.
func nextSessionWindow(w *window) {
	w.flows, w.labels = nil, nil
	clear(w.index)
}

// A structurally plausible Initial for DNS association, without a direct name.
func dnsInitialPacket() []byte {
	payload := make([]byte, 1200)
	payload[0], payload[4], payload[5] = 0xc0, 1, 8
	copy(payload[6:14], "abcdefgh")
	binary.BigEndian.PutUint16(payload[16:], 0x4000|uint16(len(payload)-18))
	return payload
}

func TestClippedSessionContinuity(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		proto, refresh, idle int
	}{{"TCP", 6, 130, 240}, {"UDP", 17, 16, 30}} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Unix(500, 0)
			m := Monitor{Limit: 8, CheckAdFields: func(string) bool { return true }}
			w := appWindow(t)
			const host = "media.example.com"
			sessionDNSAnswer(t, m, &w, host, at)
			var start []byte
			if tc.proto == 17 {
				start = dnsInitialPacket()
			}
			m.add(&w, sessionFrame(tc.proto, 51500, 443, false, 2, start, false), at)
			if got := w.labels[2]; got.Domain != host || !strings.Contains(got.Reason, "DNS answer") {
				t.Fatal("missing initial evidence", got)
			}
			payload := make([]byte, 1400)
			payload[0] = 0x40
			frame := func(down bool) capture.Frame {
				return sessionFrame(tc.proto, 51500, 443, down, 16, payload, true)
			}
			check := func(sec int, f capture.Frame, want string) {
				t.Helper()
				nextSessionWindow(&w)
				if _, ok := PacketFromFrame(f); ok {
					t.Fatal("clipped body reached signature inspection")
				}
				m.add(&w, f, at.Add(time.Duration(sec)*time.Second))
				if len(w.flows) != 1 || w.flows[0].Bytes != uint64(f.Original-14) || w.flows[0].Packets != 1 {
					t.Fatal("incorrect accounting", w.flows)
				}
				got := w.labels[0]
				if got.AdFields != 0 || got.Domain != want || want != "" && (got.Service != "Example" ||
					!strings.Contains(got.Reason, " DNS ") || !strings.Contains(got.Reason, "active "+tc.name)) {
					t.Fatalf("at %ds got %+v, want %q", sec, got, want)
				}
			}
			other := frame(true)
			other.Data[5]++
			check(2, other, "")
			other = frame(true)
			other.Tagged, other.VLAN = true, 12
			check(3, other, "")
			check(4, sessionFrame(tc.proto, 51501, 443, true, 16, payload, true), "")
			check(tc.refresh, frame(true), host)
			check(tc.refresh-1, frame(false), "")
			check(2*tc.refresh, frame(false), host)
			check(2*tc.refresh+tc.idle, frame(true), "")
		})
	}
}

func TestClippedSessionConflicts(t *testing.T) {
	for _, proto := range []int{6, 17} {
		for _, cause := range []string{"new session", "shared address", "idle conflict"} {
			t.Run(map[int]string{6: "TCP", 17: "UDP"}[proto]+"/"+cause, func(t *testing.T) {
				at := time.Unix(500, 0)
				m := Monitor{Limit: 8}
				w := appWindow(t)
				sessionDNSAnswer(t, m, &w, "media.example.com", at)
				initial := dnsInitialPacket()
				m.add(&w, sessionFrame(proto, 51500, 443, false, 2, initial, false), at)
				if cause == "new session" {
					nextSessionWindow(&w)
					m.add(&w, sessionFrame(proto, 51500, 443, false, 2, initial, true), at.Add(2*time.Second))
				} else {
					sessionDNSAnswer(t, m, &w, "other.example.com", at.Add(time.Millisecond))
					if cause == "shared address" {
						// An unrecognised marker cannot protect an old hint.
						m.add(&w, sessionFrame(proto, 51500, 443, true, 16, make([]byte, 1400), true), at.Add(time.Second/2))
					}
				}
				nextSessionWindow(&w)
				reply := make([]byte, 1400)
				reply[0] = 0x40
				m.add(&w, sessionFrame(proto, 51500, 443, true, 16, reply, true), at.Add(3*time.Second))
				if l := w.labels[0]; l.Domain != "" {
					t.Fatal("revived an old name", l)
				}
			})
		}
	}
}

func TestClippedHTTPReplies(t *testing.T) {
	at := time.Unix(500, 0)
	m := Monitor{Limit: 8, CheckAdFields: func(string) bool { return true }}
	w := appWindow(t)
	req := []byte("GET / HTTP/1.1\r\nHost: media.example.com\r\n\r\n")
	m.add(&w, sessionFrame(6, 51500, 80, false, 16, req, false), at)
	body := make([]byte, 1400)
	copy(body, "GET /?lat=42 HTTP/1.1\r\nHost: ad.example\r\n\r\n")
	for _, tc := range []struct {
		sec        int
		down, want bool
		flags      byte
	}{{-1, true, false, 16}, {1, true, true, 16}, {2, false, true, 16}, {3, true, true, 4}, {4, true, false, 16}} {
		nextSessionWindow(&w)
		m.add(&w, sessionFrame(6, 51500, 80, tc.down, tc.flags, body, true), at.Add(time.Duration(tc.sec)*time.Second))
		got := w.labels[0]
		if got.AdFields != 0 || tc.want && (got.Domain != "media.example.com" || !strings.Contains(got.Reason, "HTTP Host")) ||
			!tc.want && got.Domain != "" {
			t.Fatal(tc, got)
		}
	}
}

func TestOnlyValidUDP443CanContinueDNS(t *testing.T) {
	at := time.Unix(500, 0)
	m := Monitor{Limit: 8}
	for _, tc := range []struct {
		port               int
		clipped, malformed bool
	}{{51820, false, false}, {123, false, false}, {443, true, false}, {443, false, true}} {
		w := appWindow(t)
		sessionDNSAnswer(t, m, &w, "media.example.com", at)
		payload := dnsInitialPacket()
		start := sessionFrame(17, 51500, tc.port, false, 0, payload, tc.clipped)
		if tc.malformed {
			start.Data[39]--
		}
		m.add(&w, start, at)
		nextSessionWindow(&w)
		payload[0] = 0x40
		m.add(&w, sessionFrame(17, 51500, tc.port, true, 0, payload, true), at.Add(2*time.Second))
		if got := w.labels[0]; got.Domain != "" {
			t.Fatal(tc, got)
		}
	}
}

func TestLateDirectReplyName(t *testing.T) {
	for _, tc := range []struct{ name, service, want string }{
		{"known transport", "HTTP", "media.example.com"},
		{"unknown transport", "", "media.example.com"},
		{"tunnel", "WireGuard", ""},
		{"mixed requests", "HTTP", ""},
		{"late DNS only", "HTTP", ""},
		{"changed identity", "HTTP", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := time.Unix(500, 0)
			m := Monitor{Limit: 8}
			w := appWindow(t)
			response := sessionFrame(6, 51500, 80, true, 16, make([]byte, 1400), true)
			for range 128 {
				m.add(&w, response, at)
			}
			w.labels[0].Service = tc.service
			if tc.service != "" {
				w.labels[0].Reason = " nDPI"
			}
			request := func(host string) {
				b := []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
				m.add(&w, sessionFrame(6, 51500, 80, false, 16, b, false), at)
			}
			switch tc.name {
			case "late DNS only":
				sessionDNSAnswer(t, m, &w, "media.example.com", at)
			case "mixed requests":
				request("other.example.com")
				request("media.example.com")
			case "changed identity":
				request("media.example.com")
				response.Data[5]++
			default:
				request("media.example.com")
			}
			m.add(&w, response, at)
			if got := w.labels[0]; got.Domain != tc.want || got.AdFields != 0 ||
				tc.want == "" && got.Service != tc.service || strings.Count(got.Reason, " nDPI") > 1 {
				t.Fatal(got)
			}
			if w.flows[0].Packets != 129 || w.flows[0].Bytes != 129*uint64(response.IPBytes) {
				t.Fatal(w.flows[0])
			}
		})
	}
}

func TestNewDNSCannotRenameExistingSocket(t *testing.T) {
	for _, tc := range []struct {
		proto  int
		finish string
	}{{6, "start"}, {17, "start"}, {6, "direct"}, {6, "expiry"}, {17, "expiry"}} {
		proto := tc.proto
		remote := 443
		if tc.finish == "direct" {
			remote = 80
		}
		at := time.Unix(500, 0)
		m := Monitor{Limit: 8}
		w := appWindow(t)
		initial, reply := dnsInitialPacket(), make([]byte, 1400)
		reply[0] = 0x40
		sessionDNSAnswer(t, m, &w, "media.example.com", at)
		m.add(&w, sessionFrame(proto, 51500, remote, false, 2, initial, false), at)
		nextSessionWindow(&w)
		sessionDNSAnswer(t, m, &w, "other.example.com", at.Add(2*time.Second))
		check := func(ms int, port int, want string) {
			t.Helper()
			nextSessionWindow(&w)
			m.add(&w, sessionFrame(proto, port, remote, true, 16, reply, true), at.Add(time.Duration(ms)*time.Millisecond))
			if l := w.labels[0]; l.Domain != want || want == "" && l.Service != "" {
				t.Fatalf("proto %d at %dms: got %+v, want %q", proto, ms, l, want)
			}
		}
		check(2100, 51500, "")
		check(2200, 51501, "other.example.com")
		check(2300, 51500, "")
		switch tc.finish {
		case "start":
			m.add(&w, sessionFrame(proto, 51500, remote, false, 2, initial, false), at.Add(2500*time.Millisecond))
			check(4000, 51500, "other.example.com")
		case "direct":
			request := []byte("GET / HTTP/1.1\r\nHost: direct.example.com\r\n\r\n")
			m.add(&w, sessionFrame(proto, 51500, remote, false, 16, request, false), at.Add(2500*time.Millisecond))
			check(4000, 51500, "direct.example.com")
		case "expiry":
			expiry := 240000
			if proto == 17 {
				expiry = 30000
			}
			sessionDNSAnswer(t, m, &w, "other.example.com", at.Add(time.Duration(expiry-500)*time.Millisecond))
			check(expiry-1, 51500, "")
			check(expiry, 51500, "other.example.com")
		}
	}
}

func TestRepliesBeginningAfterNameChange(t *testing.T) {
	at := time.Unix(500, 0)
	m := Monitor{Limit: 8}
	w := appWindow(t)
	request := func(host string) {
		m.add(&w, sessionFrame(6, 51500, 80, false, 16, []byte("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), false), at)
	}
	reply := sessionFrame(6, 51500, 80, true, 16, make([]byte, 1400), true)
	request("one.example")
	request("two.example")
	for range 3 {
		m.add(&w, reply, at)
		request("two.example")
	}
	if !w.labels[0].MixedHTTP || w.labels[1].MixedHTTP || w.labels[1].Domain != "two.example" {
		t.Fatal("mixed requests tainted separate replies", w.labels)
	}
	request("three.example")
	if !w.labels[1].MixedHTTP {
		t.Fatal("missed later conflict")
	}
}

func TestMixedNamesPropagateToBusyReplies(t *testing.T) {
	for _, dnsStart := range []bool{false, true} {
		at := time.Unix(500, 0)
		m := Monitor{Limit: 8, CheckAdFields: func(string) bool { return true }}
		w := appWindow(t)
		request := func(host string) capture.Frame {
			return sessionFrame(6, 51500, 80, false, 16, []byte("GET /?lat=1&lon=2 HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), false)
		}
		first := request("media.example.com")
		if dnsStart {
			sessionDNSAnswer(t, m, &w, "media.example.com", at)
			nextSessionWindow(&w)
			first = sessionFrame(6, 51500, 80, false, 2, nil, false)
		}
		m.add(&w, first, at)
		reply := sessionFrame(6, 51500, 80, true, 16, make([]byte, 1400), true)
		for range 7 {
			m.add(&w, reply, at)
		}
		if w.labels[0].MixedHTTP || w.labels[1].MixedHTTP || w.labels[1].Domain != "media.example.com" {
			t.Fatal("premature ambiguity", w.labels)
		}
		up := first.IPBytes
		if dnsStart {
			m.add(&w, first, at.Add(2*time.Second))
			up += first.IPBytes
		}
		last := request("other.example.com")
		m.add(&w, last, at.Add(2*time.Second))
		m.add(&w, reply, at.Add(2*time.Second))
		if !w.labels[0].MixedHTTP || !w.labels[1].MixedHTTP || w.labels[0].AdFields != 0 || w.labels[1].AdFields != 0 ||
			w.labels[0].Domain != "other.example.com" || w.labels[1].Domain != "media.example.com" {
			t.Fatal("mixed counter or watch label", dnsStart, w.labels)
		}
		if len(w.flows) != 2 || w.flows[0].Bytes != uint64(up+last.IPBytes) || w.flows[1].Bytes != 8*uint64(reply.IPBytes) {
			t.Fatal("changed accounting", w.flows)
		}
	}
}
