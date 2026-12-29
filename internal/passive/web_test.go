package passive

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
	"wirehound/internal/appdb"
)

func fixtureHello(name string) []byte {
	hello := make([]byte, 52)
	hello[0] = 22
	hello[1] = 3
	hello[5] = 1
	hello[9] = 3
	hello[45] = 2
	hello[48] = 1
	ext := append([]byte{0, 0, 0, byte(len(name) + 5), 0, byte(len(name) + 3), 0, 0, byte(len(name))}, name...)
	hello[51] = byte(len(ext))
	hello = append(hello, ext...)
	binary.BigEndian.PutUint16(hello[3:], uint16(len(hello)-5))
	binary.BigEndian.PutUint16(hello[7:], uint16(len(hello)-9))
	return hello
}
func TestObservedWeb(t *testing.T) {
	name := "video.example.test"
	hello := fixtureHello(name)
	a := &Applications{}
	id := webKey{}
	t0 := time.Unix(50, 0)
	if a.tlsPart(id, hello[:48], 100, t0) != "" || a.tlsPart(id, hello[48:], 149, t0) != "" || a.tlsPart(id, hello[48:], 148, t0) != name {
		t.Fatal("TLS continuation")
	}
	k := fragmentKey{id, "dcid"}
	if a.prefix(k, 0, hello[5:48], 0, t0) != "" || a.prefix(k, 43, hello[48:], 0, t0) != name {
		t.Fatal("QUIC continuation")
	}
	a.tlsPart(id, hello[:48], 100, t0)
	if a.tlsPart(id, hello[48:], 148, t0.Add(3*time.Second)) != "" {
		t.Fatal("expired prefix")
	}
	for i := 0; i < len(hello); i++ {
		if helloName(hello[:i]) != "" {
			t.Fatal(i)
		}
	}
	if helloName(hello) != name {
		t.Fatal("missing SNI")
	}
	var o Observer
	ip, peer := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.4")
	tcp := make([]byte, 20)
	tcp[12] = 0x50
	at := time.Unix(1000, 0)
	o.Observe(nil, append(tcp, hello...), ip, peer, false, 0, 6, 12345, 443, at)
	for _, tc := range []struct {
		port  int
		after time.Duration
		want  string
	}{{12345, time.Minute, name}, {12346, time.Minute, ""}, {12345, 10*time.Minute + time.Second, name}, {12345, 22 * time.Minute, name}, {12345, 38 * time.Minute, ""}} {
		if l := o.Observe(nil, nil, ip, peer, true, 0, 6, 443, tc.port, at.Add(tc.after)); l.Domain != tc.want {
			t.Fatal(l)
		}
	}
	if webName(80, []byte("GET / HTTP/1.1\r\nHost: Example.test:80\r\n\r\n")) != "example.test" {
		t.Fatal("HTTP")
	}
}

func TestWholeDomainService(t *testing.T) {
	if serviceName("i.ytimg.com") != "YouTube" || serviceName("notyoutube.com") != "" || serviceName("google.com.example.org") != "" {
		t.Fatal("suffix boundary")
	}
}

func TestDirectNameOnClippedHeaders(t *testing.T) {
	at := time.Unix(1000, 0)
	ip, peer := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.4")
	frame := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2}
	reply := []byte{2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1}
	o := Observer{Directory: applicationDirectory{NewSessions()}}
	header := make([]byte, 20)
	header[12], header[13] = 0x50, 0x10
	const host = "video.example.test"
	o.Observe(frame, append(header, fixtureHello(host)...), ip, peer, false, 5, 6, 12345, 443, at)
	check := func(sec int, want string) {
		t.Helper()
		got := o.ObserveHeader(reply, header, ip, peer, true, 5, 6, 443, 12345, at.Add(time.Duration(sec)*time.Second))
		if got.Domain != want || got.AdFields != 0 {
			t.Fatal(sec, got)
		}
	}
	check(-1, "")
	check(5, host)
	check(4, "")
	if got := o.ObserveHeader(reply, header[:19], ip, peer, true, 5, 6, 443, 12345, at.Add(6*time.Second)); got.Domain != "" {
		t.Fatal("missing TCP header refreshed the direct name", got)
	}
	header[13] = 2
	o.ObserveHeader(frame, header, ip, peer, false, 5, 6, 12345, 443, at.Add(6*time.Second))
	header[13] = 16
	check(7, "")
}

func TestClippedQUICContinuity(t *testing.T) {
	at := time.Unix(1000, 0)
	a := NewSessions()
	o := Observer{Directory: applicationDirectory{a}}
	k := key{client: netip.MustParseAddr("192.0.2.2"), peer: netip.MustParseAddr("198.51.100.4"), vlan: 5}
	id := webKey{k, 12345, 443}
	const host = "video.example.test"
	a.flows[id] = quicFlow{entry: entry{host, at.Add(2 * time.Minute)}}
	header := make([]byte, 9)
	binary.BigEndian.PutUint16(header[4:], 1208)
	check := func(sec int, marker byte, want string) {
		t.Helper()
		header[8] = marker
		got := o.ObserveHeader(nil, header, k.client, k.peer, true, k.vlan, 17, 443, id.local, at.Add(time.Duration(sec)*time.Second))
		if got.Domain != want || got.AdFields != 0 {
			t.Fatal(sec, got)
		}
	}
	check(-1, 0x40, "")
	check(1, 0x40, host)
	check(2, 0, "")
	check(3, 0x40, host)
	header[8] = 0xc0
	o.ObserveHeader(nil, header, k.client, k.peer, false, k.vlan, 17, id.local, 443, at.Add(4*time.Second))
	check(5, 0x40, "")
}

func TestDelayedNameCannotOverwriteConnection(t *testing.T) {
	at := time.Unix(100, 0)
	ip, peer := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.4")
	for _, port := range []int{80, 443} {
		o := Observer{Directory: applicationDirectory{NewSessions()}}
		write := func(name string, sec int) Labels {
			body := fixtureHello(name)
			if port == 80 {
				body = []byte("GET / HTTP/1.1\r\nHost: " + name + "\r\n\r\n")
			}
			tcp := make([]byte, 20)
			tcp[12], tcp[13] = 0x50, 16
			return o.Observe(nil, append(tcp, body...), ip, peer, false, 5, 6, 50000, port, at.Add(time.Duration(sec)*time.Second))
		}
		write("new.example.test", 10)
		delayed := write("old.example.test", 9)
		reply := o.Observe(nil, nil, ip, peer, true, 5, 6, port, 50000, at.Add(11*time.Second))
		if delayed.Domain != "" || reply.Domain != "new.example.test" {
			t.Fatal(port, delayed, reply)
		}
	}
}

func TestNoGuessFromPartialOrConflictingHost(t *testing.T) {
	for _, b := range []string{"GET / HTTP/1.1\r\nHost: video.example", "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n", "GET / HTTP/1.1\r\nHost: video.example:invalid\r\n\r\n", "GET junk\r\nHost: video.example\r\n\r\n"} {
		if got := webName(8000, []byte(b)); got != "" {
			t.Fatal(got)
		}
	}
}

func TestKnownApplicationTraffic(t *testing.T) {
	db, err := appdb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &Applications{Database: db}
	ip, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("203.0.113.1")
	var correct, wrong, missed, abstained int
	for _, tc := range []struct{ host, want string }{
		{"video.nflxvideo.net", "Netflix"}, {"cdn.googlevideo.com", "YouTube"}, {"audio.spotify.com", "Spotify"}, {"steamcommunity.com", "Steam"}, {"api.playstation.net", "PlayStation"}, {"www.reddit.com", "Reddit"}, {"notnetflix.com", ""}, {"youtube.com.invalid", ""}, {"shared.example", ""}, {"", ""},
	} {
		o := Observer{Directory: applicationDirectory{a}}
		tcp := make([]byte, 20)
		tcp[12] = 0x50
		if tc.host != "" {
			tcp = append(tcp, fixtureHello(tc.host)...)
		}
		l := o.Observe(nil, tcp, ip, peer, false, 0, 6, 2345, 443, time.Unix(200, 0))
		got := l.Service
		if got == "HTTPS" || got == "TCP" {
			got = ""
		}
		switch {
		case got != tc.want && got == "":
			missed++
		case got != tc.want:
			wrong++
		case got == "":
			abstained++
		default:
			correct++
		}
		if got != tc.want {
			t.Errorf("%q got %+v want %s", tc.host, l, tc.want)
		}
	}
	t.Logf("synthetic TLS: correct %d wrong %d missed %d expected abstentions %d", correct, wrong, missed, abstained)
}
