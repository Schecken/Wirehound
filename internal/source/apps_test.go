package source

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"wirehound/internal/capture"
	"wirehound/internal/passive"
)

type appDirectory struct{ app *passive.Applications }

func (d appDirectory) Applications() *passive.Applications        { return d.app }
func (d appDirectory) Enrich(*passive.Labels, netip.Addr, string) {}

type countingDirectory struct {
	appDirectory
	calls int
}

func (d *countingDirectory) Classify(capture.Frame, time.Time) string { d.calls++; return "" }

func TestApplicationAccounting(t *testing.T) {
	raw, err := os.ReadFile("../passive/testdata/rfc9001-a2.hex")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
	if err != nil {
		t.Fatal(err)
	}
	frame := func(down bool, body []byte) capture.Frame {
		b := append(make([]byte, 42), body...)
		b[12], b[14], b[23] = 8, 0x45, 17
		binary.BigEndian.PutUint16(b[16:], uint16(len(b)-14))
		a, z := [4]byte{192, 0, 2, 1}, [4]byte{203, 0, 113, 1}
		x, y := uint16(51234), uint16(443)
		if down {
			a, z = z, a
			x, y = y, x
		}
		copy(b[26:], a[:])
		copy(b[30:], z[:])
		binary.BigEndian.PutUint16(b[34:], x)
		binary.BigEndian.PutUint16(b[36:], y)
		binary.BigEndian.PutUint16(b[38:], uint16(len(b)-34))
		f := capture.Frame{Original: len(b), Link: 1, Data: b}
		capture.Decode(&f, &capture.Stats{})
		return f
	}
	apps, err := passive.NewApplications([]byte("Example\tMedia\texample.com"))
	if err != nil {
		t.Fatal(err)
	}
	m := Monitor{Limit: 10}
	for _, app := range []*passive.Applications{nil, apps} {
		dir := &countingDirectory{appDirectory: appDirectory{app}}
		w := window{nets: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, index: make(map[directionKey]int), observer: passive.Observer{Directory: dir}}
		// Use short QUIC headers for replies. Arbitrary zero-filled UDP
		// datagrams on this socket cannot establish continuity.
		reply := make([]byte, 200)
		reply[0] = 0x40
		for _, f := range []capture.Frame{frame(false, initial), frame(true, reply[:100]), frame(true, reply)} {
			m.add(&w, f, time.Unix(100, 0))
		}
		if app != nil && dir.calls != 0 || app == nil && dir.calls == 0 {
			t.Fatal("redundant or missing classification", dir.calls)
		}
		if len(w.flows) != 2 || w.flows[0].Bytes != 1228 || w.flows[1].Bytes != 356 || w.flows[1].Packets != 2 {
			t.Fatal(w.flows)
		}
		for _, l := range w.labels {
			if (l.Service == "Example") != (app != nil) {
				t.Fatal(l)
			}
		}
	}
}

func appTCP(payload string, port uint16) capture.Frame {
	b := append(make([]byte, 54), payload...)
	b[12], b[14], b[23], b[46], b[47] = 8, 0x45, 6, 0x50, 0x10
	binary.BigEndian.PutUint16(b[16:], uint16(len(b)-14))
	copy(b[26:], []byte{192, 0, 2, 1, 203, 0, 113, 1})
	binary.BigEndian.PutUint16(b[34:], 51234)
	binary.BigEndian.PutUint16(b[36:], port)
	f := capture.Frame{Original: len(b), Link: 1, Data: b}
	capture.Decode(&f, &capture.Stats{})
	return f
}
func appWindow(t testing.TB) window {
	t.Helper()
	a, err := passive.NewApplications([]byte("Example\tMedia\texample.com"))
	if err != nil {
		t.Fatal(err)
	}
	return window{nets: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, index: make(map[directionKey]int), observer: passive.Observer{Directory: appDirectory{a}}}
}
func BenchmarkRepeatedUnknownTCP(b *testing.B) {
	w := appWindow(b)
	m := Monitor{Limit: 10}
	f := appTCP(strings.Repeat("x", 42), 8000)
	at := time.Unix(500, 0)
	b.ReportAllocs()
	for b.Loop() {
		m.add(&w, f, at)
	}
	if w.flows[0].Packets != uint64(b.N) || w.flows[0].Bytes != uint64(b.N)*uint64(f.IPBytes) {
		b.Fatal("accounting")
	}
}

func TestLateName(t *testing.T) {
	for _, method := range []string{"GET", "PUT", "OPTIONS", "PATCH", "DELETE"} {
		w := appWindow(t)
		m := Monitor{Limit: 10}
		at := time.Unix(500, 0)
		first := appTCP(strings.Repeat("x", 42), 8000)
		for range 40 {
			m.add(&w, first, at)
		}
		last := appTCP(method+" /api HTTP/1.1\r\nHost: app.example.com:8000\r\n\r\n", 8000)
		m.add(&w, last, at)
		l := w.labels[0]
		if l.Service != "Example" || !strings.Contains(l.Reason, "HTTP Host") || strings.Contains(l.Reason, "TLS") || w.flows[0].Bytes != uint64(40*first.IPBytes+last.IPBytes) {
			t.Fatal(method, l)
		}
	}
}
