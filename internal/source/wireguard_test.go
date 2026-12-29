package source

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"wirehound/internal/capture"
)

// Synthetic message shapes only. There is no key material or peer payload.
func wgFrame(down bool, kind, first, second uint32) capture.Frame {
	n := map[uint32]int{1: 148, 2: 92, 3: 64, 4: 1248}[kind]
	b := make([]byte, n)
	binary.LittleEndian.PutUint32(b, kind)
	binary.LittleEndian.PutUint32(b[4:], first)
	binary.LittleEndian.PutUint32(b[8:], second)
	return sessionFrame(17, 49152, 443, down, 0, b, true)
}

func TestWireGuardPairedRoles(t *testing.T) {
	for _, tc := range []struct {
		role    string
		inbound bool
	}{{"client", false}, {"server", true}} {
		t.Run(tc.role, func(t *testing.T) {
			m, w := Monitor{Limit: 8}, appWindow(t)
			at := time.Unix(900, 0)
			sessionDNSAnswer(t, m, &w, "ad.example.com", at)
			nextSessionWindow(&w)
			m.add(&w, wgFrame(tc.inbound, 1, 10, 0), at)
			if w.labels[0].WireGuardRole != "" {
				t.Fatal("one direction is not a pair")
			}
			m.add(&w, wgFrame(!tc.inbound, 2, 20, 10), at)
			check := func() {
				t.Helper()
				if len(w.labels) != 2 {
					t.Fatalf("wrong number of counters: %d", len(w.labels))
				}
				for _, l := range w.labels {
					if l.Service != "WireGuard" || l.WireGuardRole != tc.role || l.Domain != "" ||
						l.AdFields != 0 || l.MixedHTTP || l.Reason != "WireGuard handshake · "+tc.role || l.MAC == "" {
						t.Fatalf("bad tunnel attribution: %+v", l)
					}
				}
			}
			check()
			nextSessionWindow(&w)
			m.add(&w, wgFrame(tc.inbound, 4, 20, 0), at)
			m.add(&w, wgFrame(!tc.inbound, 4, 10, 0), at)
			check()
			if w.flows[0].Bytes+w.flows[1].Bytes != 2*(1248+28) || w.stats.QueueDrops != 0 {
				t.Fatal("accounting changed")
			}
		})
	}
}

func TestWireGuardCannotInferRole(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*capture.Frame)
		delay time.Duration
	}{
		{"different receiver", func(f *capture.Frame) { f.Data[50]++ }, 0},
		{"reserved bit", func(f *capture.Frame) { f.Data[43]++ }, 0},
		{"short prefix", func(f *capture.Frame) { f.Data = f.Data[:53] }, 0},
		{"wrong length", func(f *capture.Frame) { f.Data[39]-- }, 0},
		{"fragment", func(f *capture.Frame) { f.Fragment = true }, 0},
		{"different remote port", func(f *capture.Frame) { f.SrcPort++ }, 0},
		{"different local port", func(f *capture.Frame) { f.DstPort++ }, 0},
		{"zero port", func(f *capture.Frame) { f.DstPort = 0 }, 0},
		{"different remote", func(f *capture.Frame) { f.Src = f.Src.Next() }, 0},
		{"different local", func(f *capture.Frame) { f.Dst = f.Dst.Next() }, 0},
		{"different MAC", func(f *capture.Frame) { f.Data[5]++ }, 0},
		{"untagged vs VLAN zero", func(f *capture.Frame) { f.Tagged = true }, 0},
		{"different VLAN", func(f *capture.Frame) { f.VLAN = 12 }, 0},
		{"same direction", func(f *capture.Frame) { *f = wgFrame(false, 2, 20, 10) }, 0},
		{"late response", nil, 10 * time.Second},
		{"clock reversal", nil, -time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, w := Monitor{Limit: 8}, appWindow(t)
			at := time.Unix(900, 0)
			m.add(&w, wgFrame(false, 1, 10, 0), at)
			f := wgFrame(true, 2, 20, 10)
			if tc.alter != nil {
				tc.alter(&f)
			}
			m.add(&w, f, at.Add(tc.delay))
			m.add(&w, wgFrame(true, 4, 10, 0), at.Add(11*time.Second))
			for _, l := range w.labels {
				if l.WireGuardRole != "" || l.Service == "WireGuard" {
					t.Fatalf("false pairing: %+v", l)
				}
			}
		})
	}
	for _, network := range []string{"0.0.0.0/0", "198.51.100.0/24"} {
		w := appWindow(t)
		w.nets[0] = netip.MustParsePrefix(network)
		m := Monitor{Limit: 8}
		m.add(&w, wgFrame(false, 1, 10, 0), time.Unix(5, 0))
		m.add(&w, wgFrame(true, 2, 20, 10), time.Unix(6, 0))
		if len(w.wireguard.peers) != 0 {
			t.Fatal("expected exactly one local endpoint")
		}
	}
}

func TestWireGuardAcrossFlushesAndRekey(t *testing.T) {
	m, w := Monitor{Limit: 8}, appWindow(t)
	at := time.Unix(900, 0)
	check := func(sec int, f capture.Frame, want string) {
		t.Helper()
		nextSessionWindow(&w)
		m.add(&w, f, at.Add(time.Duration(sec)*time.Second))
		if got := w.labels[0]; got.WireGuardRole != want || (got.Service == "WireGuard") != (want != "") {
			t.Fatalf("at %ds got %+v, want role %q", sec, got, want)
		}
	}
	check(0, wgFrame(false, 4, 10, 0), "")
	check(1, wgFrame(true, 2, 20, 10), "")
	check(2, wgFrame(true, 1, 10, 0), "")
	flushed := w.labels
	check(3, wgFrame(false, 2, 20, 10), "server")
	if flushed[0].WireGuardRole != "" {
		t.Fatal("mutated a submitted batch")
	}
	check(4, wgFrame(false, 4, 10, 0), "server")
	check(5, wgFrame(false, 4, 20, 0), "")
	check(6, wgFrame(true, 4, 20, 0), "server")
	check(120, wgFrame(false, 1, 30, 0), "")
	check(121, wgFrame(true, 2, 40, 30), "server")
	check(122, wgFrame(true, 4, 30, 0), "server")
	check(123, wgFrame(false, 4, 10, 0), "server")
	check(183, wgFrame(false, 4, 10, 0), "")
	check(190, wgFrame(false, 4, 40, 0), "server")
	check(301, wgFrame(false, 4, 40, 0), "")
	check(302, wgFrame(false, 1, 50, 0), "")
	check(303, wgFrame(true, 2, 60, 50), "client")
}

func TestWireGuardConflictingCounters(t *testing.T) {
	m, w := Monitor{Limit: 8}, appWindow(t)
	at := time.Unix(900, 0)
	sessionDNSAnswer(t, m, &w, "ad.example.com", at)
	nextSessionWindow(&w)
	b := dnsInitialPacket()
	other := sessionFrame(17, 49152, 443, false, 0, b, false)
	m.add(&w, other, at)
	if w.labels[0].Domain != "ad.example.com" {
		t.Fatal("fixture did not learn the old name")
	}
	m.add(&w, wgFrame(false, 1, 10, 0), at)
	m.add(&w, wgFrame(true, 2, 20, 10), at)
	checkMixed := func() {
		t.Helper()
		if l := w.labels[0]; !l.MixedHTTP || l.Domain != "" || l.Service != "" || l.WireGuardRole != "" {
			t.Fatalf("wrongly assigned a mixed counter: %+v", l)
		}
	}
	checkMixed()
	for _, conflict := range []capture.Frame{other, wgFrame(false, 4, 77, 0)} {
		nextSessionWindow(&w)
		m.add(&w, wgFrame(false, 4, 20, 0), at)
		if w.labels[0].WireGuardRole != "client" {
			t.Fatal("missing the verified data label")
		}
		m.add(&w, conflict, at)
		checkMixed()
		m.add(&w, wgFrame(false, 4, 20, 0), at)
		checkMixed()
	}
	// A replacement station on the same address cannot inherit a session.
	nextSessionWindow(&w)
	reused := wgFrame(false, 4, 20, 0)
	reused.Data[11]++
	m.add(&w, reused, at)
	if w.labels[0].WireGuardRole != "" {
		t.Fatal("tunnel followed a changed device")
	}
}

func TestWireGuardCrossedRequests(t *testing.T) {
	m, w := Monitor{Limit: 8}, appWindow(t)
	at := time.Unix(900, 0)
	m.add(&w, wgFrame(false, 1, 10, 0), at)
	m.add(&w, wgFrame(true, 1, 30, 0), at)
	m.add(&w, wgFrame(true, 2, 20, 10), at)
	m.add(&w, wgFrame(false, 2, 40, 30), at)
	nextSessionWindow(&w)
	m.add(&w, wgFrame(false, 4, 20, 0), at)
	m.add(&w, wgFrame(true, 4, 40, 0), at)
	for _, l := range w.labels {
		if l.WireGuardRole != "mixed" {
			t.Fatalf("crossed exchanges should have no single direction: %+v", l)
		}
	}
}

func TestWireGuardPortAndDNSDoNotEstablishRole(t *testing.T) {
	m, w := Monitor{Limit: 8}, appWindow(t)
	at := time.Unix(900, 0)
	sessionDNSAnswer(t, m, &w, "ad.example.com", at)
	nextSessionWindow(&w)
	for _, down := range []bool{true, false} {
		m.add(&w, sessionFrame(17, 51820, 51820, down, 0, make([]byte, 148), false), at)
	}
	for _, l := range w.labels {
		if l.Domain != "ad.example.com" || l.WireGuardRole != "" || l.Service == "WireGuard" {
			t.Fatalf("a port alone changed a DNS association: %+v", l)
		}
	}
	nextSessionWindow(&w)
	// The same endpoint can receive real tunnel packets later. Suppress
	// its independent DNS association in both directions after pairing.
	start, reply := make([]byte, 148), make([]byte, 92)
	start[0], start[4] = 1, 10
	reply[0], reply[4], reply[8] = 2, 20, 10
	m.add(&w, sessionFrame(17, 51820, 51820, true, 0, start, false), at)
	m.add(&w, sessionFrame(17, 51820, 51820, false, 0, reply, false), at)
	for _, l := range w.labels {
		if l.Domain != "" || l.PeerWatch != "ad.example.com" || l.WireGuardRole != "server" || l.Service != "WireGuard" || l.Category != "" {
			t.Fatalf("outer address leaked a site into the tunnel: %+v", l)
		}
	}
}

func TestWireGuardBoundedPending(t *testing.T) {
	m, w := Monitor{Limit: 1024}, appWindow(t)
	at := time.Unix(900, 0)
	for i := 0; i < wgMaxPeers+32; i++ {
		f := wgFrame(false, 1, 10, 0)
		f.SrcPort = 1024 + i
		binary.BigEndian.PutUint16(f.Data[34:], uint16(f.SrcPort))
		m.add(&w, f, at)
	}
	if len(w.wireguard.peers) != wgMaxPeers || w.stats.QueueDrops != 0 {
		t.Fatal("peer limit must not alter accounting")
	}
	nextSessionWindow(&w)
	m.add(&w, wgFrame(false, 1, 10, 0), at.Add(wgHandshakeAge))
	if len(w.wireguard.peers) != 1 {
		t.Fatal("expired pending sockets not reclaimed")
	}
}
