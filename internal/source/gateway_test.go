package source

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"wirehound/internal/capture"
)

func TestTaggedPrivacyFilter(t *testing.T) {
	vm, err := bpf.NewVM(monitorFilter(96, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []uint16{0x8100, 0x88a8} {
		for _, v6 := range []bool{false, true} {
			b := make([]byte, 1450)
			binary.BigEndian.PutUint16(b[12:], tag)
			offset := 38
			b[16], b[18], b[27] = 8, 0x45, 17
			if v6 {
				offset = 58
				b[16], b[17], b[18], b[24] = 0x86, 0xdd, 0x60, 17
			}
			for i := range 62 {
				if n, err := vm.Run(b[:i]); err != nil || n != 96 {
					t.Fatalf("short tagged frame %d returned %d %v", i, n, err)
				}
			}
			for _, tc := range []struct {
				port   uint16
				first  byte
				length int
				want   int
			}{
				{53, 0, 135, 2048}, {443, 0xc0, 1450, 2048}, {443, 0xd0, 1450, 2048}, {443, 0x40, 1450, 96}, {443, 0xc0, 256, 96}, {51820, 1, 190, 96},
			} {
				binary.BigEndian.PutUint16(b[offset+2:], tc.port)
				b[offset+8] = tc.first
				if n, err := vm.Run(b[:tc.length]); err != nil || n != tc.want {
					t.Fatal(tag, v6, tc, n, err)
				}
			}
		}
	}
}

func TestMonitorQUICRetransmissionAndVLAN(t *testing.T) {
	for _, name := range []string{"rfc9001-a2.hex", "rfc9369-a2.hex"} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile("../passive/testdata/" + name)
			if err != nil {
				t.Fatal(err)
			}
			b, err := hex.DecodeString(strings.Join(strings.Fields(string(raw)), ""))
			if err != nil {
				t.Fatal(err)
			}
			w := appWindow(t)
			m := Monitor{Limit: 12}
			at := time.Unix(501, 0)
			initial := sessionFrame(17, 51001, 443, false, 0, b, false)
			reply := make([]byte, 1300)
			reply[0] = 0x40
			response := sessionFrame(17, 51001, 443, true, 0, reply, true)
			for _, f := range []capture.Frame{initial, response, initial, response} {
				m.add(&w, f, at)
			}
			if len(w.flows) != 2 {
				t.Fatal("wrong number of counters")
			}
			for i, l := range w.labels {
				if l.Domain != "example.com" || !strings.Contains(l.Reason, "QUIC SNI") || l.MixedHTTP || w.flows[i].Packets != 2 {
					t.Fatalf("same visible name on retransmission should remain direct, got %+v", l)
				}
			}
			nextSessionWindow(&w)
			response.Tagged = true
			m.add(&w, response, at.Add(time.Second))
			if w.labels[0].Domain != "" {
				t.Fatal("tagged VID zero must not inherit an untagged name")
			}
			nextSessionWindow(&w)
			initial.Tagged = true
			m.add(&w, initial, at.Add(time.Second))
			stacked := initial
			stacked.Stacked = true
			m.add(&w, stacked, at.Add(time.Second))
			if len(w.flows) != 2 || w.labels[0].Domain != "example.com" || w.labels[1].Domain != "" || w.labels[1].Service != "" {
				t.Fatal("stacked VLAN traffic shared single-tag attribution", w.labels)
			}
			nextSessionWindow(&w)
			response.Tagged = false
			m.add(&w, response, at.Add(2*time.Second))
			if w.labels[0].Domain != "example.com" {
				t.Fatal("same socket lost its name")
			}
			m.add(&w, sessionFrame(17, 51001, 443, false, 0, dnsInitialPacket(), false), at.Add(2*time.Second))
			if !w.labels[0].MixedHTTP {
				t.Fatal("a different, unreadable Initial must invalidate old attribution")
			}
		})
	}
}

// In-memory synthetic aioquic 1.3.0 peers using west.example.test. Each
// fixture has the original datagram size followed by the client's Initial,
// the server's public Initial header and the client's subsequent Initial.
// Zero-fill omitted bytes. No keys, application data or system traffic.
func TestQUICServerIssuedID(t *testing.T) {
	for _, ver := range []string{"v1", "v2"} {
		raw, err := os.ReadFile("../passive/testdata/reply-" + ver + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Fields(string(raw))
		if len(lines) != 6 {
			t.Fatal("unexpected fixture length")
		}
		for _, mode := range []string{"full", "clipped", "missing", "wrong-server", "wrong-client", "damaged", "expired", "other-vlan", "other-device", "bad-length", "wrong-version", "bad-token", "conflicting"} {
			t.Run(ver+"/"+mode, func(t *testing.T) {
				var packets [3][]byte
				for i := range packets {
					b, err := hex.DecodeString(lines[2*i+1])
					if err != nil || lines[2*i] != "1200" || len(b) > 1200 {
						t.Fatal("invalid fixture", err)
					}
					packets[i] = make([]byte, 1200)
					copy(packets[i], b)
				}
				at := time.Unix(603, 0)
				w := appWindow(t)
				m := Monitor{Limit: 16}
				m.add(&w, sessionFrame(17, 51002, 443, false, 0, packets[0], false), at)
				if w.labels[0].Domain != "west.example.test" {
					t.Fatal("the initial hostname was never observed", w.labels[0])
				}
				switch mode {
				case "wrong-server":
					packets[1][15] ^= 1
				case "wrong-client":
					packets[1][6] ^= 1
				case "wrong-version":
					packets[1][4] ^= 1
				case "bad-token":
					packets[1][23] = 1
				case "bad-length":
					packets[1][24] = 0
				case "damaged":
					packets[2][39] ^= 1
				}
				reply := sessionFrame(17, 51002, 443, true, 0, packets[1], mode != "full")
				if mode == "other-vlan" {
					reply.VLAN = 8
					reply.Tagged = true
				}
				if mode == "other-device" {
					reply.Data[5]++
				}
				if mode != "missing" {
					m.add(&w, reply, at.Add(time.Millisecond))
				}
				if mode == "conflicting" {
					packets[1][15] ^= 1
					m.add(&w, sessionFrame(17, 51002, 443, true, 0, packets[1], true), at.Add(2*time.Millisecond))
				}
				nextSessionWindow(&w)
				delta := 10 * time.Millisecond
				if mode == "expired" {
					delta = 4 * time.Second
				}
				m.add(&w, sessionFrame(17, 51002, 443, false, 0, packets[2], false), at.Add(delta))
				nextSessionWindow(&w)
				short := make([]byte, 1200)
				short[0] = 0x40
				m.add(&w, sessionFrame(17, 51002, 443, true, 0, short, true), at.Add(delta+time.Millisecond))
				want := ""
				if mode == "full" || mode == "clipped" {
					want = "west.example.test"
				}
				if w.labels[0].Domain != want || w.flows[0].Bytes != 1228 {
					t.Fatalf("after server ID change: got %+v for %d bytes, want %q", w.labels[0], w.flows[0].Bytes, want)
				}
			})
		}
	}
}
