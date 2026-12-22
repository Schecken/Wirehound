package source

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/signature"
	"wirehound/internal/testcapture"
)

// Exercise the real block walker and matcher with the largest supported rule
// count. This measures CPU work in isolation, excluding kernel and disk I/O.
func BenchmarkHeavyBlock(b *testing.B) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	mgr, e := signature.Open(b.TempDir(), nets)
	if e != nil {
		b.Fatal(e)
	}
	var rules strings.Builder
	for i := 1; i <= 255; i++ {
		fmt.Fprintf(&rules, "alert udp any any -> any any (msg:\"Label\"; content:\"absent-%d\"; sid:%d;)\n", i, i)
	}
	rules.WriteString("alert udp any any -> any any (msg:\"Sample\"; content:\"Wirehound\"; nocase; sid:256;)")
	if e = mgr.Replace([]byte(rules.String())); e != nil {
		b.Fatal(e)
	}
	var block []byte
	_, e = capture.Read(b.Context(), bytes.NewReader(testcapture.Classic(12)), func(f capture.Frame) error {
		hdr := make([]byte, 26)
		binary.LittleEndian.PutUint32(hdr[16:], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(hdr[20:], uint32(f.Original))
		binary.LittleEndian.PutUint16(hdr[24:], 26)
		block = append(block, hdr...)
		block = append(block, f.Data...)
		block = append(block, make([]byte, (-len(block))&7)...)
		return nil
	})
	if e != nil {
		b.Fatal(e)
	}
	m := Monitor{Dataset: "bench", Scope: "lan", Interface: "mock0", Limit: 8192, Rules: mgr}
	now := time.Unix(1800000000, 0)
	w := window{index: map[directionKey]int{}, nets: nets}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := walkBlock(block, func(f capture.Frame) { m.add(&w, f, now) }); e != nil {
			b.Fatal(e)
		}
		if w.stats.Datagrams != (i+1)*12 || w.stats.SignatureMatches == 0 || w.stats.QueueDrops != 0 {
			b.Fatal(w.stats)
		}
		w.alerts = w.alerts[:0]
	}
	b.ReportMetric(float64(b.N*12)/b.Elapsed().Seconds(), "packets/s")
}
