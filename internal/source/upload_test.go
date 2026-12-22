package source

import (
	"net/netip"
	"testing"
	"time"
	"wirehound/internal/capture"
)

func TestPublicUpload(t *testing.T) {
	var w uploadWatch
	check := func(sec int64, to string, want bool) {
		t.Helper()
		if w.observe(capture.Frame{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr(to), IPBytes: 26000000}, time.Unix(sec, 0), []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) != want {
			t.Fatal(sec)
		}
	}
	check(1, "10.0.0.2", false)
	check(2, "1.1.1.1", false)
	check(61, "8.8.8.8", true)
	check(61, "8.8.8.8", false)
	check(121, "1.1.1.1", false)
}

func TestMonitorUploadWatch(t *testing.T) {
	m := Monitor{Limit: 64}
	w := window{nets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, index: map[directionKey]int{}}
	frame := capture.Frame{Src: netip.MustParseAddr("10.0.0.2"), Dst: netip.MustParseAddr("10.0.0.1"), IPBytes: 1500, Protocol: 6, HasPorts: true, SrcPort: 49152, DstPort: 22}
	at := time.Unix(1700000000, 0)
	send := func() {
		for i := 0; i < 18000; i++ {
			m.add(&w, frame, at)
		}
	}
	send()
	send()
	frame.Dst = netip.MustParseAddr("1.1.1.1")
	send()
	if len(w.alerts) != 0 {
		t.Fatal("local bytes incorrectly counted")
	}
	at = at.Add(30 * time.Second)
	frame.Dst = netip.MustParseAddr("8.8.8.8")
	send()
	send()
	if len(w.alerts) != 1 || w.alerts[0].SID != 9900022 || w.flows[w.alerts[0].Flow].Dst != frame.Dst {
		t.Fatal(w.alerts)
	}
	if w.stats.Datagrams != 90000 || w.stats.QueueDrops != 0 {
		t.Fatal("accounting")
	}
}
