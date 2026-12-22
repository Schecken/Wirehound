package accounting

import (
	"net/netip"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestQuarantine(t *testing.T) {
	prev := &Series{End: 2, Bytes: 10, Packets: 5}
	for _, tc := range []struct {
		end    int64
		b, p   uint64
		closed bool
	}{{1, 11, 6, false}, {2, 11, 5, false}, {3, 9, 6, false}, {3, 20, 4, false}, {3, 11, 6, true}} {
		prev.Closed = tc.closed
		d := Measure(model.Flow{End: time.Unix(0, tc.end), Bytes: tc.b, Packets: tc.p, Counter: "cumulative"}, prev)
		if d.Disposition != "quarantined" || d.Next != nil || d.Bytes != 0 {
			t.Fatal(tc, d)
		}
	}
}
func TestIPv6(t *testing.T) {
	f := model.Flow{Src: netip.MustParseAddr("2001:db8:1::1"), Dst: netip.MustParseAddr("2001:db8:2::1")}
	nets := []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/64")}
	if d, l, _ := Direction(f, nets); d != "download" || l != f.Dst.String() {
		t.Fatal(d, l)
	}
	if d, _, _ := Direction(f, nil); d != "unknown" {
		t.Fatal(d)
	}
}
