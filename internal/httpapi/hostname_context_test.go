package httpapi

import (
	"testing"

	"wirehound/internal/model"
)

func TestNameContext(t *testing.T) {
	for _, c := range []struct {
		all, named, checked, tunnel, peer, share, outside string
		limited                                           bool
	}{
		{"100000", "7700", "7600", "90000", "100", "90.0%", "76.0%", false},
		{"100000", "7700", "7100", "90000", "100", "90.0%", "76.0%", true},
		{"30000000000000000000", "15000000000000000000", "10000000000000000000", "10000000000000000000", "5000000000000000000", "33.3%", "50.0%", false},
		{"100", "10", "0", "100", "10", "100.0%", "", false},
		{"100", "0", "0", "80", "0", "80.0%", "0.0%", false},
		{"100", "50", "50", "0", "0", "", "", false},
		{"100", "50", "50", "90", "0", "", "", false},
		{"100", "100", "10", "", "", "", "", false},
		{"100", "40", "50", "50", "0", "", "", false},
		{"100", "12", "12", "80", "6", "", "", false},
		{"100", "0", "0", "40", "20", "", "", false},
	} {
		var v view
		v.nameContext(model.AdCheck{HostnameBytes: c.named, AdCheckedBytes: c.checked, WireGuardBytes: c.tunnel, WireGuardNamed: c.peer}, c.all)
		if v.TunnelShare != c.share || v.OutsideCoverage != c.outside || v.NamesLimited != c.limited {
			t.Errorf("for %+v got %q %q %v", c, v.TunnelShare, v.OutsideCoverage, v.NamesLimited)
		}
	}
}
