package httpapi

import (
	"strings"
	"testing"
	"wirehound/internal/source"
)

func TestTrafficVisibility(t *testing.T) {
	for _, tc := range []struct {
		s               source.FeedStats
		warning, detail string
	}{
		{source.FeedStats{KernelDrops: 2}, "missed", "2 missed"},
		{source.FeedStats{Offload: source.OffloadStats{State: "unavailable"}}, "", "unavailable"},
		{source.FeedStats{Offload: source.OffloadStats{State: "active", Hardware: 2, Missing: 1}}, "Acceleration", "without byte counters"},
		{source.FeedStats{Offload: source.OffloadStats{State: "active", Gap: true, Download: 5000000}}, "exceed", "5 MB"},
	} {
		var v view
		v.visibility(tc.s)
		if !strings.Contains(v.CaptureWarning, tc.warning) || !strings.Contains(v.CaptureDetail+v.CounterDetail, tc.detail) {
			t.Fatal(v.CaptureWarning, v.CaptureDetail, v.CounterDetail)
		}
	}
}
