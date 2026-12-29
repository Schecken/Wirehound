package store

import (
	"strings"
	"testing"
	"wirehound/internal/model"
)

func TestHistoricalAlertGuidance(t *testing.T) {
	for _, tc := range []struct {
		peer           string
		rule, revision int64
		routine        bool
		headline       string
	}{
		{"224.0.0.22", 9900043, 1, true, "Local network check-in · likely IGMP"},
		{"224.0.0.251", 9900043, 1, true, "Likely local device discovery"},
		{"198.51.100.2", 9900043, 1, true, "Periodic messages"},
		{"198.51.100.2", newApp, 1, true, ""},
		{"198.51.100.2", newApp, 2, false, ""},
		{"198.51.100.2", destination, 1, true, ""},
		{"198.51.100.2", destination, 2, false, ""},
	} {
		r := model.AlertReview{ID: "packet/behavior/test"}
		describeNotice(&r, tc.rule, tc.revision, "192.0.2.1", tc.peer, "lan")
		if r.Routine != tc.routine || !strings.HasPrefix(r.Headline, tc.headline) || (!r.Routine && r.NextStep == "") {
			t.Fatal(r)
		}
	}
	for _, r := range []model.AlertReview{{ID: "packet/external/test"}, {ID: "packet/behavior/test", Priority: "High priority"}} {
		describeNotice(&r, 9900043, 1, "192.0.2.1", "224.0.0.22", "lan")
		if r.Routine {
			t.Fatal("unexpected demotion", r)
		}
	}
}
