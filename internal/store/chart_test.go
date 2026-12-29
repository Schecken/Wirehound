package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestChartWeek(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	cfg.History.Days = 30
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	start := now.Truncate(24 * time.Hour).Unix()
	a := activityDelta{scope: "lan", ip: "192.0.2.1", mac: "02:00:00:00:00:01"}
	k := key(a.scope, a.ip, a.mac)
	observe := func(day int64) {
		a.at = day
		a.size = 10
		a.domain = "tv.nflxvideo.net"
		a.app = ""
		a.upload = false
		social := a
		social.at += 3600
		social.domain = ""
		social.app = "Instagram"
		social.size = 20
		social.upload = true
		other := a
		other.at += 7200
		other.domain = ""
		other.app = "YouTube?"
		other.size = 30
		st.book.observe([]activityDelta{a, social, other}, nil, "lab", false)
	}
	for i := 8; i >= 0; i-- {
		observe(start - int64(i)*86400)
		st.checkpointBook(ctx)
	}
	chart := func() []model.ChartDay {
		t.Helper()
		days, err := st.ChartWeek(ctx, "lab", now)
		if err != nil || len(days) != 8 {
			t.Fatalf("days %d error %v", len(days), err)
		}
		return days
	}
	for i, day := range chart() {
		d := day.Devices[k]
		if day.Day != start-int64(i)*86400 || !d.Categories || d.Video != 10 || d.Social != 20 || d.Breakdown == nil || d.Breakdown.Video[0] != 10 || d.Breakdown.Social[1] != 20 || day.HourUp == nil || day.HourUp[1] != 20 || day.HourDown == nil || day.HourDown[2] != 30 || d.Up != 20 || d.Down != 40 {
			t.Fatalf("day %d: %+v", i, d)
		}
		d.Breakdown.Video[0] = 999
	}
	if chart()[0].Devices[k].Breakdown.Video[0] != 10 {
		t.Fatal("chart mutated the book")
	}
	if p, err := st.Pulse(ctx, "lab", now, false); err != nil || p.Today.Devices[k].Breakdown != nil {
		t.Fatalf("chart detail leaked through old response: %v", err)
	}
	// Legacy reports can show whole-day categories. Don't assume a missing
	// historical upload direction is zero and don't backfill today's samples.
	st.book.today.Devices[k].Breakdown = nil
	observe(start)
	addMinute := func(hour, up, down int) {
		t.Helper()
		if _, err := st.db.Exec("INSERT INTO dashboard_minute(dataset,stamp,up,down) VALUES('lab',?,?,?)", start+int64(hour)*3600, up, down); err != nil {
			t.Fatal(err)
		}
	}
	addMinute(0, 0, 20)
	addMinute(1, 40, 0)
	legacy := chart()[0]
	d := legacy.Devices[k]
	if !d.Categories || d.Video != 20 || d.Social != 40 || d.Breakdown != nil || legacy.HourUp != nil || legacy.HourDown != nil {
		t.Fatal("legacy or incomplete minute ledger")
	}
	addMinute(2, 0, 60)
	full := chart()[0]
	if full.HourUp == nil || full.HourUp[1] != 40 || full.HourDown[2] != 60 {
		t.Fatal("complete ledger not reconciled")
	}
	if _, err := st.ChartWeek(ctx, "other", now); err == nil {
		t.Fatal("dataset isolation")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.ChartWeek(cancelled, "lab", now); err == nil {
		t.Fatal("cancelled chart read")
	}
}
func TestChartBreakdownInvalid(t *testing.T) {
	d := model.DailyDevice{Down: 1, Hours: [24]uint64{1}}
	for _, raw := range []string{"{}", "null", `{"Social":[null],"Video":[1],"Up":[0]}`, `{"Up":"bad"}`} {
		if json.Unmarshal([]byte(raw), &d.Breakdown) != nil || validBreakdown(&d) {
			t.Fatal(raw)
		}
	}
	d.Breakdown = &model.HourlyBreakdown{Video: [24]uint64{1}, Social: [24]uint64{1}}
	if validBreakdown(&d) {
		t.Fatal("overlap accepted")
	}
	d.Breakdown = &model.HourlyBreakdown{Up: [24]uint64{1}}
	if validBreakdown(&d) {
		t.Fatal("wrong direction accepted")
	}
}

func TestChartLegacyLimited(t *testing.T) {
	d := &model.DailyDevice{Limited: true, Apps: map[string]uint64{"Netflix": 25}, Named: 30, Down: 60}
	if c := chartDevice(d); !c.Categories || c.Video != 25 || c.Breakdown != nil || !c.Limited {
		t.Fatal(c)
	}
	d.Named = 20
	if chartDevice(d).Categories {
		t.Fatal("inconsistent totals accepted")
	}
}
