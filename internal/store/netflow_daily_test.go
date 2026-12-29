package store

import (
	"net/netip"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/source"
)

func TestNetFlowDailyReceiptWindow(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset, cfg.History.Days = "lab", 7
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	ctx := t.Context()
	today := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	received := today.Add(24*time.Hour - time.Second).In(time.FixedZone("east", 10*3600))
	client, peer := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	port := uint16(443)
	flow := func(id string, end time.Time, size uint64) model.Flow {
		return model.Flow{Dataset: "lab", Source: "v9/192.0.2.254/12", Epoch: "delta", ID: id, Scope: "lan",
			Start: end, End: end, Received: received, Src: client, Dst: peer, DstPort: &port, Basis: "ip",
			Bytes: size, Packets: 1, Counter: "delta", Final: true, Protocol: 6}
	}
	commit := func(flows ...model.Flow) {
		t.Helper()
		batch := source.Batch{Dataset: "lab", Live: true, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Flows: flows, Next: source.Position{Line: 1}}
		if stats, err := st.Commit(ctx, batch); err != nil || stats.Accepted != len(flows) {
			t.Fatal(stats, err)
		}
		if stats, err := st.Commit(ctx, batch); err != nil || stats.Duplicates != len(flows) {
			t.Fatal("unexpected replay", stats, err)
		}
	}
	restart := func() {
		t.Helper()
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st = openTest(t, cfg)
	}
	stale, future := today.Add(-24*time.Hour-time.Second), today.Add(24*time.Hour)
	commit(flow("stale first", stale, 25), flow("future first", future, 75))
	restart()
	var days int
	if err := st.reader.QueryRow("SELECT count(*) FROM device_day WHERE dataset='lab'").Scan(&days); err != nil || days != 0 {
		t.Error("out-of-window data seeded daily history", days, err)
	}
	// The previous UTC midnight is valid even when almost 48 hours old.
	// A fresh receiver must accept that day after the first current record.
	late := flow("late", today.Add(-24*time.Hour), 200)
	late.Src, late.Dst, late.DstPort, late.SrcPort, late.Protocol = peer, client, nil, &port, 17
	commit(flow("current", today, 100), late)
	check := func() {
		t.Helper()
		p, err := st.Pulse(ctx, "lab", received, false)
		if err != nil {
			t.Fatal(err)
		}
		for i, day := range []*model.Daily{p.Today, p.Yesterday} {
			if day == nil || day.Day != today.Unix()-int64(i)*86400 || len(day.Devices) != 1 {
				t.Errorf("missing or incorrect daily report at offset %d", i)
				continue
			}
			d := day.Devices[key("lan", client.String(), "")]
			up, down := uint64(100), uint64(0)
			if i == 1 {
				up, down = 0, 200
			}
			want := model.NameCoverage{TCP443: up, UDP443: down}
			if d == nil || d.Up != up || d.Down != down || d.Identity != "" || d.Resolved != 0 || d.NameCoverage == nil || *d.NameCoverage != want {
				t.Errorf("unexpected NetFlow device at offset %d: %+v", i, d)
			}
		}
	}
	check()
	commit(flow("future", future, 300), flow("stale", stale, 400))
	check()
	restart()
	check()
	commit(flow("future again", future, 500), flow("stale again", stale, 600))
	restart()
	check()
	var first, last int64
	if err := st.reader.QueryRow("SELECT count(*),min(day),max(day) FROM device_day WHERE dataset='lab'").Scan(&days, &first, &last); err != nil || days != 2 || first != late.End.Unix() || last != today.Unix() {
		t.Error("unexpected saved days", days, first, last, err)
	}
	s, err := st.Summary(ctx, model.Filter{Dataset: "lab"})
	if err != nil || s.Upload != "2000" || s.Download != "200" || s.Total != "2200" {
		t.Error("out-of-window transfers must remain in raw accounting", s.Upload, s.Download, s.Total, err)
	}

	// Every checkpoint can contain both days. Do not wait until Close
	// to save the current day when earlier transfers keep arriving.
	keyID := key("lan", client.String(), "")
	saved := func(day time.Time, up, down uint64) {
		t.Helper()
		d := readDay(ctx, st.reader, "lab", day.Unix())
		if d == nil || d.Devices[keyID] == nil || d.Devices[keyID].Up != up || d.Devices[keyID].Down != down {
			t.Fatalf("unexpected saved report for %v, want up %d down %d", day, up, down)
		}
	}
	yesterday := today.Add(-24 * time.Hour)
	for i, label := range []string{"first", "second"} {
		commit(flow(label+" today", today, 30), flow(label+" yesterday", yesterday, 20))
		st.checkpointReceiver(ctx)
		saved(today, 100+uint64(i+1)*30, 0)
		saved(yesterday, uint64(i+1)*20, 200)
	}
	// A late transfer just before midnight still needs saving if the
	// following datagram crosses the day boundary before the timer fires.
	commit(flow("late at midnight", yesterday, 9))
	received = today.Add(24 * time.Hour)
	commit(flow("new day", received, 17))
	saved(yesterday, 49, 200)
	// Advance after an idle gap, with both slots initially dirty.
	commit(flow("update to old today", today, 44))
	received = today.Add(72 * time.Hour)
	commit(flow("after gap", received, 55), flow("delayed after gap", received.Add(-24*time.Hour), 66))
	saved(today, 204, 0)
	saved(today.Add(24*time.Hour), 17, 0)
	restart()
	saved(received.Add(-24*time.Hour), 66, 0)
	saved(received, 55, 0)

	// Do not turn either of two adjacent undecodable saved summaries
	// into a plausible complete report containing just one late transfer.
	if _, err := st.db.Exec("UPDATE device_day SET body=x'ff' WHERE dataset='lab' AND day>=?", received.Add(-24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	restart()
	commit(flow("corrupt current", received, 11), flow("corrupt previous", received.Add(-24*time.Hour), 12))
	restart()
	if err := st.reader.QueryRow("SELECT count(*) FROM device_day WHERE dataset='lab' AND body=x'ff'").Scan(&days); err != nil || days != 2 {
		t.Fatal("replaced undecodable stored days", days, err)
	}
}
