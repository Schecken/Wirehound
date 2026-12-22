package store

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
)

func TestNamedAddressAlert(t *testing.T) {
	ctx := t.Context()
	cfg := settings(t)
	cfg.MonitorInterface = "test"
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	const ip = "192.0.2.5"
	key := model.AddressKey("lab", "lan", ip)
	names := map[string]string{key: "Office VM"}
	st.WatchNames(names)
	now := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
	push := func(i int, addr, mac string) {
		at := now.Add(time.Duration(i) * time.Second)
		f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: "lab", Source: "interface/test", Epoch: "fixture", Generation: "fixture", ID: strconv.Itoa(i), Src: netip.MustParseAddr(addr), Dst: netip.MustParseAddr("198.51.100.3"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2, Start: at, End: at, Received: at}
		b := source.Batch{Live: true, Dataset: f.Dataset, Next: source.Position{Line: 1}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Flows: []model.Flow{f}, Labels: []passive.Labels{{MAC: mac}}}
		if _, err := st.Commit(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	const a = "02:00:00:00:00:01"
	const b = "02:00:00:00:00:02"
	push(1, ip, a)
	push(2, ip, b)
	push(3, ip, a)
	push(4, ip, "ff:ff:ff:ff:ff:ff")
	push(5, ip, "")
	push(6, "192.0.2.6", a)
	push(7, "192.0.2.6", b)
	push(8, "192.0.2.6", b)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, cfg)
	st.WatchNames(names)
	push(9, ip, b)
	f := model.Filter{Dataset: "lab"}
	if s, e := st.Summary(ctx, f); e != nil || len(s.Alerts) != 0 {
		t.Fatal(s.Alerts, e)
	}
	push(10, ip, b)
	push(11, ip, b)
	since := now.Add(time.Minute)
	f.From = &since
	if s, e := st.Summary(ctx, f); e != nil || len(s.Alerts) != 0 {
		t.Fatal(s.Alerts, e)
	}
	s, e := st.RollingSummary(ctx, f)
	if e != nil || !strings.Contains(s.AddressNotice, ip) || len(s.Alerts) != 1 || !strings.Contains(s.Alerts[0].Label, "Office VM · "+a+" → "+b) || s.Alerts[0].Link != ip {
		t.Fatal(s.Alerts, e)
	}
	later := now.Add(25 * time.Hour)
	old, err := st.RollingSummary(ctx, model.Filter{Dataset: "lab", From: &later})
	if err != nil || old.AddressNotice != "" || len(old.Alerts) != 1 {
		t.Fatal(old.AddressNotice, err)
	}
	push(12, ip, a)
	push(13, ip, a)
	s, e = st.RollingSummary(ctx, f)
	if e != nil || len(s.Alerts) != 1 || !strings.Contains(s.Alerts[0].Detail, "2 matches") || names[key] != "Office VM" {
		t.Fatal(s.Alerts, e)
	}
	st.WatchNames(nil)
	push(14, ip, b)
	push(15, ip, b)
	var n int
	if err := st.db.QueryRow("SELECT count(*) FROM named_address").Scan(&n); err != nil || n != 0 {
		t.Fatal("stale baselines", n, err)
	}
	s, e = st.RollingSummary(ctx, f)
	if e != nil || len(s.Alerts) != 1 || !strings.Contains(s.Alerts[0].Detail, "2 matches") {
		t.Fatal(s.Alerts, e)
	}
}
