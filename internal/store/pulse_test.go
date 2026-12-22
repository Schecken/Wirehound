package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/policy"
)

func TestStreamingProtocolParity(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	for _, proto := range []string{"TCP", "UDP", "ICMP"} {
		for _, port := range []uint16{0, 443, 53, 445, 22, 1194, 3478, 3389, 51820, 161, 4500, 853, 5061} {
			for _, note := range []string{"", "QUIC SNI", "TLS SNI", "HTTP Host"} {
				var want string
				if err := st.reader.QueryRow("SELECT "+protocolLayer+" FROM (SELECT ? proto,? port,? fingerprint)", proto, port, note).Scan(&want); err != nil {
					t.Fatal(err)
				}
				if got := layer(proto, port, note); got != want {
					t.Fatal(proto, port, note, got, want)
				}
			}
		}
	}
}

func TestPulseRestart(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	cfg.History.Days = 30
	st := openTest(t, cfg)
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	start := now.Truncate(24 * time.Hour).Unix()
	a := activityDelta{at: start - 86400, scope: "lan", ip: "192.0.2.1", peer: "198.51.100.2", proto: "TCP", port: 443, size: 1000, upload: true, mac: "02:00:00:00:00:01", domain: "tv.nflxvideo.net", reason: "TLS SNI"}
	observe := func() { st.book.observe([]activityDelta{a}, nil, "lab", false) }
	for i := 0; i < 24; i++ {
		observe()
		a.at += 3600
	}
	k := model.AddressKey("lab", "lan", a.ip)
	st.SetEndpoints(policy.EndpointRules{Budgets: []policy.TrafficBudget{{Name: "Test", Members: []string{k}, MB: 1}}})
	a.port = 22
	a.size = 1000000
	a.country = "AU"
	observe()
	a.at++
	a.domain = "foo.example.org"
	observe()
	a.mac = "bb"
	observe()
	st.checkpointBook(ctx)
	st.checkpointBook(ctx)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, cfg)
	defer st.Close()
	p, e := st.Pulse(ctx, "lab", now, true)
	if e != nil || p.Today == nil || len(p.Today.Devices) != 2 || p.Yesterday == nil || p.Month[k] != 3024000 {
		t.Fatalf("report %+v err %v", p, e)
	}
	if d := p.Today.Devices[key(a.scope, a.ip, "02:00:00:00:00:01")]; d == nil || d.Apps["Netflix"] != 1000000 || !d.Associations[a.peer].Shared {
		t.Fatal(d)
	}
	var count int
	if e = st.reader.QueryRow("SELECT count(*) FROM signature WHERE rule IN (9900041,9900042,9900044)").Scan(&count); e != nil || count != 3 {
		t.Fatal(count, e)
	}
	exec := func(sql string, args ...any) {
		if _, e := st.db.Exec(sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec("INSERT INTO receipt VALUES('lab','interface/test0','e','o','digest',0,?,0,'accepted')", now.UnixNano())
	exec("INSERT INTO contribution(dataset,source,epoch,obs,scope,end_ns,local_addr,peer,direction,basis,bytes_decimal,packets_decimal,proto,port,identity,fingerprint) VALUES('lab','interface/test0','e','o','lan',?,?,?,'upload','ip','100','2','TCP',443,'recorded-client','02:00:00:00:00:01 TLS SNI')", now.UnixNano(), a.ip, a.peer)
	for _, id := range []string{"exact", "adjacent"} {
		exec("INSERT INTO signature(dataset,id,at,scope,src,dst,transport,service_port,title) VALUES('lab',?,?,'lan',?,?,'TCP',443,'fixture')", id, now.UnixNano(), a.ip, a.peer)
	}
	exec("INSERT INTO alert_observation VALUES('lab','exact','interface/test0','e','o')")
	report, err := st.AlertFlows(ctx, "lab", "exact")
	if err != nil || report.Baseline == nil || report.Event.RecordedName != "recorded-client" || len(report.Nearby) != 1 || report.Nearby[0].ID != "adjacent" {
		t.Fatal(err, report)
	}
	exec("UPDATE contribution SET fingerprint='02:00:00:00:00:02'")
	if v, err := st.AlertFlows(ctx, "lab", "exact"); err != nil || v.Baseline != nil {
		t.Fatal("comparison crossed identities", err)
	}
	if _, e = st.Pulse(ctx, "other", now, false); e == nil {
		t.Fatal("foreign dataset")
	}
}

func TestDailyBehaviorThresholds(t *testing.T) {
	var b dailyBook
	start := int64(86400 * 20000)
	a := activityDelta{scope: "lan", ip: "192.0.2.2", peer: "198.51.100.2", proto: "UDP", port: 51820, app: "WireGuard", mac: "peer", size: 900}
	observe := func() { b.observe([]activityDelta{a}, nil, "lab", false) }
	for i := 0; i < 24; i++ {
		a.at = start - 86400 + int64(i*3600)
		observe()
	}
	a.at = start
	observe()
	a.upload = true
	for i := 0; i < 30; i++ {
		a.at = start + int64(i)*60
		observe()
	}
	if len(b.pending) != 0 {
		t.Fatal("premature alert")
	}
	a.at += 60
	observe()
	if len(b.pending) != 1 {
		t.Fatalf("expected a single cadence finding %+v", b.pending)
	}
	copy := copyDaily(b.today)
	a.at += 180
	observe()
	id := key(a.scope, a.ip, a.mac)
	for _, d := range []struct {
		day     *model.Daily
		windows int
	}{{copy, 1}, {b.today, 2}} {
		v := d.day.Devices[id].VPN["198.51.100.2 · 51820"]
		if v == nil || v.Windows != d.windows || v.Down != 900 {
			t.Fatal(v)
		}
	}
	for i := 0; i < 100; i++ {
		a.ip = string(rune('A' + i))
		observe()
	}
	if !b.today.Partial || len(b.today.Devices) != 64 {
		t.Fatal("limit not enforced")
	}
}

func BenchmarkDailyBatch(b *testing.B) {
	events := make([]activityDelta, 512)
	for i := range events {
		events[i] = activityDelta{at: 1800000000 + int64(i), scope: "lan", ip: "192.0.2.1", peer: "198.51.100.1", mac: "peer", domain: "a.googlevideo.com", reason: "TLS SNI", size: 1500, proto: "TCP", port: 443}
	}
	var book dailyBook
	b.ReportAllocs()
	for b.Loop() {
		book.observe(events, nil, "lab", false)
	}
}

func TestPulseEvidenceAndAdFrequency(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer st.Close()
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	a := activityDelta{at: now.Truncate(24*time.Hour).Unix() - 10, scope: "lan", ip: "192.0.2.10", mac: "02:00:00:00:00:10", peer: "203.0.113.1", proto: "TCP", port: 443, size: 100, domain: "tv.nflxvideo.net", reason: "TLS SNI"}
	observe := func() { st.book.observe([]activityDelta{a}, nil, "lab", false) }
	observe()
	a.at++
	observe()
	a.at += 10
	a.domain = ""
	a.reason = ""
	observe()
	k := key(a.scope, a.ip, a.mac)
	d := st.book.today.Devices[k]
	if d.Hints["Netflix"] != 100 || d.Named != 0 || d.Evidence["Transport only"] != 100 {
		t.Fatalf("unexpected suggestion %+v", d)
	}
	a.domain = "x.doubleclick.net"
	a.reason = "TLS SNI"
	for i := 0; i < 6; i++ {
		observe()
		observe()
		a.at += 300
	}
	a.domain = ""
	a.reason = ""
	observe()
	p, err := st.Pulse(t.Context(), "lab", now, false)
	if err != nil {
		t.Fatal(err)
	}
	got := p.Today.Devices[k]
	if got.Hints["Netflix"] != 100 || len(got.AdPeriods) != 1 || len(got.AdWindows) != 0 || got.Evidence["TLS SNI"] != 1200 {
		t.Fatalf("evidence %+v", got)
	}
	for _, n := range got.AdPeriods {
		if n != 6 {
			t.Fatalf("expected six windows, got %d", n)
		}
	}
	a.mac = "02:00:00:00:00:11"
	observe()
	if len(st.book.today.Devices[key(a.scope, a.ip, a.mac)].Hints) != 0 {
		t.Fatal("hint crossed identities")
	}
	probe, err := st.MonitorProbe(t.Context(), "lab")
	if err != nil || probe.Available {
		t.Fatalf("missing counters %+v %v", probe, err)
	}
}

func TestProviderBaseline(t *testing.T) {
	prev := &model.DailyDevice{Identity: "a", Resolved: 1, Ads: map[string]uint64{"A · Ads": 3, "A · Analytics": 1, "B · Ads": 2}, ProviderHistory: []int{4, 2, 1}}
	prior := &model.Daily{Day: 86400, First: 86400, Last: 170000, Devices: map[string]*model.DailyDevice{"id": prev}}
	for i := range 12 {
		prev.Hours[i] = 1
	}
	get := func() []int { return providerHistory(prior, 172800, "id", "a", 3) }
	if h := get(); len(h) != 3 || h[0] != 2 || h[1] != 4 || h[2] != 2 {
		t.Fatal(h)
	}
	if h := providerHistory(prior, 172800, "id", "a", 1); len(h) != 1 {
		t.Fatal(h)
	}
	prev.Resolved = 0
	if get()[0] != -1 {
		t.Fatal("unknown coverage counted as zero")
	}
	prev.Identity = "b"
	if get() != nil {
		t.Fatal("history crossed device identities")
	}
}
