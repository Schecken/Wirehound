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
	a := activityDelta{at: start - 86400, scope: "lan", ip: "192.0.2.1", peer: "1.1.1.1", proto: "TCP", port: 443, size: 1000, upload: true, mac: "02:00:00:00:00:01", domain: "tv.nflxvideo.net", reason: "TLS SNI"}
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
	if _, ok := p.Month["ads_named"]; ok || p.TrackerNamed[start-86400] != 24000 || p.TrackerNamed[start] != 3000000 {
		t.Fatalf("named bytes leaked into budgets or failed to persist %+v %+v", p.Month, p.TrackerNamed)
	}
	if d := p.Today.Devices[key(a.scope, a.ip, "02:00:00:00:00:01")]; d == nil || d.Apps["Netflix"] != 1000000 || !d.Associations[a.peer].Shared {
		t.Fatal(d)
	}
	var count int
	if e = st.reader.QueryRow("SELECT count(*) FROM signature WHERE (rule=9900041 AND revision=2) OR rule=9900044").Scan(&count); e != nil || count != 2 {
		t.Fatal(count, e)
	}
	if e = st.reader.QueryRow("SELECT count(*) FROM signature WHERE rule IN (9900042,9900043)").Scan(&count); e != nil || count != 0 {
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
	exec("UPDATE signature SET id='packet/behavior/camera',rule=9900043,dst='224.0.0.22',title='Regular small uploads' WHERE id='adjacent'")
	if r, err := st.AlertFlows(ctx, "lab", "exact"); err != nil || len(r.Nearby) != 1 || r.Nearby[0].Title != "Local network check-in · likely IGMP" {
		t.Fatal(err, r.Nearby)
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
	if len(b.pending) != 0 {
		t.Fatalf("WireGuard keepalives should not alert: %+v", b.pending)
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

func TestPeriodicTrafficAloneDoesNotAlert(t *testing.T) {
	for _, tt := range []struct {
		peer, proto string
		port        uint16
	}{
		{"224.0.0.22", "IP 2", 0},
		{"ff02::16", "ICMPv6", 0},
		{"198.51.100.10", "TCP", 443},
	} {
		t.Run(tt.peer, func(t *testing.T) {
			var b dailyBook
			start := int64(86400 * 20000)
			a := activityDelta{scope: "lan", ip: "192.0.2.2", peer: tt.peer, proto: tt.proto, port: tt.port, mac: "peer", size: 40, upload: true}
			// Give the same device a complete prior day so baseline checks apply.
			for i := int64(0); i < 24; i++ {
				a.at = start - 86400 + i*3600
				b.observe([]activityDelta{a}, nil, "lab", false)
			}
			for i := int64(0); i < 60; i++ {
				a.at = start + i*65
				b.observe([]activityDelta{a}, nil, "lab", false)
			}
			if len(b.pending) != 0 {
				t.Fatalf("timing alone caused an alert: %+v", b.pending)
			}
			if got := b.today.Devices[key(a.scope, a.ip, a.mac)].Up; got != 60*40 {
				t.Fatalf("expected all traffic to remain accounted for, got %d", got)
			}
		})
	}
}

func TestNewSSHRequiresUploadToOnePublicPeer(t *testing.T) {
	var b dailyBook
	start := int64(86400 * 20000)
	a := activityDelta{scope: "lan", ip: "192.0.2.2", peer: "1.1.1.1", proto: "TCP", port: 443, mac: "peer", size: 1000, upload: true}
	observe := func() { b.observe([]activityDelta{a}, nil, "lab", false) }
	for i := int64(0); i < 24; i++ {
		a.at = start - 86400 + i*3600
		observe()
	}
	a.at = start
	a.size = 10000000
	a.country = "AU"
	observe()
	a.port = 22
	a.upload = false
	observe()
	a.upload = true
	for _, a.peer = range []string{"224.0.0.22", "10.1.2.3", "100.64.1.1", "::1", "invalid"} {
		observe()
	}
	a.size = 4095
	for _, a.peer = range []string{"1.1.1.1", "8.8.8.8"} {
		observe()
	}
	if len(b.pending) != 0 {
		t.Fatalf("country, downloads, local or split uploads triggered: %+v", b.pending)
	}
	a.size = 1
	observe()
	a.peer = "1.1.1.1"
	observe()
	if len(b.pending) != 1 {
		t.Fatalf("expected one finding: %+v", b.pending)
	}
	for _, n := range b.pending {
		if n.Rule != 9900041 || n.Peer != "8.8.8.8" || n.Title != "Possible SSH connection to 8.8.8.8 · 4 KB or more sent" {
			t.Fatal(n)
		}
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
	prev.Ads["A · Media · Ads"] = 1
	if get()[0] != 3 {
		t.Fatal("provider label truncated")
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

func TestAdProviderWindows(t *testing.T) {
	d := &model.DailyDevice{Ads: map[string]uint64{"A · Media · Ads": 10, "A · Media · Analytics": 20, "B · Ads": 20, "B · Analytics": 1}, AdWindows: map[string][5]uint64{
		"A · Media · Ads": {0b1111, 0, 0, 0, 1 << 31}, "A · Media · Analytics": {0b110, 1}, "B · Ads": {0b11},
	}}
	summarizeAdWindows(d)
	if d.AdProviderPeriods["A · Media"] != 6 || len(d.AdProviderPeriods) != 1 || len(d.AdWindows) != 0 || d.AdPeriods["A · Media · Ads"] != 5 || d.AdPeriods["B · Ads"] != 2 {
		t.Fatalf("overlap counted twice or missing windows treated as known %+v", d)
	}
}

func TestAdDirectionAndRestart(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	a := activityDelta{at: now.Unix(), scope: "lan", ip: "192.0.2.1", domain: "ads.example", size: 75}
	list := policy.AdList{"ads.example": {Provider: "Test", Category: "Ads"}, "count.example": {Provider: "Test", Category: "Analytics"}}
	observe := func() { st.book.observe([]activityDelta{a}, list, "lab", false) }
	observe()
	a.size = 25
	a.upload = true
	observe()
	a.upload = false
	a.domain = "count.example"
	observe()
	st.checkpointBook(t.Context())
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, cfg)
	defer st.Close()
	id := key(a.scope, a.ip, a.mac)
	read := func() *model.DailyDevice {
		p, err := st.Pulse(t.Context(), "lab", now, false)
		if err != nil || p.Today == nil || p.Today.Devices[id] == nil {
			t.Fatal("missing device", err)
		}
		return p.Today.Devices[id]
	}
	initial := read()
	if sent, ok := initial.AdUploads["Test · Analytics"]; !ok || sent != 0 || initial.AdUploads["Test · Ads"] != 25 || initial.Ads["Test · Ads"] != 100 || initial.AdProviderPeriods["Test"] != 1 {
		t.Fatalf("direction or timing missing after restart %+v", initial)
	}
	a.at += 300
	a.upload = true
	observe()
	if initial.AdUploads["Test · Analytics"] != 0 || read().AdUploads["Test · Analytics"] != 25 || read().AdProviderPeriods["Test"] != 2 {
		t.Fatal("report mutated or upload not recorded")
	}
	// An old or compacted report can retain volume without timing or direction.
	device := st.book.today.Devices[id]
	device.AdUploads = nil
	device.AdWindows = nil
	observe()
	if d := read(); len(d.AdUploads) > 0 || len(d.AdProviderPeriods) > 0 || d.Ads["Test · Analytics"] != 75 {
		t.Fatalf("old report produced invented detail %+v", d)
	}
}

func TestPulseNameCoverage(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer st.Close()
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	stamp := now.Truncate(24 * time.Hour).Unix()
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); e != nil {
		t.Fatal(e)
	}
	for i, raw := range []string{`{"ads":0}`, `{"ads":42}`, `{"ads":0,"ads_named":1000}`} {
		if _, e := st.db.Exec("INSERT INTO budget_day VALUES('lab',?,?)", stamp-int64(2+i)*86400, raw); e != nil {
			t.Fatal(e)
		}
	}
	a := activityDelta{at: stamp, scope: "lan", ip: "192.0.2.1", size: 100}
	st.book.observe([]activityDelta{a}, nil, "lab", false)
	p, e := st.Pulse(t.Context(), "lab", now, false)
	if e != nil || len(p.TrackerDays) != 2 || p.TrackerDays[stamp-3*86400] != 42 || p.TrackerNamed[stamp-4*86400] != 1000 {
		t.Fatal(e, p.TrackerDays, p.TrackerNamed)
	}
	if n, ok := p.TrackerDays[stamp-4*86400]; !ok || n != 0 {
		t.Fatal("observed zero missing")
	}
	a.domain = "news.example"
	st.book.observe([]activityDelta{a}, nil, "lab", false)
	p, e = st.Pulse(t.Context(), "lab", now, false)
	if e != nil || len(p.TrackerDays) != 3 || p.TrackerNamed[stamp] != 100 || p.TrackerDays[stamp] != 0 {
		t.Fatal(e, p.TrackerDays, p.TrackerNamed)
	}
}
