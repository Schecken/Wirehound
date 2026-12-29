package store

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
)

func providerPair() (activityDelta, activityDelta) {
	unknown := activityDelta{monitored: true, at: 1800000007, scope: "lan", ip: "192.0.2.1", mac: "02:00:00:00:00:01",
		peer: "198.51.100.3", proto: "TCP", port: 443, size: 750}
	known := unknown
	known.at, known.upload, known.domain, known.reason, known.size = unknown.at+2, true, "chatgpt.com", "TLS SNI", 100
	return unknown, known
}

func providerDevice(b *dailyBook, a activityDelta) *model.DailyDevice {
	return b.providerSnapshot(b.today, true).Devices[key(a.scope, a.ip, a.mac)]
}

func TestProviderConfidenceAndAccounting(t *testing.T) {
	u, k := providerPair()
	up, later := u, k
	up.upload, up.size = true, 250
	later.at += 60
	later.domain = "api.openai.com"
	// Duplicated evidence within the same minute cannot increase confidence.
	for _, order := range [][]activityDelta{{u, k, up, k}, {k, k, u, up}} {
		var b dailyBook
		b.observe(order, nil, "live", false)
		d := providerDevice(&b, u)
		p := d.ProbableProviders
		want := model.ProviderEstimate{Provider: "OpenAI", Confidence: "low", Upload: 250, Download: 750}
		if p == nil || p.Unnamed != 1000 || p.Limited || !slices.Equal(p.Rows, []model.ProviderEstimate{want}) {
			t.Fatalf("low confidence %+v", p)
		}
		if d.Resolved != 200 || d.Up != 450 || d.Down != 750 || d.NameCoverage.TCP443 != 1000 ||
			d.SiteTraffic.Named != 200 || d.SiteTraffic.Bytes != 1200 || len(d.Ads) != 0 || len(d.AdDestinations) != 0 {
			t.Fatalf("changed observations %+v", d)
		}
		b.observe([]activityDelta{later}, nil, "live", false)
		want.Confidence = "moderate"
		result := providerDevice(&b, u).ProbableProviders
		if result == nil || !slices.Equal(result.Rows, []model.ProviderEstimate{want}) || p.Rows[0].Confidence != "low" {
			t.Fatalf("wrong level or snapshot alias %+v %+v", result, p)
		}
		// A DNS-only disagreement and a mixed label can each withdraw a
		// suggestion. No name is moved onto any of the unknown bytes.
		conflict := later
		conflict.domain, conflict.reason = "other.example", "DNS answer"
		conflict.ip, conflict.mac, conflict.port = "192.0.2.2", "02:00:00:00:00:02", 9443
		b.observe([]activityDelta{conflict}, nil, "live", false)
		d = providerDevice(&b, u)
		if d.ProbableProviders == nil || len(d.ProbableProviders.Rows) != 0 || d.ProbableProviders.Unnamed != 1000 ||
			d.Resolved != 300 || !validSiteTraffic(d) || len(result.Rows) != 1 {
			t.Fatalf("conflict not retracted cleanly %+v", d)
		}
	}
}

func TestProviderBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*activityDelta)
	}{
		{"other network", func(k *activityDelta) { k.scope = "guest" }},
		{"different peer", func(k *activityDelta) { k.peer = "198.51.100.4" }},
		{"other client", func(k *activityDelta) { k.ip = "192.0.2.2" }},
		{"hardware reuse", func(k *activityDelta) { k.mac = "02:00:00:00:00:02" }},
		{"missing hardware", func(k *activityDelta) { k.mac = "" }},
		{"different vlan", func(k *activityDelta) { k.tag = 2 }},
		{"different port", func(k *activityDelta) { k.port = 8443 }},
		{"different transport", func(k *activityDelta) { k.proto = "UDP"; k.reason = "QUIC SNI" }},
		{"other window", func(k *activityDelta) { k.at += 300 }},
		{"dns only", func(k *activityDelta) { k.reason = "DNS answer · active TCP" }},
		{"recorded", func(k *activityDelta) { k.reason = "Recorded evidence" }},
		{"imported", func(k *activityDelta) { k.monitored = false }},
		{"netflow", func(k *activityDelta) { k.netFlow = true }},
		{"override", func(k *activityDelta) { k.reason = "TLS SNI App override" }},
		{"mixed", func(k *activityDelta) { k.ambiguous = true }},
		{"wrong method", func(k *activityDelta) { k.reason = "QUIC SNI" }},
		{"cloud", func(k *activityDelta) { k.domain = "foo.cloudfront.net" }},
		{"suffix", func(k *activityDelta) { k.domain = "notopenai.com" }},
		{"untrusted app", func(k *activityDelta) { k.app = "OpenAI"; k.domain = "tenant.example" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			u, k := providerPair()
			test.change(&k)
			var b dailyBook
			b.observe([]activityDelta{k, u}, nil, "live", false)
			if p := providerDevice(&b, u).ProbableProviders; p != nil && len(p.Rows) > 0 {
				t.Fatal(p)
			}
		})
	}
	u, k := providerPair()
	for _, bad := range []activityDelta{
		{domain: "apple.com", reason: "TLS SNI"},
		{domain: "a.invalid.", reason: "HTTP Host"},
		{domain: "<invalid>"},
		{domain: "", ambiguous: true},
		{domain: "chatgpt.com", reason: "TLS SNI App override"},
	} {
		v := u
		v.domain, v.reason, v.ambiguous = bad.domain, bad.reason, bad.ambiguous
		for _, order := range [][]activityDelta{{u, k, v}, {v, k, u}, {k, v, u}} {
			var b dailyBook
			b.observe(order, nil, "live", false)
			if p := providerDevice(&b, u).ProbableProviders; p == nil || len(p.Rows) > 0 {
				t.Fatalf("leaked match %+v %+v", v, p)
			}
		}
	}
}

func TestProviderTunnelAndAdSeparation(t *testing.T) {
	u, k := providerPair()
	u.proto, k.proto, k.reason, k.domain = "UDP", "UDP", "QUIC SNI", "o.isx.unity3d.com"
	tunnel := u
	tunnel.size, tunnel.app, tunnel.peer = 50000, "WireGuard", "198.51.100.9"
	custom := u
	custom.app, custom.reason = "Example", "nDPI"
	var b dailyBook
	b.observe([]activityDelta{tunnel, u, k, custom}, nil, "live", false)
	d := providerDevice(&b, u)
	if d.ProbableProviders == nil || d.ProbableProviders.Unnamed != u.size || len(d.ProbableProviders.Rows) != 1 ||
		d.ProbableProviders.Rows[0].Provider != "Unity" || d.Ads["Unity · Ads"] != 100 || len(d.AdDestinations) != 1 ||
		d.AdDestinations[0].Up != 100 || d.AdDestinations[0].Down != 0 || d.Visibility.WireGuard != 50000 || d.SiteTraffic.Named != 100 {
		t.Fatalf("bad evidence partition %+v %+v", d, d.ProbableProviders)
	}
	tunnel.peer = u.peer
	b.observe([]activityDelta{tunnel}, nil, "live", false)
	if p := providerDevice(&b, u).ProbableProviders; p == nil || len(p.Rows) != 0 || p.Unnamed != u.size {
		t.Fatal("tunnel mixed with estimates", p)
	}
}

func TestProviderDailyCapsAndClock(t *testing.T) {
	u, k := providerPair()
	var b dailyBook
	// The blocked address must not be evicted by pressure.
	other := k
	other.domain = "unlisted.example"
	b.observe([]activityDelta{u, k, other}, nil, "live", false)
	for i := range maxProviderKeys + 10 {
		other.peer = fmt.Sprintf("198.18.%d.%d", i/256, i%256)
		x := u
		x.peer = other.peer
		b.observe([]activityDelta{x, other}, nil, "live", false)
	}
	b.observe([]activityDelta{k}, nil, "live", false)
	w := b.providers.open[(u.at/providerInterval)%2]
	if len(w.lanes) > maxProviderKeys || len(w.providers) > maxProviderKeys {
		t.Fatal("unbounded index")
	}
	if p := providerDevice(&b, u).ProbableProviders; p == nil || !p.Limited || len(p.Rows) != 0 {
		t.Fatal(p)
	}
	// Advancing two periods drains the older window once. Going back
	// into sealed history cannot use a fresh, empty veto list.
	var c dailyBook
	advance := u
	advance.at += 600
	advance.port = 22
	c.observe([]activityDelta{k, u, advance}, nil, "live", false)
	p := providerDevice(&c, u).ProbableProviders
	if p == nil || p.Unnamed != 750 || len(p.Rows) != 1 {
		t.Fatal(p)
	}
	c.observe([]activityDelta{k}, nil, "live", false)
	if p = providerDevice(&c, u).ProbableProviders; p == nil || !p.Limited || len(p.Rows) > 0 {
		t.Fatal(p)
	}
}

func TestProviderPersistenceAndValidation(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset, cfg.MonitorInterface = "lab", "test0"
	st := openTest(t, cfg)
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	u, k := providerPair()
	later := u
	later.at += 600
	st.book.observe([]activityDelta{u, k, later}, nil, "lab", false)
	st.checkpointBook(ctx)
	stamp := st.book.today.Day
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, cfg)
	defer st.Close()
	d := readDay(ctx, st.reader, "lab", stamp).Devices[key(u.scope, u.ip, u.mac)]
	if !validProviderSample(d) || len(d.ProbableProviders.Rows) != 1 || d.ProbableProviders.Unnamed != 1500 ||
		!d.ProbableProviders.Limited || d.ProbableProviders.Rows[0].Download != 750 {
		t.Fatal(d)
	}
	// The current period never restarts with incomplete evidence.
	k.at += 600
	st.book.observe([]activityDelta{k, later}, nil, "lab", false)
	if p := providerDevice(&st.book, u).ProbableProviders; p == nil || len(p.Rows) != 1 || p.Rows[0].Download != 750 {
		t.Fatal(p)
	}
	for _, raw := range []string{
		"{}", `{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"Apple","Confidence":"low","Download":5}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"Apple","Confidence":"certain","Upload":0,"Download":5}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"unknown.example","Confidence":"low","Upload":0,"Download":5}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"Apple","Confidence":"low","Upload":0,"Download":11}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"Apple","Confidence":"low","Upload":1,"Download":0}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":[{"Provider":"Apple","Confidence":"low","Upload":0,"Download":5},{"Provider":"Apple","Confidence":"low","Upload":0,"Download":5}]}`,
		`{"Unnamed":10,"Limited":false,"Rows":null}`, `{"Unnamed":-1}`,
	} {
		var sample model.ProviderEstimates
		if err := json.Unmarshal([]byte(raw), &sample); err != nil {
			t.Fatal(err)
		}
		d.ProbableProviders = &sample
		if validProviderSample(d) {
			t.Fatalf("accepted invalid detail %s", raw)
		}
	}
	d.ProbableProviders = &model.ProviderEstimates{Unnamed: math.MaxUint64, Rows: []model.ProviderEstimate{}}
	if validProviderSample(d) {
		t.Fatal("accepted unsafe counter")
	}
}

func TestProviderIntegratedMonitorAndInspector(t *testing.T) {
	for _, withEvidence := range []bool{false, true} {
		t.Run(fmt.Sprint("evidence-", withEvidence), func(t *testing.T) {
			cfg := settings(t)
			cfg.ReceiverDataset, cfg.MonitorInterface, cfg.History.Rollup = "m", "demo0", 1
			st := openTest(t, cfg)
			defer st.Close()
			ctx := t.Context()
			start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
			now := start.Add(11 * time.Minute)
			b := batchForWatch(start, 6)
			u, _ := providerPair()
			if withEvidence {
				if _, err := st.db.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('m','["192.0.2.0/24"]','interface/demo0','ip');
					INSERT INTO live VALUES('m','lan');
					INSERT INTO evidence VALUES('m','dns','lan','192.0.2.8','198.51.100.8',0,1,'unrelated.example','test',90)`); err != nil {
					t.Fatal(err)
				}
			}
			for i := range b.Flows {
				f := &b.Flows[i]
				f.End = start.Add(time.Duration(i*40+1) * time.Second)
				f.Start, f.Received = f.End, f.End
				a, z := uint16(14000+i), uint16(443)
				f.SrcPort, f.DstPort = &a, &z
				f.Protocol = 6
				l := passive.Labels{MAC: u.mac}
				switch i {
				case 0, 2:
					l.Domain, l.Reason = "api.openai.com", "TLS SNI"
				case 1:
					f.Src, f.Dst = f.Dst, f.Src
					f.SrcPort, f.DstPort = f.DstPort, f.SrcPort
				case 4:
					l.Service, l.Reason = "Known app", "nDPI"
				case 5:
					l.Service, f.Protocol, f.Dst = "WireGuard", 17, netip.MustParseAddr("198.51.100.8")
				}
				b.Labels[i] = l
			}
			if stats, err := st.Commit(ctx, b); err != nil || stats.Accepted != 6 {
				t.Fatal(stats, err)
			}
			if stats, err := st.Commit(ctx, b); err != nil || stats.Duplicates != 6 {
				t.Fatal(stats, err)
			}
			p, err := st.Pulse(ctx, "m", now, false)
			if err != nil || p.Today == nil {
				t.Fatal(err)
			}
			d := p.Today.Devices[key(u.scope, u.ip, u.mac)]
			// 500 more unnamed web bytes have their own nDPI classification.
			want := &model.ProviderEstimates{Unnamed: 1000, Limited: true, Rows: []model.ProviderEstimate{{Provider: "OpenAI", Confidence: "moderate", Upload: 500, Download: 500}}}
			if d == nil || !reflect.DeepEqual(d.ProbableProviders, want) || d.Resolved != 1000 || d.SiteTraffic.WireGuard != 500 || d.SiteTraffic.Bytes != 3000 || len(d.Ads) != 0 {
				t.Fatalf("daily %+v %+v", d, d.ProbableProviders)
			}
			var named int
			if err := st.reader.QueryRow("SELECT count(*) FROM contribution WHERE domain!='Unknown'").Scan(&named); err != nil || named != 2 {
				t.Fatal(named, err)
			}
			query := model.LocalQuery{Filter: model.Filter{Dataset: "m"}, Zone: "lan", Focus: u.ip}
			read := func() model.InspectorHistory {
				t.Helper()
				for range 20 {
					st.history.next = time.Time{}
					got, err := st.Inspector(ctx, query, "hour", now)
					if err != nil {
						t.Fatal(err)
					}
					if !got.Pending {
						return got
					}
				}
				t.Fatal("unfinished inspection")
				return model.InspectorHistory{}
			}
			got := read()
			if got.HostnameBytes != "1000" || got.AdContacts != nil || got.WireGuardBytes != "500" || !reflect.DeepEqual(got.ProbableProviders, want) {
				t.Fatalf("Inspector missing sample %+v %+v", got, got.ProbableProviders)
			}
			query.Domain = "api.openai.com"
			if read().ProbableProviders != nil {
				t.Fatal("unfiltered estimate in a domain filter")
			}
			query.Domain = ""
			// Reusing a cached scan must respect subsequently observed conflicts.
			bad := u
			bad.at, bad.domain, bad.reason = start.Unix()+245, "unknown.example", "TLS SNI"
			st.book.observe([]activityDelta{bad}, nil, "m", false)
			if q := read().ProbableProviders; q != nil && len(q.Rows) > 0 {
				t.Fatal("late veto lost", q)
			}
			if len(got.ProbableProviders.Rows) != 1 {
				t.Fatal("response alias")
			}
			// Named-only activity from a different occupant is enough to
			// make this address selection unsuitable.
			bad.mac = "02:00:00:00:00:03"
			st.book.observe([]activityDelta{bad}, nil, "m", false)
			if read().ProbableProviders != nil {
				t.Fatal("mixed hardware")
			}
		})
	}
}

func TestProviderTrustedNames(t *testing.T) {
	for host, want := range map[string]string{"www.chatgpt.com": "OpenAI", "ads.youtube.com": "Google", "o.isx.unity3d.com": "Unity", "openai.com.example": "", "fakechatgpt.com": "", "tenant.amazonaws.com": "", "tenant.github.io": "", "unknown.example": ""} {
		if got := policy.WebProvider(host); got != want || got != "" && !policy.KnownWebProvider(got) {
			t.Fatalf("%s %s", host, got)
		}
	}
}

func TestProviderInspectorIdentityAndRange(t *testing.T) {
	u, k := providerPair()
	start := time.Unix(u.at/300*300, 0).UTC()
	end := start.Add(11 * time.Minute)
	s := inspectorScan{inspectorKey: inspectorKey{Filter: model.Filter{Dataset: "live"}, focus: u.ip, zone: u.scope, span: "hour"},
		result: model.InspectorHistory{Start: start, End: end, Usage: &model.LocalUsage{Upload: "100", Download: "750", Total: "850"},
			AdCheck: model.AdCheck{HostnameBytes: "100", WireGuardBytes: "0", WireGuardNamed: "0"}}}
	var b dailyBook
	b.observe([]activityDelta{u, k}, nil, "live", false)
	if s.withProviders(&b).ProbableProviders == nil {
		t.Fatal("missing full period")
	}
	b.today.Partial = true
	if s.withProviders(&b).ProbableProviders != nil {
		t.Fatal("partial roster")
	}
	b.today.Partial = false
	s.result.Start = start.Add(time.Nanosecond)
	if s.withProviders(&b).ProbableProviders != nil {
		t.Fatal("partial leading period")
	}
	s.result.Start = start
	s.result.End = start.Add(5*time.Minute - time.Nanosecond)
	if s.withProviders(&b).ProbableProviders != nil {
		t.Fatal("partial trailing period")
	}
	s.result.End = end
	s.result.Usage.Upload, s.result.Usage.Download = "150", "700"
	if s.withProviders(&b).ProbableProviders != nil {
		t.Fatal("impossible direction")
	}
	s.result.Usage.Upload, s.result.Usage.Download = "100", "750"
	other := k
	other.at, other.mac = end.Unix(), "02:00:00:00:00:02"
	b.observe([]activityDelta{other}, nil, "live", false)
	if p := s.withProviders(&b).ProbableProviders; p == nil || p.Unnamed != 750 {
		t.Fatal("exact exclusive end", p)
	}
	s.result.End = end.Add(time.Millisecond)
	if s.withProviders(&b).ProbableProviders != nil {
		t.Fatal("unobserved hardware in fractional final second")
	}
}

func TestProviderRowsAndRollover(t *testing.T) {
	u, k := providerPair()
	u.at = time.Date(2026, 12, 6, 23, 56, 0, 0, time.UTC).Unix()
	k.at = u.at + 1
	var b dailyBook
	// All providers are known by direct HTTP names. Keep the largest rows
	// without losing eligible bytes from the sample.
	hosts := []string{"apple.com", "google.com", "yahoo.com", "discord.com", "github.com", "dropbox.com", "facebook.com", "amazon.com", "chatgpt.com", "microsoft.com", "netflix.com", "tiktok.com", "spotify.com", "x.com", "twitch.tv", "disneyplus.com", "snapchat.com", "reddit.com"}
	var total uint64
	for i, h := range hosts {
		u.port, k.port = 80, 80
		u.peer = fmt.Sprintf("198.51.100.%d", i+1)
		k.peer, k.domain, k.reason = u.peer, h, "HTTP Host"
		u.size = uint64(i + 1)
		total += u.size
		b.observe([]activityDelta{u, k}, nil, "live", false)
	}
	p := providerDevice(&b, u).ProbableProviders
	if p == nil || len(p.Rows) != 16 || !p.Limited || p.Unnamed != total || p.Rows[0].Provider != "Reddit" || p.Rows[15].Download != 3 {
		t.Fatal(p)
	}
	u.at += 600
	b.observe([]activityDelta{u}, nil, "live", false)
	today := providerDevice(&b, u).ProbableProviders
	yesterday := b.providerSnapshot(b.previous, true).Devices[key(u.scope, u.ip, u.mac)].ProbableProviders
	if today == nil || len(today.Rows) > 0 || !reflect.DeepEqual(yesterday, p) {
		t.Fatalf("day bleed %+v %+v", today, yesterday)
	}
}
