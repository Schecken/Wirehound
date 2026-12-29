package store

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func TestVisibilityTunnelAndContinuity(t *testing.T) {
	var b dailyBook
	a := activityDelta{at: 1800000000, scope: "lan", ip: "192.0.2.1", peer: "198.51.100.1", mac: "device"}
	list := policy.AdList{"ads.example": {Provider: "Sample", Category: "Ads"}}
	add := func(size uint64, proto string, port uint16, upload bool, app, host, reason string) {
		a.size, a.proto, a.port, a.upload, a.app, a.domain, a.reason = size, proto, port, upload, app, host, reason
		b.observe([]activityDelta{a}, list, "lab", false)
	}
	// The tunnel uses an arbitrary port. A name belongs to its peer only.
	add(89900, "UDP", 30211, false, "WireGuard", "", "nDPI")
	add(100, "UDP", 30211, true, "WireGuard", "peer.example", "DNS answer nDPI")
	add(500, "UDP", 51820, true, "WireGuard ?", "192.0.2.8", "")
	add(1900, "UDP", 443, false, "QUIC", "", "")
	add(7200, "TCP", 443, false, "", "media.example", "TLS SNI")
	add(100, "TCP", 443, false, "Metrics", "ads.example", "DNS answer · active TCP App match")
	add(300, "UDP", 443, true, "", "ads.example", "DNS association · active UDP")
	id := key(a.scope, a.ip, a.mac)
	d := b.today.Devices[id]
	want := model.Visibility{Bytes: 100000, Named: 7700, WireGuard: 90000, WireGuardNamed: 100,
		Port443: 9500, Port443Named: 7600, Upload: 900, UploadNamed: 400, ContinuedDNS: 400}
	if !validVisibility(d) || *d.Visibility != want || !validNameCoverage(d) || d.Resolved != 7700 || d.Up+d.Down != 100000 ||
		d.Ads["Sample · Ads"] != 400 || d.AdUploads["Sample · Ads"] != 300 || len(d.AdDestinations) != 2 {
		t.Fatalf("visibility %+v, daily %+v", d.Visibility, d)
	}
	for _, dest := range d.AdDestinations {
		if dest.Method != "DNS" || len(dest.Fields) != 0 {
			t.Fatalf("inferred request contents or direct host from DNS: %+v", dest)
		}
	}
	copy := copyDaily(b.today).Devices[id]
	add(10, "TCP", 443, true, "", "ads.example", "DNS answer · active TCP TLS SNI")
	if *copy.Visibility != want || d.Visibility.Bytes != 100010 || d.Visibility.ContinuedDNS != 400 {
		t.Fatal("snapshot alias or duplicate source")
	}
	// An upgrade or a limited snapshot cannot reconstruct old intersections.
	d.Visibility = nil
	add(12, "TCP", 443, true, "", "ads.example", "TLS SNI")
	if !validVisibility(d) || d.Visibility.Bytes != 12 || d.Visibility.UploadNamed != 12 || d.Visibility.WireGuard != 0 ||
		d.Resolved != 7722 || d.Up+d.Down != 100022 {
		t.Fatal("invented historical detail")
	}
}

func TestVisibilityIncompleteSample(t *testing.T) {
	for _, input := range []string{`{"Bytes":1000,"Named":900,"WireGuard":100}`,
		`{"Bytes":1000,"Named":900,"WireGuard":100,"WireGuardNamed":null,"Upload":0,"UploadNamed":0,"ContinuedDNS":0,"Port443":0,"Port443Named":0}`,
		`{"Named":-1}`} {
		var d model.DailyDevice
		if err := json.Unmarshal([]byte(`{"Down":1000,"Resolved":900,"Visibility":`+input+`}`), &d); err != nil || validVisibility(&d) || d.Resolved != 900 {
			t.Fatalf("invalid detail must leave the day intact: %+v %v", d, err)
		}
	}
}

func TestVisibilityPartialPersistence(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	a := activityDelta{at: 1800000000, scope: "lan", ip: "192.0.2.2", size: 100, proto: "TCP", port: 443, upload: true}
	st.book.observe([]activityDelta{a}, nil, "lab", false)
	st.checkpointBook(ctx)
	id := key(a.scope, a.ip, a.mac)
	day := st.book.today.Day
	saved := readDay(ctx, st.reader, "lab", day)
	if saved == nil || saved.Devices[id].Visibility == nil || saved.Devices[id].Visibility.Port443 != 100 {
		t.Fatal("missing persisted counts")
	}
	for _, bad := range []*model.Visibility{nil, {}, {Bytes: 101}, {Bytes: 100, Upload: 100}, {Bytes: 1, Upload: 1, Named: 1},
		{Bytes: 99, Upload: 99, WireGuard: 99}, {Bytes: 1, Upload: 1, Port443: math.MaxUint64}, {Bytes: 1, Upload: 1, UploadNamed: 1},
		{Bytes: 1, Upload: 1, ContinuedDNS: 1}, {Bytes: 1, Upload: 1, WireGuardNamed: 1}} {
		saved.Devices[id].Visibility = bad
		if _, err := st.db.Exec("UPDATE device_day SET body=? WHERE dataset='lab' AND day=?", compactDaily(saved), day); err != nil {
			t.Fatal(err)
		}
		got := readDay(ctx, st.reader, "lab", day)
		if got == nil || got.Devices[id].Visibility != nil || got.Devices[id].NameCoverage == nil || got.Devices[id].Up != 100 {
			t.Fatalf("unavailable sample damaged the rest of the day: %+v", bad)
		}
	}
}

// Exercise both the in-memory dimension and its high-cardinality, ordered SQL fallback.
func TestOverviewNamesBelowDisplayCutoff(t *testing.T) {
	for _, count := range []int{12, 520} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			cfg := settings(t)
			cfg.ReceiverDataset = "trial"
			st := openTest(t, cfg)
			defer st.Close()
			st.ReplaceAdList(policy.AdList{"ads.example": {Provider: "Sample", Category: "Ads"}})
			at := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
			b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "trial", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
			add := func(host, service string, port uint16, n uint64) {
				f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/test0", Epoch: "one", Generation: "one",
					ID: strconv.Itoa(len(b.Flows) + 1), Start: at, End: at, Received: at, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.1"),
					Protocol: 17, DstPort: &port, Counter: "delta", Final: true, Basis: "ip", Bytes: n, Packets: 1}
				b.Flows = append(b.Flows, f)
				b.Labels = append(b.Labels, passive.Labels{Domain: host, Service: service})
			}
			for i := range count {
				add(fmt.Sprintf("site%d.example", i), "QUIC", 443, 500)
			}
			add("tiny.ads.example", "", 443, 50)
			add("", "WireGuard", 35000, 30000)
			add("tiny.ads.example", "WireGuard", 35000, 100)
			// An imported peer label can appear on non-tunnel traffic, too.
			add("tiny.ads.example", "WireGuard", 443, 20)
			b.Flows[len(b.Flows)-1].Protocol = 6
			add("", "", 51820, 200)
			if _, err := st.Commit(t.Context(), b); err != nil {
				t.Fatal(err)
			}
			r, err := st.RollingSummary(t.Context(), model.Filter{Dataset: "trial"})
			if err != nil {
				t.Fatal(err)
			}
			got := r.AdCheck
			if got.AdCheckedBytes != strconv.Itoa(count*500+70) || got.HostnameBytes != strconv.Itoa(count*500+170) ||
				got.WireGuardBytes != "30100" || got.WireGuardNamed != "100" || got.AdContacts == nil ||
				got.AdContacts.Total != "70" || got.AdContacts.Upload != "70" || got.AdContacts.Domains != 1 || r.Total != strconv.Itoa(count*500+30370) {
				t.Fatalf("wrong coverage %+v, total %s", got, r.Total)
			}
			for _, row := range r.Rankings[3].Rows {
				if row.Name == "tiny.ads.example" {
					t.Fatal("fixture must exercise the ranking cutoff")
				}
			}
			r, err = st.Summary(t.Context(), model.Filter{Dataset: "trial", Domain: "tiny.ads.example"})
			if err != nil || r.Total != "170" || r.AdCheck.WireGuardBytes != "100" || r.AdCheck.AdCheckedBytes != "70" {
				t.Fatal("crossed report boundaries", r.Total, err)
			}
		})
	}
}
