package store

import (
	"math"
	"testing"
	"time"

	"wirehound/internal/model"
	"wirehound/internal/policy"
)

func TestDailyHostnameSourcesAndGaps(t *testing.T) {
	var b dailyBook
	a := activityDelta{at: 1800000000, scope: "lan", ip: "192.0.2.1", peer: "198.51.100.1", mac: "device"}
	list := policy.AdList{"ads.example": {Provider: "Sample", Category: "Ads"}}
	var events []activityDelta
	add := func(size uint64, proto string, port uint16, host, reason string) {
		a.size, a.proto, a.port, a.domain, a.reason = size, proto, port, host, reason
		a.upload = !a.upload
		events = append(events, a)
	}
	add(60, "TCP", 443, "Ads.Example.", "DNS answer TLS SNI")
	add(25, "UDP", 443, "cdn.example", "QUIC SNI")
	add(15, "TCP", 80, "www.example", "HTTP Host")
	add(20, "TCP", 443, "ads.example", "DNS answer")
	add(30, "UDP", 443, "other.example", "Pi-hole · DNS association")
	add(7, "TCP", 443, "imported.example", "Recorded evidence")
	add(100, "TCP", 443, "Unknown", "")
	add(200, "UDP", 443, "", "QUIC SNI")
	add(40, "TCP", 80, "192.0.2.1", "DNS answer")
	add(50, "UDP", 53, "broken..ads.example", "DNS answer")
	add(60, "ICMP", 0, "", "")
	b.observe(events, list, "lab", false)
	id := key(a.scope, a.ip, a.mac)
	d := b.today.Devices[id]
	want := model.NameCoverage{Observed: 100, DNS: 50, Recorded: 7, TCP443: 100, UDP443: 200, OtherTCP: 40, OtherUDP: 50, OtherIP: 60}
	if d.NameCoverage == nil || *d.NameCoverage != want || d.Resolved != 157 || d.Up+d.Down != 607 || d.Ads["Sample · Ads"] != 80 {
		t.Fatalf("unexpected coverage=%+v resolved=%d bytes=%d ads=%v", d.NameCoverage, d.Resolved, d.Up+d.Down, d.Ads)
	}
	// A published snapshot must not share the receiver's counters.
	snapshot := copyDaily(b.today).Devices[id]
	b.observe(events[:1], list, "lab", false)
	if *snapshot.NameCoverage != want || d.NameCoverage.Observed != 160 {
		t.Fatal("counter changed on the wrong copy")
	}
	// A same-day upgrade cannot reconstruct how old bytes were identified.
	d.NameCoverage = nil
	b.observe(events[:1], list, "lab", false)
	if d.NameCoverage != nil || d.Resolved != 277 {
		t.Fatal("invented evidence for a legacy day")
	}
	a.at += 86400
	b.observe([]activityDelta{a}, list, "lab", false)
	if next := b.today.Devices[id].NameCoverage; next == nil || next.OtherIP != 60 {
		t.Fatal("new day did not resume coverage")
	}
}

func TestDailyNameCoveragePersistence(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	a := activityDelta{at: now.Unix(), scope: "lan", ip: "192.0.2.1", size: 99, domain: "sample.example", reason: "DNS answer"}
	id := key(a.scope, a.ip, a.mac)
	st.book.observe([]activityDelta{a}, nil, "lab", false)
	st.checkpointBook(ctx)
	day := now.Truncate(24 * time.Hour).Unix()
	saved := readDay(ctx, st.reader, "lab", day)
	if saved == nil || saved.Devices[id].NameCoverage == nil || saved.Devices[id].NameCoverage.DNS != 99 {
		t.Fatal("expected stored name coverage")
	}
	for _, detail := range []*model.NameCoverage{nil, {DNS: 100}, {DNS: 99, OtherIP: 1}, {DNS: math.MaxUint64, Recorded: 100}} {
		saved.Devices[id].NameCoverage = detail
		if _, e := st.db.Exec("UPDATE device_day SET body=? WHERE dataset='lab' AND day=?", compactDaily(saved), day); e != nil {
			t.Fatal(e)
		}
		actual := readDay(ctx, st.reader, "lab", day)
		if actual == nil || actual.Devices[id].NameCoverage != nil || actual.Devices[id].Resolved != 99 {
			t.Fatalf("incomplete or inconsistent detail should be unavailable, input=%+v", detail)
		}
	}
}

func TestDailyNameIndependentOfAppLabel(t *testing.T) {
	var b dailyBook
	a := activityDelta{at: 1800000000, scope: "lan", ip: "192.0.2.1", domain: "sample.example", app: "Example"}
	for i, reason := range []string{"TLS SNI App override", "DNS answer nDPI", "DNS answer EVE hostname App match", "DNS answer HTTP Host nDPI"} {
		a.size, a.reason = uint64(i+1), reason
		b.observe([]activityDelta{a}, nil, "lab", false)
	}
	d := b.today.Devices[key(a.scope, a.ip, a.mac)]
	if d.NameCoverage == nil || *d.NameCoverage != (model.NameCoverage{Observed: 5, DNS: 2, Recorded: 3}) {
		t.Fatalf("hostname provenance %+v", d.NameCoverage)
	}
	if d.Evidence["Assigned"] != 1 || d.Evidence["Classified"] != 6 || d.Evidence["Reported"] != 3 {
		t.Fatalf("application evidence changed %+v", d.Evidence)
	}
}
