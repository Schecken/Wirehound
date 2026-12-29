package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
)

const (
	countryToday = int64(20000 * 86400)
	countryIP    = "192.0.2.1"
	countryMAC   = "02:00:00:00:00:01"
)

// Exactly 12 active hours and a 20-hour span exercise both inclusive gates.
func countryFixtureDay(age int, code string) *model.Daily {
	var b dailyBook
	events := make([]activityDelta, 12)
	for i := range events {
		hour := i
		if hour == 11 {
			hour = 20
		}
		events[i] = activityDelta{at: countryToday - int64(age)*86400 + int64(hour)*3600,
			scope: "lan", ip: countryIP, mac: countryMAC, size: 100, country: code}
	}
	b.observe(events, nil, "lab", false)
	return b.today
}

func countryFixture(t *testing.T, previous ...string) *Store {
	t.Helper()
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	cfg.History.Days = len(previous)
	st := openTest(t, cfg)
	t.Cleanup(func() { st.Close() })
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	st.book.today = countryFixtureDay(0, "CN")
	for i, code := range previous {
		d := countryFixtureDay(i+1, code)
		if i == 0 {
			st.book.previous = d
		} else if _, err := st.db.Exec("INSERT INTO device_day VALUES('lab',?,?)", d.Day, compactDaily(d)); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestCountryBaselineByLatestMatch(t *testing.T) {
	st := countryFixture(t, "CN", "CN", "AU", "NZ", "US", "CN", "NZ")
	// One route spans two days in the inbox. Its reviewed match has an
	// independent anchor. A second route has a different latest day.
	for i, age := range []int{0, 1, 2, 1} {
		id := "packet/country/" + string(rune('a'+i))
		at := time.Unix(countryToday-int64(age)*86400, 0).UnixNano()
		port := 443
		if i == 3 {
			port = 80
		}
		if _, err := st.db.Exec(`INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 VALUES('lab',?,?,'lan',?,'198.51.100.1',9900023,1,'Country watch · CN',3,'alert','observed',2,?,'TCP',?)`, id, at, countryIP, at, port); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.Exec("INSERT INTO country_detail VALUES('lab',?,'198.51.100.1','')", id); err != nil {
			t.Fatal(err)
		}
		if age == 2 {
			if _, err := st.db.Exec("INSERT INTO alert_review VALUES('lab',?,?,2,'archived')", id, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx := t.Context()
	open, err := st.CountryGroups(ctx, "lab", "CN", "open")
	if err != nil || len(open.Groups) != 2 || open.Hits != 6 || open.RepeatHits != 2 || !open.Groups[0].PreviouslyReviewed {
		t.Fatal(open, err)
	}
	history, err := st.CountryGroups(ctx, "lab", "CN", "history")
	if err != nil || len(history.Groups) != 1 || history.Hits != 2 || history.RepeatHits != 0 {
		t.Fatal(history, err)
	}
	if p := open.Groups[0].Pattern; p == nil || !p.Comparable || p.Previous != "sent" {
		t.Fatal("missing comparison for corroborated multiday device", p)
	}
	for i, group := range append(open.Groups, history.Groups...) {
		want := model.CountryBaseline{Day: countryToday - int64(i)*86400, Days: 7 - i, Seen: 3 - i}
		if group.Baseline == nil || *group.Baseline != want {
			t.Fatalf("group %d got %+v want %+v", i, group.Baseline, want)
		}
	}
	raw, err := json.Marshal(open)
	if err != nil || strings.Contains(string(raw), countryMAC) || strings.Contains(string(raw), key("lan", countryMAC)) ||
		strings.Contains(string(raw), key("lan", countryIP, countryMAC)) {
		t.Fatal("private identifier in country response", err)
	}
}

func TestCountryBaselineEvidenceGates(t *testing.T) {
	st := countryFixture(t, "AU", "AU", "NZ")
	clients := map[[2]string]bool{{"lan", countryIP}: true}
	id := key("lan", countryIP, countryMAC)
	check := func(dataset string, second int64) *model.CountryBaseline {
		s := &countrySeries{group: model.CountryGroup{Scope: "lan", Client: countryIP}, latest: second}
		st.countryBaselines(t.Context(), dataset, "CN", clients, []*countrySeries{s})
		return s.group.Baseline
	}
	at := countryToday + 3600 + 1
	if got := check("lab", at); got == nil || got.Seen != 0 || got.Days != 3 {
		t.Fatal("missing measured zero", got)
	}
	if check("other", at) != nil || check("lab", countryToday+20*3600+1) != nil || check("lab", countryToday+13*3600) != nil {
		t.Fatal("accepted foreign dataset, late match or inactive hour")
	}
	for _, c := range []struct {
		name string
		edit func(*model.Daily, *model.DailyDevice)
	}{
		{"partial", func(day *model.Daily, _ *model.DailyDevice) { day.Partial = true }},
		{"limited", func(_ *model.Daily, d *model.DailyDevice) { d.Limited = true }},
		{"missing hardware", func(_ *model.Daily, d *model.DailyDevice) { d.Identity = "" }},
		{"changed identity", func(_ *model.Daily, d *model.DailyDevice) { d.Identity = key("lan", "other") }},
		{"changed key", func(day *model.Daily, d *model.DailyDevice) {
			delete(day.Devices, id)
			day.Devices[key("lan", countryIP, "other")] = d
		}},
		{"other network", func(_ *model.Daily, d *model.DailyDevice) { d.Scope = "guest" }},
		{"unknown occupant", func(day *model.Daily, _ *model.DailyDevice) {
			day.Devices["unknown"] = &model.DailyDevice{Scope: "lan", IP: countryIP}
		}},
		{"reused address", func(day *model.Daily, d *model.DailyDevice) {
			other := *d
			other.Identity = key("lan", "other")
			day.Devices["other"] = &other
		}},
		{"missing locations", func(_ *model.Daily, d *model.DailyDevice) { d.Countries = map[string]uint64{"Unlocated": 10, "CN": 0} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, slot := range []**model.Daily{&st.book.today, &st.book.previous} {
				original := *slot
				*slot = copyDaily(original)
				c.edit(*slot, (*slot).Devices[id])
				got := check("lab", at)
				*slot = original
				if got != nil {
					t.Fatalf("accepted %d %+v", original.Day, got)
				}
			}
		})
	}
	st.book.today.Devices[id].Countries = map[string]uint64{"NZ": 100}
	if check("lab", at) != nil {
		t.Fatal("uncorroborated anchor")
	}
	st.book.today = countryFixtureDay(0, "CN")
	st.book.previous.First++
	st.book.previous.Devices[id].First++
	if check("lab", at) != nil {
		t.Fatal("short prior day")
	}
	st.book.previous.First--
	st.book.previous.Devices[id].First--
	st.book.previous.Devices[id].Hours[0] = 0
	if check("lab", at) != nil {
		t.Fatal("insufficient active hours")
	}
	st.book.previous = countryFixtureDay(1, "AU")
	if _, err := st.db.Exec("UPDATE device_day SET body=x'00'"); err != nil {
		t.Fatal(err)
	}
	if check("lab", at) != nil {
		t.Fatal("corrupt prior day counted as a zero")
	}
}

func TestCountryBaselineMissingDays(t *testing.T) {
	st := countryFixture(t, "CN", "AU", "CN", "CN", "AU", "", "NZ")
	st.book.previous.Partial = true
	if _, err := st.db.Exec("DELETE FROM device_day WHERE day=?", countryToday-4*86400); err != nil {
		t.Fatal(err)
	}
	// A guest occupant cannot invalidate the matching LAN address. Only one
	// endpoint is corroborated, despite both sharing a day and address.
	st.book.today.Devices["guest"] = &model.DailyDevice{Scope: "guest", IP: countryIP}
	clients := map[[2]string]bool{{"lan", countryIP}: true}
	group := model.CountryGroup{Scope: "lan", Client: countryIP}
	sample := []*countrySeries{
		{group: group, latest: countryToday + 3600},
		{group: group, latest: countryToday + 14*3600},
	}
	st.countryBaselines(t.Context(), "lab", "CN", clients, sample)
	if b := sample[0].group.Baseline; b == nil || b.Seen != 1 || b.Days != 4 || sample[1].group.Baseline != nil {
		t.Fatal("unavailable observations affected comparison", b, sample[1].group.Baseline)
	}
}

func TestCountryBaselineReadBound(t *testing.T) {
	st := countryFixture(t, "CN", "AU", "AU", "AU", "AU", "AU", "AU", "CN")
	at := time.Unix(countryToday+60, 0).UnixNano()
	if _, err := st.db.Exec(`WITH RECURSIVE samples(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM samples WHERE n<1025)
 INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 SELECT 'lab',printf('packet/country/%04d',n),?,'lan','192.0.2.1','198.51.100.2',9900023,1,'Country watch · CN',3,'alert','observed',1,?,'TCP',n FROM samples`, at, at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("INSERT INTO country_detail SELECT dataset,id,dst,'' FROM signature"); err != nil {
		t.Fatal(err)
	}
	// Count reader releases with idle pooling disabled. A leaked cursor at
	// the sample cutoff would block the single connection until timeout.
	st.reader.SetMaxIdleConns(0)
	before := st.reader.Stats().MaxIdleClosed
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	report, err := st.CountryGroups(ctx, "lab", "CN", "open")
	if err != nil || !report.Limited || len(report.Groups) != countrySample || report.Hits != countrySample {
		t.Fatal("unexpected sample", len(report.Groups), err)
	}
	if reads := st.reader.Stats().MaxIdleClosed - before; reads != 7 {
		t.Fatalf("got %d reads, want one group scan and six historical days", reads)
	}
	for _, group := range report.Groups {
		if b := group.Baseline; b == nil || b.Seen != 1 || b.Days != 7 {
			t.Fatal("wrong retention", b)
		}
	}
	st.book.today.Partial = true
	before = st.reader.Stats().MaxIdleClosed
	without, err := st.CountryGroups(ctx, "lab", "CN", "open")
	if err != nil || without.Hits != report.Hits || len(without.Groups) != countrySample || without.Groups[0].Baseline != nil {
		t.Fatal("missing history changed the sample", err)
	}
	if reads := st.reader.Stats().MaxIdleClosed - before; reads != 1 {
		t.Fatalf("ineligible sample still queried history, got %d reads", reads)
	}
}
