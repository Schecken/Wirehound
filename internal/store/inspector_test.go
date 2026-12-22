package store

import (
	"math/big"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

func TestInspectorHistory(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	now := time.Date(2026, 1, 31, 0, 0, 30, 0, time.UTC)
	// Exclude internal transfers, another scope, and records on the upper boundary.
	for i, v := range []struct {
		age          time.Duration
		zone, dir, n string
	}{
		{time.Minute, "lan", "download", "18446744073709551615"},
		{2 * time.Hour, "lan", "upload", "3"},
		{25 * time.Hour, "lan", "upload", "5"},
		{8 * 24 * time.Hour, "lan", "upload", "7"},
		{31 * 24 * time.Hour, "lan", "upload", "9"},
		{time.Second, "guest", "upload", "11"},
		{time.Second, "lan", "internal", "13"},
		{0, "lan", "upload", "17"},
	} {
		_, err := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service) VALUES('x',?,?,?,'192.0.2.1','198.51.100.1',?,?,'a.example','Test')", i, now.Add(-v.age).UnixNano(), v.zone, v.dir, v.n)
		if err != nil {
			t.Fatal(err)
		}
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "x", Domain: "*.example"}, Focus: "192.0.2.1", Zone: "lan"}
	for _, v := range []struct {
		span, up string
		bins     int
	}{{"hour", "0", 60}, {"day", "3", 48}, {"week", "8", 42}, {"month", "15", 60}} {
		st.history.next = time.Time{}
		r, e := st.Inspector(ctx, q, v.span, now)
		if e != nil || r.Pending || len(r.Bins) != v.bins || len(r.Peers) != 1 || r.Usage.Download != "18446744073709551615" || r.Usage.Upload != v.up || r.Peers[0].Total != r.Usage.Total || r.ObservedMinutes != 0 {
			t.Fatal(v, r, e)
		}
		again, e := st.Inspector(ctx, q, v.span, now.Add(time.Second))
		if e != nil || !again.End.Equal(now) {
			t.Fatal("lost cached snapshot", e)
		}
	}
	if _, err := st.Inspector(ctx, q, "year", now); err == nil {
		t.Fatal("invalid range")
	}
}

func TestInspectorSlices(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Date(2026, 1, 31, 0, 0, 30, 0, time.UTC)
	_, err := st.db.Exec("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<13000) INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service) SELECT 'test',i,?-i*1000000000,'lan','192.0.2.1',i,'download','2',i,'Test' FROM n", now.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "test"}}
	for range 8 {
		st.history.next = time.Time{}
		r, e := st.Inspector(t.Context(), q, "day", now)
		if e != nil {
			t.Fatal(e)
		}
		if r.Pending {
			continue
		}
		if !r.Limited || r.Usage.Total != "26000" || len(r.Peers) != 8 || len(r.Usage.Sites) != 11 {
			t.Fatal(r)
		}
		return
	}
	t.Fatal("scan did not complete")
}

// BenchmarkInspector compares the initial scan and a repeat read without
// generating traffic or using a household database.
func BenchmarkInspector(b *testing.B) {
	cfg, err := config.Load(config.Options{Profile: "heavy", DataDir: filepath.Join(b.TempDir(), "data")})
	if err != nil {
		b.Fatal(err)
	}
	st, err := Open(b.Context(), cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 1, 31, 0, 0, 30, 0, time.UTC)
	_, err = st.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100000)
 INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service)
 SELECT 'test',i,?-(i/4+1)*60000000000,'lan','192.0.2.'||(i%25+1),'198.51.100.'||(i%100+1),'download','1500','site.example','Test' FROM n`, now.UnixNano())
	if err != nil {
		b.Fatal(err)
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "test"}, Zone: "lan", Focus: "192.0.2.1"}
	run := func(b *testing.B) {
		for {
			// Measure work separately from the production inter-request cooldown.
			st.history.next = time.Time{}
			got, err := st.Inspector(b.Context(), q, "month", now)
			if err != nil {
				b.Fatal(err)
			}
			if got.Pending {
				continue
			}
			if got.Usage.Total != "6000000" {
				b.Fatal(got.Usage)
			}
			return
		}
	}
	b.Run("Scan", func(b *testing.B) {
		for b.Loop() {
			st.history.entries = nil
			run(b)
		}
	})
	b.Run("Cached", func(b *testing.B) {
		run(b)
		for b.Loop() {
			run(b)
		}
	})
}

func TestWindowIncludesEarlierConnections(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Unix(7200, 0).UTC()
	for i, sec := range []int{0, 1, 600, 900, 901, 7200, 432000, 604801} {
		_, err := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port) VALUES('grid',?,?,'lab','192.0.2.1','198.51.100.1','upload','123','1','demo.example','Test','UDP',53)", i, now.Add(-time.Duration(sec)*time.Second).UnixNano())
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		minutes, count int
		total          string
	}{{1, 1, "123"}, {15, 3, "369"}, {60, 4, "492"}, {1440, 5, "615"}, {10080, 6, "738"}} {
		from := now.Add(-time.Duration(tc.minutes) * time.Minute)
		q := model.LocalQuery{Filter: model.Filter{Dataset: "grid", From: &from, To: &now, Domain: "*.example"}, Focus: "192.0.2.1", Zone: "lab", Peer: "198.51.100.1"}
		st.history.next = time.Time{}
		r, e := st.Inspector(t.Context(), q, "window", now)
		if e != nil || r.Pending || r.Profile == nil || !r.Profile.Summarized || r.Profile.Records != tc.count || r.Profile.Protocols["DNS ?"] == nil || len(r.Connections) != 1 || r.Connections[0].Bytes != tc.total || r.Usage.Total != tc.total || len(r.Bins) != 60 {
			t.Fatalf("window %d: %+v %v", tc.minutes, r, e)
		}
	}
}

func TestTraceNamesAreHints(t *testing.T) {
	k := traceKey{"lab", "192.0.2.10", "198.51.100.42", 900}
	keys := []traceKey{k, k, k, k}
	keys[1].minute++
	keys[2].scope = "other"
	keys[3].client = "192.0.2.11"
	for _, name := range []string{"single.example", ""} {
		lines := make([]model.Line, len(keys))
		for i := range lines {
			lines[i].Detail = "HTTPS ? · Unknown · Unknown"
		}
		traceHints(lines, keys, map[traceKey]string{k: name})
		for i, row := range lines {
			if strings.Contains(row.Detail, "Possible") != (i == 0 && name != "") {
				t.Fatal(i, row)
			}
		}
	}
}

func TestSlidingHour(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	st.settings.History.Rollup = 1
	now := time.Date(2026, 1, 31, 0, 0, 30, 0, time.UTC)
	stamp := now.Add(-5 * time.Minute).Truncate(time.Minute)
	insert := func(i int) {
		if _, e := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service) VALUES('x',?,?,'lan','192.0.2.1','198.51.100.1','upload','18446744073709551615','a.example','Test')", i, stamp.UnixNano()); e != nil {
			t.Fatal(e)
		}
	}
	read := func(n int, want string) {
		for i := 0; i < 50; i++ {
			got, e := st.Inspector(t.Context(), model.LocalQuery{Filter: model.Filter{Dataset: "x"}}, "hour", now.Add(time.Duration(n)*time.Minute))
			if e != nil {
				t.Fatal(e)
			}
			if !got.Pending {
				if got.Usage.Total != want {
					t.Fatal(got.Usage.Total, want)
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("pending")
	}
	insert(1)
	if err := st.WarmMinute(t.Context(), "x", stamp.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	primed := st.history.hour.slots[minuteSlot(stamp.Unix())]
	if primed == nil || len(primed.rows) != 1 {
		t.Fatal("missing primed minute")
	}
	read(0, "18446744073709551615")
	bucket := st.history.hour.slots[minuteSlot(stamp.Unix())]
	read(1, "18446744073709551615")
	if bucket != primed || bucket != st.history.hour.slots[minuteSlot(stamp.Unix())] {
		t.Fatal("closed minute was not reused")
	}
	insert(2)
	st.history.hour.invalidate(stamp.Unix())
	read(2, "36893488147419103230")
	read(60, "0")
}

// Compare the same 60,000 observations with and without the prior hour's
// closed buckets. Do not include the browser polling delay in scan time.
func BenchmarkSlidingHour(b *testing.B) {
	cfg, err := config.Load(config.Options{Profile: "heavy", DataDir: filepath.Join(b.TempDir(), "db")})
	if err != nil {
		b.Fatal(err)
	}
	st, err := Open(b.Context(), cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 1, 1, 12, 0, 30, 0, time.UTC)
	_, err = st.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<60000)
 INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service)
 SELECT 'lab',i,?-((i%58)+1)*60000000000,'lan','192.0.2.1','2001:db8::'||(i%600+1),'download','1500','site.example','Test' FROM n`, now.UnixNano())
	if err != nil {
		b.Fatal(err)
	}
	scan := func(at time.Time) {
		st.history.entries = nil
		for {
			st.history.next = time.Time{}
			r, e := st.Inspector(b.Context(), model.LocalQuery{Filter: model.Filter{Dataset: "lab"}}, "hour", at)
			if e != nil {
				b.Fatal(e)
			}
			if !r.Pending {
				if r.Usage.Total != "90000000" {
					b.Fatal(r.Usage.Total)
				}
				return
			}
		}
	}
	b.Run("cold", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			st.history.hour.epoch.Add(1)
			scan(now)
		}
	})
	scan(now)
	b.Run("next-minute", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			scan(now.Add(time.Minute))
		}
	})
}

func TestBusyHourBounds(t *testing.T) {
	for _, size := range []int{1, 200} {
		build := new(hourBuild)
		build.minutes[0] = new(hourMinute)
		unit := big.NewInt(1)
		count := 0
		for ; count <= hourKeys; count++ {
			build.add(0, [4]string{"upload", strings.Repeat("x", size), "Test", strconv.Itoa(count)}, unit)
			if build.minutes[0] == nil {
				break
			}
		}
		if build.minutes[0] != nil || build.index[0] != nil || size == 1 && count != hourKeys || size == 200 && count >= hourKeys {
			t.Fatal(count)
		}
	}
}

func TestInvestigationWindow(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	end := time.Unix(7200, 0).UTC()
	start := end.Add(-15 * time.Minute)
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('grid','[]','interface/test0','ip')"); e != nil {
		t.Fatal(e)
	}
	for i, sec := range []int{0, 1, 600, 900, 901} {
		_, e := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port) VALUES('grid',?,?,'lab','192.0.2.1','198.51.100.1','upload','123','1','demo.example','Test','UDP',53)", i, end.Add(-time.Duration(sec)*time.Second).UnixNano())
		if e != nil {
			t.Fatal(e)
		}
	}
	f := model.Filter{Dataset: "grid", From: &start, To: &end, Search: "demo.example"}
	s, e := st.Investigation(ctx, f)
	if e != nil || len(s.Activity) != 3 || len(s.Proof) == 0 || len(s.Inventory)+len(s.Alerts)+len(s.Rankings) != 0 {
		t.Fatalf("transfers %d evidence %d error %v", len(s.Activity), len(s.Proof), e)
	}
	if !strings.Contains(s.Activity[2].Detail, start.Format("2006-01-02 15:04:05")) {
		t.Fatal(s.Activity)
	}
	f.Search = "missing.invalid"
	s, e = st.Investigation(ctx, f)
	if e != nil || len(s.Activity)+len(s.Proof) != 0 {
		t.Fatal(e, s.Activity, s.Proof)
	}
}

func TestNetworkContactsAndSharedAddress(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	end := time.Unix(7200, 0).UTC()
	start := end.Add(-time.Hour)
	for i, domain := range []string{"monetization-sdk.chartboost.com", "other.example"} {
		_, err := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port) VALUES('grid',?,?,'lab','192.0.2.1','198.51.100.1','upload','123','1',?,'Test','UDP',53)", i, start.Add(time.Minute).UnixNano(), domain)
		if err != nil {
			t.Fatal(err)
		}
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: "grid", From: &start, To: &end}}
	r, err := st.Inspector(t.Context(), q, "window", end)
	if err != nil || len(r.Connections) != 1 || r.Connections[0].Domain != "Multiple domains" || r.Connections[0].Service != "Test" || r.AdContacts == nil || r.AdContacts.Total != "123" || r.Usage.Total != "246" {
		t.Fatalf("network contacts %+v, pairs %+v, %v", r.AdContacts, r.Connections, err)
	}
}
