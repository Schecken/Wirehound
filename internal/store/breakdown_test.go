package store

import (
	"fmt"
	"math/big"
	"reflect"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

func TestBreakdownReuse(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	st := openTest(t, cfg)
	now := time.Date(2026, 12, 1, 4, 5, 25, 0, time.UTC)
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, e := st.db.Exec(query, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	for _, age := range []int{0, 1, 2, 3, 60, 1439, 1440, 10079, 10080, 43199, 43200} {
		stamp := now.Truncate(time.Minute).Unix() - int64(60*age)
		exec("INSERT INTO dashboard_minute VALUES('lab',?,'30','7')", stamp)
		for j, zone := range []string{"lan", "guest", "lan"} {
			dir, vol, addr := "upload", 10*(j+1), "192.0.2.1"
			if j == 2 {
				dir, vol, addr = "download", 7, "192.0.2.2"
			}
			exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service,proto,fingerprint,category) VALUES('lab',?,?,?,?,?,?,?,?,?,'TCP','TLS SNI','Media')", fmt.Sprint(age, "/", j), stamp*1e9, zone, addr, fmt.Sprintf("198.51.100.%d", j+1), dir, fmt.Sprint(vol), fmt.Sprintf("a%d.example", j), "Test")
		}
	}
	read := func(span, ip string) model.InspectorHistory {
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}, Focus: ip}
		if ip != "" {
			q.Zone = "lan"
		}
		st.history.entries = nil
		for range 100 {
			st.history.next = time.Time{}
			r, e := st.Inspector(ctx, q, span, now)
			if e != nil {
				t.Fatal(e)
			}
			if !r.Pending {
				return r
			}
		}
		t.Fatal("no result")
		return model.InspectorHistory{}
	}
	var want []model.InspectorHistory
	compare := func(first bool) {
		i := 0
		for _, span := range []string{"day", "week", "month"} {
			for _, ip := range []string{"", "192.0.2.1", "192.0.2.2"} {
				r := read(span, ip)
				if first {
					want = append(want, r)
				} else if !reflect.DeepEqual(want[i], r) {
					t.Fatalf("%s %s got %+v want %+v", span, ip, r.Usage, want[i].Usage)
				}
				i++
			}
		}
	}
	st.settings.MonitorInterface = ""
	compare(true)
	st.settings.MonitorInterface = "test0"
	// A device query builds the other devices too, even with a shared IP.
	if got := read("month", "192.0.2.1").Usage.Total; got != "100" {
		t.Fatal(got)
	}
	count := func(want int) {
		var n, used, actual int
		if e := st.db.QueryRow("SELECT count(*),(SELECT used FROM breakdown_size),coalesce(sum(length(body)+128),0) FROM breakdown").Scan(&n, &used, &actual); e != nil || n != want || used != actual {
			t.Fatal(n, used, actual, e)
		}
	}
	count(9)
	if e := st.Close(); e != nil {
		t.Fatal(e)
	}
	st = openTest(t, cfg)
	defer st.Close()
	count(9)
	// The app cache is warm, but doesn't carry protocol or category.
	start := now.Add(-time.Hour)
	for title, label := range map[string]string{"Protocols": "TLS / HTTPS", "Categories": "Media"} {
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab", From: &start, To: &now}}
		for attempt := 0; ; attempt++ {
			st.history.next = time.Time{}
			r, err := st.Inspector(ctx, q, title, now)
			if err != nil || attempt > 20 {
				t.Fatal(title, err)
			}
			if r.Pending {
				continue
			}
			if r.Compact || r.Report == nil || r.Report.Total != "148" || len(r.Report.Rankings[0].Rows) != 1 || r.Report.Rankings[0].Rows[0].Name != label {
				t.Fatalf("%s: %+v", title, r.Report)
			}
			break
		}
	}
	compare(false)
	stamp := now.Truncate(time.Minute).Unix() - 60
	exec("INSERT OR REPLACE INTO dashboard_minute VALUES('lab',?,'30','7')", stamp)
	count(8)
	compare(false)
	count(9)
	exec("DELETE FROM breakdown")
	count(0)
	st.history.next = time.Time{}
	st.repair(ctx, "lab", now)
	count(10) // Startup also primes the minute just outside the live 30-day window.
	compare(false)
	exec("UPDATE breakdown SET body=x'0000' WHERE stamp=?", stamp)
	compare(false)
	exec("DELETE FROM breakdown")
	st.budget = 1024
	compare(false)
}

func TestDetailBuildBounds(t *testing.T) {
	b := detailBuild{}
	n := new(big.Int).SetUint64(^uint64(0))
	b.add(1, detailKey{}, "upload", n)
	b.add(1, detailKey{}, "upload", big.NewInt(1))
	if b[1] != nil {
		t.Fatal("overflow")
	}
	for i := range 1025 {
		b.add(2, detailKey{fmt.Sprint(i)}, "download", n)
	}
	if b[2] != nil {
		t.Fatal("unbounded minute")
	}
}

func BenchmarkLongBreakdown(b *testing.B) {
	cfg, err := config.Load(config.Options{DataDir: b.TempDir() + "/db"})
	if err != nil {
		b.Fatal(err)
	}
	cfg.History.Rollup = 1
	st, err := Open(b.Context(), cfg)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 1, 4, 5, 0, 0, time.UTC)
	tx, e := st.db.Begin()
	if e != nil {
		b.Fatal(e)
	}
	_, e = tx.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')`)
	if e != nil {
		b.Fatal(e)
	}
	for i := 1; i <= 1440; i++ {
		stamp := now.Unix() - int64(60*i)
		_, e = tx.Exec("INSERT INTO dashboard_minute VALUES('lab',?,'10000','0')", stamp)
		if e != nil {
			b.Fatal(e)
		}
		_, e = tx.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<100)
 INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service)
 SELECT 'lab',?||'/'||i,?,'lan','192.0.2.'||(i%5),'198.51.100.'||(i%20),'upload','100','app'||(i%20)||'.example','Test' FROM n`, i, stamp*1e9)
		if e != nil {
			b.Fatal(e)
		}
	}
	if e = tx.Commit(); e != nil {
		b.Fatal(e)
	}
	run := func(b *testing.B, focus string) {
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}, Focus: focus}
		if focus != "" {
			q.Zone = "lan"
		}
		st.history.entries = nil
		for {
			st.history.next = time.Time{}
			r, e := st.Inspector(b.Context(), q, "day", now)
			if e != nil {
				b.Fatal(e)
			}
			if !r.Pending {
				if focus == "" && r.Usage.Total != "14390000" || focus != "" && r.Usage.Total != "2878000" {
					b.Fatal(r.Usage.Total)
				}
				return
			}
		}
	}
	b.Run("raw", func(b *testing.B) {
		for b.Loop() {
			run(b, "")
		}
	})
	st.settings.MonitorInterface = "test0"
	run(b, "")
	var used, count int64
	st.db.QueryRow("SELECT used,(SELECT count(*) FROM breakdown) FROM breakdown_size").Scan(&used, &count)
	b.Logf("cached %d minutes %d bytes", count, used)
	for _, ip := range []string{"", "192.0.2.1"} {
		b.Run("warm"+ip, func(b *testing.B) {
			for b.Loop() {
				run(b, ip)
			}
		})
	}
}
