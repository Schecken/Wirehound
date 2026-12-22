package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestProtocolCacheRange(t *testing.T) {
	for _, step := range []int{1, 5} {
		cfg := settings(t)
		cfg.MonitorInterface = "test0"
		cfg.History.Rollup = step
		st := openTest(t, cfg)
		ctx := t.Context()
		end := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
		tx, err := st.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := tx.Exec(q, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
		for i := 1; i <= 7*1440; i++ {
			stamp := end.Unix() - int64(i*60)
			exec("INSERT INTO dashboard_minute VALUES('lab',?,'10','30')", stamp)
			for j, dir := range []string{"upload", "download"} {
				exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,proto,port,fingerprint) VALUES('lab',?,?,'lan','192.0.2.1','198.51.100.2',?,?,?,443,?)", i*2+j, stamp*1e9, dir, []string{"10", "30"}[j], []string{"UDP", "TCP"}[j], []string{"", "TLS SNI"}[j])
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		read := func(minutes int, shift time.Duration, filter string) string {
			a := end.Add(-time.Duration(minutes)*time.Minute + shift)
			b := end.Add(shift)
			q := model.LocalQuery{Filter: model.Filter{Dataset: "lab", From: &a, To: &b, Protocol: filter}}
			st.history.entries = nil
			for range 200 {
				st.history.next = time.Time{}
				h, e := st.Inspector(ctx, q, "Protocols", end.Add(time.Hour))
				if e != nil {
					t.Fatal(e)
				}
				if !h.Pending {
					if h.Report == nil || len(h.Report.Rankings[0].Rows) == 0 || h.Report.Rankings[0].Rows[0].Name != "TLS / HTTPS" {
						t.Fatal(h.Report)
					}
					return h.Report.Total
				}
			}
			t.Fatal("unfinished")
			return ""
		}
		for _, n := range []int{60, 1440, 10080} {
			start := time.Now()
			got := read(n, 0, "")
			cold := time.Since(start)
			if got != map[int]string{60: "2400", 1440: "57600", 10080: "403200"}[n] {
				t.Fatal(step, n, got)
			}
			start = time.Now()
			if read(n, 0, "") != got {
				t.Fatal("cached mismatch")
			}
			t.Log(step, n, cold, time.Since(start))
		}
		var count, size int
		if e := st.db.QueryRow("SELECT count(*),sum(length(body)) FROM protocol_cache").Scan(&count, &size); e != nil || count != 10080/step {
			t.Fatal(e, count, size)
		}
		t.Log("bytes", size)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st = openTest(t, cfg)
		if got := read(10080, 0, ""); got != "403200" {
			t.Fatal("reopen", got)
		}
		// A missing bucket between two cached stretches must be read once.
		missing := end.Add(-30 * time.Minute)
		if _, err := st.db.Exec("DELETE FROM protocol_cache WHERE stamp=?", missing.Unix()); err != nil {
			t.Fatal(err)
		}
		st.warmProtocols(ctx, "lab", missing, time.Duration(step)*time.Minute)
		if err := st.db.QueryRow("SELECT count(*) FROM protocol_cache").Scan(&count); err != nil || count != 10080/step {
			t.Fatal(err, count)
		}
		if _, err := st.db.Exec("DELETE FROM protocol_cache WHERE stamp=?", missing.Unix()); err != nil {
			t.Fatal(err)
		}
		if got := read(60, 0, ""); got != "2400" {
			t.Fatal("gap", got)
		}
		if got := read(60, 30*time.Second, ""); got != "2360" {
			t.Fatal("partial", got)
		}
		if got := read(60, 0, "TCP"); got != "1800" {
			t.Fatal("filtered", got)
		}
		if _, e := st.db.Exec("INSERT OR REPLACE INTO dashboard_minute VALUES('lab',?,'10','31')", end.Unix()-60); e != nil {
			t.Fatal(e)
		}
		if got := read(60, 0, ""); got != "2400" {
			t.Fatal(got)
		}
		if e := st.db.QueryRow("SELECT count(*) FROM protocol_cache").Scan(&count); e != nil || count != 10080/step-1 {
			t.Fatal("late", e, count)
		}
		st.Close()
	}
}

func TestProtocolCacheMalformed(t *testing.T) {
	r := &singleRank{groups: map[string]*group{}}
	for _, body := range [][]byte{nil, {5, 1}, {1, 'x', 1, 1, 1, 'y', 2, 128}, make([]byte, 513)} {
		if r.unpackProtocols(body) || len(r.groups) > 0 {
			t.Fatal("partially accepted damaged bucket")
		}
	}
	b := protocolBin{"UDP": {up: ^uint64(0)}, "TCP": {up: 1}}
	if p, _ := b.pack(); p != nil {
		t.Fatal("cached overflow")
	}
}
