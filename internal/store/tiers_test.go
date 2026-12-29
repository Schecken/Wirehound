package store

import (
	"compress/zlib"
	"database/sql"
	"io"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
	"wirehound/internal/evidence"
	"wirehound/internal/heavy"
	"wirehound/internal/model"
)

func TestHistoryTiers(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	cfg.History.Days = 31
	st := openTest(t, cfg)
	ctx := t.Context()
	plan, e := st.db.Query("EXPLAIN QUERY PLAN "+detailPage, "lab", 0, 100000)
	if e != nil {
		t.Fatal(e)
	}
	seeks := 0
	for plan.Next() {
		var a, b, c int
		var step string
		if err := plan.Scan(&a, &b, &c, &step); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(step, "TEMP B-TREE") {
			t.Fatal("unbounded history sort", step)
		}
		if strings.Contains(step, "USING PRIMARY KEY") {
			seeks++
		}
	}
	plan.Close()
	if plan.Err() != nil || seeks != 2 {
		t.Fatal(plan.Err(), seeks)
	}

	now := time.Date(2026, 12, 1, 5, 4, 0, 0, time.UTC)
	start := now.Truncate(time.Hour).Add(-9 * 24 * time.Hour).Unix()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := st.db.Exec(q, args...); e != nil {
			t.Fatal(e)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	var minTime sql.NullInt64
	if err := st.db.QueryRow(oldestTraffic, "lab", "lab").Scan(&minTime); err != nil || minTime.Valid {
		t.Fatal(err, minTime)
	}
	b := detailBuild{}
	b.add(start, detailKey{"lan", "192.0.2.1", "a.example", "Test", "198.51.100.1"}, "upload", big.NewInt(10))
	b.add(start, detailKey{"lan", "192.0.2.2", "b.example", "Other", "198.51.100.2"}, "download", big.NewInt(25))
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	body := b[start].pack(w)
	for stamp := start; stamp < start+3600; stamp += 60 {
		exec("INSERT INTO dashboard_minute VALUES('lab',?,'10','25')", stamp)
		exec("INSERT INTO breakdown VALUES('lab',?,?)", stamp, body)
	}
	pair, err := st.Compare(ctx, "lab", time.Unix(start, 0), time.Unix(start+3600, 0))
	if err != nil || pair[0].Usage != nil || pair[1].ObservedMinutes != 60 || pair[1].Usage.Total != "2100" || pair[1].Usage.Partial {
		t.Fatal(pair, err)
	}
	pair, err = st.Compare(ctx, "lab", time.Unix(start+1800, 0), time.Unix(start+5400, 0))
	if err != nil || pair[0].Usage.Total != "1050" || pair[1].Usage.Total != "1050" || !pair[1].Usage.Partial {
		t.Fatal(pair, err)
	}
	exec("CREATE TRIGGER interrupt BEFORE INSERT ON history_block BEGIN SELECT RAISE(ABORT,'fail');END")
	if _, e := st.fold(ctx, "lab", start, 900); e == nil {
		t.Fatal("expected interrupted fold")
	}
	exec("DROP TRIGGER interrupt")
	for _, span := range []int64{900, 3600} {
		if ok, e := st.fold(ctx, "lab", start, span); !ok || e != nil {
			t.Fatal(span, e)
		}
		h, e := st.HistoryStats(ctx, "lab")
		if e != nil || h.Minutes != 60 || h.Charged <= 0 || h.Charged >= int64((len(body)+128)*60) {
			t.Fatal(e, h)
		}
	}
	st.Close()
	st = openTest(t, cfg)
	defer st.Close()
	for _, duration := range []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour} {
		from := time.Unix(start, 0).UTC()
		to := from.Add(duration)
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab", From: &from, To: &to}}
		// A ranking can also span multiple 150 ms scan slices under load.
		// Consume the same bounded pending contract as the window view.
		read := func(span string) model.InspectorHistory {
			t.Helper()
			for range 200 {
				st.history.next = time.Time{}
				r, err := st.Inspector(ctx, q, span, now)
				if err != nil {
					t.Fatal(duration, span, err)
				}
				if !r.Pending {
					return r
				}
			}
			t.Fatalf("%s %s did not finish", duration, span)
			return model.InspectorHistory{}
		}
		r, fast := read("window"), read("apps")
		if fast.Bins == nil || len(fast.Bins)+len(fast.Peers)+len(fast.Connections) != 0 || fast.Profile != nil || fast.Report != nil || !reflect.DeepEqual(fast.Usage, r.Usage) {
			t.Fatal(fast)
		}
		if r.Report == nil || r.Report.Total != "2100" || len(r.Report.Rankings) != 7 || len(r.Connections) != 2 {
			t.Fatalf("interval %s report %+v pairs %v", duration, r.Report, r.Connections)
		}
		for _, want := range r.Report.Rankings {
			one := read(want.Title)
			if one.Report == nil || one.Report.Total != "2100" || len(one.Report.Rankings) != 1 || !reflect.DeepEqual(one.Report.Rankings[0], want) {
				t.Fatalf("rank %s %v vs %v", want.Title, one.Report, want)
			}
		}
	}
	for ip, want := range map[string]string{"": "2100", "192.0.2.1": "600", "192.0.2.2": "1500"} {
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}, Focus: ip}
		if ip != "" {
			q.Zone = "lan"
		}
		for i := 0; i < 100; i++ {
			st.history.next = time.Time{}
			r, e := st.Inspector(ctx, q, "month", now)
			if e != nil {
				t.Fatal(e)
			}
			if !r.Pending {
				if !r.Rounded || r.ResolutionMinutes != 60 || r.Usage.Total != want {
					t.Fatalf("rounded %v resolution %d total %s want %s", r.Rounded, r.ResolutionMinutes, r.Usage.Total, want)
				}
				break
			}
			if i == 99 {
				t.Fatal("unfinished")
			}
		}
	}
	exec("INSERT OR REPLACE INTO dashboard_minute VALUES('lab',?,'11','25')", start+120)
	if h, e := st.HistoryStats(ctx, "lab"); e != nil || h.Charged != 0 || h.Hours != 0 {
		t.Fatal(e, h)
	}
}

func TestExternalInbox(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	a, at, e := evidence.ParseAlert([]byte(`{"timestamp":"2026-10-10T12:00:00Z","event_type":"alert","src_ip":"192.0.2.1","dest_ip":"198.51.100.1","alert":{"signature_id":42,"signature":"Example"}}`))
	if e != nil {
		t.Fatal(e)
	}
	emit := func() {
		if e := st.ExternalAlerts("lab", "lan")(ctx, []heavy.Event{{Alert: a, At: at}}); e != nil {
			t.Fatal(e)
		}
	}
	read := func(history bool, n int) model.Summary {
		t.Helper()
		s, e := st.AlertInbox(ctx, model.Filter{Dataset: "lab"}, true, history, 0)
		if e != nil || len(s.Reviews) != n {
			t.Fatal(e, len(s.Reviews))
		}
		return s
	}
	emit()
	s := read(false, 1)
	if !strings.Contains(s.Alerts[0].Label, "External IDS") {
		t.Fatal(s.Alerts)
	}
	r := s.Reviews[0]
	for _, state := range []string{"acknowledged", "open", "archived"} {
		if e = st.ReviewAlert(ctx, "lab", r.ID, state, r.Version); e != nil {
			t.Fatal(e)
		}
		if read(state != "open", 1).Reviews[0].State != state {
			t.Fatal(state)
		}
		read(state == "open", 0)
	}
	emit()
	read(false, 1)
	read(true, 0)
	if st.ReviewAlert(ctx, "lab", r.ID, "archived", r.Version) == nil {
		t.Fatal("accepted stale version")
	}
}

func TestIndexedOldest(t *testing.T) {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	_, e = db.Exec(`CREATE TABLE contribution(dataset TEXT,end_ns INTEGER);
 CREATE TABLE rollup(dataset TEXT,end_ns INTEGER);
 CREATE INDEX first_a ON contribution(dataset,end_ns);
 CREATE INDEX first_b ON rollup(dataset,end_ns);
 INSERT INTO contribution VALUES('a',10),('both',9),('unrelated',0);
 INSERT INTO rollup VALUES('b',20),('both',2),('both',3);`)
	if e != nil {
		t.Fatal(e)
	}
	for name, want := range map[string]int64{"empty": 0, "a": 10, "b": 20, "both": 2} {
		var got sql.NullInt64
		if e = db.QueryRow(oldestTraffic, name, name).Scan(&got); e != nil || got.Valid != (want > 0) || got.Int64 != want {
			t.Fatal(name, got, e)
		}
	}
	rows, e := db.Query("EXPLAIN QUERY PLAN "+oldestTraffic, "both", "both")
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var seeks int
	for rows.Next() {
		var a, b, c int
		var detail string
		if e = rows.Scan(&a, &b, &c, &detail); e != nil {
			t.Fatal(e)
		}
		if strings.Contains(detail, "COVERING INDEX") {
			seeks++
		}
	}
	if rows.Err() != nil || seeks != 2 {
		t.Fatal(rows.Err(), seeks)
	}
}
