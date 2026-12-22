package store

import (
	"strconv"
	"testing"
	"time"
)

func TestCompactTrend(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 15, 0, 30, 0, time.UTC)
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('test','[]','a','ip')"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		m := minutes{}
		m.add(now, "upload", ^uint64(0))
		m.add(now, "download", 7)
		m.add(now, "internal", 600)
		m.add(now.Add(-32*24*time.Hour), "download", 800)
		if err = m.save(ctx, tx, "test", 31, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for span, n := range map[string]int{"hour": 60, "day": 48, "week": 42, "month": 60} {
		bins, err := st.Trend(ctx, "test", now, span)
		h, e := st.NetworkHistory(ctx, "test", now, span)
		if e != nil || h.ObservedMinutes != 1 || len(h.Bins) != n || h.Usage == nil || h.Usage.Total != "36893488147419103244" || h.Bins[0].Total != "" {
			t.Fatal(span, h, e)
		}
		if err != nil || len(bins) != n || bins[0].Total != "" || bins[n-1].Download != "14" || bins[n-1].Upload != "36893488147419103230" {
			t.Fatal(span, bins, err)
		}
	}
	var count int
	if err = st.db.QueryRow("SELECT count(*) FROM dashboard_minute").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

// No receipt, flow or rollup rows are needed to recall the network totals.
func TestWeekOfMinuteTotals(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx := t.Context()
	now := time.Date(2026, 12, 17, 15, 0, 30, 0, time.UTC)
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('week','[]','a','ip')"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`WITH RECURSIVE minutes(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM minutes WHERE n<10079)
 INSERT INTO dashboard_minute SELECT 'week',?-60*n,'3','7' FROM minutes`, now.Truncate(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	for span, want := range map[string]int{"hour": 600, "day": 14400, "week": 100800} {
		before := time.Now()
		bins, err := st.Trend(ctx, "week", now, span)
		if err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(before)
		sum := 0
		for _, v := range bins {
			n, e := strconv.Atoi(v.Total)
			if e != nil {
				t.Fatal(e)
			}
			sum += n
		}
		if sum != want {
			t.Fatal(span, sum, want)
		}
		t.Logf("%s %d bytes in %s", span, sum, elapsed)
	}
}

func TestRollingEdge(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	tx, err := st.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('test','[]','a','ip')"); err != nil {
		t.Fatal(err)
	}
	edge := time.Unix(1800000000, 0)
	for i := 0; i <= 5; i++ {
		m := minutes{}
		if i == 0 {
			for j := -1; j < 5; j++ {
				m.add(edge.Add(time.Duration(j)*time.Minute), "download", 1)
			}
		}
		m.add(edge.Add(24*time.Hour+time.Duration(i)*time.Minute), "upload", 1)
		if err = m.save(t.Context(), tx, "test", 1, 5); err != nil {
			t.Fatal(err)
		}
		var n int
		if err = tx.QueryRow("SELECT count(*) FROM dashboard_minute WHERE stamp<?", edge.Unix()+300).Scan(&n); err != nil || n != 5-i/5*5 {
			t.Fatal(i, n, err)
		}
	}
}
