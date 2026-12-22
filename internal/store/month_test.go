//go:build qualification

package store

import (
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"runtime"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestFullMonthQualification(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test"
	cfg.History.Rollup = 1
	cfg.History.Days = 31
	st := openTest(t, cfg)
	defer st.Close()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	st.budget = 2048 << 20
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	payload := func(j int) []byte {
		var b = make(detailBuild)
		for i := range 40 {
			// Vary the remote population while preserving exact device totals.
			n := i + j*40
			b.add(1, detailKey{"lan", fmt.Sprintf("192.0.2.%d", i%10), fmt.Sprintf("site%d.example", n), fmt.Sprintf("app%d", i%5), fmt.Sprintf("2001:db8::%x", n)}, "upload", big.NewInt(250))
		}
		return b[1].pack(w)
	}
	if _, e := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test','ip')"); e != nil {
		t.Fatal(e)
	}
	if _, e := st.db.Exec("WITH RECURSIVE mins(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM mins WHERE i<43200) INSERT INTO dashboard_minute SELECT 'lab',?-i*60,'10000','0' FROM mins", now.Unix()); e != nil {
		t.Fatal(e)
	}
	for j := range 8 {
		if _, e := st.db.Exec("INSERT INTO breakdown SELECT dataset,stamp,? FROM dashboard_minute WHERE stamp/60%8=?", payload(j), j); e != nil {
			t.Fatal(e)
		}
	}
	h, e := st.HistoryStats(t.Context(), "lab")
	if e != nil || h.Charged > h.Limit {
		t.Fatal(e, h)
	}
	t.Log("before", h.Charged)
	for start := now.Unix() - 30*86400; start < now.Unix()-2*86400; {
		span := int64(900)
		if start < now.Unix()-7*86400 {
			span = 3600
		}
		if ok, err := st.fold(t.Context(), "lab", start, span); !ok || err != nil {
			t.Fatal("fold", start, err)
		}
		start += span
	}
	h, e = st.HistoryStats(t.Context(), "lab")
	if e != nil || h.Minutes != 43200 || h.Hours != 552 || h.QuarterHours != 480 || h.Charged > h.Limit {
		t.Fatal(e, h)
	}
	t.Log("after", h.Charged)
	// Measure both paths against exactly the same minute and quarter-hour blocks.
	for _, days := range []int{1, 7} {
		from := now.Add(-time.Duration(days) * 24 * time.Hour)
		q := model.LocalQuery{Filter: model.Filter{Dataset: "lab", From: &from, To: &now}}
		var reference *model.LocalUsage
		for _, span := range []string{"window", "apps", "Devices"} {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			var elapsed time.Duration
			for i := 1; ; i++ {
				st.history.next = time.Time{}
				started := time.Now()
				r, err := st.Inspector(t.Context(), q, span, now)
				elapsed += time.Since(started)
				if err != nil || i > 100 {
					t.Fatal(err)
				}
				if r.Pending {
					continue
				}
				runtime.ReadMemStats(&after)
				data, err := json.Marshal(r)
				if span == "Devices" {
					if err != nil || r.Report == nil || r.Report.Total != fmt.Sprint(days*1440*10000) || len(r.Report.Rankings) != 1 || r.Report.Rankings[0].Title != span {
						t.Fatal(err, r.Report)
					}
					t.Logf("%dd Devices: work %v, requests %d, allocated %d bytes", days, elapsed, i, after.TotalAlloc-before.TotalAlloc)
					break
				}
				if err != nil || r.Usage.Total != fmt.Sprint(days*1440*10000) {
					t.Fatal(err, r.Usage)
				}
				if reference == nil {
					reference = r.Usage
				} else if !reflect.DeepEqual(r.Usage, reference) {
					t.Fatal("different app totals", reference, r.Usage)
				}
				t.Logf("%dd %s: work %v, requests %d, allocated %d bytes, response %d bytes", days, span, elapsed, i, after.TotalAlloc-before.TotalAlloc, len(data))
				break
			}
		}
	}
	if after, e := st.HistoryStats(t.Context(), "lab"); e != nil || after.Charged != h.Charged {
		t.Fatal(e, after)
	}
	for _, d := range []struct {
		span    string
		minutes int
	}{{"day", 1440}, {"week", 10080}, {"month", 43200}} {
		for _, f := range []string{"", "192.0.2.2"} {
			q := model.LocalQuery{Filter: model.Filter{Dataset: "lab"}, Focus: f}
			minutes := d.minutes - map[string]int{"day": 1, "week": 15, "month": 60}[d.span]
			expected := minutes * 10000
			if f != "" {
				q.Zone = "lan"
				expected /= 10
			}
			start := time.Now()
			for i := 1; ; i++ {
				r, e := st.Inspector(t.Context(), q, d.span, now)
				if e != nil || i > 100 {
					t.Fatal(e)
				}
				if r.Pending {
					time.Sleep(250 * time.Millisecond)
					continue
				}
				if r.Usage.Total != fmt.Sprint(expected) || len(r.Peers) == 0 || r.ObservedMinutes != minutes {
					t.Fatal(r.Usage.Total, expected)
				}
				t.Log(d.span, "device", f != "", "requests", i, "elapsed", time.Since(start))
				break
			}
		}
	}
}
