//go:build linux && wirehound_openwrt

package store

import (
	"testing"
	"time"

	"wirehound/internal/model"
)

func TestRouterWindowWithoutDetailCache(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 5
	st := openTest(t, cfg)
	defer st.Close()
	end := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	start := end.Add(-time.Hour)
	_, err := st.db.Exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service,country,proto) VALUES('x',1,?,'lan','192.0.2.1','198.51.100.1','download','123','a.example','Test','HK','TCP')", start.UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.Inspector(t.Context(), model.LocalQuery{Filter: model.Filter{Dataset: "x", From: &start, To: &end}}, "window", end)
	if err != nil || r.Pending || r.Report == nil || r.Report.Total != "123" || r.Report.MapTotals["HK"] != "123" || st.detailEnabled() {
		t.Fatal(err, r.Report)
	}
}
