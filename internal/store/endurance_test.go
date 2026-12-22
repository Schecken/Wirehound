package store

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/signature"
	"wirehound/internal/source"
)

// Advances only the injected observation clock. This is an accounting and
// storage test, not a substitute for a wall-clock soak or physical NIC.
func TestMonthOfRetention(t *testing.T) {
	if os.Getenv("WIREHOUND_TEST_RETENTION") != "month" {
		t.Skip("optional month replay")
	}
	ctx := t.Context()
	cfg := settings(t)
	cfg.MonitorInterface = "fixture0"
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const n = 24
	b := source.Batch{Live: true, Dataset: "month", Next: source.Position{Line: 1}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := 0; i < n; i++ {
		b.Flows = append(b.Flows, model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/fixture0", Epoch: "fixture", Generation: "fixture", Src: netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i%4)}), Dst: netip.MustParseAddr("198.51.100.3"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2})
	}
	for i := 0; i < 30*24; i++ {
		at := start.Add(time.Duration(i) * time.Hour)
		for j := range b.Flows {
			f := &b.Flows[j]
			f.ID = strconv.Itoa(i*n + j)
			f.Start = at
			f.End = at
			f.Received = at
		}
		if result, e := st.Commit(ctx, b); e != nil || result.Accepted != n {
			t.Fatal(i, result, e)
		}
		r, e := st.Maintain(ctx, b.Dataset, at)
		if e != nil || r.Pressure {
			t.Fatal(i, r, e)
		}
		if i%24 == 23 {
			sum, e := st.Summary(ctx, model.Filter{Dataset: b.Dataset})
			want := min(i+1, 7*24+1) * n * 500
			if e != nil || sum.Total != strconv.Itoa(want) || sum.Receipts != 7*n {
				t.Fatal(i, sum.Total, want, sum.Receipts, e)
			}
			if i%168 == 167 || i == 719 {
				t.Logf("day %d, occupied %d, live receipts %d, retained %s bytes", (i+1)/24, r.Used, sum.Receipts, sum.Total)
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				st = openTest(t, cfg)
			}
		}
	}
}

// Exercise the appliance horizons with an injected clock. Two directional
// observations per day keep this deterministic and cheap on a small guest.
func TestHeavyHistoryHorizons(t *testing.T) {
	ctx := t.Context()
	cfg, err := config.Load(config.Options{Profile: "heavy", DataDir: filepath.Join(t.TempDir(), "app")})
	if err != nil {
		t.Fatal(err)
	}
	cfg.MonitorInterface = "fixture0"
	cfg.History.Metadata = 2048
	if cfg.History.Hours != 168 || cfg.History.Days != 180 || cfg.History.Alerts != 90 {
		t.Fatal(cfg.History)
	}
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.2")
	for day := 0; day < 195; day++ {
		at := start.AddDate(0, 0, day)
		id := strconv.Itoa(day)
		f := model.Flow{Kind: "flow", Version: 1, Dataset: "heavy", Scope: "lan", Source: "interface/fixture0", Epoch: "fixture", Generation: id, ID: "up" + id, Start: at, End: at, Received: at, Src: a, Dst: b, Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 250, Packets: 1}
		reply := f
		reply.Src, reply.Dst, reply.Bytes, reply.ID = b, a, 750, "down"+id
		result, e := st.Commit(ctx, source.Batch{Live: true, Dataset: f.Dataset, Next: source.Position{Line: 1}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Flows: []model.Flow{f, reply}, Alerts: []source.PacketAlert{{ID: "packet/fixture/" + id, At: at, Hit: signature.Hit{SID: 901, Rev: 1, Priority: 2, Message: "Synthetic daily marker"}}}})
		if e != nil || result.Accepted != 2 {
			t.Fatal(day, result, e)
		}
		r, e := st.Maintain(ctx, f.Dataset, at)
		if e != nil || r.Pressure || r.Alerts != max(0, min(1, day-90)) {
			t.Fatal(day, r, e)
		}
		if day == 30 || day == 90 || day == 180 {
			if err = st.Close(); err != nil {
				t.Fatal(err)
			}
			st = openTest(t, cfg)
		}
		if day%30 != 0 && day != 194 {
			continue
		}
		var alerts, detail, archived int
		err = st.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM signature),(SELECT count(*) FROM contribution),(SELECT count(*) FROM rollup)").Scan(&alerts, &detail, &archived)
		if err != nil || alerts != min(day+1, 91) || detail != 2*min(day+1, 8) || detail+archived != 2*min(day+1, 181) {
			t.Fatal(day, alerts, detail, archived, err)
		}
		filter := model.Filter{Dataset: f.Dataset}
		sum, e := st.Summary(ctx, filter)
		if e != nil || sum.Total != strconv.Itoa(min(day+1, 181)*1000) || sum.Receipts != detail {
			t.Fatal(day, sum.Total, sum.Receipts, e)
		}
		for _, layout := range []string{"wires", "devices", "services"} {
			view, e := st.Local(ctx, model.LocalQuery{Filter: filter, Layout: layout})
			if e != nil || len(view.Hosts) != 1 || len(view.Peers) != 1 {
				t.Fatal(day, layout, e)
			}
			if layout == "devices" && view.Hosts[0].Usage.Total != sum.Total || layout == "services" && (view.Usage.Total != sum.Total || view.Usage.Upload != sum.Upload || view.Usage.Download != sum.Download) {
				t.Fatal("ranking disagreement", day, layout)
			}
		}
		t.Logf("day %d, %d detail, %d summaries, %d alerts, %s bytes", day, detail, archived, alerts, sum.Total)
	}
}

// Exercise the travel router profile across several pressure cycles with
// synthetic endpoint pairs. The time axis advances without a wall-clock wait.
func TestRouterHistoryPressure(t *testing.T) {
	if os.Getenv("WIREHOUND_TEST_RETENTION") != "router" {
		t.Skip("optional router replay")
	}
	cfg, err := config.Load(config.Options{File: "../../packaging/openwrt/router.toml", DataDir: filepath.Join(t.TempDir(), "router")})
	if err != nil {
		t.Fatal(err)
	}
	cfg.MonitorInterface = "fixture0"
	cfg.ReceiverDataset = "router"
	st := openTest(t, cfg)
	defer st.Close()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := source.Batch{Live: true, Dataset: "router", Next: source.Position{Line: 1}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	const n = 80
	for i := range n {
		b.Flows = append(b.Flows, model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/fixture0", Epoch: "fixture", Generation: "fixture", Src: netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i%4)}), Dst: netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + i)}), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2})
	}
	var peak int64
	var pressure, rows int
	for i := range 900 {
		at := start.Add(time.Duration(i) * 8 * time.Second)
		for j := range b.Flows {
			f := &b.Flows[j]
			f.ID = strconv.Itoa(i*n + j + 1)
			f.Start, f.End, f.Received = at, at, at
		}
		stats, e := st.Commit(t.Context(), b)
		if e != nil || stats.Accepted != n {
			t.Fatalf("batch %d: %v %v", i, stats, e)
		}
		r, e := st.Maintain(t.Context(), b.Dataset, at)
		if e != nil {
			t.Fatal(e)
		}
		if r.Pressure {
			pressure++
		}
		peak = max(peak, r.Used)
		rows += r.Rows
	}
	t.Logf("72,000 flows over 2 simulated hours, peak occupied %d bytes, %d pressure cycles, %d recycled rows", peak, pressure, rows)
	if pressure == 0 || rows == 0 || peak >= st.budget {
		t.Fatal("unexpected maintenance response")
	}
}
