package store

import (
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"

	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
)

func TestDirectAttributionReplay(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "test0"
	ctx := t.Context()
	st := openTest(t, s)
	now := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: "labels", Source: "interface/test0", Epoch: "one", Generation: "one", ID: "one", Start: now, End: now, Received: now, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.7"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 123, Packets: 1}
	batch := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: f.Dataset, Flows: []model.Flow{f}, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Labels: []passive.Labels{{Name: "Kitchen", MAC: "00:11:22:33:44:55", Reason: "configured device", Domain: "screen.test", Service: "Player", Category: "Video", Country: "AU", Vendor: "Fixture", ASN: "AS64500"}}}
	if r, e := st.Commit(ctx, batch); e != nil || r.Accepted != 1 {
		t.Fatal(r, e)
	}
	batch.Labels[0].Name = "New label"
	if r, e := st.Commit(ctx, batch); e != nil || r.Duplicates != 1 {
		t.Fatal(r, e)
	}
	if e := st.Close(); e != nil {
		t.Fatal(e)
	}
	st = openTest(t, s)
	defer st.Close()
	for pattern, want := range map[string]string{"*.test": "123", "*.te*": "123", ".test*": "123", "*.org": "0", "*.t?st": "0", "*.[t]est": "0"} {
		result, err := st.Summary(ctx, model.Filter{Dataset: f.Dataset, Domain: pattern})
		if err != nil || result.Total != want {
			t.Fatal(pattern, result.Total, err)
		}
	}
	if _, err := st.db.Exec("UPDATE contribution SET country='CN',proto='UDP',port=51820 WHERE dataset='labels'"); err != nil {
		t.Fatal(err)
	}
	cn, err := st.Summary(ctx, model.Filter{Dataset: f.Dataset})
	if err != nil || cn.MapTotals["CN"] != "123" || cn.Rankings[2].Rows[0].Name != "WireGuard ?" {
		t.Fatal(err, cn.MapTotals["CN"], cn.Rankings)
	}
	if _, err := st.db.Exec("UPDATE contribution SET country='HK' WHERE dataset='labels'"); err != nil {
		t.Fatal(err)
	}
	hk, err := st.Summary(ctx, model.Filter{Dataset: f.Dataset})
	if err != nil || hk.MapTotals["HK"] != "123" || hk.MapTotals["CN"] != "" {
		t.Fatal(err, hk.MapTotals["HK"], hk.MapTotals["CN"])
	}
	if _, err = st.db.Exec("UPDATE contribution SET country='AU' WHERE dataset='labels'"); err != nil {
		t.Fatal(err)
	}
	for _, country := range []string{"AU", "HK"} {
		start, end := now.Add(-24*time.Hour+time.Second), now.Add(time.Second)
		q := model.LocalQuery{Filter: model.Filter{Dataset: f.Dataset, From: &start, To: &end, Country: country}}
		st.history.next = time.Time{}
		fast, err := st.Inspector(ctx, q, "apps", now)
		if err != nil || fast.Pending || fast.Usage == nil || fast.Usage.Total != map[string]string{"AU": "123", "HK": "0"}[country] {
			t.Fatal(err, fast.Usage)
		}
	}
	from := now.Add(-58 * time.Second)
	summary, e := st.Summary(ctx, model.Filter{Dataset: f.Dataset, From: &from, Domain: "screen.test", Country: "AU", Service: "Player", Category: "Video"})
	if e != nil || len(summary.Proof) != 1 || !strings.Contains(summary.Proof[0].Label, "screen.test") || summary.Total != "123" || summary.Rates[11] != "123" || summary.Rates[10] != "" || len(summary.Inventory) != 1 || summary.Inventory[0].Label != "Kitchen" || !strings.Contains(summary.Inventory[0].Detail, "AS64500") {
		t.Fatalf("attribution after replay %+v %v", summary, e)
	}
}

func BenchmarkAttributedBatch(b *testing.B) { benchmarkAttributed(b, false) }
func BenchmarkDashboardWindow(b *testing.B) { benchmarkAttributed(b, true) }

func benchmarkAttributed(b *testing.B, dashboard bool) {
	s, e := config.Load(config.Options{DataDir: filepath.Join(b.TempDir(), "db"), Profile: "heavy"})
	if e != nil {
		b.Fatal(e)
	}
	s.MonitorInterface = "mock0"
	st, e := Open(b.Context(), s)
	if e != nil {
		b.Fatal(e)
	}
	defer st.Close()
	now := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	batch := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "bench", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := 0; i < 128; i++ {
		batch.Flows = append(batch.Flows, model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: "bench", Source: "interface/mock0", Epoch: "one", Generation: "one", Start: now, End: now, Received: now, Src: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), Dst: netip.MustParseAddr("198.51.100.7"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 123, Packets: 1})
		batch.Labels = append(batch.Labels, passive.Labels{Name: "Fixture", MAC: "00:11:22:33:44:55", Domain: "screen.test", Service: "Display", Category: "Video", Country: "AU"})
	}
	b.ReportAllocs()
	b.ResetTimer()
	batches := b.N
	if dashboard {
		batches = 60 // 7,680 contributions, close to 15 seconds at 500 records/s.
	}
	for j := 0; j < batches; j++ {
		for i := range batch.Flows {
			batch.Flows[i].ID = strconv.Itoa(128*j + i)
		}
		if r, e := st.Commit(b.Context(), batch); e != nil || r.Accepted != 128 {
			b.Fatal(r, e)
		}
	}
	if dashboard {
		from := now.Add(-15 * time.Second)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			result, err := st.Summary(b.Context(), model.Filter{Dataset: "bench", From: &from})
			if err != nil || result.Total != "944640" || len(result.Timeline) != 1 || result.Timeline[0].Detail != result.Total {
				b.Fatal(err, result.Total, result.Timeline)
			}
		}
		return
	}
	b.StopTimer()
	s1, e := st.Summary(b.Context(), model.Filter{Dataset: "bench", Domain: "screen.test"})
	if e != nil || s1.Total != strconv.Itoa(128*123*b.N) {
		b.Fatal(e, s1.Total)
	}
}

func TestActiveWireGuardEndpoints(t *testing.T) {
	ctx := t.Context()
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)
	local, remote := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.7")
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "tunnels", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	add := func(port uint16, in bool, label string, age time.Duration) {
		at := now.Add(-age)
		f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: b.Dataset, Source: "interface/test0", Epoch: "one", Generation: "one", ID: strconv.Itoa(1 + len(b.Flows)), Start: at, End: at, Received: at, Src: local, Dst: remote, DstPort: &port, Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 123, Packets: 1}
		if in {
			f.Src, f.Dst = remote, local
			f.DstPort = nil
			f.SrcPort = &port
		}
		b.Flows = append(b.Flows, f)
		b.Labels = append(b.Labels, passive.Labels{Service: label})
	}
	for _, port := range []uint16{31001, 31002, 31003, 51820} {
		label := "WireGuard"
		if port == 51820 {
			label = "UDP"
		}
		add(port, true, label, 25*time.Second)
		if port != 31003 {
			add(port, false, "UDP", 5*time.Second)
		}
	}
	add(31003, false, "WireGuard", time.Minute)
	if _, err := st.Commit(ctx, b); err != nil {
		t.Fatal(err)
	}
	q := model.LocalQuery{Filter: model.Filter{Dataset: b.Dataset}, DiagramAt: now, Layout: "wires"}
	v, err := st.Local(ctx, q)
	if err != nil || len(v.WireGuard) != 2 || v.WireGuard[0].Port != 31001 || v.WireGuard[1].Port != 31002 || !v.WireGuard[0].Until.Equal(now.Add(35*time.Second)) {
		t.Fatal(v.WireGuard, err)
	}
	q.DiagramAt = now.Add(35 * time.Second)
	if v, e := st.Local(ctx, q); e != nil || len(v.WireGuard) != 0 {
		t.Fatal(v.WireGuard, e)
	}
}
