package store

import (
	"net/netip"
	"strconv"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func batchForWatch(at time.Time, n int) source.Batch {
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "m", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := range n {
		f := model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: "m", Source: "interface/demo0", Epoch: "one", Generation: "one", ID: strconv.Itoa(i), Start: at, End: at, Received: at, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.3"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2}
		b.Flows = append(b.Flows, f)
		b.Labels = append(b.Labels, passive.Labels{Domain: "o.isx.unity3d.com"})
	}
	return b
}
func TestEndpointWatches(t *testing.T) {
	cfg := settings(t)
	cfg.ReceiverDataset = "m"
	cfg.MonitorInterface = "demo0"
	st := openTest(t, cfg)
	defer st.Close()
	st.SetEndpoints(policy.EndpointRules{Labels: map[string]string{"198.51.100.3": "label.example"}, Watch: map[string]bool{"label.example": true, "o.isx.unity3d.com": true}, AdMinutes: 3})
	now := time.Unix(3600, 0).UTC()
	b := batchForWatch(now, 7)
	for i, minutes := range []int{0, 0, 1, 3, 3, 4, 10} {
		f := &b.Flows[i]
		f.End = now.Add(time.Duration(minutes) * time.Minute)
		f.Start = f.End
		f.Received = f.End
	}
	if _, e := st.Commit(t.Context(), b); e != nil {
		t.Fatal(e)
	}
	var checks, alerts int
	if err := st.db.QueryRow("SELECT count(*),sum(rule=9900032) FROM signature").Scan(&checks, &alerts); err != nil || checks != 2 || alerts != 1 {
		t.Fatal(checks, alerts, err)
	}
}
func TestMergeBatch(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "demo0"
	st := openTest(t, s)
	defer st.Close()
	now := time.Unix(7200, 0).UTC()
	if _, err := st.Commit(t.Context(), batchForWatch(now, 513)); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{256, 256, 1} {
		if got, e := st.compactBatch(t.Context(), "m", int64(time.Minute), now.Add(time.Minute).UnixNano(), 0); e != nil || got != n {
			t.Fatal(got, e)
		}
	}
	var rows int
	var bytes, packets string
	if e := st.db.QueryRow("SELECT count(*),bytes_decimal,packets_decimal FROM rollup").Scan(&rows, &bytes, &packets); e != nil || rows != 1 || bytes != "256500" || packets != "1026" {
		t.Fatal(rows, bytes, packets, e)
	}
}
func BenchmarkCompactMinute(b *testing.B) {
	now := time.Unix(7200, 0).UTC()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		cfg, e := config.Load(config.Options{DataDir: b.TempDir() + "/db"})
		if e != nil {
			b.Fatal(e)
		}
		cfg.MonitorInterface = "demo0"
		st, e := Open(b.Context(), cfg)
		if e != nil {
			b.Fatal(e)
		}
		flows := batchForWatch(now, 256)
		for j := range flows.Flows {
			flows.Flows[j].Dst = netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + j%80)})
		}
		if _, e = st.Commit(b.Context(), flows); e != nil {
			b.Fatal(e)
		}
		b.StartTimer()
		if n, e := st.compactBatch(b.Context(), "m", int64(time.Minute), now.Add(time.Minute).UnixNano(), 0); e != nil || n != 256 {
			b.Fatal(n, e)
		}
		b.StopTimer()
		st.Close()
	}
}
