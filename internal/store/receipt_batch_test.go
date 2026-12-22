package store

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestReceiptBatchReplayAndMerge(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "demo0"
	st := openTest(t, cfg)
	defer st.Close()
	now := time.Unix(7200, 0).UTC()
	batch := batchForWatch(now, 512)
	for i := range batch.Flows {
		f := &batch.Flows[i]
		f.Dst = netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 256)})
		f.Bytes = 1 << 63
	}
	ctx := t.Context()
	if r, err := st.Commit(ctx, batch); err != nil || r.Accepted != 512 {
		t.Fatal(r, err)
	}
	if r, err := st.Commit(ctx, batch); err != nil || r.Duplicates != 512 {
		t.Fatal(r, err)
	}
	batch.Flows[0].ID = "fresh"
	batch.Flows[1].Bytes++
	if _, err := st.Commit(ctx, batch); err == nil || !strings.Contains(err.Error(), "identity conflict") {
		t.Fatal(err)
	}
	for _, want := range []int{256, 256, 0} {
		if n, err := st.compactBatch(ctx, "m", int64(time.Minute), now.Add(time.Minute).UnixNano(), 0); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	var n int
	if err := st.db.QueryRow("SELECT count(DISTINCT peer) FROM rollup WHERE dataset='m' AND bytes_decimal='18446744073709551616' AND packets_decimal='4'").Scan(&n); err != nil || n != 256 {
		t.Fatal(n, err)
	}
}
