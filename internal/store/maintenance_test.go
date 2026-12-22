package store

import (
	"context"
	"net/netip"
	"testing"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

func TestAutomaticWindow(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "demo0"
	st := openTest(t, s)
	defer st.Close()
	ctx := t.Context()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	flows := []model.Flow{}
	for i, age := range []time.Duration{0, 10 * time.Hour, 11 * time.Hour, 200 * time.Hour} {
		at := now.Add(-age)
		flows = append(flows, model.Flow{Kind: "flow", Version: 1, Scope: "lan", Dataset: "m", Source: "interface/demo0", Epoch: "one", Generation: "one", ID: string(rune('a' + i)), Start: at, End: at, Received: at, Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.3"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2})
	}
	_, err := st.Commit(ctx, source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "m", Flows: flows, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		r, err := st.Maintain(ctx, "m", now)
		if err != nil || r.Used == 0 {
			t.Fatal(r, err)
		}
		v, err := st.Summary(ctx, model.Filter{Dataset: "m"})
		if err != nil || v.Total != "1500" || v.Receipts != 1 {
			t.Fatal(v.Total, v.Receipts, err)
		}
	}
	st.budget = 1
	r, err := st.Maintain(ctx, "m", now)
	if err != nil || !r.Pressure {
		t.Fatal(r, err)
	}
	if v, e := st.Summary(ctx, model.Filter{Dataset: "m"}); e != nil || v.Total != "1000" {
		t.Fatal(v.Total, e)
	}
}

func TestPinnedJournalRecovery(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "demo0"
	st := openTest(t, s)
	defer st.Close()
	ctx := t.Context()
	st.budget = 6 << 20
	if _, err := st.db.Exec("CREATE TABLE journal_test(n INTEGER,body BLOB); INSERT INTO journal_test VALUES(0,zeroblob(131072))"); err != nil {
		t.Fatal(err)
	}
	tx, err := st.reader.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRow("SELECT n FROM journal_test").Scan(&n); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 60; i++ {
		if _, err = st.db.Exec("UPDATE journal_test SET n=?,body=randomblob(131072)", i); err != nil {
			t.Fatal(err)
		}
	}
	if err = st.checkBudget(false); err == nil {
		t.Fatal("fixture did not exceed metadata limit")
	}
	if ok, e := st.trimJournal(ctx, 5*time.Millisecond); ok || e != nil {
		t.Fatal("active reader disturbed", ok, e)
	}
	if err = tx.QueryRow("SELECT n FROM journal_test").Scan(&n); err != nil || n != 0 {
		t.Fatal("snapshot changed", n, err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = st.reserve(); err != nil {
		t.Fatal(err)
	}
	if err = st.reader.QueryRow("SELECT n FROM journal_test").Scan(&n); err != nil || n != 60 {
		t.Fatal("lost update", n, err)
	}
	st.budget = 1
	if err = st.reserve(); err == nil {
		t.Fatal("real quota bypassed")
	}
}

// Cancel while the first row is being returned. A discarded read connection
// must not keep the WAL pinned after all dashboard readers have gone away.
func TestJournalAfterCancelledSearch(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	if _, err := st.db.Exec("CREATE TABLE journal_probe(i INTEGER);INSERT INTO journal_probe VALUES(0)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		ctx, cancel := context.WithTimeout(t.Context(), time.Duration(10+i%100)*time.Microsecond)
		tx, err := st.reader.BeginTx(ctx, nil)
		var n int
		if err == nil {
			err = tx.QueryRowContext(ctx, "SELECT i FROM journal_probe").Scan(&n)
			tx.Rollback()
		}
		expired := ctx.Err() != nil
		cancel()
		if err != nil && !expired {
			t.Fatal(err)
		}
		if _, err = st.db.Exec("UPDATE journal_probe SET i=i+1"); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := st.reader.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var busy, total, done int
	if err = st.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &total, &done); err != nil || busy != 0 || total != 0 {
		t.Fatal(err, busy, total, done)
	}
	var n int
	if err = conn.QueryRowContext(t.Context(), "SELECT i FROM journal_probe").Scan(&n); err != nil || n != 256 {
		t.Fatal(err, n)
	}
}

func TestRollingGuestAndRollback(t *testing.T) {
	s := settings(t)
	s.MonitorInterface = "lan0"
	s.ReceiverDataset = "m"
	s.GuestPrefix = netip.MustParsePrefix("192.168.9.0/24")
	st := openTest(t, s)
	defer st.Close()
	now := time.Now().UTC()
	f := model.Flow{Version: 1, Kind: "flow", Scope: "lan", Dataset: "m", Source: "interface/lan0", Epoch: "one", Generation: "one", ID: "guest", Start: now, End: now, Received: now, Src: netip.MustParseAddr("192.168.9.10"), Dst: netip.MustParseAddr("198.51.100.2"), Protocol: 17, Counter: "delta", Final: true, Basis: "ip", Bytes: 500, Packets: 2}
	b := source.Batch{Next: source.Position{Line: 1}, Live: true, Dataset: "m", Flows: []model.Flow{f}, Networks: []netip.Prefix{netip.MustParsePrefix("192.168.8.0/24")}}
	for i := 0; i < 2; i++ {
		if _, e := st.Commit(t.Context(), b); e != nil {
			t.Fatal(e)
		}
		v, e := st.Summary(t.Context(), model.Filter{Dataset: "m"})
		if e != nil || v.Total != []string{"500", "1000"}[i] {
			t.Fatal(v.Total, e)
		}
		st.settings.GuestPrefix = netip.Prefix{}
		b.Flows[0].Src = netip.MustParseAddr("192.168.8.10")
		b.Flows[0].ID = "lan"
	}
	used, e := st.occupied(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	st.budget = used * 100 / 60
	m, e := st.Maintain(t.Context(), "m", now)
	if e != nil || !m.Pressure {
		t.Fatal(m, e)
	}
}
