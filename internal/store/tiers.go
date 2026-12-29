package store

import (
	"compress/zlib"
	"context"
	"database/sql"
	"errors"
	"io"
	"math/big"
	"time"

	"wirehound/internal/model"
)

// Blocks and minutes partition the time axis. Keep the minute ledger intact.
// An out-of-order write invalidates the covering block, even after a restart.
const tierSchema = `
CREATE TABLE IF NOT EXISTS history_block(
 dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE, stamp INTEGER,
 span INTEGER CHECK(span IN (900,3600)),body BLOB NOT NULL,
 PRIMARY KEY(dataset,stamp)) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS block_add AFTER INSERT ON history_block
 BEGIN UPDATE breakdown_size SET used=used+length(new.body)+128 WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS block_remove AFTER DELETE ON history_block
 BEGIN UPDATE breakdown_size SET used=used-length(old.body)-128 WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS block_late AFTER INSERT ON dashboard_minute BEGIN
 DELETE FROM history_block WHERE dataset=new.dataset AND stamp IN (new.stamp/900*900,new.stamp/3600*3600) AND stamp+span>new.stamp;
END;
CREATE TRIGGER IF NOT EXISTS block_exclusive BEFORE INSERT ON breakdown WHEN EXISTS(
 SELECT 1 FROM history_block WHERE dataset=new.dataset AND stamp IN (new.stamp/900*900,new.stamp/3600*3600) AND stamp+span>new.stamp)
 BEGIN SELECT RAISE(IGNORE); END;
CREATE VIEW IF NOT EXISTS history_parts AS
 SELECT dataset,stamp,60 AS span,body FROM breakdown UNION ALL
 SELECT dataset,stamp,span,body FROM history_block;`

// Fold one interval under a consistent SQLite snapshot. An intervening
// commit makes the upgrade to a writer fail safely (SQLITE_BUSY_SNAPSHOT).
func (st *Store) fold(ctx context.Context, id string, start, span int64) (bool, error) {
	if span != 900 && span != 3600 || start%span != 0 {
		return false, errors.New("invalid history interval")
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	end := start + span
	rows, err := tx.QueryContext(ctx, `SELECT stamp,span,body FROM history_parts WHERE dataset=? AND stamp>=? AND stamp<? ORDER BY stamp`, id, start, end)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var decoder detailDecoder
	build := make(detailBuild)
	var n big.Int
	var mask uint64
	for rows.Next() {
		var t, w int64
		var p []byte
		if err = rows.Scan(&t, &w, &p); err != nil {
			return false, err
		}
		if w >= span || t+w > end || t%w != 0 {
			return false, nil
		}
		bits := ((uint64(1) << (w / 60)) - 1) << ((t - start) / 60)
		if mask&bits != 0 {
			return false, nil
		}
		mask |= bits
		raw, ok := decoder.read(p)
		if !ok || !decoder.decode(raw, "", "") {
			return false, nil
		}
		for _, r := range decoder.rows {
			var k detailKey
			for j, v := range r.fields {
				k[j] = string(v)
			}
			if r.up != 0 {
				build.add(start, k, "upload", n.SetUint64(r.up))
			}
			if r.down != 0 {
				build.add(start, k, "download", n.SetUint64(r.down))
			}
		}
		if build[start] == nil {
			return false, nil
		}
	}
	if err = rows.Err(); err != nil {
		return false, err
	}
	m := build[start]
	if m == nil {
		return false, nil
	}
	// Never cover a missed minute with an incomplete summary. A genuinely
	// silent minute has no counters and contributes nothing.
	rows, err = tx.QueryContext(ctx, "SELECT stamp,up,down FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?", id, start, end)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var up, down big.Int
	for rows.Next() {
		var stamp int64
		var a, b string
		if err = rows.Scan(&stamp, &a, &b); err != nil {
			return false, err
		}
		if mask&(1<<((stamp-start)/60)) == 0 {
			return false, nil
		}
		if _, ok := n.SetString(a, 10); !ok {
			return false, nil
		}
		up.Add(&up, &n)
		if _, ok := n.SetString(b, 10); !ok {
			return false, nil
		}
		down.Add(&down, &n)
	}
	if err = rows.Err(); err != nil {
		return false, err
	}
	if up.Cmp(&m.up) != 0 || down.Cmp(&m.down) != 0 {
		return false, nil
	}
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	p := m.pack(w)
	if len(p) > maxPacked {
		return false, nil
	}
	for _, table := range []string{"breakdown", "history_block"} {
		if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE dataset=? AND stamp>=? AND stamp<?", id, start, end); err != nil {
			return false, err
		}
	}
	var used int64
	if err = tx.QueryRowContext(ctx, "SELECT used FROM breakdown_size WHERE id=1").Scan(&used); err != nil {
		return false, err
	}
	if used+int64(len(p)+128) > st.detailLimit() {
		return false, nil
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO history_block VALUES(?,?,?,?)", id, start, span, p); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (st *Store) detailLimit() int64 { return min(st.budget/64, int64(64<<20)) }

type tierPass struct{ quarter, hour int64 }

func (st *Store) foldNext(ctx context.Context, id string, now time.Time, p *tierPass) error {
	if !st.detailEnabled() {
		return nil
	}
	expire := now.Add(-time.Duration(min(30, st.settings.History.Days)) * 24 * time.Hour).Unix()
	if _, err := st.db.ExecContext(ctx, "DELETE FROM history_block WHERE dataset=? AND stamp<? AND stamp+span<=?", id, expire, expire); err != nil {
		return err
	}
	for _, v := range []struct {
		cursor    *int64
		table     string
		span, age int64
	}{
		{&p.hour, "history_parts", 3600, 7 * 86400}, {&p.quarter, "breakdown", 900, 48 * 3600},
	} {
		from := max(*v.cursor, (expire+v.span-1)/v.span*v.span)
		until := (now.Unix() - v.age) / v.span * v.span
		filter := ""
		if v.span == 3600 {
			filter = " AND span<3600"
		}
		var t int64
		err := st.reader.QueryRowContext(ctx, "SELECT stamp FROM "+v.table+" WHERE dataset=? AND stamp>=? AND stamp<?"+filter+" ORDER BY stamp LIMIT 1", id, from, until).Scan(&t)
		if errors.Is(err, sql.ErrNoRows) {
			*v.cursor = 0
			continue
		}
		if err != nil {
			return err
		}
		start := t / v.span * v.span
		*v.cursor = start + v.span
		_, err = st.fold(ctx, id, start, v.span)
		return err
	}
	return nil
}

// A single history worker performs bounded retries. Concurrent interactive
// scans already share one cursor per query and take priority over this work.
func (st *Store) HistoryWorker(ctx context.Context, id string) {
	if st.settings.MonitorInterface == "" {
		// A NetFlow receiver only needs the daily checkpoint timer.
		if id != "" && id == st.settings.ReceiverDataset {
			st.protocolWorker(ctx, id)
		}
		return
	}
	protocolCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); st.protocolWorker(protocolCtx, id) }()
	defer func() { stop(); <-done }()
	if !st.detailEnabled() {
		<-ctx.Done()
		return
	}
	worker, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() { defer close(finished); st.addressWorker(worker, id) }()
	defer func() { cancel(); <-finished }()
	var pass tierPass
	var baseline behavior
	next := time.Now().Add(45 * time.Second)
	retry := time.Minute
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			st.archiveTick(ctx, now)
			if !st.history.TryLock() {
				continue
			}
			busy := time.Now().Before(st.history.next)
			st.history.Unlock()
			if busy {
				continue
			}
			work, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
			_ = st.observe(work, id, now, &baseline)
			cancel()
			work, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
			err := st.foldNext(work, id, now, &pass)
			cancel()
			if err != nil || now.Before(next) {
				continue
			}
			// Limit each repair pass, allowing folds to keep pace during backfill.
			work, cancel = context.WithTimeout(ctx, 10*time.Second)
			more := st.repair(work, id, now)
			cancel()
			if more {
				retry = 5 * time.Second
			} else {
				retry = min(30*time.Minute, 2*retry)
			}
			next = time.Now().Add(retry)
		}
	}
}

func (st *Store) HistoryStats(ctx context.Context, id string) (model.HistoryStats, error) {
	h := model.HistoryStats{Budget: st.budget, Limit: st.detailLimit()}
	if v := st.baseline.Load(); v != nil && v.dataset == id {
		h.BehaviorMinutes = v.minutes
		h.BehaviorReady = v.ready
	}
	var err error
	if h.Used, err = st.occupied(ctx); err != nil {
		return h, err
	}
	err = st.reader.QueryRowContext(ctx, `SELECT (SELECT used FROM breakdown_size WHERE id=1),
 coalesce(min(stamp),0),coalesce(max(stamp+span),0),coalesce(sum(span/60),0),
 coalesce(sum(span=900),0),coalesce(sum(span=3600),0)
 FROM history_parts WHERE dataset=?`, id).Scan(&h.Charged, &h.Oldest, &h.Latest, &h.Minutes, &h.QuarterHours, &h.Hours)
	return h, err
}
