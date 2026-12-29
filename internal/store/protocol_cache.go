package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"math/big"
	"strconv"
	"time"

	"wirehound/internal/model"
)

// Disposable, network-wide counters only. Cache whole retention buckets so
// rollup never moves bytes between them. Port hints can survive compaction.
const protocolSchema = `
CREATE TABLE IF NOT EXISTS protocol_cache(
 dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE, stamp INTEGER,
 span INTEGER, body BLOB NOT NULL, PRIMARY KEY(dataset,stamp)) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS protocol_late AFTER INSERT ON dashboard_minute BEGIN
 DELETE FROM protocol_cache WHERE dataset=new.dataset AND stamp IN (new.stamp,new.stamp/300*300) AND stamp+span>new.stamp;
END;`

type protocolPair struct{ up, down uint64 }
type protocolBin map[string]protocolPair

func (b protocolBin) pack() ([]byte, protocolPair) {
	var total protocolPair
	var p []byte
	for name, v := range b {
		if len(name) > 64 || total.up+v.up < total.up || total.down+v.down < total.down {
			return nil, total
		}
		total.up += v.up
		total.down += v.down
		p = append(p, byte(len(name)))
		p = append(p, name...)
		p = binary.AppendUvarint(p, v.up)
		p = binary.AppendUvarint(p, v.down)
	}
	return p, total
}

// Validate the entire blob before applying any bytes.
func (r *singleRank) unpackProtocols(p []byte) bool {
	if len(p) == 0 || len(p) > 512 {
		return false
	}
	var n big.Int
	for pass := 0; pass < 2; pass++ {
		for buf := p; len(buf) > 0; {
			size := int(buf[0])
			buf = buf[1:]
			if size > 64 || len(buf) < size {
				return false
			}
			label := buf[:size]
			buf = buf[size:]
			up, i := binary.Uvarint(buf)
			if i <= 0 {
				return false
			}
			buf = buf[i:]
			down, i := binary.Uvarint(buf)
			if i <= 0 {
				return false
			}
			buf = buf[i:]
			if pass == 1 {
				if up > 0 {
					r.add(string(label), "upload", n.SetUint64(up))
				}
				if down > 0 {
					r.add(string(label), "download", n.SetUint64(down))
				}
			}
		}
	}
	return true
}

func (s *inspectorScan) protocolEligible(align time.Duration) bool {
	return s.span == "Protocols" && s.single != nil && s.focus == "" && s.peer == "" && s.Filter == (model.Filter{Dataset: s.Dataset}) && (align == time.Minute || align == 5*time.Minute)
}

// Consume a contiguous suffix. Partial buckets and holes use the normal
// bounded reader. Never bridge a gap by assuming that traffic was zero.
func (s *inspectorScan) protocolSuffix(ctx context.Context, tx *sql.Tx, from time.Time, align time.Duration) (time.Time, error) {
	span := int64(align / time.Second)
	rows, e := tx.QueryContext(ctx, `SELECT stamp,body FROM protocol_cache WHERE dataset=? AND span=? AND stamp>=? AND stamp<? ORDER BY stamp DESC LIMIT 512`, s.Dataset, span, from.Add(align-1).Truncate(align).Unix(), s.cursor.Truncate(align).Unix())
	if e != nil {
		return from, e
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var stamp int64
		var body []byte
		if e = rows.Scan(&stamp, &body); e != nil {
			return from, e
		}
		end := time.Unix(stamp+span, 0).UTC()
		if !end.Equal(s.cursor) {
			return end, nil
		}
		if !s.single.unpackProtocols(body) {
			return time.Unix(stamp, 0).UTC(), nil
		}
		s.cursor = time.Unix(stamp, 0).UTC()
		count++
	}
	if count == 512 {
		return s.cursor, rows.Err()
	}
	return from, rows.Err()
}

func (st *Store) saveProtocols(ctx context.Context, id string, span int64, bins map[int64]protocolBin) {
	if len(bins) == 0 || st.checkBudget(false) != nil {
		return
	}
	work, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	tx, e := st.db.BeginTx(work, nil)
	if e != nil {
		return
	}
	defer tx.Rollback()
	// Match both directions in the writer snapshot. Late arrivals either
	// prevent insertion here or invalidate it via protocol_late.
	var newest int64
	if tx.QueryRowContext(work, "SELECT max(stamp) FROM dashboard_minute WHERE dataset=?", id).Scan(&newest) != nil {
		return
	}
	var expired int64
	if tx.QueryRowContext(work, "SELECT coalesce((SELECT expired_until FROM retention WHERE dataset=?),0)", id).Scan(&expired) != nil {
		return
	}
	cutoff := max(newest-8*86400, expired/1e9)
	if _, e = tx.ExecContext(work, "DELETE FROM protocol_cache WHERE dataset=? AND stamp<?", id, cutoff); e != nil {
		return
	}
	stmt, e := tx.PrepareContext(work, `INSERT OR IGNORE INTO protocol_cache
 SELECT ?,?,?,? WHERE (SELECT sum(CAST(up AS INTEGER)) FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?)=?
 AND (SELECT sum(CAST(down AS INTEGER)) FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?)=?`)
	if e != nil {
		return
	}
	defer stmt.Close()
	for stamp, b := range bins {
		if stamp < cutoff || len(b) == 0 {
			continue
		}
		body, v := b.pack()
		if len(body) == 0 || len(body) > 512 || v.up>>63 != 0 || v.down>>63 != 0 {
			continue
		}
		if _, e = stmt.ExecContext(work, id, stamp, span, body, id, stamp, stamp+span, v.up, id, stamp, stamp+span, v.down); e != nil {
			return
		}
	}
	_ = tx.Commit()
}

// Project only needed columns from each source, avoiding the wide traffic
// view's intermediate rows. Arbitrary-precision accounting remains authoritative.
func (s *inspectorScan) protocolSlice(ctx context.Context, st *Store, tx *sql.Tx, from time.Time, align time.Duration) error {
	span := int64(align / time.Second)
	bins := make(map[int64]protocolBin)
	first, last := from.Add(align-1).Truncate(align).Unix(), s.cursor.Truncate(align).Unix()
	var n big.Int
	for _, table := range []string{"contribution", "rollup"} {
		rows, e := tx.QueryContext(ctx, "SELECT end_ns/?,direction,bytes_decimal,"+protocolLayer+" FROM "+table+" WHERE dataset=? AND end_ns>=? AND end_ns<? AND direction IN ('upload','download')", int64(align), s.Dataset, from.UnixNano(), s.cursor.UnixNano())
		if e != nil {
			return e
		}
		defer rows.Close()
		var slot int64
		var dir, raw, label string
		for rows.Next() {
			if e = rows.Scan(&slot, &dir, &raw, &label); e != nil {
				return e
			}
			v, err := strconv.ParseUint(raw, 10, 64)
			if err == nil {
				n.SetUint64(v)
			} else if _, ok := n.SetString(raw, 10); !ok || n.Sign() < 0 {
				return errors.New("invalid size")
			}
			s.single.add(label, dir, &n)
			stamp := slot * span
			if stamp < first || stamp >= last {
				continue
			}
			b, exists := bins[stamp]
			if !exists {
				b = make(protocolBin)
				bins[stamp] = b
			}
			if b == nil {
				continue
			}
			pair := b[label]
			if err != nil || len(b) > 40 || len(label) > 64 || dir == "upload" && pair.up+v < pair.up || dir == "download" && pair.down+v < pair.down {
				bins[stamp] = nil
				continue
			}
			if dir == "upload" {
				pair.up += v
			} else {
				pair.down += v
			}
			b[label] = pair
		}
		if e = rows.Err(); e != nil {
			return e
		}
	}
	s.cursor = from
	tx.Rollback()
	st.saveProtocols(ctx, s.Dataset, span, bins)
	return nil
}

// Warm the latest closed bucket first, then walk backwards over missing
// buckets. Yield to interactive readers and never hold up packet ingestion.
// At most 120 ms every five seconds. After catching up, check once per bucket.
func (st *Store) protocolWorker(ctx context.Context, id string) {
	align := time.Duration(st.settings.History.Rollup) * time.Minute
	monitor := st.settings.MonitorInterface != ""
	if monitor && align != time.Minute && align != 5*time.Minute {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var before, latest, saved time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			slow := now.Unix() < st.yieldUntil.Load()
			if slow && now.Sub(saved) < 3*time.Minute {
				continue
			}
			if now.Sub(saved) >= time.Minute {
				save, stop := context.WithTimeout(ctx, 120*time.Millisecond)
				if monitor {
					st.checkpointBook(save)
				} else {
					st.checkpointReceiver(save)
				}
				stop()
				saved = now
			}
			if slow || !monitor {
				continue
			}
			end := now.Add(-4 * time.Second).UTC().Truncate(align)
			if end.Equal(latest) && !before.After(end.Add(-7*24*time.Hour)) {
				continue
			}
			c := &st.history
			if !c.TryLock() {
				continue
			}
			if time.Now().Before(c.next) {
				c.Unlock()
				continue
			}
			work, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
			if !end.Equal(latest) {
				if latest.IsZero() {
					before = end.Add(-align)
				}
				latest = end
				st.flushStream(work, id, end, align)
				var covered bool
				if st.reader.QueryRowContext(work, "SELECT EXISTS(SELECT 1 FROM protocol_cache WHERE dataset=? AND stamp=? AND span=?)", id, end.Add(-align).Unix(), int64(align/time.Second)).Scan(&covered) == nil && !covered {
					st.warmProtocols(work, id, end.Add(-align), align)
				}
			} else {
				var stamp int64
				span := int64(align / time.Second)
				err := st.reader.QueryRowContext(work, `SELECT stamp FROM dashboard_minute d WHERE dataset=? AND stamp>=? AND stamp<? AND NOT EXISTS
     (SELECT 1 FROM protocol_cache p WHERE p.dataset=d.dataset AND p.stamp=d.stamp/?*? AND p.span=?) ORDER BY stamp DESC LIMIT 1`, id, end.Add(-7*24*time.Hour).Unix(), before.Unix(), span, span, span).Scan(&stamp)
				if err == nil {
					before = time.Unix(stamp, 0).UTC().Truncate(align)
					st.warmProtocols(work, id, before, align)
				} else if errors.Is(err, sql.ErrNoRows) {
					before = time.Time{}
				}
			}
			cancel()
			c.Unlock()
		}
	}
}

func (st *Store) warmProtocols(ctx context.Context, id string, start time.Time, align time.Duration) {
	tx, e := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return
	}
	defer tx.Rollback()
	s := inspectorScan{inspectorKey: inspectorKey{Filter: model.Filter{Dataset: id}}, cursor: start.Add(align), single: &singleRank{groups: make(map[string]*group)}}
	_ = s.protocolSlice(ctx, st, tx, start, align)
}
