package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strings"
	"time"
)

type Retention struct {
	DetailBefore, SummaryBefore time.Time
	Rows, Expired               int
	Applied                     bool
}

// Compact only by explicit request. Receipt identities survive for replay safety.
func (st *Store) Compact(ctx context.Context, id string, apply bool) (r Retention, err error) {
	var last int64
	if err = st.db.QueryRowContext(ctx, "SELECT max(end_ns) FROM receipt WHERE dataset=?", id).Scan(&last); err != nil {
		return r, err
	}
	h := st.settings.History
	width := int64(h.Rollup) * int64(time.Minute)
	if last < math.MinInt64+int64(h.Days)*24*int64(time.Hour) {
		return r, errors.New("history cutoff outside supported time range")
	}
	cutoff := (last - int64(h.Hours)*int64(time.Hour)) / width * width
	expired := (last - int64(h.Days)*24*int64(time.Hour)) / width * width
	r.DetailBefore = time.Unix(0, cutoff).UTC()
	r.SummaryBefore = time.Unix(0, expired).UTC()
	if err = st.db.QueryRowContext(ctx, "SELECT count(*) FROM contribution WHERE dataset=? AND end_ns<?", id, cutoff).Scan(&r.Rows); err != nil {
		return r, err
	}
	if err = st.db.QueryRowContext(ctx, "SELECT count(*) FROM traffic WHERE dataset=? AND end_ns<?", id, expired).Scan(&r.Expired); err != nil || !apply {
		return r, err
	}
	for {
		n, e := st.compactBatch(ctx, id, width, cutoff, expired)
		if e != nil {
			return r, e
		}
		if n == 0 {
			break
		}
	}
	r.Applied = true
	return r, nil
}

type archived struct {
	source, epoch, obs, bytes, packets string
	end                                int64
	dims                               [13]string
}

func (st *Store) compactBatch(ctx context.Context, id string, width, cutoff, expired int64) (int, error) {
	tx, e := st.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `SELECT source,epoch,obs,end_ns,bytes_decimal,packets_decimal,scope,local_addr,peer,direction,basis,proto,identity,fingerprint,domain,service,category,country,tag FROM contribution WHERE dataset=? AND end_ns<? ORDER BY end_ns LIMIT 256`, id, cutoff)
	if e != nil {
		return 0, e
	}
	var batch []archived
	var dest [19]any
	for rows.Next() {
		var a archived
		dest[0], dest[1], dest[2], dest[3], dest[4], dest[5] = &a.source, &a.epoch, &a.obs, &a.end, &a.bytes, &a.packets
		for i := range a.dims {
			dest[6+i] = &a.dims[i]
		}
		if e = rows.Scan(dest[:]...); e != nil {
			rows.Close()
			return 0, e
		}
		batch = append(batch, a)
	}
	if e = rows.Err(); e != nil {
		return 0, e
	}
	rows.Close()
	// Merge identical minute and dimension keys once per bounded transaction.
	// Keep arbitrary precision counters and the original persisted key format.
	type bucketKey struct {
		stamp int64
		dims  [13]string
	}

	groups := make(map[bucketKey]*compactTotals)
	type series struct{ source, epoch string }
	ids := make(map[series][]any)
	var obs []any
	for _, a := range batch {
		k := series{a.source, a.epoch}
		ids[k] = append(ids[k], a.obs)
		obs = append(obs, a.obs)
		if a.end < expired {
			continue
		}
		key := bucketKey{a.end / width * width, a.dims}
		g := groups[key]
		if g == nil {
			g = &compactTotals{}
			groups[key] = g
		}
		if !g.add(a.bytes, a.packets) {
			return 0, errors.New("invalid detail counters")
		}
	}
	marks := func(n int) string { return "(" + strings.Repeat("?,", n-1) + "?)" }
	// Read all existing buckets in one indexed lookup, keeping decimal
	// accumulation in Go so large counters never pass through SQLite floats.
	if len(groups) > 0 {
		type bucket struct {
			key    bucketKey
			totals *compactTotals
		}
		pending := make(map[string]bucket, len(groups))
		keys := make([]any, 1, len(groups)+1)
		keys[0] = id
		for k, g := range groups {
			raw, _ := json.Marshal([]any{k.stamp, width, k.dims})
			hash := sha256.Sum256(raw)
			key := hex.EncodeToString(hash[:])
			pending[key] = bucket{k, g}
			keys = append(keys, key)
		}
		prior, err := tx.QueryContext(ctx, "SELECT obs,bytes_decimal,packets_decimal FROM rollup WHERE dataset=? AND obs IN "+marks(len(groups)), keys...)
		if err != nil {
			return 0, err
		}
		for prior.Next() {
			var key, b, p string
			if err := prior.Scan(&key, &b, &p); err != nil {
				prior.Close()
				return 0, err
			}
			item, ok := pending[key]
			if !ok || !item.totals.add(b, p) {
				prior.Close()
				return 0, errors.New("invalid rollup counters")
			}
		}
		if err := prior.Err(); err != nil {
			return 0, err
		}
		// 32 rows × 18 bindings stays below even SQLite's older 999 limit.
		const row = "(?,'summary','',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
		const insert = "INSERT OR REPLACE INTO rollup(dataset,source,epoch,obs,end_ns,bytes_decimal,packets_decimal,scope,local_addr,peer,direction,basis,proto,identity,fingerprint,domain,service,category,country,tag) VALUES"
		args := make([]any, 0, min(32, len(groups))*18)
		remaining := len(groups)
		for key, item := range pending {
			k, g := item.key, item.totals
			args = append(args, id, key, k.stamp, g.bytes.String(), g.packets.String())
			for _, v := range k.dims {
				args = append(args, v)
			}
			remaining--
			if len(args) == cap(args) || remaining == 0 {
				if _, err := tx.ExecContext(ctx, insert+strings.Repeat(row+",", len(args)/18-1)+row, args...); err != nil {
					return 0, err
				}
				args = args[:0]
			}
		}
	}
	// Keep source and epoch constraints even when observations reuse IDs.
	if len(obs) > 0 {
		if _, e = tx.ExecContext(ctx, "DELETE FROM frame WHERE dataset=? AND obs IN "+marks(len(obs)), append([]any{id}, obs...)...); e != nil {
			return 0, e
		}
	}
	for k, observations := range ids {
		args := append([]any{id, k.source, k.epoch}, observations...)
		match := " WHERE dataset=? AND source=? AND epoch=? AND obs IN " + marks(len(observations))
		if _, e = tx.ExecContext(ctx, "DELETE FROM contribution"+match, args...); e != nil {
			return 0, e
		}
		if strings.HasPrefix(k.source, "interface/") {
			if _, e = tx.ExecContext(ctx, "DELETE FROM receipt"+match+" AND EXISTS(SELECT 1 FROM live WHERE dataset=?)", append(args, id)...); e != nil {
				return 0, e
			}
		}
	}
	res, e := tx.ExecContext(ctx, "DELETE FROM rollup WHERE rowid IN (SELECT rowid FROM rollup WHERE dataset=? AND end_ns<? LIMIT 256)", id, expired)
	if e != nil {
		return 0, e
	}
	deleted, _ := res.RowsAffected()
	if deleted > 0 || len(batch) > 0 && batch[0].end < expired {
		if _, e = tx.ExecContext(ctx, "DELETE FROM protocol_cache WHERE dataset=? AND stamp<?", id, expired/1e9); e != nil {
			return 0, e
		}
	}
	// Derived minute and tier records expire separately from raw detail.
	if _, e = tx.ExecContext(ctx, `INSERT INTO retention VALUES(?,?,?,?) ON CONFLICT(dataset) DO UPDATE SET detail_until=max(detail_until,excluded.detail_until),resolution=max(resolution,excluded.resolution),expired_until=max(expired_until,excluded.expired_until)`, id, cutoff, width, expired); e != nil {
		return 0, e
	}
	n := len(batch) + int(deleted)
	commitErr := tx.Commit()
	// Moving a complete observation into its own minute preserves every
	// dimension used by the hour. Expiry and wider rollups can change totals.
	if deleted > 0 || len(batch) > 0 && (width != int64(time.Minute) || batch[0].end < expired || batch[0].end < 0) {
		st.history.hour.epoch.Add(1)
	}
	return n, commitErr
}

type compactTotals struct{ bytes, packets big.Int }

func (g *compactTotals) add(b, p string) bool {
	var n big.Int
	if _, ok := n.SetString(b, 10); !ok || n.Sign() < 0 {
		return false
	}
	g.bytes.Add(&g.bytes, &n)
	if _, ok := n.SetString(p, 10); !ok || n.Sign() < 0 {
		return false
	}
	g.packets.Add(&g.packets, &n)
	return true
}
