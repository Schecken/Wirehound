package store

import (
	"bytes"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"math/big"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
)

// Derived data only. The parent key makes a late minute replacement or
// expiry invalidate its breakdown in the same transaction. Account for
// SQLite page overhead separately from the compressed payload limit.
const breakdownSchema = `
CREATE TABLE IF NOT EXISTS breakdown(
 dataset TEXT,stamp INTEGER,body BLOB NOT NULL,
 PRIMARY KEY(dataset,stamp),
 FOREIGN KEY(dataset,stamp) REFERENCES dashboard_minute(dataset,stamp) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS breakdown_size(id INTEGER PRIMARY KEY,used INTEGER);
INSERT OR IGNORE INTO breakdown_size VALUES(1,0);
CREATE TRIGGER IF NOT EXISTS breakdown_add AFTER INSERT ON breakdown
 BEGIN UPDATE breakdown_size SET used=used+length(new.body)+128 WHERE id=1; END;
CREATE TRIGGER IF NOT EXISTS breakdown_remove AFTER DELETE ON breakdown
 BEGIN UPDATE breakdown_size SET used=used-length(old.body)-128 WHERE id=1; END;`

const (
	maxPacked = 16 << 10
	maxPlain  = 128 << 10
)

type detailKey [5]string // scope, local, domain, app, peer
type detailMinute struct {
	order    []detailKey
	values   map[detailKey][2]uint64
	up, down big.Int
	size     int
}
type detailBuild map[int64]*detailMinute

func (b detailBuild) add(stamp int64, k detailKey, dir string, n *big.Int) {
	m, ok := b[stamp]
	if !ok {
		if len(b) >= 60 {
			return
		}
		m = &detailMinute{values: make(map[detailKey][2]uint64)}
		b[stamp] = m
	}
	if m == nil {
		return
	}
	v, exists := m.values[k]
	if !exists {
		for _, f := range k {
			m.size += len(f) + 10
		}
		m.size += 20
		m.order = append(m.order, k)
	}
	i := 0
	if dir == "download" {
		i = 1
	}
	if len(m.values) >= 1024 || m.size > maxPlain || !n.IsUint64() || ^uint64(0)-v[i] < n.Uint64() {
		b[stamp] = nil
		return
	}
	v[i] += n.Uint64()
	m.values[k] = v
	if i == 0 {
		m.up.Add(&m.up, n)
	} else {
		m.down.Add(&m.down, n)
	}
}

// Use length prefixes rather than separators. No host strings are interned
// across minutes and the decoder never allocates from an untrusted length.
func (m *detailMinute) pack(w *zlib.Writer) []byte {
	raw := make([]byte, 0, m.size)
	for _, k := range m.order {
		v := m.values[k]
		for _, s := range k {
			raw = binary.AppendUvarint(raw, uint64(len(s)))
			raw = append(raw, s...)
		}
		raw = binary.AppendUvarint(raw, v[0])
		raw = binary.AppendUvarint(raw, v[1])
	}
	var buf bytes.Buffer
	w.Reset(&buf)
	w.Write(raw)
	w.Close()
	return buf.Bytes()
}

type detailDecoder struct {
	rows   []detailRow
	src    bytes.Reader
	reader io.ReadCloser
	buf    []byte
}

func (d *detailDecoder) read(body []byte) ([]byte, bool) {
	if len(body) == 0 || len(body) > maxPacked {
		return nil, false
	}
	d.src.Reset(body)
	if d.reader == nil {
		var err error
		d.reader, err = zlib.NewReader(&d.src)
		if err != nil {
			return nil, false
		}
		d.buf = make([]byte, maxPlain+1)
	} else {
		if d.reader.(zlib.Resetter).Reset(&d.src, nil) != nil {
			return nil, false
		}
	}
	n, e := io.ReadFull(d.reader, d.buf)
	if e != io.ErrUnexpectedEOF || d.reader.Close() != nil {
		return nil, false
	}
	return d.buf[:n], true
}

// Decode against a reusable array. Only copy strings for records that
// match this view. Validate all lengths before applying any counters.
type detailRow struct {
	fields   [5][]byte
	up, down uint64
}

func (d *detailDecoder) decode(raw []byte, zone, focus string) bool {
	d.rows = d.rows[:0]
	for len(raw) > 0 {
		if len(d.rows) >= 1024 {
			return false
		}
		var r detailRow
		for i := range r.fields {
			size, l := binary.Uvarint(raw)
			if l <= 0 || size > uint64(len(raw)-l) {
				return false
			}
			raw = raw[l:]
			r.fields[i] = raw[:size]
			raw = raw[size:]
		}
		u, l := binary.Uvarint(raw)
		if l <= 0 {
			return false
		}
		raw = raw[l:]
		v, l := binary.Uvarint(raw)
		if l <= 0 {
			return false
		}
		raw = raw[l:]
		r.up, r.down = u, v
		if focus == "" || zone == string(r.fields[0]) && focus == string(r.fields[1]) {
			d.rows = append(d.rows, r)
		}
	}
	return true
}
func (d *detailDecoder) apply(s *inspectorScan, raw []byte, stamp, width int64) bool {
	if !d.decode(raw, s.zone, s.focus) {
		return false
	}
	var n big.Int
	for _, r := range d.rows {
		if s.single != nil {
			s.single.compact(r, &n)
			s.result.Compact = true
			continue
		}
		domain, app := string(r.fields[2]), string(r.fields[3])
		var peer string
		if s.span != "apps" {
			peer = string(r.fields[4])
		}
		if s.ranks != nil {
			scope, addr := string(r.fields[0]), string(r.fields[1])
			country := s.ranks.country(peer)
			s.result.Compact = true
			s.result.Profile.Summarized = true
			i := int((stamp*1e9 - s.result.Start.UnixNano()) / (width * int64(time.Second)))
			for j, amount := range []uint64{r.up, r.down} {
				if amount == 0 {
					continue
				}
				dir := "upload"
				if j == 1 {
					dir = "download"
				}
				n.SetUint64(amount)
				s.intervalEntry(scope, addr, peer, dir, domain, app, "Unknown", "Unknown", country, &n)
				// Stored service hints support volume and timing only.
				_ = addProfile(s.lanes, 60, i, profileType("", app, domain, -1), "Unknown", dir, n.String(), "0", &n)
			}
			s.result.Profile.Records++
		}
		if r.up > 0 {
			s.addUsage(stamp*1e9, width, "upload", domain, app, peer, n.SetUint64(r.up))
		}
		if r.down > 0 {
			s.addUsage(stamp*1e9, width, "download", domain, app, peer, n.SetUint64(r.down))
		}
	}
	return true
}

// Keep the two bounded index walks at the top level. Ordering the view
// instead can make SQLite sort the entire remaining month on each page.
const detailPage = detailWindow + " LIMIT 120"
const detailWindow = `SELECT stamp,60 AS span,body FROM breakdown
 WHERE dataset=?1 AND stamp>=?2 AND stamp<?3
 UNION ALL SELECT stamp,span,body FROM history_block
 WHERE dataset=?1 AND stamp>=?2 AND stamp<?3
 ORDER BY stamp DESC`

func (s *inspectorScan) cached(ctx context.Context, tx *sql.Tx, width int64, from time.Time) (time.Time, error) {
	rows, e := tx.QueryContext(ctx, detailPage, s.Dataset, from.Add(time.Minute-time.Nanosecond).Truncate(time.Minute).Unix(), s.cursor.Truncate(time.Minute).Unix())
	if e != nil {
		return from, e
	}
	defer rows.Close()
	var d detailDecoder
	count := 0
	for rows.Next() {
		var stamp, span int64
		var body []byte
		if e = rows.Scan(&stamp, &span, &body); e != nil {
			return from, e
		}
		end := time.Unix(stamp+span, 0).UTC()
		if span > 60 && s.span == "hour" {
			return from, nil
		}
		if end.After(s.cursor) {
			continue
		}
		if !s.cursor.Equal(end) {
			return end, nil
		}
		if !s.priming {
			raw, ok := d.read(body)
			if !ok || !d.apply(s, raw, stamp, width) {
				return from, nil
			}
		}
		if span > 60 {
			s.result.ResolutionMinutes = max(s.result.ResolutionMinutes, int(span/60))
		}
		s.cursor = time.Unix(stamp, 0).UTC()
		count++
	}
	if count == 120 {
		return s.cursor, rows.Err()
	}
	return from, rows.Err()
}

func (st *Store) saveDetails(ctx context.Context, id string, b detailBuild, epoch uint64) {
	if len(b) == 0 || epoch != st.history.hour.epoch.Load() {
		return
	}
	limit := st.detailLimit()
	if limit <= 0 || st.checkBudget(false) != nil || config.Reserve(st.dir, 2<<20) != nil {
		return
	}
	w, _ := zlib.NewWriterLevel(io.Discard, zlib.BestSpeed)
	type packed struct {
		stamp    int64
		body     []byte
		up, down string
	}
	var batch []packed
	for stamp, m := range b {
		if m == nil || m.up.Sign()+m.down.Sign() == 0 {
			continue
		}
		if p := m.pack(w); len(p) <= maxPacked {
			batch = append(batch, packed{stamp, p, m.up.String(), m.down.String()})
		}
	}
	if len(batch) == 0 {
		return
	}
	// Never queue behind capture indefinitely. Skipping a write is safe.
	work, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	tx, e := st.db.BeginTx(work, nil)
	if e != nil {
		return
	}
	defer tx.Rollback()
	if epoch != st.history.hour.epoch.Load() {
		return
	}
	// Prefer a newly closed minute when the cache reaches its ceiling.
	// Backfilling a cold month must never evict newer minutes.
	if len(batch) == 1 {
		p := batch[0]
		var pressure bool
		if e = tx.QueryRowContext(work, `SELECT used>? AND NOT EXISTS(SELECT 1 FROM history_parts WHERE dataset=? AND stamp IN (?,?,?) AND stamp+span>?) FROM breakdown_size WHERE id=1`, limit-int64(len(p.body)+128), id, p.stamp, p.stamp/900*900, p.stamp/3600*3600, p.stamp).Scan(&pressure); e != nil {
			return
		}
		if pressure {
			// Retire the oldest records across both resolutions. Never discard
			// recent minutes just because older records have already folded.
			for range 16 {
				var stamp, span int64
				if e = tx.QueryRowContext(work, `SELECT stamp,span FROM history_parts WHERE dataset=? AND stamp<? ORDER BY stamp LIMIT 1`, id, p.stamp).Scan(&stamp, &span); e != nil {
					return
				}
				table := "breakdown"
				if span != 60 {
					table = "history_block"
				}
				if _, e = tx.ExecContext(work, "DELETE FROM "+table+" WHERE dataset=? AND stamp=?", id, stamp); e != nil {
					return
				}
				if e = tx.QueryRowContext(work, "SELECT used>? FROM breakdown_size WHERE id=1", limit-int64(len(p.body)+128)).Scan(&pressure); e != nil {
					return
				}
				if !pressure {
					break
				}
			}
			if pressure {
				return
			}
		}
	}
	for _, p := range batch {
		_, e = tx.ExecContext(work, `INSERT OR IGNORE INTO breakdown(dataset,stamp,body)
 SELECT dataset,stamp,? FROM dashboard_minute WHERE dataset=? AND stamp=? AND up=? AND down=?
 AND (SELECT used FROM breakdown_size WHERE id=1)<=?`, p.body, id, p.stamp, p.up, p.down, limit-int64(len(p.body)+128))
		if e != nil {
			return
		}
	}
	tx.Commit()
}

func (st *Store) detailEnabled() bool {
	return st.settings.MonitorInterface != "" && st.settings.History.Rollup == 1
}

func (st *Store) repair(ctx context.Context, dataset string, now time.Time) bool {
	if !st.detailEnabled() {
		return false
	}
	end := now.UTC().Truncate(time.Minute)
	from := end.Add(-30 * 24 * time.Hour)
	// Search only for actual missing observations. Never rescan the raw
	// month for empty periods. Resume older repairs after a bounded pass.
	if st.repairBefore.After(from) && st.repairBefore.Before(end) {
		end = st.repairBefore
	}
	defer func() { st.repairBefore = end }()
	for end.After(from) {
		var stamp int64
		err := st.reader.QueryRowContext(ctx, `SELECT d.stamp FROM dashboard_minute d WHERE d.dataset=? AND d.stamp>=? AND d.stamp<?
 AND NOT EXISTS(SELECT 1 FROM breakdown b WHERE b.dataset=d.dataset AND b.stamp=d.stamp)
 AND NOT EXISTS(SELECT 1 FROM history_block h WHERE h.dataset=d.dataset AND h.stamp IN (d.stamp/900*900,d.stamp/3600*3600) AND h.stamp+h.span>d.stamp)
 ORDER BY d.stamp DESC LIMIT 1`, dataset, from.Unix(), end.Unix()).Scan(&stamp)
		if err == sql.ErrNoRows {
			end = time.Time{}
			return false
		}
		if err != nil {
			return true
		}
		var used int64
		if err = st.reader.QueryRowContext(ctx, "SELECT used FROM breakdown_size WHERE id=1").Scan(&used); err != nil || used+maxPacked >= st.detailLimit() {
			return false
		}
		c := &st.history
		if !c.TryLock() {
			return true
		}
		if time.Now().Before(c.next) {
			c.Unlock()
			return true
		}
		start := time.Now()
		s := inspectorScan{priming: true, inspectorKey: inspectorKey{Filter: model.Filter{Dataset: dataset}, span: "month"}, cursor: time.Unix(stamp+60, 0).UTC(), result: model.InspectorHistory{Start: from}}
		err = s.step(ctx, st, 43200, time.Minute)
		c.Unlock()
		if err != nil {
			return true
		}
		end = s.cursor
		select {
		case <-ctx.Done():
			return true
		case <-time.After(max(20*time.Millisecond, 4*time.Since(start))):
		}
	}
	return false
}
