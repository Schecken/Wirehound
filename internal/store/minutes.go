package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"time"
	"wirehound/internal/model"
)

// Disposable display cache. Never feed summary rows back into accounting.
// One exact pair per active minute. Write once per bucket in the same transaction
// as accepted observations, so retries cannot add a second copy.
type minutes map[int64]*group

func (m minutes) add(t time.Time, dir string, n uint64) {
	if dir != "upload" && dir != "download" {
		return
	}
	k := t.UTC().Truncate(time.Minute).Unix()
	if m[k] == nil {
		m[k] = new(group)
	}
	m[k].add(dir, new(big.Int).SetUint64(n))
}
func (m minutes) save(ctx context.Context, tx *sql.Tx, id string, days, rollup int) error {
	if len(m) == 0 {
		return nil
	}
	for k, g := range m {
		var u, d string
		err := tx.QueryRowContext(ctx, "SELECT up,down FROM dashboard_minute WHERE dataset=? AND stamp=?", id, k).Scan(&u, &d)
		if err == nil {
			for _, v := range []struct {
				n   *big.Int
				raw string
			}{{&g.up, u}, {&g.down, d}} {
				prev, ok := new(big.Int).SetString(v.raw, 10)
				if !ok || prev.Sign() < 0 {
					return errors.New("invalid dashboard counter")
				}
				v.n.Add(v.n, prev)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO dashboard_minute VALUES(?,?,?,?)", id, k, g.up.String(), g.down.String()); err != nil {
			return err
		}
	}
	// Keep the oldest five-minute app bucket intact on small routers.
	width := max(1, rollup) * 60
	_, err := tx.ExecContext(ctx, "DELETE FROM dashboard_minute WHERE dataset=? AND stamp < ((SELECT max(stamp) FROM dashboard_minute WHERE dataset=?)-?)/?*?", id, id, min(31, days)*86400, width, width)
	return err
}
func trendSpan(span string) (int64, int64) {
	width := map[string]int64{"hour": 60, "day": 1800, "week": 14400, "month": 43200}[span]
	count := map[string]int64{"hour": 60, "day": 48, "week": 42, "month": 60}[span]
	return width, count
}
func (st *Store) Trend(ctx context.Context, id string, now time.Time, span string) ([]model.Rank, error) {
	return st.readTrend(ctx, id, now, span, nil)
}

// NetworkHistory uses the existing exact minute ledger. Never apply this
// network-wide shortcut to a filtered or device-specific request.
func (st *Store) NetworkHistory(ctx context.Context, id string, now time.Time, span string) (model.InspectorHistory, error) {
	var r model.InspectorHistory
	bins, err := st.readTrend(ctx, id, now, span, &r.ObservedMinutes)
	if err != nil {
		return r, err
	}
	width, count := trendSpan(span)
	r.WindowMinutes = int(width * count / 60)
	r.Start = now.UTC().Truncate(time.Minute).Add(time.Minute - time.Duration(width*count)*time.Second)
	r.End = now.UTC()
	r.Bins = bins
	if r.ObservedMinutes > 0 {
		var total group
		for _, b := range bins {
			if b.Total == "" {
				continue
			}
			u, _ := new(big.Int).SetString(b.Upload, 10)
			d, _ := new(big.Int).SetString(b.Download, 10)
			total.add("upload", u)
			total.add("download", d)
		}
		t := total.row()
		r.Usage = &model.LocalUsage{Total: t.Total, Upload: t.Upload, Download: t.Download, Sites: []model.LocalSite{}, Partial: true}
	}
	return r, nil
}
func (st *Store) readTrend(ctx context.Context, id string, now time.Time, span string, observed *int) ([]model.Rank, error) {
	width, count := trendSpan(span)
	if width == 0 {
		return nil, errors.New("unknown range")
	}
	end := now.Unix()/60*60 + 60
	start := end - width*count
	rows, err := st.reader.QueryContext(ctx, "SELECT stamp,up,down FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<? ORDER BY stamp", id, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bins := make([]group, count)
	for rows.Next() {
		var stamp int64
		var u, d string
		if err = rows.Scan(&stamp, &u, &d); err != nil {
			return nil, err
		}
		g := &bins[(stamp-start)/width]
		for dir, raw := range map[string]string{"upload": u, "download": d} {
			n, ok := new(big.Int).SetString(raw, 10)
			if !ok {
				return nil, errors.New("invalid counter")
			}
			g.add(dir, n)
		}
		if observed != nil {
			*observed++
		}
		g.name = "active"
	}
	out := make([]model.Rank, count)
	for i, g := range bins {
		if g.name != "" {
			out[i] = g.row()
		}
		out[i].Name = time.Unix(start+int64(i)*width, 0).UTC().Format(time.RFC3339)
	}
	return out, rows.Err()
}

// Compare periods using the minute ledger only. Empty periods have no Usage.
func (st *Store) Compare(ctx context.Context, id string, start, end time.Time) ([2]model.InspectorHistory, error) {
	var result [2]model.InspectorHistory
	width := end.Sub(start)
	if width < time.Minute || width > 7*24*time.Hour || width%time.Minute != 0 || start.Second() != 0 || start.Nanosecond() != 0 {
		return result, errors.New("invalid comparison range")
	}
	for i := range result {
		r := &result[i]
		r.Start = start.Add(time.Duration(i-1) * width)
		r.End = r.Start.Add(width)
		r.WindowMinutes = int(width / time.Minute)
		r.Bins = []model.Rank{}
	}
	rows, e := st.reader.QueryContext(ctx, "SELECT stamp,up,down FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?", id, result[0].Start.Unix(), end.Unix())
	if e != nil {
		return result, e
	}
	defer rows.Close()
	var totals [2]group
	var n big.Int
	for rows.Next() {
		var stamp int64
		var u, d string
		if e = rows.Scan(&stamp, &u, &d); e != nil {
			return result, e
		}
		i := 0
		if stamp >= start.Unix() {
			i = 1
		}
		result[i].ObservedMinutes++
		for j, v := range []string{u, d} {
			if _, ok := n.SetString(v, 10); !ok || n.Sign() < 0 {
				return result, errors.New("invalid minute counter")
			}
			totals[i].add([]string{"upload", "download"}[j], &n)
		}
	}
	for i, g := range totals {
		r := &result[i]
		if r.ObservedMinutes > 0 {
			row := g.row()
			r.Usage = &model.LocalUsage{Upload: row.Upload, Download: row.Download, Total: row.Total, Partial: r.ObservedMinutes < r.WindowMinutes, Sites: []model.LocalSite{}}
		}
	}
	return result, rows.Err()
}
