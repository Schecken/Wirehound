package store

import (
	"bytes"
	"context"
	"database/sql"
	"math/big"
	"sort"

	"time"
	"wirehound/internal/model"
)

type clues map[[3]string]int

func (c clues) add(domain, service, method string, n int) {
	if !identified(domain) {
		domain = ""
	}
	if !identified(service) {
		service = ""
	}
	if domain == "" && service == "" {
		return
	}
	c[[3]string{domain, service, method}] += n
}
func (c clues) top() []model.EndpointClue {
	a := make([]model.EndpointClue, 0, len(c))
	for k, n := range c {
		a = append(a, model.EndpointClue{Domain: k[0], Service: k[1], Method: k[2], Count: n})
	}
	sort.Slice(a, func(i, j int) bool {
		x, y := a[i], a[j]
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		if x.Domain != y.Domain {
			return x.Domain < y.Domain
		}
		if x.Service != y.Service {
			return x.Service < y.Service
		}
		return x.Method < y.Method
	})
	return a[:min(len(a), 8)]
}

// Endpoint reads the selected pair separately from historical associations.
// The existing compressed minute and folded blocks survive restarts, expire
// with traffic and avoid a second per-packet index on the capture writer.
func (st *Store) Endpoint(ctx context.Context, q model.EndpointQuery, now time.Time) (model.EndpointReport, error) {
	r := model.EndpointReport{Peer: q.Peer}
	tx, e := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return r, e
	}
	defer tx.Rollback()
	var ok bool
	if e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM dataset WHERE id=?)", q.Dataset).Scan(&ok); e != nil {
		return r, e
	}
	if !ok {
		return r, model.ErrDataset
	}
	if q.At.IsZero() {
		q.At = now
	}
	args := []any{q.Dataset, q.Peer, q.At.Add(-30 * time.Second).UnixNano(), q.At.Add(30 * time.Second).UnixNano()}
	where := " WHERE dataset=? AND peer=? AND end_ns BETWEEN ? AND ? AND direction IN ('upload','download')"
	if q.Client != "" {
		where += " AND local_addr=?"
		args = append(args, q.Client)
	}
	if q.Scope != "" {
		where += " AND scope=?"
		args = append(args, q.Scope)
	}
	rows, e := tx.QueryContext(ctx, `SELECT coalesce(domain,''),coalesce(service,''),coalesce(fingerprint,''),count(*) FROM traffic`+where+` GROUP BY 1,2,3 ORDER BY 4 DESC,1,2,3 LIMIT 65`, args...)
	if e != nil {
		return r, e
	}
	near := clues{}
	for rows.Next() {
		var d, s, note string
		var n int
		if e = rows.Scan(&d, &s, &note, &n); e != nil {
			rows.Close()
			return r, e
		}
		method, _ := identification(note, s, d)
		r.Seen = true
		near.add(d, s, method, n)
	}
	if e = rows.Err(); e != nil {
		return r, e
	}
	rows.Close()
	r.Nearby = near.top()
	r.Limited = len(near) > 8
	// One day of saved context preceding the selected flow. Exclude any
	// summary crossing the boundary, including the current open minute.
	end := q.At.UTC().Truncate(time.Minute).Unix()
	rows, e = tx.QueryContext(ctx, detailWindow+" LIMIT 1440", q.Dataset, end-86400, end)
	if e != nil {
		return r, e
	}
	defer rows.Close()
	var decoder detailDecoder
	var up, down, v big.Int
	devices := map[string]bool{}
	history := clues{}
	for rows.Next() {
		var stamp, span int64
		var body []byte
		if e = rows.Scan(&stamp, &span, &body); e != nil {
			return r, e
		}
		if stamp+span > end {
			continue
		}
		raw, valid := decoder.read(body)
		if !valid {
			r.Limited = true
			continue
		}
		if !bytes.Contains(raw, []byte(q.Peer)) {
			continue
		}
		if !decoder.decode(raw, "", "") {
			r.Limited = true
			continue
		}
		found := false
		for _, row := range decoder.rows {
			f := row.fields
			if string(f[4]) != q.Peer || q.Scope != "" && string(f[0]) != q.Scope {
				continue
			}
			if r.Samples >= 8192 {
				r.Limited = true
				break
			}
			r.Seen = true
			found = true
			r.Samples++
			device := string(f[1])
			if len(devices) < 64 {
				devices[device] = true
			} else if !devices[device] {
				r.Limited = true
			}
			up.Add(&up, v.SetUint64(row.up))
			down.Add(&down, v.SetUint64(row.down))
			domain, service := string(f[2]), string(f[3])
			if identified(domain) || identified(service) {
				r.Named++
			}
			history.add(domain, service, "History", 1)
		}
		if found {
			r.Intervals++
			a, b := time.Unix(stamp, 0).UTC(), time.Unix(stamp+span, 0).UTC()
			r.First = &a
			if r.Last == nil {
				r.Last = &b
			}
		}
		if r.Samples >= 8192 {
			r.Limited = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	// Imports and profiles without minute breakdowns can still offer a
	// bounded sample of the most recent retained transfers. Never combine
	// those transfers with the same bytes from summarized history.
	if r.Samples == 0 && !st.detailEnabled() {
		recent, err := tx.QueryContext(ctx, `SELECT end_ns,scope,local_addr,peer,direction,bytes_decimal,domain,service FROM traffic
 WHERE dataset=? AND end_ns>=? AND end_ns<? ORDER BY end_ns DESC LIMIT 4097`, q.Dataset, (end-86400)*1e9, end*1e9)
		if err != nil {
			return r, err
		}
		defer recent.Close()
		count := 0
		var last int64
		for recent.Next() {
			count++
			if count > 4096 {
				r.Limited = true
				break
			}
			var ns int64
			var scope, local, peer, dir, size, d, s string
			if err = recent.Scan(&ns, &scope, &local, &peer, &dir, &size, &d, &s); err != nil {
				return r, err
			}
			if peer != q.Peer || q.Scope != "" && scope != q.Scope || dir != "download" && dir != "upload" {
				continue
			}
			if _, ok := v.SetString(size, 10); !ok {
				return r, model.ErrDataset
			}
			if dir == "download" {
				down.Add(&down, &v)
			} else {
				up.Add(&up, &v)
			}
			minute := ns / 60000000000
			if r.Samples == 0 || minute != last {
				r.Intervals++
				last = minute
			}
			a := time.Unix(0, ns).UTC()
			r.First = &a
			if r.Last == nil {
				r.Last = &a
			}
			r.Seen = true
			r.Samples++
			if len(devices) < 64 {
				devices[local] = true
			} else if !devices[local] {
				r.Limited = true
			}
			if identified(d) || identified(s) {
				r.Named++
			}
			history.add(d, s, "Retained transfer", 1)
		}
		if err = recent.Err(); err != nil {
			return r, err
		}
	}
	for ip := range devices {
		r.Devices = append(r.Devices, ip)
	}
	sort.Strings(r.Devices)
	if r.Samples > 0 {
		r.Upload = up.String()
		r.Download = down.String()
	}
	r.History = history.top()
	r.Limited = r.Limited || len(history) > 8
	return r, nil
}
