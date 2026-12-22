package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/model"
)

const joinFrames = ` FROM frame f JOIN contribution c ON c.dataset=f.dataset AND c.obs=f.obs WHERE f.dataset=?`

func frameQuery(q model.Selection) (string, []any) {
	sql := joinFrames
	args := []any{q.Dataset}
	if q.From != nil {
		sql += " AND c.end_ns>=?"
		args = append(args, q.From.UnixNano())
	}
	if q.To != nil {
		sql += " AND c.end_ns<?"
		args = append(args, q.To.UnixNano())
	}
	if q.Device != "" {
		sql += " AND f.device=?"
		args = append(args, q.Device)
	}
	if q.Conversation != "" {
		sql += " AND f.conversation=?"
		args = append(args, q.Conversation)
	}
	extra, more := dimensions(q.Filter, "c.")
	return sql + extra, append(args, more...)
}
func (st *Store) Inspect(ctx context.Context, q model.Selection) (v *model.Inspection, err error) {
	var stats string
	err = st.reader.QueryRowContext(ctx, "SELECT stats FROM capture WHERE dataset=?", q.Dataset).Scan(&stats)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v = &model.Inspection{}
	if err = json.Unmarshal([]byte(stats), &v.Stats); err != nil {
		return nil, err
	}
	where, args := frameQuery(q)
	if q.Conversation == "" {
		col := "device"
		if q.Device != "" {
			col = "conversation"
		}
		rows, e := st.reader.QueryContext(ctx, "SELECT f."+col+", count(*), sum(CAST(c.bytes_decimal AS INTEGER))"+where+" GROUP BY f."+col+" ORDER BY 3 DESC,1 LIMIT 51 OFFSET ?", append(args, q.After)...)
		if e != nil {
			return nil, e
		}
		defer rows.Close()
		for rows.Next() {
			var g model.Group
			if e = rows.Scan(&g.Name, &g.Count, &g.Bytes); e != nil {
				return nil, e
			}
			if len(v.Groups) == 50 {
				v.Next = q.After + 50
				break
			}
			v.Groups = append(v.Groups, g)
		}
		return v, rows.Err()
	}
	rows, e := st.reader.QueryContext(ctx, "SELECT f.ordinal,f.captured,f.original,c.end_ns,c.direction"+where+" AND f.ordinal>? ORDER BY ordinal LIMIT 51", append(args, q.After)...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var p model.Packet
		var ns int64
		if e = rows.Scan(&p.Number, &p.Length, &p.Original, &ns, &p.Direction); e != nil {
			return nil, e
		}
		if len(v.Packets) == 50 {
			v.Next = v.Packets[49].Number
			break
		}
		p.Time = time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
		v.Packets = append(v.Packets, p)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rows.Close()
	if q.Packet != 0 {
		frames, e := st.Frames(ctx, q, []int{q.Packet})
		if e != nil {
			v.Problem = "Packet unavailable. Check the original capture and selection."
		} else {
			f := frames[0]
			capture.Decode(&f, &capture.Stats{})
			v.Detail = &f
			v.Dump = hex.Dump(f.Data[:min(len(f.Data), 4096)])
		}
	}
	return v, nil
}

func (st *Store) Frames(ctx context.Context, q model.Selection, ids []int) ([]capture.Frame, error) {
	if len(ids) == 0 || len(ids) > 64 {
		return nil, errors.New("invalid packet count")
	}
	var path string
	if e := st.reader.QueryRowContext(ctx, "SELECT path FROM capture WHERE dataset=?", q.Dataset).Scan(&path); e != nil {
		return nil, e
	}
	file, e := regular(path)
	if e != nil {
		return nil, e
	}
	defer file.Close()
	where, args := frameQuery(q)
	var list []capture.Frame
	total := 0
	for _, id := range ids {
		f := capture.Frame{Number: id}
		var n int
		var digest []byte
		e = st.reader.QueryRowContext(ctx, "SELECT f.offset_bytes,f.captured,f.original,f.link,f.interface,c.end_ns,f.digest"+where+" AND ordinal=?", append(args, id)...).Scan(&f.Offset, &n, &f.Original, &f.Link, &f.Interface, &f.NS, &digest)
		if e != nil {
			return nil, e
		}
		total += n
		if n < 1 || n > capture.MaxFrame || total > 4<<20 {
			return nil, errors.New("packet selection too large")
		}
		f.Data = make([]byte, n)
		if _, e = file.ReadAt(f.Data, f.Offset); e != nil {
			return nil, e
		}
		sum := sha256.Sum256(f.Data)
		if string(sum[:]) != string(digest) {
			return nil, fmt.Errorf("packet %d changed", id)
		}
		list = append(list, f)
	}
	return list, nil
}
