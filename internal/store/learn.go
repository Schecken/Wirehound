package store

import (
	"context"
	"wirehound/internal/learn"
)

// Train on retained live interface detail, never rollups, DNS associations,
// port guesses or predictions. The indexed read is bounded before filtering.
func (st *Store) Training(ctx context.Context, dataset string) ([]learn.Sample, error) {
	rows, err := st.reader.QueryContext(ctx, `SELECT end_ns, proto,direction,port,bytes_decimal,packets_decimal,category FROM (
 SELECT end_ns,proto,direction,port,bytes_decimal,packets_decimal,category,fingerprint,source FROM contribution INDEXED BY contribution_window WHERE dataset=? ORDER BY end_ns DESC LIMIT ?
 ) WHERE source LIKE 'interface/%' AND port IN (80,443,8080,8443) AND category<>'Unknown' AND
 (instr(fingerprint,'App override') OR instr(fingerprint,'TLS SNI') OR instr(fingerprint,'HTTP Host') OR instr(fingerprint,'QUIC SNI') OR instr(fingerprint,' EVE hostname'))`, dataset, learn.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var samples []learn.Sample
	for rows.Next() {
		var ns int64
		var proto, dir, b, p, c string
		var port int
		if err = rows.Scan(&ns, &proto, &dir, &port, &b, &p, &c); err != nil {
			return nil, err
		}
		if k := learn.Shape(proto, dir, port, b, p); k != 0 && learn.Category(c) != "" {
			samples = append(samples, learn.Sample{Second: ns / 1e9, Shape: k, Category: c})
		}
	}
	return samples, rows.Err()
}
