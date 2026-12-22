package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"time"
	"wirehound/internal/model"
)

// A selected Usage tab shares the inspector's budget, cursor and eviction.
type singleRank struct {
	title  string
	groups map[string]*group
	all    group
	board  leaderboard
	geo    intervalRanks
}

var rankColumn = map[string]string{
	"Devices": "scope || ' · ' || local_addr", "Remote peers": "peer", "Protocols": protocolLayer, "Domains": "domain", "Locations": "country", "Services": "service", "Categories": "category",
}

func (r *singleRank) add(name, dir string, n *big.Int) {
	if name == "" {
		name = "Unknown"
	}
	r.all.add(dir, n)
	g := r.groups[name]
	if g == nil {
		if len(r.groups) >= 1024 {
			r.board.other.add(dir, n)
			return
		}
		g = &group{name: name}
		r.groups[name] = g
	}
	g.add(dir, n)
}
func (r *singleRank) compact(row detailRow, n *big.Int) {
	name := "Unknown"
	switch r.title {
	case "Devices":
		name = string(row.fields[0]) + " · " + string(row.fields[1])
	case "Remote peers":
		name = string(row.fields[4])
	case "Locations":
		name = r.geo.country(string(row.fields[4]))
	case "Services":
		name = string(row.fields[3])
	case "Domains":
		name = string(row.fields[2])
	}
	if row.up != 0 {
		r.add(name, "upload", n.SetUint64(row.up))
	}
	if row.down != 0 {
		r.add(name, "download", n.SetUint64(row.down))
	}
}
func (s *inspectorScan) rankSlice(ctx context.Context, tx *sql.Tx, from time.Time, extra string, args []any) error {
	r := s.single
	rows, e := tx.QueryContext(ctx, "SELECT direction,bytes_decimal,"+rankColumn[r.title]+" FROM traffic WHERE dataset=? AND end_ns>=? AND end_ns<? AND direction IN ('upload','download')"+extra, args...)
	if e != nil {
		return e
	}
	defer rows.Close()
	var n big.Int
	for rows.Next() {
		var dir, size, label string
		if e = rows.Scan(&dir, &size, &label); e != nil {
			return e
		}
		if _, ok := n.SetString(size, 10); !ok || n.Sign() < 0 {
			return errors.New("invalid size")
		}
		r.add(label, dir, &n)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	s.cursor = from
	return nil
}
func (r *singleRank) report(dataset string) *model.Summary {
	for _, g := range r.groups {
		r.board.finish(g)
	}
	result := &model.Summary{Rankings: []model.Ranking{r.board.rows(r.title)}}
	result.Dataset = dataset
	result.Total = r.all.total.String()
	result.Upload = r.all.up.String()
	result.Download = r.all.down.String()
	return result
}
