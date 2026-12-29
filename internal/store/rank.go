package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"sort"
	"wirehound/internal/model"
)

type group struct {
	name            string
	up, down, total big.Int
}

// Preserve small destinations even when they fall below the ranking cutoff.
func mapTotals(groups map[string]*group) map[string]string {
	totals := make(map[string]string)
	for code, g := range groups {
		if len(code) == 2 && g.total.Sign() > 0 {
			totals[code] = g.total.String()
		}
	}
	return totals
}

func (g *group) add(direction string, n *big.Int) {
	g.total.Add(&g.total, n)
	if direction == "upload" {
		g.up.Add(&g.up, n)
	} else {
		g.down.Add(&g.down, n)
	}
}
func (g *group) row() model.Rank {
	return model.Rank{Name: g.name, Upload: g.up.String(), Download: g.down.String(), Total: g.total.String()}
}

type leaderboard struct {
	top     []*group
	unknown *group
	other   group
}

func (b *leaderboard) finish(g *group) {
	if g == nil {
		return
	}
	if g.name == "Unknown" || g.name == "Unlocated" {
		b.unknown = g
		return
	}
	b.top = append(b.top, g)
	sort.Slice(b.top, func(i, j int) bool {
		a, c := b.top[i], b.top[j]
		if n := a.total.Cmp(&c.total); n != 0 {
			return n > 0
		}
		return a.name < c.name
	})
	if len(b.top) > 10 {
		last := b.top[10]
		b.top = b.top[:10]
		b.other.add("upload", &last.up)
		b.other.add("download", &last.down)
	}
}
func (b *leaderboard) rows(title string) model.Ranking {
	out := model.Ranking{Title: title, Rows: []model.Rank{}}
	for _, g := range b.top {
		out.Rows = append(out.Rows, g.row())
	}
	if b.other.total.Sign() > 0 {
		b.other.name = "Other"
		out.Rows = append(out.Rows, b.other.row())
	}
	if b.unknown != nil {
		out.Rows = append(out.Rows, b.unknown.row())
	}
	return out
}

// Fold common low-cardinality dimensions while reading the accounting rows.
// A large dimension alone falls back to SQLite's ordered, streaming scan.
type dimension struct {
	title, expr string
	groups      map[string]*group
	overflow    bool
	observe     func(*group)
	// Sparse per-domain exclusions for the privacy sample only.
	peers map[string]*group
}

func (d *dimension) add(name, direction string, n *big.Int) {
	if d.overflow {
		return
	}
	if d.groups == nil {
		d.groups = make(map[string]*group)
	}
	g := d.groups[name]
	if g == nil {
		if len(d.groups) >= 512 {
			d.overflow = true
			d.groups = nil
			return
		}
		g = &group{name: name}
		d.groups[name] = g
	}
	g.add(direction, n)
}

// The public domain ranking retains all traffic. A hostname can be both a
// WireGuard peer and a normal site, so exclude only the exact peer bytes.
func (d *dimension) excludePeer(name, dir string, n *big.Int) {
	if d.peers == nil {
		d.peers = make(map[string]*group)
	}
	if d.peers[name] == nil {
		d.peers[name] = &group{name: name}
	}
	d.peers[name].add(dir, n)
}

func (d *dimension) ranking(ctx context.Context, tx *sql.Tx, where string, args []any) (model.Ranking, error) {
	var best leaderboard
	finish := func(g *group) {
		if g != nil && d.observe != nil {
			if peer := d.peers[g.name]; peer != nil {
				outside := &group{name: g.name}
				outside.up.Sub(&g.up, &peer.up)
				outside.down.Sub(&g.down, &peer.down)
				outside.total.Add(&outside.up, &outside.down)
				if outside.total.Sign() > 0 {
					d.observe(outside)
				}
				delete(d.peers, g.name)
			} else {
				d.observe(g)
			}
		}
		best.finish(g)
	}
	if !d.overflow {
		for _, g := range d.groups {
			finish(g)
		}
		return best.rows(d.title), nil
	}
	// Rebuild the intersection alongside each ordered domain instead of
	// retaining an unbounded second index when the grouping limit is hit.
	projection := d.expr + ",direction,bytes_decimal"
	if d.observe != nil {
		projection += "," + siteService
		d.peers = nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+projection+" FROM traffic"+where+" AND direction IN ('upload','download') ORDER BY 1", args...)
	if err != nil {
		return model.Ranking{}, err
	}
	defer rows.Close()
	var current *group
	var size big.Int
	var name, dir, n, service string
	dest := []any{&name, &dir, &n}
	if d.observe != nil {
		dest = append(dest, &service)
	}
	for rows.Next() {
		if err = rows.Scan(dest...); err != nil {
			return model.Ranking{}, err
		}
		if current == nil || current.name != name {
			finish(current)
			current = &group{name: name}
		}
		if _, ok := size.SetString(n, 10); !ok {
			return model.Ranking{}, errors.New("invalid stored bytes")
		}
		current.add(dir, &size)
		if service == "WireGuard" {
			d.excludePeer(name, dir, &size)
		}
	}
	finish(current)
	return best.rows(d.title), rows.Err()
}
