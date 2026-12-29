package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/policy"
)

type inspectorKey struct {
	model.Filter
	focus, zone, span, peer string
	startNS, endNS          int64
}
type inspectorCache struct {
	ads  policy.AdList
	hour hourCache
	sync.Mutex
	entries []*inspectorScan
	next    time.Time
}
type pairCount struct {
	flow  model.LocalFlow
	total big.Int
}
type inspectorScan struct {
	single  *singleRank
	priming bool
	ranks   *intervalRanks
	pairs   map[[3]string]*pairCount
	lanes   map[string]*profileCounter
	inspectorKey
	result             model.InspectorHistory
	used, cursor       time.Time
	bins               []group
	sites              map[[2]string]*siteCount
	names              inspectorNames
	peers              map[string]*group
	overflow           group
	identifiedOverflow big.Int
}

// Inspector reads disjoint, minute-aligned intervals, releasing SQLite between
// slices so a month request cannot pin the WAL or monopolize the single reader.
// Only a subsequent request continues an unfinished scan.
func (st *Store) Inspector(ctx context.Context, q model.LocalQuery, span string, now time.Time) (model.InspectorHistory, error) {
	var empty model.InspectorHistory
	width, count := trendSpan(span)
	key := inspectorKey{Filter: q.Filter, focus: q.Focus, zone: q.Zone, span: span, peer: q.Peer}
	if width > 0 && now.Add(time.Nanosecond).Equal(now.Add(time.Nanosecond).Truncate(time.Minute)) {
		key.endNS = now.UnixNano()
	}
	_, ranking := rankColumn[span]
	fixed := span == "window" || span == "apps" || ranking
	if span == "apps" && q.Peer != "" {
		return empty, errors.New("unsupported peer filter")
	}
	if fixed && q.From != nil && q.To != nil {
		duration := q.To.Sub(*q.From)
		if duration < time.Minute || duration > 30*24*time.Hour || duration%time.Minute != 0 {
			return empty, errors.New("invalid flow range")
		}
		width, count = int64(duration/time.Minute), 60
		key.startNS, key.endNS = q.From.UnixNano(), q.To.UnixNano()
		key.From, key.To = nil, nil
	} else if width == 0 || q.From != nil || q.To != nil {
		return empty, errors.New("invalid history interval")
	}
	c := &st.history
	if !c.TryLock() {
		return model.InspectorHistory{Pending: true}, nil
	}
	defer c.Unlock()

	var s *inspectorScan
	for i, v := range c.entries {
		if v.inspectorKey == key {
			c.entries = append(c.entries[:i], c.entries[i+1:]...)
			if now.Sub(v.used) < 2*time.Minute && (v.result.Pending || fixed || now.Sub(v.result.End) < time.Minute) && (fixed || !now.Before(v.result.End)) {
				s = v
			}
			break
		}
	}
	if s != nil && !s.result.Pending {
		s.used = now
		c.entries = append(c.entries, s)
		return s.withProviders(&st.book), nil
	}
	if time.Now().Before(c.next) {
		if s != nil {
			c.entries = append(c.entries, s)
		}
		return model.InspectorHistory{Pending: true}, nil
	}
	if s == nil {
		start := now.UTC().Truncate(time.Minute).Add(time.Minute - time.Duration(width*count)*time.Second)
		end := now
		rounded := false
		if st.detailEnabled() && (span == "week" || span == "month") && q.Peer == "" && q.Filter == (model.Filter{Dataset: q.Dataset}) {
			var longest int64
			if err := st.reader.QueryRowContext(ctx, "SELECT coalesce(max(span),0) FROM history_block WHERE dataset=? AND stamp+span>?", q.Dataset, start.Unix()).Scan(&longest); err != nil {
				return empty, err
			}
			if longest > 0 && start.Unix()%longest != 0 {
				start = time.Unix((start.Unix()/longest+1)*longest, 0).UTC()
				rounded = true
			}
		}
		if fixed {
			start, end = *q.From, *q.To
		}
		s = &inspectorScan{inspectorKey: key, cursor: end, sites: make(map[[2]string]*siteCount)}
		s.names.list = c.ads
		s.result = model.InspectorHistory{Start: start, End: end, WindowMinutes: int(width * count / 60), Pending: true, Rounded: rounded}
		if rounded {
			s.result.WindowMinutes = int((end.Truncate(time.Minute).Add(time.Minute).Sub(start)) / time.Minute)
		}
		if st.detailEnabled() {
			var expired int64
			if err := st.reader.QueryRowContext(ctx, "SELECT coalesce((SELECT expired_until FROM retention WHERE dataset=?),0)", q.Dataset).Scan(&expired); err != nil {
				return empty, err
			}
			if expired > start.UnixNano() {
				s.result.MissingDetail = true
				if span != "window" && q.Peer == "" && q.Filter == (model.Filter{Dataset: q.Dataset}) {
					var gaps int
					if err := st.reader.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dashboard_minute d WHERE dataset=? AND stamp>=? AND stamp<?
 AND NOT EXISTS(SELECT 1 FROM breakdown b WHERE b.dataset=d.dataset AND b.stamp=d.stamp)
 AND NOT EXISTS(SELECT 1 FROM history_block h WHERE h.dataset=d.dataset AND h.stamp IN (d.stamp/900*900,d.stamp/3600*3600) AND h.stamp+h.span>d.stamp))`, q.Dataset, start.Unix(), min(expired/1e9, end.Unix())).Scan(&gaps); err != nil {
						return empty, err
					}
					s.result.MissingDetail = gaps > 0
				}
			}
		}
		if ranking {
			s.single = &singleRank{title: span, groups: make(map[string]*group), geo: intervalRanks{countries: make(map[string]string)}}
		} else if span == "apps" {
			s.result.Bins = []model.Rank{}
		} else {
			s.bins = make([]group, count)
			s.peers = make(map[string]*group)
		}
		if span == "window" {
			if (st.detailEnabled() || (config.Router && st.settings.History.Rollup == 5)) && end.Sub(start) >= time.Hour && s.Filter == (model.Filter{Dataset: s.Dataset}) && s.peer == "" {
				s.ranks = newIntervalRanks()
			}
			s.pairs = make(map[[3]string]*pairCount)
			s.lanes = make(map[string]*profileCounter)
			s.result.Profile = &model.TrafficProfile{Start: start, Seconds: 60, BinSeconds: int(width)}
		}
		// The existing network minute cache provides a conservative coverage hint.
		if err := st.reader.QueryRowContext(ctx, "SELECT count(*) FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<?", q.Dataset, start.Truncate(time.Minute).Unix(), end.Add(time.Minute-time.Nanosecond).Truncate(time.Minute).Unix()).Scan(&s.result.ObservedMinutes); err != nil {
			return empty, err
		}
	}
	start := time.Now()
	defer func() { c.next = time.Now().Add(min(150*time.Millisecond, time.Since(start)/2)) }()
	for s.cursor.After(s.result.Start) {
		if err := s.step(ctx, st, width, time.Duration(st.settings.History.Rollup)*time.Minute); err != nil {
			return empty, err
		}
		if time.Since(start) > 150*time.Millisecond {
			break
		}
	}
	if !s.cursor.After(s.result.Start) {
		s.finish(c.ads)
	}
	s.result.ScannedMinutes = int(s.result.End.Sub(s.cursor) / time.Minute)
	if !s.result.Pending && !s.result.End.Before(s.result.Start) {
		s.result.ScannedMinutes = s.result.WindowMinutes
	}
	s.used = now
	if len(c.entries) >= 4 {
		c.entries = c.entries[1:]
	}
	c.entries = append(c.entries, s)
	return s.withProviders(&st.book), nil
}

// A cached ledger can outlast an estimate or receive a late conflict.
// Attach the current projection only to a private response copy.
func (s *inspectorScan) withProviders(b *dailyBook) model.InspectorHistory {
	r := s.result
	r.ProbableProviders = b.inspectorProviders(s)
	return r
}

func (s *inspectorScan) step(ctx context.Context, st *Store, width int64, align time.Duration) error {
	db, cache := st.historyReader, &st.history.hour
	from := s.result.Start
	var build *hourBuild
	if s.reusable() && align == time.Minute {
		from = cache.resume(s)
		if !s.cursor.After(from) {
			return nil
		}

	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Apps reuse closed blocks but never build peer rankings, profiles or
	// extra summaries. Filtered ranges and boundary minutes still use raw rows.
	apps := s.span == "apps" || s.single != nil
	// Detail blocks preserve app and peer dimensions only. Scan retained
	// traffic on demand for anything else, including protocol and category.
	compactRank := apps && s.Filter == (model.Filter{Dataset: s.Dataset}) && s.result.End.Sub(s.result.Start) >= time.Hour
	if st.detailEnabled() && compactRank && s.single != nil {
		switch s.single.title {
		case "Devices", "Remote peers", "Locations", "Services", "Domains":
		default:
			// Cache-only history may outlive traffic. Keep those totals as
			// Unknown, without counting any minute in both sources.
			var oldest sql.NullInt64
			if err = tx.QueryRowContext(ctx, oldestTraffic, s.Dataset, s.Dataset).Scan(&oldest); err != nil {
				return err
			}
			if oldest.Valid {
				boundary := time.Unix(0, oldest.Int64).UTC().Truncate(time.Minute)
				if s.cursor.After(boundary) {
					compactRank = false
					if boundary.After(from) {
						from = boundary
					}
				}
			}
		}
	}
	if st.detailEnabled() && (s.ranks != nil || compactRank) {
		// The two partial minutes must still use the original records.
		from, err = s.cached(ctx, tx, width, from)
		if err != nil || !s.cursor.After(from) {
			return err
		}
	}
	protocols := st.settings.MonitorInterface != "" && s.protocolEligible(align)
	if protocols {
		from, err = s.protocolSuffix(ctx, tx, from, align)
		if err != nil || !s.cursor.After(from) {
			return err
		}
		if limit := s.cursor.Truncate(align).Add(-120 * align); limit.After(from) {
			from = limit
		}
	}
	var details detailBuild
	epoch := cache.epoch.Load()
	if !apps && st.detailEnabled() && s.span != "window" && s.peer == "" && s.Filter == (model.Filter{Dataset: s.Dataset}) {
		from, err = s.cached(ctx, tx, width, from)
		if err != nil || !s.cursor.After(from) {
			return err
		}
		// Bound the number of minute maps even on a quiet network. Empty
		// portions of a long interval still skip directly to older traffic.
		if s.cursor.Sub(from) > time.Hour {
			var stamp int64
			e := tx.QueryRowContext(ctx, "SELECT stamp FROM dashboard_minute WHERE dataset=? AND stamp>=? AND stamp<? ORDER BY stamp DESC LIMIT 1 OFFSET 59", s.Dataset, from.Unix(), s.cursor.Truncate(time.Minute).Unix()).Scan(&stamp)
			if e == nil {
				from = time.Unix(stamp, 0).UTC()
			} else if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
		}
		details = make(detailBuild)
	}
	if s.reusable() && align == time.Minute {
		build = cache.begin(s, from)
	}
	offset := 11999
	if s.priming {
		offset = 5999
	}
	for _, table := range []string{"contribution", "rollup"} {
		var ns int64
		err = tx.QueryRowContext(ctx, "SELECT end_ns FROM "+table+" WHERE dataset=? AND end_ns>=? AND end_ns<? ORDER BY end_ns DESC LIMIT 1 OFFSET ?", s.Dataset, from.UnixNano(), s.cursor.UnixNano(), offset).Scan(&ns)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if t := time.Unix(0, ns).UTC().Truncate(align); t.After(from) {
			from = t
		}
	}
	if protocols {
		return s.protocolSlice(ctx, st, tx, from, align)
	}
	extra, args := dimensions(s.Filter, "")
	if s.span == "window" {
		q := model.LocalQuery{Focus: s.focus, Zone: s.zone, Peer: s.peer}
		extra, args = filterHost(q, extra, args)
		extra, args = filterPeer(q, extra, args)
	} else if s.focus != "" && details == nil {
		extra += " AND scope=? AND local_addr=?"
		args = append(args, s.zone, s.focus)
	}
	args = append([]any{s.Dataset, from.UnixNano(), s.cursor.UnixNano()}, args...)
	if s.single != nil {
		return s.rankSlice(ctx, tx, from, extra, args)
	}
	if s.span == "window" {
		return s.flowSlice(ctx, tx, from, extra, args, width)
	}
	columns := "end_ns,direction,bytes_decimal,domain," + siteService + ",peer"
	if apps {
		columns = "end_ns,direction,bytes_decimal,domain,service,''"
	}
	if details != nil {
		columns += ",scope,local_addr"
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+columns+" FROM traffic WHERE dataset=? AND end_ns>=? AND end_ns<? AND direction IN ('upload','download')"+extra, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var n big.Int
	var ns int64
	var dir, raw, domain, service, peer, scope, addr string
	dest := []any{&ns, &dir, &raw, &domain, &service, &peer}
	if details != nil {
		dest = append(dest, &scope, &addr)
	}
	closed := s.cursor.Truncate(time.Minute).Unix()
	for count := 0; rows.Next(); count++ {
		// Give a runnable capture reader time on small two-core gateways.
		if count%256 == 255 {
			runtime.Gosched()
		}
		if err = rows.Scan(dest...); err != nil {
			return err
		}
		if small, parseErr := strconv.ParseUint(raw, 10, 64); parseErr == nil {
			n.SetUint64(small)
		} else if _, ok := n.SetString(raw, 10); !ok || n.Sign() < 0 {
			return errors.New("invalid byte count")
		}
		if details != nil {
			stamp := ns / int64(time.Minute) * 60
			if stamp < closed {
				details.add(stamp, detailKey{scope, addr, domain, service, peer}, dir, &n)
			}
			if s.priming || s.focus != "" && (s.zone != scope || s.focus != addr) {
				continue
			}
		}
		if build != nil {
			build.add(ns, [4]string{dir, domain, service, peer}, &n)
		}
		s.addUsage(ns, width, dir, domain, service, peer, &n)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if build != nil {
		for i, m := range build.minutes {
			if m != nil && m.stamp >= from.Unix() {
				cache.slots[i] = m
			}
		}
	}
	s.cursor = from
	if len(details) > 0 {
		tx.Rollback()
		st.saveDetails(ctx, s.Dataset, details, epoch)
	}
	return nil
}
func (s *inspectorScan) addUsage(ns, width int64, dir, domain, service, peer string, n *big.Int) {
	if s.span != "apps" {
		bin := &s.bins[(ns-s.result.Start.UnixNano())/(width*int64(time.Second))]
		bin.name = "observed"
		bin.add(dir, n)
	}
	id := [2]string{domain, service}
	site := s.sites[id]
	if site == nil && len(s.sites) < 512 {
		site = &siteCount{domain: domain, service: service}
		s.sites[id] = site
	}
	if site != nil {
		site.add(dir, n)
	} else {
		s.overflow.add(dir, n)
		if identified(service) {
			s.identifiedOverflow.Add(&s.identifiedOverflow, n)
		}
		s.result.Limited = true
	}
	if s.span == "apps" {
		return
	}
	s.names.add(domain, service, dir, n, site == nil, s.sites)
	g := s.peers[peer]
	if g == nil && len(s.peers) < 512 {
		g = &group{name: peer}
		s.peers[peer] = g
	}
	if g != nil {
		g.add(dir, n)
	} else {
		s.result.Limited = true
	}
}

func (s *inspectorScan) finish(ads policy.AdList) {
	if s.single != nil {
		s.result.Report = s.single.report(s.Dataset)
		s.result.Pending = false
		s.single = nil
		return
	}
	if s.span == "window" {
		r := &s.result
		r.Profile.Tracks = tracks(s.lanes, false)
		r.Profile.Protocols = tracks(s.lanes, true)
		pairs := make([]*pairCount, 0, len(s.pairs))
		for _, p := range s.pairs {
			pairs = append(pairs, p)
		}
		sort.Slice(pairs, func(i, j int) bool {
			a, b := pairs[i], pairs[j]
			if c := a.total.Cmp(&b.total); c != 0 {
				return c > 0
			}
			if a.flow.Scope != b.flow.Scope {
				return a.flow.Scope < b.flow.Scope
			}
			if a.flow.From != b.flow.From {
				return a.flow.From < b.flow.From
			}
			return a.flow.To < b.flow.To
		})
		r.Connections = []model.LocalFlow{}
		for _, p := range pairs[:min(12, len(pairs))] {
			p.flow.Bytes = p.total.String()
			r.Connections = append(r.Connections, p.flow)
		}
		s.pairs = nil
		s.lanes = nil
	}

	var totals siteTotals
	sites := make([]*siteCount, 0, len(s.sites))
	for _, v := range s.sites {
		sites = append(sites, v)
	}
	sort.Slice(sites, func(i, j int) bool {
		a, b := sites[i], sites[j]
		return a.domain < b.domain || a.domain == b.domain && a.service < b.service
	})
	for _, v := range sites {
		totals.finish(v, 10)
	}
	for _, g := range []*group{&totals.rest, &totals.all} {
		g.add("upload", &s.overflow.up)
		g.add("download", &s.overflow.down)
	}
	r := &s.result
	totals.named.Add(&totals.named, &s.identifiedOverflow)
	r.Usage = totals.result()
	if s.span != "apps" {
		r.AdCheck = s.names.result(sites, ads)
		s.names = inspectorNames{}
	}
	if s.overflow.total.Sign() > 0 {
		r.Usage.UnmatchedDomain = ""
		r.Usage.ProtocolOnly = ""
		r.Usage.NoLabel = ""
	}
	r.Usage.Partial = r.Limited
	for _, g := range s.bins {
		if g.name == "" {
			r.Bins = append(r.Bins, model.Rank{})
		} else {
			r.Bins = append(r.Bins, g.row())
		}
	}
	peers := make([]*group, 0, len(s.peers))
	for _, g := range s.peers {
		peers = append(peers, g)
	}
	sort.Slice(peers, func(i, j int) bool {
		c := peers[i].total.Cmp(&peers[j].total)
		return c > 0 || c == 0 && peers[i].name < peers[j].name
	})
	for _, g := range peers[:min(8, len(peers))] {
		r.Peers = append(r.Peers, g.row())
	}
	if s.ranks != nil {
		r.Report = s.ranks.report(r, s.Dataset)
		s.ranks = nil
	}
	r.Pending = false
	s.sites = nil
	s.peers = nil
	s.bins = nil
}

// flowSlice keeps one interval-wide view separate from the paginated records.
// Pair endpoints are normalized to LAN first. Never infer a session direction.
func (s *inspectorScan) flowSlice(ctx context.Context, tx *sql.Tx, from time.Time, extra string, args []any, width int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT end_ns,scope,local_addr,peer,direction,bytes_decimal,coalesce(packets_decimal,'0'),coalesce(category,'Unknown'),`+siteService+`,domain,coalesce(port,-1),coalesce(country,'Unknown'),coalesce(source='summary',1),`+protocolLayer+` FROM traffic WHERE dataset=? AND end_ns>=? AND end_ns<? AND direction!='unknown'`+extra, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var n big.Int
	var ns int64
	var summary bool
	var port int
	var scope, local, peer, dir, size, packets, kind, service, domain, country, protocol string
	for count := 0; rows.Next(); count++ {
		// Give a runnable capture reader time on small two-core gateways.
		if count%256 == 255 {
			runtime.Gosched()
		}
		if err = rows.Scan(&ns, &scope, &local, &peer, &dir, &size, &packets, &kind, &service, &domain, &port, &country, &summary, &protocol); err != nil {
			return err
		}
		if _, ok := n.SetString(size, 10); !ok || n.Sign() < 0 {
			return errors.New("invalid bytes")
		}
		s.intervalEntry(scope, local, peer, dir, domain, service, protocol, kind, country, &n)
		if dir == "internal" {
			continue
		}
		s.addUsage(ns, width, dir, domain, service, peer, &n)
		if summary {
			s.result.Profile.Summarized = true
		}
		i := int((ns - s.result.Start.UnixNano()) / (width * int64(time.Second)))
		if err := addProfile(s.lanes, 60, i, profileType(kind, service, domain, port), protocol, dir, size, packets, &n); err != nil {
			return err
		}
		s.result.Profile.Records++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.cursor = from
	return nil
}

// WarmMinute reuses the same closed-minute accounting as Inspector. Never
// queue work behind an interactive scan or read a backlog after a missed tick.
func (st *Store) WarmMinute(ctx context.Context, dataset string, now time.Time) error {
	c := &st.history
	if st.settings.History.Rollup != 1 || !c.TryLock() {
		return nil
	}
	defer c.Unlock()
	if time.Now().Before(c.next) {
		return nil
	}
	end := now.UTC().Truncate(time.Minute)
	s := inspectorScan{
		inspectorKey: inspectorKey{Filter: model.Filter{Dataset: dataset}, span: "hour"},
		cursor:       end, result: model.InspectorHistory{Start: end.Add(-time.Minute), End: end},
		bins: make([]group, 1), sites: make(map[[2]string]*siteCount), peers: make(map[string]*group),
	}
	return s.step(ctx, st, 60, time.Minute)
}
