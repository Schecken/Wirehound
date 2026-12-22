package store

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"wirehound/internal/model"
)

// Historical diagrams need the same interval for hosts, pairs and sites.
// Fold one indexed time scan rather than sorting every observation three
// times. Fall back to the general SQL path for exceptionally diverse data.
func historicalDiagram(ctx context.Context, tx *sql.Tx, q model.LocalQuery, table, where string, args []any, endpoint func(string) bool, out *model.LocalSnapshot) (bool, error) {
	type host struct{ scope, addr string }
	type node struct {
		name, role, hint, mac string
		last                  int64
		active, conflict      bool
	}
	type pair struct {
		host
		other string
		lan   bool
	}
	type link struct {
		last, in, out, priority sql.NullInt64
		domain, hint            string
		shared                  bool
	}
	type site struct{ domain, service string }
	hosts := map[host]*node{}
	links := map[pair]*link{}
	sites := map[site]*siteCount{}
	var missing gaps
	var bytes big.Int
	record := func(k host, name, role, hint, mac string, ns int64, detail bool) {
		v := hosts[k]
		if v == nil {
			v = &node{last: ns}
			hosts[k] = v
		}
		if ns > v.last {
			v.last = ns
			v.active = false
		}
		if detail && ns == v.last {
			v.active = true
		}
		v.name = max(v.name, name)
		v.role = max(v.role, role)
		v.hint = max(v.hint, hint)
		if mac != "" {
			if v.mac != "" && mac != v.mac {
				v.conflict = true
			}
			v.mac = mac
		}
	}
	latest := func(v *sql.NullInt64, n int64) {
		if !v.Valid || n > v.Int64 {
			v.Int64 = n
			v.Valid = true
		}
	}
	fold := func(k pair, dir string, ns int64, src, name, note, proto string, port int, domain, service, raw, role string) (bool, error) {
		k.lan = dir == "internal"
		detail := src != "summary"
		var mac, hint string
		if strings.HasPrefix(src, "interface/") && len(note) >= 17 && note[2] == ':' {
			mac = note[:17]
		}
		if strings.Contains(note, "DHCP · self-reported") || strings.Contains(note, "mDNS · hostname") {
			hint = name
		}
		record(k.host, name, role, hint, mac, ns, detail)
		if k.lan {
			role = ""
			if proto == "TCP" {
				switch port {
				case 631, 9100:
					role = "LAN printer"
				case 554:
					role = "LAN camera"
				case 445, 2049:
					role = "LAN server"
				case 8008, 8009:
					role = "LAN display"
				}
			}
			record(host{k.scope, k.other}, "", role, "", "", ns, detail)
		}
		l := links[k]
		if l == nil {
			l = &link{}
			links[k] = l
		}
		latest(&l.last, ns)
		if dir == "download" {
			if detail {
				latest(&l.in, ns)
			}
			addr, _ := netip.ParseAddr(k.other)
			if port == 1194 || port == 51820 || port == 500 || port == 4500 || addr.Is4() && addr.IsPrivate() {
				latest(&l.priority, ns)
			}
		} else if detail {
			latest(&l.out, ns)
		}
		switch {
		case proto == "UDP" && port == 51820:
			l.hint = max(l.hint, "UDP 51820 · possible WireGuard")
		case (proto == "UDP" || proto == "TCP") && port == 1194:
			l.hint = max(l.hint, proto+" 1194 · possible OpenVPN")
		case proto == "UDP" && (port == 500 || port == 4500):
			l.hint = max(l.hint, "UDP "+strconv.Itoa(port)+" · possible IPsec")
		}
		if domain != "" && domain != "Unknown" {
			if l.domain != "" && l.domain != domain {
				l.shared = true
			}
			l.domain = domain
		}
		if len(hosts) > 4096 || len(links) > 16384 {
			return false, nil
		}
		if k.lan || q.Focus != "" && (q.Zone != k.scope || q.Focus != k.addr) || q.Peer != "" && q.Peer != k.other {
			return true, nil
		}
		id := site{domain, service}
		v := sites[id]
		if v == nil {
			if len(sites) >= 8192 {
				return false, nil
			}
			v = &siteCount{domain: domain, service: service}
			sites[id] = v
		}
		if _, ok := bytes.SetString(raw, 10); !ok || bytes.Sign() < 0 {
			return false, errors.New("invalid stored byte count")
		}
		if !identified(service) {
			missing.add(domain, k.other, &bytes)
		}
		source := appEvidence(note, service, domain)
		if !detail {
			source = "Summary"
		}
		if v.evidence == "" {
			v.evidence = source
		} else if v.evidence != source {
			v.evidence = "Mixed"
		}
		v.add(dir, &bytes)
		return true, nil
	}
	// A minute block contains Internet traffic only. Keep flow pagination on
	// the original table and explicitly mark the coarser topology.
	windows, compact, err := diagramWindows(ctx, tx, q, func(end int64, r detailRow) (bool, error) {
		f := r.fields
		k := pair{host: host{string(f[0]), string(f[1])}, other: string(f[4])}
		if q.Scope != "" && q.Scope != k.scope || q.Client != "" && q.Client != k.addr {
			return true, nil
		}
		for i, n := range [2]uint64{r.up, r.down} {
			dir := "upload"
			if i == 1 {
				dir = "download"
			}
			if n == 0 || q.Direction != "" && q.Direction != dir {
				continue
			}
			if ok, e := fold(k, dir, end-1, "summary", "", "", "", 0, string(f[2]), string(f[3]), strconv.FormatUint(n, 10), ""); !ok || e != nil {
				return ok, e
			}
		}
		return true, nil
	})
	if err != nil || windows == nil {
		return false, err
	}
	for _, w := range windows {
		sqlWhere, params := where, args
		if compact {
			// Local builds its time bounds immediately after dataset. Replace
			// them so SQLite never chooses the wider bound for a gap scan.
			params = slices.Clone(args)
			params[1] = w.lo
			if q.To != nil {
				params[2] = w.hi
			} else {
				sqlWhere += " AND end_ns<?"
				params = append(params, w.hi)
			}
		}
		rows, err := tx.QueryContext(ctx, "SELECT scope,local_addr,peer,direction,end_ns,source,identity,coalesce(fingerprint,''),proto,coalesce(port,0),domain,service,bytes_decimal,"+diagramRole+" FROM "+table+sqlWhere, params...)
		if err != nil {
			return false, err
		}
		for rows.Next() {
			var k pair
			var dir, src, name, note, proto, domain, service, raw, role string
			var ns int64
			var port int
			if err := rows.Scan(&k.scope, &k.addr, &k.other, &dir, &ns, &src, &name, &note, &proto, &port, &domain, &service, &raw, &role); err != nil {
				rows.Close()
				return false, err
			}

			if ok, e := fold(k, dir, ns, src, name, note, proto, port, domain, service, raw, role); !ok || e != nil {
				rows.Close()
				return ok, e
			}
		}
		if err := rows.Err(); err != nil {
			return false, err
		}
		if err := rows.Close(); err != nil {
			return false, err
		}
	}
	out.InternetSummary = compact
	hk := slices.Collect(maps.Keys(hosts))
	less := func(a, b host) bool {
		if a.scope != b.scope {
			return a.scope < b.scope
		}
		return a.addr < b.addr
	}
	sort.Slice(hk, func(i, j int) bool { return less(hk[i], hk[j]) })
	for i, k := range hk {
		if i < q.HostOffset {
			continue
		}
		if i-q.HostOffset >= model.HostPage {
			out.MoreHosts = true
			break
		}
		if !endpoint(k.addr) {
			continue
		}
		v := hosts[k]
		h := model.LocalHost{Scope: k.scope, Address: k.addr, Name: v.name, Active: v.active, LastSeen: time.Unix(0, v.last).UTC()}
		if !v.conflict {
			h.MAC = v.mac
		}
		h.Icon, h.Evidence = localIcon(v.role, v.hint)
		hardwareHint(&h)
		out.Hosts = append(out.Hosts, h)
	}
	pk := slices.Collect(maps.Keys(links))
	sort.Slice(pk, func(i, j int) bool {
		a, b := pk[i], pk[j]
		x, y := links[a].priority, links[b].priority
		if x.Valid != y.Valid {
			return x.Valid
		}
		if x.Int64 != y.Int64 {
			return x.Int64 > y.Int64
		}
		if a.host != b.host {
			return less(a.host, b.host)
		}
		if a.other != b.other {
			return a.other < b.other
		}
		return !a.lan && b.lan
	})
	instant := func(v sql.NullInt64) *time.Time {
		if !v.Valid {
			return nil
		}
		t := time.Unix(0, v.Int64).UTC()
		return &t
	}
	for i, k := range pk {
		if i < q.PeerOffset {
			continue
		}
		if i-q.PeerOffset >= model.HostPage {
			out.MorePeers = true
			break
		}
		if !endpoint(k.addr) || !endpoint(k.other) {
			continue
		}
		l := links[k]
		p := model.LocalPeer{Scope: k.scope, Local: k.addr, Address: k.other, Internal: k.lan, LastSeen: *instant(l.last), In: instant(l.in), Out: instant(l.out), Hint: l.hint}
		if !k.lan {
			p.Shared = l.shared
			if !p.Shared {
				p.ObservedName = l.domain
			}
		}
		out.Peers = append(out.Peers, p)
	}
	sk := slices.Collect(maps.Keys(sites))
	sort.Slice(sk, func(i, j int) bool {
		a, b := sk[i], sk[j]
		if a.domain != b.domain {
			return a.domain < b.domain
		}
		return a.service < b.service
	})
	var totals siteTotals
	for _, k := range sk {
		totals.finish(sites[k], 40)
	}
	out.Usage = totals.result()
	missing.finish(out.Usage)
	return true, nil
}

// Use only fully contained saved intervals. Raw observations fill both
// partial edges and every missing or undecodable interval exactly once.
// Dimensions absent from the packed format always use the detailed path.
func diagramWindows(ctx context.Context, tx *sql.Tx, q model.LocalQuery, visit func(int64, detailRow) (bool, error)) ([]ipWindow, bool, error) {
	full := []ipWindow{{}}
	if q.From == nil || q.Country != "" || q.Domain != "" || q.Service != "" || q.Protocol != "" || q.Category != "" || q.Search != "" || q.Network != "" || q.Direction == "internal" || q.Direction == "unknown" {
		return full, false, nil
	}
	if q.Client != "" {
		if _, err := netip.ParseAddr(q.Client); err != nil {
			return full, false, nil
		}
	}
	lo, hi := q.From.UnixNano(), int64(math.MaxInt64)
	if q.To != nil {
		hi = q.To.UnixNano()
	}
	if lo < 0 || hi-lo < 10*minuteNS {
		return full, false, nil
	}
	rows, err := tx.QueryContext(ctx, detailWindow+" LIMIT 2880", q.Dataset, (lo+minuteNS-1)/minuteNS*60, hi/int64(time.Second))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var d detailDecoder
	gaps := make([]ipWindow, 0, 4)
	used := false
	for rows.Next() {
		var stamp, span int64
		var body []byte
		if err := rows.Scan(&stamp, &span, &body); err != nil {
			return nil, false, err
		}
		start, end := stamp*int64(time.Second), (stamp+span)*int64(time.Second)
		if start < lo || end <= start || end > hi {
			continue
		}
		raw, ok := d.read(body)
		if !ok || !d.decode(raw, "", "") {
			continue
		}
		if hi > end {
			gaps = append(gaps, ipWindow{end, hi})
		}
		hi = start
		used = true
		for _, r := range d.rows {
			if ok, e := visit(end, r); !ok || e != nil {
				return nil, false, e
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if !used {
		return full, false, nil
	}
	if hi > lo {
		gaps = append(gaps, ipWindow{lo, hi})
	}
	return gaps, true, nil
}
