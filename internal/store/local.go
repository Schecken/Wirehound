package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"time"
	"wirehound/internal/model"
)

const diagramRole = `CASE WHEN instr(fingerprint,'mDNS · printer')>0 THEN 'mDNS printer'
 WHEN instr(fingerprint,'mDNS · server')>0 THEN 'mDNS server'
 WHEN instr(fingerprint,'mDNS · display')>0 THEN 'mDNS display'
 WHEN instr(fingerprint,'Athar ·')>0 THEN service
 WHEN instr(fingerprint,'configured device')>0 THEN category
 WHEN instr(fingerprint,' LAN printer')>0 THEN 'LAN printer'
 WHEN instr(fingerprint,' LAN camera')>0 THEN 'LAN camera'
 WHEN instr(fingerprint,' LAN server')>0 THEN 'LAN server'
 WHEN instr(fingerprint,' LAN display')>0 THEN 'LAN display'
 WHEN domain='windowsupdate.com' OR domain LIKE '%.windowsupdate.com' OR domain LIKE '%.update.microsoft.com' THEN 'Endpoint computer'
 WHEN domain='device.roku.com' OR domain LIKE '%.device.roku.com' THEN 'Endpoint tv'
 WHEN domain LIKE '%.prod.dl.playstation.net' THEN 'Endpoint console'
 ELSE '' END`

// Local reads both panes in the same snapshot. Endpoint expansion is only
// for the host list. A LAN transfer still appears exactly once in Flows.
func (st *Store) Local(ctx context.Context, q model.LocalQuery) (out model.LocalSnapshot, err error) {
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var expired sql.NullInt64
	var prefixes string
	err = tx.QueryRowContext(ctx, `SELECT expired_until,local_cidrs_json FROM dataset LEFT JOIN retention ON retention.dataset=dataset.id WHERE id=?`, q.Dataset).Scan(&expired, &prefixes)
	if errors.Is(err, sql.ErrNoRows) {
		return out, model.ErrDataset
	}
	if err != nil {
		return out, err
	}
	if expired.Valid && q.To != nil && q.To.UnixNano() <= expired.Int64 {
		return out, model.ErrExpired
	}
	var networks []netip.Prefix
	if err = json.Unmarshal([]byte(prefixes), &networks); err != nil {
		return out, err
	}
	if p := st.settings.GuestPrefix; p.IsValid() && q.Dataset == st.settings.ReceiverDataset {
		networks = append(networks, p)
	}
	broadcast := map[string]bool{"255.255.255.255": true}
	for _, prefix := range networks {
		if prefix.Addr().Is4() && prefix.Bits() < 31 {
			a := prefix.Masked().Addr().As4()
			binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])|(^uint32(0)>>prefix.Bits()))
			broadcast[netip.AddrFrom4(a).String()] = true
		}
	}
	endpoint := func(s string) bool {
		addr, e := netip.ParseAddr(s)
		return e == nil && !broadcast[s] && !addr.IsMulticast() && !addr.IsUnspecified()
	}
	out.Hosts = []model.LocalHost{}
	out.Peers = []model.LocalPeer{}
	out.Flows = []model.LocalFlow{}
	table, err := trafficSource(ctx, tx, q.Filter)
	if err != nil {
		return out, err
	}
	where := " WHERE dataset=? AND direction!='unknown'"
	args := []any{q.Dataset}
	if q.From != nil {
		where += " AND end_ns>=?"
		args = append(args, q.From.UnixNano())
	}
	if q.To != nil {
		where += " AND end_ns<?"
		args = append(args, q.To.UnixNano())
	}
	if q.RemoteOnly || q.Layout == "services" {
		where += " AND direction!='internal'"
	}
	extra, values := dimensions(q.Filter, "")
	where += extra
	args = append(args, values...)
	// Historical flow pages need only the requested rows and the final
	// minute of profile data. Avoid regrouping a day of hosts and peers.
	if q.Layout == "flows" {
		where, args = filterHost(q, where, args)
		where, args = filterPeer(q, where, args)
		return flowPage(ctx, tx, q, out, table, where, args)
	}
	if q.Layout == "wires" && q.DiagramAt.IsZero() && (q.From != nil || q.To != nil) {
		ok, e := historicalDiagram(ctx, tx, q, table, where, args, endpoint, &out)
		if e != nil {
			return out, e
		}
		if ok {
			where, args = filterHost(q, where, args)
			where, args = filterPeer(q, where, args)
			return flowPage(ctx, tx, q, out, table, where, args)
		}
	}
	// Keep the most recent observation independent of role evidence. A
	// remote service category alone says nothing about the local device.
	hosts := `SELECT scope,addr,max(identity),max(end_ns),max(CASE WHEN source!='summary' THEN end_ns END),
 max(role),max(hint),coalesce(min(mac),''),coalesce(max(mac),'') FROM (
 SELECT scope,local_addr AS addr,identity,end_ns,source,
 CASE WHEN source LIKE 'interface/%' AND substr(fingerprint,3,1)=':' THEN substr(fingerprint,1,17) END AS mac,
 ` + diagramRole + ` AS role,
 CASE WHEN instr(fingerprint,'DHCP · self-reported')>0 OR instr(fingerprint,'mDNS · hostname')>0 THEN identity ELSE '' END AS hint FROM ` + table + where +
		` UNION ALL SELECT scope,peer,'',end_ns,source,NULL,CASE WHEN proto='TCP' AND port IN (631,9100) THEN 'LAN printer'
 WHEN proto='TCP' AND port=554 THEN 'LAN camera'
 WHEN proto='TCP' AND port IN (445,2049) THEN 'LAN server'
 WHEN proto='TCP' AND port IN (8008,8009) THEN 'LAN display'
 ELSE '' END,'' FROM ` + table + where +
		` AND direction='internal') GROUP BY scope,addr ORDER BY scope,addr LIMIT ? OFFSET ?`
	both := append([]any{}, args...)
	both = append(both, args...)
	rows, err := tx.QueryContext(ctx, hosts, append(both, model.HostPage+1, q.HostOffset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		if i == model.HostPage {
			out.MoreHosts = true
			break
		}
		var h model.LocalHost
		var ns int64
		var detail sql.NullInt64
		var role, hint, low, high string
		if err = rows.Scan(&h.Scope, &h.Address, &h.Name, &ns, &detail, &role, &hint, &low, &high); err != nil {
			return out, err
		}
		if !endpoint(h.Address) {
			continue
		}
		if low == high {
			h.MAC = low
		}
		h.Active = detail.Valid && detail.Int64 == ns
		h.Icon, h.Evidence = localIcon(role, hint)
		hardwareHint(&h)
		h.LastSeen = time.Unix(0, ns).UTC()
		out.Hosts = append(out.Hosts, h)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if err = rows.Close(); err != nil {
		return out, err
	}
	if !q.DiagramAt.IsZero() {
		st.roster.merge(q.Dataset, q.DiagramAt, q.HostOffset, &out, endpoint)
	}
	if q.Layout == "devices" {
		if err = localUsage(ctx, tx, table, where, args, &out, true); err != nil {
			return out, err
		}
	}
	// Wires keeps the topology independent of selection. Only the flow
	// inspector narrows to the chosen endpoint or pair.
	graphWhere, graphArgs := where, args
	if !q.DiagramAt.IsZero() && q.Layout == "wires" {
		if err = liveTunnels(ctx, tx, q, &out); err != nil {
			return out, err
		}
	}
	where, args = filterHost(q, where, args)
	// Normalize a selected receiving LAN peer without reversing Internet
	// traffic or merging conversations across scopes. No port identifies a
	// VPN with certainty. Ordinary TLS on 443 is never treated as a tunnel.
	graphFocus := q.Focus
	order := "max(end_ns) DESC,lan,scope,endpoint,other"
	if q.Layout == "wires" {
		graphFocus = ""
		// Prioritize recent incoming tunnel candidates before applying the peer page limit.
		order = `max(CASE WHEN inbound AND NOT lan AND (port IN (1194,51820,500,4500)
          OR other GLOB '10.*' OR other GLOB '192.168.*' OR other GLOB '172.1[6-9].*'
          OR other GLOB '172.2[0-9].*' OR other GLOB '172.3[01].*') THEN end_ns END) DESC,scope,endpoint,other,lan`
	} else {
		graphWhere, graphArgs = where, args
	}
	pair := `SELECT scope, CASE WHEN direction='internal' AND peer=? THEN peer ELSE local_addr END AS endpoint,
 CASE WHEN direction='internal' AND peer=? THEN local_addr ELSE peer END AS other,
 direction='internal' AS lan, direction='download' OR (direction='internal' AND peer=?) AS inbound,
 end_ns,source,proto,port,NULLIF(NULLIF(domain,'Unknown'),'') AS observed FROM ` + table + graphWhere
	peerSQL := `SELECT scope,endpoint,other,lan,max(end_ns),
 max(CASE WHEN NOT inbound AND source!='summary' THEN end_ns END),
 max(CASE WHEN inbound AND source!='summary' THEN end_ns END),
 max(CASE WHEN proto='UDP' AND port=51820 THEN 'UDP 51820 · possible WireGuard'
 WHEN proto IN ('UDP','TCP') AND port=1194 THEN proto||' 1194 · possible OpenVPN'
 WHEN proto='UDP' AND port IN (500,4500) THEN 'UDP '||port||' · possible IPsec'
 ELSE '' END), coalesce(min(observed),''),coalesce(max(observed),'') FROM (` + pair + `) GROUP BY scope,endpoint,other,lan
 ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	peerArgs := append([]any{graphFocus, graphFocus, graphFocus}, graphArgs...)
	rows, err = tx.QueryContext(ctx, peerSQL, append(peerArgs, model.HostPage+1, q.PeerOffset)...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		if i == model.HostPage {
			out.MorePeers = true
			break
		}
		var p model.LocalPeer
		var ns int64
		var sent, received sql.NullInt64
		var first, last string
		if err = rows.Scan(&p.Scope, &p.Local, &p.Address, &p.Internal, &ns, &sent, &received, &p.Hint, &first, &last); err != nil {
			return out, err
		}
		if !endpoint(p.Address) || !endpoint(p.Local) {
			continue
		}
		if !p.Internal {
			p.Shared = first != last
			if !p.Shared {
				p.ObservedName = first
			}
		}
		p.LastSeen = time.Unix(0, ns).UTC()
		if sent.Valid {
			t := time.Unix(0, sent.Int64).UTC()
			p.Out = &t
		}
		if received.Valid {
			t := time.Unix(0, received.Int64).UTC()
			p.In = &t
		}
		out.Peers = append(out.Peers, p)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if err = rows.Close(); err != nil {
		return out, err
	}
	where, args = filterPeer(q, where, args)
	if q.Layout == "services" || q.Layout == "wires" || q.Focus != "" {
		if err = localUsage(ctx, tx, table, where, args, &out, false); err != nil {
			return out, err
		}
	}
	return flowPage(ctx, tx, q, out, table, where, args)
}

func filterHost(q model.LocalQuery, where string, args []any) (string, []any) {
	if q.Focus != "" {
		where += " AND scope=? AND (local_addr=? OR (direction='internal' AND peer=?))"
		args = append(args, q.Zone, q.Focus, q.Focus)
	}
	return where, args
}

func filterPeer(q model.LocalQuery, where string, args []any) (string, []any) {
	if q.Peer != "" {
		where += " AND ((local_addr=? AND peer=?) OR (direction='internal' AND local_addr=? AND peer=?))"
		args = append(args, q.Focus, q.Peer, q.Peer, q.Focus)
	}
	return where, args
}

func flowPage(ctx context.Context, tx *sql.Tx, q model.LocalQuery, out model.LocalSnapshot, table, where string, args []any) (model.LocalSnapshot, error) {
	var err error
	if !q.ProfileEnd.IsZero() {
		out.Profile, err = profile(ctx, tx, table, where, args, q)
		if err != nil {
			return out, err
		}
	}
	// Bound each side of the history union before sorting the combined page.
	if table == "traffic" {
		part := func(name string) string {
			return "SELECT * FROM (SELECT * FROM " + name + " AS traffic" + where + " ORDER BY end_ns DESC,obs,source,epoch LIMIT ?)"
		}
		table = "(" + part("contribution") + " UNION ALL " + part("rollup") + ") AS traffic"
		where = ""
		args = append(args, q.FlowOffset+model.FlowPage+1)
		args = append(args, args...)
	}
	// Apply the limit before joining optional packet metadata.
	flows := `SELECT local_addr,peer,scope,direction,proto,port,bytes_decimal,packets_decimal,domain,service,category,end_ns,source='summary',obs,coalesce(fingerprint,''),country,` + protocolLayer + ` FROM ` + table + where +
		` ORDER BY end_ns DESC,obs,source,epoch LIMIT ? OFFSET ?`
	if q.Inspect {
		flows = `SELECT page.*,f.ordinal,f.device,f.conversation FROM (` + flows + `) page LEFT JOIN frame f ON f.dataset=? AND f.obs=page.obs ORDER BY page.end_ns DESC,page.obs`
	}
	args = append(args, model.FlowPage+1, q.FlowOffset)
	if q.Inspect {
		args = append(args, q.Dataset)
	}
	rows, err := tx.QueryContext(ctx, flows, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(out.Flows) == model.FlowPage {
			out.MoreFlows = true
			break
		}
		var f model.LocalFlow
		var ns int64
		var obs, note string
		var number sql.NullInt64
		var device, conv sql.NullString
		dest := []any{&f.From, &f.To, &f.Scope, &f.Direction, &f.Protocol, &f.Port, &f.Bytes, &f.Packets, &f.Domain, &f.Service, &f.Category, &ns, &f.Summary, &obs, &note, &f.Country, &f.ApplicationProtocol}
		if q.Inspect {
			dest = append(dest, &number, &device, &conv)
		}
		if err = rows.Scan(dest...); err != nil {
			return out, err
		}
		if number.Valid {
			f.Frame = &model.LocalFrame{Number: int(number.Int64), Device: device.String, Conversation: conv.String}
		}
		if f.Direction == "download" {
			f.From, f.To = f.To, f.From
		}
		f.Evidence = appEvidence(note, f.Service, f.Domain)
		f.Method, f.Confidence = identification(note, f.Service, f.Domain)
		f.Activity = activity(f)
		if (out.Profile != nil || q.Layout == "flows") && f.Direction != "internal" {
			port := -1
			if f.Port != nil {
				port = int(*f.Port)
			}
			f.ProfileType = profileType(f.Category, f.Service, f.Domain, port)
		}
		f.End = time.Unix(0, ns).UTC()
		out.Flows = append(out.Flows, f)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// Use only the last minute of detailed UDP records. A matched service and
// traffic in both directions must belong to the same remote socket. Keep
// these separate from accounting and from the paged list of IP pairs.
func liveTunnels(ctx context.Context, tx *sql.Tx, q model.LocalQuery, out *model.LocalSnapshot) error {
	rows, err := tx.QueryContext(ctx, `SELECT scope,local_addr,peer,port,max(end_ns),
 min(max(CASE WHEN direction='upload' THEN end_ns END),
     max(CASE WHEN direction='download' THEN end_ns END),
     max(CASE WHEN service='WireGuard' THEN end_ns END)) AS evidence
 FROM contribution INDEXED BY contribution_window WHERE dataset=? AND end_ns>? AND end_ns<=?
 AND direction IN ('download','upload') AND source!='summary' AND proto='UDP' AND port BETWEEN 1 AND 65535
 GROUP BY scope,local_addr,peer,port HAVING evidence IS NOT NULL
 ORDER BY evidence DESC,scope,local_addr,peer,port LIMIT 33`, q.Dataset, q.DiagramAt.Add(-time.Minute).UnixNano(), q.DiagramAt.UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if len(out.WireGuard) == 32 {
			out.MoreTunnels = true
			break
		}
		var t model.Tunnel
		var ns, evidence int64
		if err := rows.Scan(&t.Scope, &t.Local, &t.Address, &t.Port, &ns, &evidence); err != nil {
			return err
		}
		t.LastSeen = time.Unix(0, ns).UTC()
		t.Until = time.Unix(0, evidence).UTC().Add(time.Minute)
		out.WireGuard = append(out.WireGuard, t)
	}
	return rows.Err()
}
