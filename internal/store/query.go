package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/capture"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

func (st *Store) Datasets(ctx context.Context) ([]string, error) {
	rows, err := st.reader.QueryContext(ctx, "SELECT id FROM dataset ORDER BY id LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// trafficSource runs inside the same read transaction as its consumers.
// Skip the union and its temporary sort only when the rollup time index
// proves that this interval contains no summary rows. SQL identifiers are
// fixed constants. User filters are always bound separately.
func trafficSource(ctx context.Context, tx *sql.Tx, f model.Filter) (string, error) {
	query := "SELECT EXISTS(SELECT 1 FROM rollup WHERE dataset=?"
	args := []any{f.Dataset}
	if f.From != nil {
		query += " AND end_ns>=?"
		args = append(args, f.From.UnixNano())
	}
	if f.To != nil {
		query += " AND end_ns<?"
		args = append(args, f.To.UnixNano())
	}
	var summarized bool
	if err := tx.QueryRowContext(ctx, query+")", args...).Scan(&summarized); err != nil {
		return "", err
	}
	if summarized {
		return "traffic", nil
	}
	return "contribution AS traffic", nil
}

// Classify each row once. Only explicit observations lose the port-hint suffix.
// A peer-level service annotation can also appear on unrelated TCP records.
// Normalize that impossible combination before building new privacy caches.
const siteService = "CASE WHEN service='WireGuard' AND proto IS NOT 'UDP' THEN 'Unknown' ELSE service END"

const protocolLayer = `CASE
 WHEN proto='UDP' AND instr(fingerprint,'QUIC SNI')>0 THEN 'QUIC'
 WHEN proto='TCP' AND instr(fingerprint,'HTTP Host')>0 THEN 'HTTP'
 WHEN proto='TCP' AND instr(fingerprint,'TLS SNI')>0 THEN 'TLS / HTTPS'
 WHEN proto='UDP' AND port=443 THEN 'QUIC ?'
 WHEN proto='TCP' AND port IN (443,8443) THEN 'HTTPS ?'
 WHEN proto='TCP' AND port IN (80,8080) THEN 'HTTP ?'
 WHEN proto='UDP' AND port=51820 THEN 'WireGuard ?'
 WHEN proto IN ('UDP','TCP') AND port=1194 THEN 'OpenVPN ?'
 WHEN proto IN ('UDP','TCP') AND port=53 THEN 'DNS ?'
 WHEN proto IN ('UDP','TCP') AND port=853 THEN 'Encrypted DNS ?'
 WHEN proto='TCP' AND port=22 THEN 'SSH ?'
 WHEN proto='UDP' AND port=123 THEN 'NTP ?'
 WHEN proto='UDP' AND port IN (500,4500) THEN 'IPsec ?'
 WHEN proto='TCP' AND port IN (25,465,587) THEN 'SMTP ?'
 WHEN proto='TCP' AND port IN (143,993) THEN 'IMAP ?'
 WHEN proto='TCP' AND port IN (110,995) THEN 'POP3 ?'
 WHEN proto='TCP' AND port IN (20,21) THEN 'FTP ?'
 WHEN proto='TCP' AND port=445 THEN 'SMB ?'
 WHEN proto='TCP' AND port IN (1883,8883) THEN 'MQTT ?'
 WHEN proto='TCP' AND port=554 THEN 'RTSP ?'
 WHEN proto='UDP' AND port=5353 THEN 'mDNS ?'
 WHEN proto='UDP' AND port=1900 THEN 'SSDP ?'
 WHEN proto='UDP' AND port IN (67,68) THEN 'DHCP ?'
 WHEN proto='UDP' AND port=161 THEN 'SNMP ?'
 WHEN proto IN ('UDP','TCP') AND port IN (3478,5349) THEN 'STUN / TURN ?'
 WHEN proto IN ('UDP','TCP') AND port IN (5060,5061) THEN 'SIP ?'
 WHEN proto IN ('UDP','TCP') AND port=3389 THEN 'RDP ?'
 ELSE proto END`

func (st *Store) Summary(ctx context.Context, f model.Filter) (s model.Summary, err error) {
	return st.summary(ctx, f, false, "")
}
func (st *Store) RollingSummary(ctx context.Context, f model.Filter) (model.Summary, error) {
	return st.summary(ctx, f, true, "")
}
func (st *Store) UsagePanel(ctx context.Context, f model.Filter, title string) (model.Summary, error) {
	return st.summary(ctx, f, false, title)
}
func (st *Store) summary(ctx context.Context, f model.Filter, inbox bool, title string) (s model.Summary, err error) {
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	s.Dataset = f.Dataset
	err = tx.QueryRowContext(ctx, "SELECT basis FROM dataset WHERE id=?", f.Dataset).Scan(&s.Basis)
	if errors.Is(err, sql.ErrNoRows) {
		return s, model.ErrDataset
	}
	if err != nil {
		return s, err
	}
	where := " WHERE dataset=?"
	args := []any{f.Dataset}
	if f.From != nil {
		where += " AND end_ns>=?"
		args = append(args, f.From.UnixNano())
	}
	if f.To != nil {
		where += " AND end_ns<?"
		args = append(args, f.To.UnixNano())
	}
	var first, last sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE disposition='baseline'),
 count(*) FILTER(WHERE disposition='quarantined'),count(*) FILTER(WHERE disposition='provisional'),
 count(*) FILTER(WHERE clock_uncertain),min(start_ns),max(end_ns) FROM receipt`+where, args...).Scan(&s.Receipts, &s.Baselines, &s.Quarantined, &s.Provisional, &s.ClockWarnings, &first, &last)
	if err != nil {
		return s, err
	}
	if first.Valid {
		s.First = time.Unix(0, first.Int64).UTC().Format(time.RFC3339Nano)
		s.Last = time.Unix(0, last.Int64).UTC().Format(time.RFC3339Nano)
	}
	extra, more := dimensions(f, "")
	where += extra
	args = append(args, more...)
	var expired, cut, width int64
	e := tx.QueryRowContext(ctx, "SELECT expired_until,detail_until,resolution FROM retention WHERE dataset=?", f.Dataset).Scan(&expired, &cut, &width)
	if e == nil {
		s.Retention = fmt.Sprintf("Detail from %s · older summaries at %s · expired before %s", time.Unix(0, cut).UTC().Format(time.RFC3339), time.Duration(width), time.Unix(0, expired).UTC().Format(time.RFC3339))
		if f.To != nil && f.To.UnixNano() <= expired {
			return s, model.ErrExpired
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return s, e
	}
	table, err := trafficSource(ctx, tx, f)
	if err != nil {
		return s, err
	}
	// Count distinct scoped local addresses, including both ends of LAN transfers.
	devices := `SELECT count(*),coalesce(min(addr),'') FROM (SELECT scope,local_addr AS addr FROM ` + table + where + ` AND direction!='unknown'
 UNION SELECT scope,peer FROM ` + table + where + ` AND direction='internal')`
	err = tx.QueryRowContext(ctx, devices, append(args, args...)...).Scan(&s.Devices, &s.Device)
	if err != nil {
		return s, err
	}
	if s.Devices != 1 {
		s.Device = ""
	}
	dims := []dimension{
		{title: "Devices", expr: "scope || ' · ' || local_addr"},
		{title: "Remote peers", expr: "peer"}, {title: "Protocols", expr: protocolLayer},
		{title: "Domains", expr: "domain"}, {title: "Locations", expr: "country"},
		{title: "Services", expr: "service"}, {title: "Categories", expr: "category"},
	}
	// The dashboard needs all usable names, including low-volume providers
	// below the ranking cutoff. Reuse the existing grouped domain pass.
	var privacy *overviewNames
	if title == "" && f.Dataset != "" && f.Dataset == st.settings.ReceiverDataset {
		privacy = &overviewNames{}
		if ads := st.monitor.ads.Load(); ads != nil {
			privacy.list = *ads
		}
		dims[3].observe = privacy.visit
	}
	rows, err := tx.QueryContext(ctx, "SELECT direction,bytes_decimal,packets_decimal,peer,domain,country,end_ns,scope || ' · ' || local_addr,"+protocolLayer+",service,category,proto IS 'UDP' FROM "+table+where+" ORDER BY end_ns DESC", args...)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	var unknown, unlocated big.Int
	var missing gaps
	var hours []model.Line
	var hour string
	var hourly big.Int
	var up, down, internal, unresolved, upPackets, downPackets, total big.Int
	s.Coverage = "complete"
	var feed string
	if e = tx.QueryRowContext(ctx, "SELECT stats FROM feed WHERE dataset=?", f.Dataset).Scan(&feed); e == nil {
		var st source.FeedStats
		if e = json.Unmarshal([]byte(feed), &st); e != nil {
			return s, e
		}
		s.Diagnostics = feed
		if st.Offload.Partial() || st.Missing+st.Sampled+st.SequenceGaps+st.Skew+st.Rejected+st.KernelDrops+st.QueueDrops > 0 {
			s.Coverage = "partial"
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return s, e
	}
	if s.Baselines+s.Quarantined+s.ClockWarnings > 0 {
		s.Coverage = "partial"
	}
	var bins [12]big.Int
	// Scan overwrites the row fields. Totals and groups copy the values they retain.
	s.PeerLabels = make(map[string]string)
	peerNames := make(map[string]string)
	var size, packets big.Int
	var bucket time.Time
	var dir, peer, domain, country, device, proto, service, category string
	var udp bool
	var ns int64
	var b, p string
	for rows.Next() {
		if err = rows.Scan(&dir, &b, &p, &peer, &domain, &country, &ns, &device, &proto, &service, &category, &udp); err != nil {
			return s, err
		}
		s.Settled++
		if _, ok := size.SetString(b, 10); !ok {
			return s, errors.New("invalid stored bytes")
		}
		if _, ok := packets.SetString(p, 10); !ok {
			return s, errors.New("invalid stored packets")
		}
		switch dir {
		case "upload":
			up.Add(&up, &size)
			upPackets.Add(&upPackets, &packets)
		case "download":
			down.Add(&down, &size)
			downPackets.Add(&downPackets, &packets)
		case "internal":
			internal.Add(&internal, &size)
			continue
		case "unknown":
			unresolved.Add(&unresolved, &size)
			s.Coverage = "partial"
			continue
		}
		if privacy != nil && udp && service == "WireGuard" {
			privacy.tunnel.Add(&privacy.tunnel, &size)
			if watchDomain(domain) != "" {
				privacy.tunnelNamed.Add(&privacy.tunnelNamed, &size)
				if !dims[3].overflow {
					dims[3].excludePeer(domain, dir, &size)
				}
			}
		}
		if f.From != nil {
			delta := time.Unix(0, ns).Sub(*f.From)
			if delta >= 0 && delta < time.Minute {
				j := delta / (5 * time.Second)
				bins[j].Add(&bins[j], &size)
			}
		}
		if _, seen := s.PeerLabels[peer]; !seen && len(s.PeerLabels) < 4096 || seen && domain != "Unknown" && peerNames[peer] != domain && peerNames[peer] != "*" {
			label := proto
			if service != "Unknown" {
				label = service
			}
			if domain != "Unknown" {
				if peerNames[peer] != "" {
					peerNames[peer] = "*"
					label = "Multiple domains"
				} else {
					peerNames[peer] = domain
					label = domain + " · " + label
				}
			}
			if country != "Unlocated" {
				label += " · " + country
			}
			s.PeerLabels[peer] = label
		}
		for i, name := range [...]string{device, peer, proto, domain, country, service, category} {
			if title == "" || dims[i].title == title {
				dims[i].add(name, dir, &size)
			}
		}
		if domain == "Unknown" {
			unknown.Add(&unknown, &size)
		}
		if country == "Unlocated" {
			unlocated.Add(&unlocated, &size)
			missing.add("", peer, &size)
		}
		key := time.Unix(0, ns).UTC().Truncate(time.Hour)
		if key != bucket {
			if hour != "" && len(hours) < 48 {
				hours = append(hours, model.Line{Label: hour, Detail: hourly.String()})
			}
			bucket = key
			hour = bucket.Format("2006-01-02 15:00 UTC")
			hourly.SetInt64(0)
		}
		hourly.Add(&hourly, &size)
		if s.Peer == "" {
			s.Peer = peer
		} else if s.Peer != peer {
			s.Peer = "Multiple peers"
		}
	}
	if err = rows.Err(); err != nil {
		return s, err
	}
	s.Upload = up.String()
	s.Download = down.String()
	s.Total = total.Add(&up, &down).String()
	s.Unknown = unknown.String()
	s.Unlocated = unlocated.String()
	s.MapTotals = mapTotals(dims[4].groups)
	var unresolvedPeers model.LocalUsage
	missing.finish(&unresolvedPeers)
	for _, g := range unresolvedPeers.Gaps[:min(4, len(unresolvedPeers.Gaps))] {
		label := s.PeerLabels[g.Destination]
		if ip, err := netip.ParseAddr(g.Destination); err == nil {
			if provider := appdb.Provider(ip); provider != "" {
				label = provider
			} else if ip.IsMulticast() {
				label = "Multicast"
			} else if ip.IsPrivate() {
				label = "Private address"
			}
		}
		s.UnlocatedPeers = append(s.UnlocatedPeers, model.Line{Label: label, Link: g.Destination, Detail: g.Bytes})
	}
	if hour != "" && len(hours) < 48 {
		hours = append(hours, model.Line{Label: hour, Detail: hourly.String()})
	}
	s.Timeline = hours
	for i := range bins {
		if bins[i].Sign() > 0 {
			s.Rates[i] = bins[i].String()
		}
	}
	s.UpPackets = upPackets.String()
	s.DownPackets = downPackets.String()
	s.Internal = internal.String()
	s.Unresolved = unresolved.String()
	var raw string
	err = tx.QueryRowContext(ctx, "SELECT stats FROM capture WHERE dataset=?", f.Dataset).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s, err
	}
	isCapture := err == nil
	if isCapture {
		var st capture.Stats
		if err = json.Unmarshal([]byte(raw), &st); err != nil {
			return s, err
		}
		if st.Unsupported+st.Malformed+st.Truncated+st.Fragments > 0 {
			s.Coverage = "partial"
		}
	}
	for i := range dims {
		if title != "" && dims[i].title != title {
			continue
		}
		r, e := dims[i].ranking(ctx, tx, where, args)
		if e != nil {
			return s, e
		}
		s.Rankings = append(s.Rankings, r)
	}
	if title != "" {
		return s, tx.Commit()
	}
	if privacy != nil {
		s.AdCheck = privacy.result()
	}
	if err = panels(ctx, tx, &s, f, table, where, args, inbox); err != nil {
		return s, err
	}
	return s, tx.Commit()
}
