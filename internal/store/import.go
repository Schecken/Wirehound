package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"wirehound/internal/accounting"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/source"
)

func networks(nets []netip.Prefix) string {
	list := make([]string, len(nets))
	for i, p := range nets {
		list[i] = p.String()
	}
	slices.Sort(list)
	b, _ := json.Marshal(slices.Compact(list))
	return string(b)
}

func (st *Store) Resume(ctx context.Context, dataset, digest string, nets []netip.Prefix) (source.Position, error) {
	pos := source.Position{Line: 1}
	var stored string
	err := st.db.QueryRowContext(ctx, "SELECT local_cidrs_json FROM dataset WHERE id=?", dataset).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return pos, nil
	}
	if err != nil {
		return pos, err
	}
	if stored != networks(nets) {
		return pos, errors.New("local CIDRs conflict with this dataset")
	}
	err = st.db.QueryRowContext(ctx, "SELECT next_offset,next_line FROM checkpoint WHERE dataset=? AND file_digest=?", dataset, digest).Scan(&pos.Offset, &pos.Line)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return pos, err
}

func (st *Store) Commit(ctx context.Context, b source.Batch) (source.Stats, error) {
	if b.Live {
		start := time.Now()
		defer func() {
			if time.Since(start) >= 80*time.Millisecond || len(b.Flows) >= 2048 {
				st.yieldUntil.Store(time.Now().Unix() + 15)
			}
		}()
	}
	var stats source.Stats
	if len(b.Flows) == 0 {
		return stats, errors.New("empty batch")
	}
	if err := st.reserve(); err != nil {
		return stats, err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer tx.Rollback()
	var captureDataset bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM capture WHERE dataset=?)", b.Dataset).Scan(&captureDataset); err != nil {
		return stats, err
	}
	if captureDataset {
		return stats, errors.New("capture datasets cannot accept NDJSON")
	}
	first := b.Flows[0]
	created, err := tx.ExecContext(ctx, `INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`, b.Dataset, networks(b.Networks), first.Source, first.Basis)
	if err != nil {
		return stats, err
	}
	if count, _ := created.RowsAffected(); count == 1 && b.Live {
		if _, err = tx.ExecContext(ctx, "INSERT INTO live VALUES(?,?)", b.Dataset, first.Scope); err != nil {
			return stats, err
		}
	}
	var liveScope string
	err = tx.QueryRowContext(ctx, "SELECT scope FROM live WHERE dataset=?", b.Dataset).Scan(&liveScope)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return stats, err
	}
	if (err == nil) != b.Live || b.Live && liveScope != first.Scope {
		return stats, errors.New("cannot mix live and offline datasets or change receiver scope")
	}
	var authority, basis, cidrs string
	if err = tx.QueryRowContext(ctx, "SELECT authority,basis,local_cidrs_json FROM dataset WHERE id=?", b.Dataset).Scan(&authority, &basis, &cidrs); err != nil {
		return stats, err
	}
	if cidrs != networks(b.Networks) {
		return stats, errors.New("dataset networks changed")
	}
	// Keep the primary dataset contract stable across opt-in secondary
	// monitors. The extra LAN affects only new direct observations.
	local := b.Networks
	if p := st.settings.GuestPrefix; p.IsValid() && b.Live && b.Dataset == st.settings.ReceiverDataset && authority == "interface/"+st.settings.MonitorInterface {
		local = append(slices.Clip(local), p)
	}
	writer, err := newFlowWriter(ctx, tx, b.Dataset)
	if err != nil {
		return stats, err
	}
	if b.Live {
		if b.Dataset == st.settings.ReceiverDataset {
			writer.activityDelta = make([]activityDelta, 0, min(len(b.Flows), 4096))
			if st.settings.MonitorInterface != "" && !writer.evidence && (st.settings.History.Rollup == 1 || st.settings.History.Rollup == 5) {
				writer.span = int64(st.settings.History.Rollup) * 60
				writer.bins = map[int64]protocolBin{}
			}
			writer.endpoint.rules = st.monitor.rules.Load()
			if a := st.monitor.ads.Load(); a != nil {
				writer.endpoint.ads = *a
			}
		}
		if err = writer.loadWatch(ctx, tx, b.Dataset); err != nil {
			return stats, err
		}
		writer.chart = minutes{}
		writer.hosts = make(map[rosterID]model.LocalHost)
	}
	for i, f := range b.Flows {
		line := b.Start.Line + int64(i)
		if f.Dataset != b.Dataset || f.Source != authority || f.Basis != basis {
			return stats, fmt.Errorf("line %d: cannot mix datasets, accounting sources or byte bases", line)
		}
		// Direct observations commonly have labels. Insert them together
		// with accounting data unless evidence already has precedence.
		writer.labels = nil
		writer.mac = ""
		writer.watchLabels = nil
		if i < len(b.Labels) {
			writer.mac = b.Labels[i].MAC
			writer.watchLabels = &b.Labels[i]
		}
		if i < len(b.Labels) && !writer.evidence {
			writer.labels = &b.Labels[i]
		}
		result, err := writer.apply(ctx, f, local)
		if err != nil {
			return stats, fmt.Errorf("line %d: %w", line, err)
		}
		switch result {
		case "duplicate":
			stats.Duplicates++
		case "accepted":
			stats.Accepted++
			if writer.evidence && i < len(b.Labels) {
				l := b.Labels[i]
				note := strings.TrimSpace(strings.Join([]string{l.MAC, l.Vendor, l.Reason, l.ASN}, " "))
				if note != "" || l.Name != "" || l.Domain != "" || l.Service != "" || l.Country != "" || l.Category != "" {
					_, err = tx.ExecContext(ctx, `UPDATE contribution SET identity=coalesce(nullif(identity,''),?),fingerprint=coalesce(nullif(fingerprint,''),?),domain=CASE WHEN domain='Unknown' THEN coalesce(nullif(?,''),domain) ELSE domain END, service=CASE WHEN service='Unknown' THEN coalesce(nullif(?,''),service) ELSE service END,country=CASE WHEN country='Unlocated' THEN coalesce(nullif(?,''),country) ELSE country END,category=CASE WHEN category='Unknown' THEN coalesce(nullif(?,''),category) ELSE category END WHERE dataset=? AND source=? AND epoch=? AND obs=?`, l.Name, note, l.Domain, l.Service, l.Country, l.Category, f.Dataset, f.Source, f.Epoch, f.ID)
					if err != nil {
						return stats, err
					}
				}
			}
		case "baseline":
			stats.Baselines++
		case "quarantined":
			stats.Quarantined++
		case "provisional":
			stats.Provisional++
		}
	}
	if b.Live && strings.HasPrefix(authority, "interface/") {
		if err = st.checkAddresses(ctx, tx, b.Dataset, writer.hosts); err != nil {
			return stats, err
		}
	}
	if err = writer.saveWatch(ctx, b.Dataset); err != nil {
		return stats, err
	}
	if err = writer.chart.save(ctx, tx, b.Dataset, st.settings.History.Days, st.settings.History.Rollup); err != nil {
		return stats, err
	}
	for _, alert := range b.Alerts {
		if !b.Live || alert.Flow < 0 || alert.Flow >= len(b.Flows) {
			return stats, errors.New("invalid packet alert association")
		}
		f := b.Flows[alert.Flow]
		inserted, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", b.Dataset, alert.ID, alert.At.UnixNano(), f.Scope, f.Src.String(), f.Dst.String(), alert.SID, alert.Rev, alert.Message, alert.Priority, "alert", "observed")
		if err != nil {
			return stats, err
		}
		if n, e := inserted.RowsAffected(); e != nil {
			return stats, e
		} else if n == 1 {
			if _, err = tx.ExecContext(ctx, "INSERT INTO alert_observation VALUES(?,?,?,?,?)", b.Dataset, alert.ID, f.Source, f.Epoch, f.ID); err != nil {
				return stats, err
			}
		}
	}
	if stats.Duplicates < len(b.Flows) {
		if _, err = tx.ExecContext(ctx, "UPDATE dataset SET revision=revision+1 WHERE id=?", b.Dataset); err != nil {
			return stats, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO checkpoint(dataset,file_digest,next_offset,next_line) VALUES(?,?,?,?)
 ON CONFLICT(dataset,file_digest) DO UPDATE SET next_offset=excluded.next_offset,next_line=excluded.next_line
 WHERE excluded.next_offset>checkpoint.next_offset`, b.Dataset, b.Digest, b.Next.Offset, b.Next.Line)
	if err != nil {
		return stats, err
	}
	finish, e := writer.saveEndpoints(ctx, st)
	if e != nil {
		return stats, e
	}
	err = st.addresses.commit(tx, b.Flows)
	if finish != nil {
		finish(err == nil)
	}
	if err == nil {
		st.book.observe(writer.activityDelta, writer.endpoint.ads, b.Dataset, len(b.Flows) > 4096)
		if len(writer.bins) > 0 {
			st.stream.merge(writer.bins)
		}
		if !b.Live {
			st.history.hour.epoch.Add(1)
		}
		for stamp := range writer.chart {
			st.history.hour.invalidate(stamp)
		}
	}
	if err == nil && len(writer.hosts) > 0 {
		st.roster.remember(b.Dataset, writer.hosts)
	}
	return stats, err
}

func decimal(n uint64) string { return strconv.FormatUint(n, 10) }

func previous(ctx context.Context, tx *sql.Tx, f model.Flow) (*accounting.Series, error) {
	var prev accounting.Series
	err := tx.QueryRowContext(ctx, `SELECT last_ns,bytes_decimal,packets_decimal,closed FROM series WHERE dataset=? AND series_key=?`, f.Dataset, f.SeriesKey()).Scan(&prev.End, &prev.Bytes, &prev.Packets, &prev.Closed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &prev, err
}

// Statement lifetime is tied to the transaction. Evidence cannot change
// between two rows in the same batch.
type flowWriter struct {
	activityDelta         []activityDelta
	bins                  map[int64]protocolBin
	span                  int64
	endpoint              contactBatch
	countries             map[string]bool
	mutes                 map[model.CountryMute]bool
	watchLabels           *passive.Labels
	matches               map[string]*countryEvent
	mac                   string
	hosts                 map[rosterID]model.LocalHost
	chart                 minutes
	labels                *passive.Labels
	attributed            *sql.Stmt
	tx                    *sql.Tx
	receipt, contribution *sql.Stmt
	evidence              bool
}

func newFlowWriter(ctx context.Context, tx *sql.Tx, id string) (*flowWriter, error) {
	w := &flowWriter{tx: tx}
	var err error
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM evidence WHERE dataset=?)", id).Scan(&w.evidence); err != nil {
		return nil, err
	}
	if w.receipt, err = tx.PrepareContext(ctx, `INSERT INTO receipt(dataset,source,epoch,obs,digest,start_ns,end_ns,clock_uncertain,disposition)
 VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(dataset,source,epoch,obs) DO NOTHING`); err != nil {
		return nil, err
	}
	if w.contribution, err = tx.PrepareContext(ctx, `INSERT INTO contribution(dataset,source,epoch,obs,scope,end_ns,local_addr,peer,direction,basis,bytes_decimal,packets_decimal,proto,port)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`); err != nil {
		return nil, err
	}
	return w, nil
}
func (w *flowWriter) apply(ctx context.Context, f model.Flow, nets []netip.Prefix) (string, error) {
	tx := w.tx
	hash := f.Digest()
	// The receipt's primary key already checks uniqueness. Only replays
	// need to fetch the original digest. Measure has no side effects.
	var err error
	var prev *accounting.Series
	if f.Counter == "cumulative" {
		prev, err = previous(ctx, tx, f)
		if err != nil {
			return "", err
		}
	}
	d := accounting.Measure(f, prev)
	result, err := w.receipt.ExecContext(ctx, f.Dataset, f.Source, f.Epoch, f.ID, hash, f.Start.UnixNano(), f.End.UnixNano(), f.Received.Before(f.End), d.Disposition)
	if err != nil {
		return "", err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if inserted == 0 {
		var saved string
		if err := tx.QueryRowContext(ctx, `SELECT digest FROM receipt WHERE dataset=? AND source=? AND epoch=? AND obs=?`, f.Dataset, f.Source, f.Epoch, f.ID).Scan(&saved); err != nil {
			return "", err
		}
		if saved != hash {
			return "", errors.New("observation identity conflict")
		}
		return "duplicate", nil
	}
	if n := d.Next; n != nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO series(dataset,series_key,last_ns,bytes_decimal,packets_decimal,closed) VALUES(?,?,?,?,?,?)
 ON CONFLICT(dataset,series_key) DO UPDATE SET last_ns=excluded.last_ns,bytes_decimal=excluded.bytes_decimal,packets_decimal=excluded.packets_decimal,closed=excluded.closed`, f.Dataset, f.SeriesKey(), n.End, decimal(n.Bytes), decimal(n.Packets), n.Closed)
		if err != nil {
			return "", err
		}
	}
	if d.Disposition == "accepted" {
		dir, local, peer := accounting.Direction(f, nets)
		if w.chart != nil {
			w.chart.add(f.End, dir, d.Bytes)
			if w.hosts != nil && dir != "unknown" {
				add := func(ip string, l *passive.Labels) {
					k := rosterID{f.Scope, ip}
					h := w.hosts[k]
					if h.LastSeen.After(f.End) {
						return
					}
					h.Scope, h.Address, h.LastSeen = f.Scope, ip, f.End
					h.Icon, h.Evidence = "device", "Earlier observation"
					if ip == local && w.mac != "" && h.MAC != w.mac {
						h.MAC = w.mac
						h.Name = ""
					}
					if l != nil {
						if l.Name != "" {
							h.Name = l.Name
						}
					}
					w.hosts[k] = h
				}
				add(local, w.labels)
				if dir == "internal" {
					add(peer, nil)
				}
			}
		}
		port := f.DstPort
		if dir == "download" {
			port = f.SrcPort
		}
		proto := map[uint8]string{6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6", 132: "SCTP"}[f.Protocol]
		if proto == "" {
			proto = fmt.Sprintf("IP %d", f.Protocol)
		}
		if strings.HasPrefix(f.Source, "interface/") && (dir == "upload" || dir == "download") && w.labels != nil && w.labels.Service == "" && w.labels.Domain == "" && port != nil {
			copy := *w.labels
			copy.Service = portHint(proto, *port)
			w.labels = &copy
		}
		if w.bins != nil && (dir == "upload" || dir == "download") {
			stamp := f.End.Unix() / w.span * w.span
			if w.bins[stamp] == nil && len(w.bins) < 4 {
				w.bins[stamp] = protocolBin{}
			}
			if bin := w.bins[stamp]; bin != nil {
				var p uint16
				if port != nil {
					p = *port
				}
				var reason string
				if w.labels != nil {
					reason = w.labels.Reason
				}
				label := layer(proto, p, reason)
				v := bin[label]
				if dir == "upload" {
					v.up += d.Bytes
				} else {
					v.down += d.Bytes
				}
				bin[label] = v
			}
		}
		if w.activityDelta != nil && (dir == "upload" || dir == "download") && len(w.activityDelta) < 4096 {
			a := activityDelta{at: f.End.Unix(), scope: f.Scope, ip: local, peer: peer, mac: w.mac, proto: proto, size: d.Bytes, upload: dir == "upload"}
			if port != nil {
				a.port = *port
			}
			if l := w.labels; l != nil {
				a.name = l.Name
				a.country = l.Country
				a.domain = l.Domain
				a.app = l.Service
				a.reason = l.Reason
			}
			w.activityDelta = append(w.activityDelta, a)
		}
		w.watchPeer(f, peer, dir, proto, port)
		if l := w.labels; l != nil && *l != (passive.Labels{}) {
			if w.attributed == nil {
				w.attributed, err = tx.PrepareContext(ctx, `INSERT INTO contribution(dataset,source,epoch,obs,scope,end_ns,local_addr,peer,direction,basis,bytes_decimal,packets_decimal,proto,port,identity,fingerprint,domain,service,country,category)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,coalesce(nullif(?,''),'Unknown'),coalesce(nullif(?,''),'Unknown'),coalesce(nullif(?,''),'Unlocated'),coalesce(nullif(?,''),'Unknown'))`)
				if err != nil {
					return "", err
				}
			}
			note := strings.TrimSpace(strings.Join([]string{l.MAC, l.Vendor, l.Reason, l.ASN}, " "))
			_, err = w.attributed.ExecContext(ctx, f.Dataset, f.Source, f.Epoch, f.ID, f.Scope, f.End.UnixNano(), local, peer, dir, f.Basis, decimal(d.Bytes), decimal(d.Packets), proto, port, l.Name, note, l.Domain, l.Service, l.Country, l.Category)
		} else {
			_, err = w.contribution.ExecContext(ctx, f.Dataset, f.Source, f.Epoch, f.ID, f.Scope, f.End.UnixNano(), local, peer, dir, f.Basis, decimal(d.Bytes), decimal(d.Packets), proto, port)
		}
		if err == nil && w.evidence {
			err = annotate(ctx, tx, f.Dataset, "AND source=? AND epoch=? AND obs=?", f.Source, f.Epoch, f.ID)
		}
	}
	return d.Disposition, err
}

// Transport is evidence of a port, never proof of content or a specific site.
func portHint(proto string, port uint16) string {
	hint := ""
	switch port {
	case 443:
		if proto == "UDP" {
			hint = "QUIC"
		} else if proto == "TCP" {
			hint = "HTTPS"
		}
	case 80:
		hint = "HTTP"
	case 53:
		hint = "DNS"
	case 853:
		hint = "Encrypted DNS"
	case 123:
		hint = "NTP"
	case 22:
		hint = "SSH"
	case 993:
		hint = "IMAP"
	case 587, 465:
		hint = "Mail"
	case 51820:
		hint = "WireGuard"
	case 1194:
		hint = "OpenVPN"
	case 554:
		hint = "RTSP"
	}
	if hint != "" {
		return fmt.Sprintf("%s · %s %d?", hint, proto, port)
	}
	if port > 1023 {
		return proto
	}
	return fmt.Sprintf("%s %d", proto, port)
}
