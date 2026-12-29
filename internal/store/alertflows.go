package store

import (
	"context"
	"database/sql"
	"net"
	"strings"
	"time"
	"wirehound/internal/model"
)

// AlertFlows never broadens a missing observation to an address search.
func (st *Store) AlertFlows(ctx context.Context, dataset, id string) (model.AlertEvidence, error) {
	out := model.AlertEvidence{Flows: []model.LocalFlow{}}
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var src, dst, scope, proto string
	var anchor model.AlertAnchor
	var first, last int64
	var fingerprint, client string
	var source, epoch, obs sql.NullString
	var port sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT src,dst,scope,transport,service_port,coalesce(first_ns,at),at,source,epoch,obs,coalesce(rule,0),coalesce(revision,0) FROM signature LEFT JOIN alert_observation USING(dataset,id) WHERE dataset=? AND id=?`, dataset, id).Scan(&src, &dst, &scope, &proto, &port, &first, &last, &source, &epoch, &obs, &anchor.Rule, &anchor.Revision)
	if err != nil {
		return out, err
	}
	anchor.At = time.Unix(0, last).UTC()
	anchor.Scope = scope
	anchor.Source = src
	anchor.Destination = dst
	out.Event = &anchor
	anchor.Kind = "Unavailable"
	if anchor.Rule == 9900044 && strings.HasPrefix(id, "packet/behavior/") {
		out.Match = "Budget covers accumulated traffic across the selected addresses."
		return out, nil
	}
	if strings.HasPrefix(id, "packet/country/") {
		var peer string
		e := tx.QueryRowContext(ctx, "SELECT peer FROM country_detail WHERE dataset=? AND id=?", dataset, id).Scan(&peer)
		if e != nil && e != sql.ErrNoRows {
			return out, e
		}
		if peer != "" && (peer == dst || peer == src) {
			client := src
			if peer == src {
				client = dst
			}
			out.Context = &model.EndpointSelection{Peer: peer, Client: client, Scope: scope, At: time.Unix(0, last).UTC().Format(time.RFC3339Nano)}
		}
	}
	table := "contribution"
	where := " WHERE dataset=? AND scope=?"
	args := []any{dataset, scope}
	if strings.HasPrefix(id, "packet/behavior/") {
		out.Match = "Five-minute window · traffic between this device and the example peer"
		table = "traffic"
		where += " AND end_ns>=? AND end_ns<=? AND local_addr=? AND peer=? AND direction IN ('upload','download')"
		args = append(args, first, last, src, dst)
		if anchor.Rule == 9900041 {
			out.Match = "Port 22 traffic with this address in the last five minutes before the alert. Earlier transfers may also count."
			where += " AND proto='TCP' AND port=22"
		}
	} else if obs.Valid && strings.HasPrefix(id, "packet/upload/") {
		// Match the recorded TCP/22 peer even when the exact packet association has expired.
		out.Match = "Same SSH candidate · both directions · preceding 60 s"
		table = "traffic"
		where += " AND end_ns>=? AND end_ns<=? AND local_addr=? AND peer=? AND proto='TCP' AND port=22"
		args = append(args, first-int64(time.Minute), last, src, dst)
	} else if obs.Valid {
		out.Match = "Triggering observation"
		anchor.Kind = "Exact"
		// Only an exact retained observation can name the historical client.
		// Never substitute a current workspace name for this field.
		e := tx.QueryRowContext(ctx, "SELECT coalesce(identity,''),coalesce(fingerprint,''),local_addr FROM contribution WHERE dataset=? AND scope=? AND source=? AND epoch=? AND obs=?", dataset, scope, source.String, epoch.String, obs.String).Scan(&anchor.RecordedName, &fingerprint, &client)
		if e != nil && e != sql.ErrNoRows {
			return out, e
		}
		if strings.HasPrefix(id, "packet/upload/") {
			out.Match = "Threshold crossing only · 60 s across destinations"
		}
		where += " AND source=? AND epoch=? AND obs=?"
		args = append(args, source.String, epoch.String, obs.String)
	} else {
		if src == "" || dst == "" || strings.HasPrefix(id, "packet/mac/") || last < first || last-first > int64(5*time.Minute) {
			out.Match = "No flow association"
			return out, nil
		}
		out.Match = "Possible matches · endpoints and alert time ±2 s"
		table = "traffic"
		where += " AND end_ns>=? AND end_ns<=? AND ((direction IN ('upload','internal') AND local_addr=? AND peer=?) OR (direction='download' AND peer=? AND local_addr=?))"
		args = append(args, first-int64(2*time.Second), last+int64(2*time.Second), src, dst, src, dst)
		if strings.HasPrefix(id, "packet/upload/") {
			proto = "TCP"
			port = sql.NullInt64{Valid: true, Int64: 22}
		}
		if strings.HasPrefix(id, "packet/country/") {
			var domain string
			err = tx.QueryRowContext(ctx, "SELECT coalesce((SELECT domain FROM country_detail WHERE dataset=? AND id=?),'')", dataset, id).Scan(&domain)
			if err != nil {
				return out, err
			}
			if domain != "" {
				out.Match = "Country watch · same hostname, endpoints and recorded interval"
				where += " AND end_ns>=? AND end_ns<=? AND rtrim(domain,'.')=? COLLATE NOCASE"
				args = append(args, first, last, domain)
			}
		}
		if proto != "" {
			where += " AND proto=? COLLATE NOCASE"
			args = append(args, proto)
		}
		// Download port stores the remote source port, not the local destination.
		if port.Valid {
			if strings.HasPrefix(id, "packet/country/") {
				where += " AND port=?"
			} else {
				where += " AND (direction='download' OR port=?)"
			}
			args = append(args, port.Int64)
		}
	}
	page, err := flowPage(ctx, tx, model.LocalQuery{}, model.LocalSnapshot{Flows: out.Flows}, table, where, args)
	out.Flows, out.More = page.Flows, page.MoreFlows
	if len(out.Flows) == 0 {
		anchor.Kind = "Unavailable"
	} else if anchor.Kind != "Exact" {
		anchor.Kind = "Possible"
	}
	if err != nil || len(out.Flows) == 0 {
		return out, err
	}
	f := out.Flows[0]
	if f.Direction != "download" && f.Direction != "upload" {
		return out, nil
	}
	if client == "" {
		client = f.From
		if f.Direction == "download" {
			client = f.To
		}
	}
	if client == "" {
		return out, nil
	}
	// Cap each indexed direction before filtering by client. Optional context
	// must never hide the retained trigger when storage is busy.
	extra, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	if mac, _, _ := strings.Cut(fingerprint, " "); anchor.Kind == "Exact" && mac != "" && dataset == st.settings.ReceiverDataset {
		if hw, e := net.ParseMAC(mac); e == nil && len(hw) == 6 {
			prior := readDay(extra, st.reader, dataset, anchor.At.Truncate(24*time.Hour).Unix()-86400)
			if prior != nil && !prior.Partial && prior.Last-prior.First >= 72000 {
				d := prior.Devices[key(scope, client, mac)]
				if d != nil && !d.Limited && activeHours(d) >= 12 && d.Identity == key(scope, mac) {
					d.ProbableProviders = nil // outside the alert evidence
					out.Baseline = d
				}
			}
		}
	}
	for _, order := range []string{"DESC", "ASC"} {
		minAt, maxAt := last-int64(30*time.Minute), last
		if order == "ASC" {
			minAt, maxAt = last+1, last+int64(30*time.Minute)
		}
		rows, e := st.reader.QueryContext(extra, `SELECT at,id,coalesce(title,'Alert'),coalesce(rule,0),coalesce(revision,0),coalesce(dst,'') FROM
   (SELECT at,id,title,scope,src,dst,rule,revision FROM signature WHERE dataset=? AND at BETWEEN ? AND ? ORDER BY at `+order+` LIMIT 128)
   WHERE id!=? AND scope=? AND (src=? OR dst=?) LIMIT 8`, dataset, minAt, maxAt, id, scope, client, client)
		if e != nil {
			break
		}
		for rows.Next() {
			var n model.NearbyAlert
			var at, rule, revision int64
			var destination string
			if rows.Scan(&at, &n.ID, &n.Title, &rule, &revision, &destination) == nil {
				review := model.AlertReview{ID: n.ID}
				describeNotice(&review, rule, revision, "", destination, scope)
				if review.Headline != "" {
					n.Title = review.Headline
				}
				n.At = time.Unix(0, at).UTC()
				out.Nearby = append(out.Nearby, n)
			}
		}
		rows.Close()
	}
	return out, nil
}
