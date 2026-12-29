package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"wirehound/internal/model"
)

var watchCode = regexp.MustCompile("^[A-Z]{2}$")
var watchName = regexp.MustCompile("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")

func watchDomain(name string) string {
	if len(name) > 254 || !strings.Contains(name, ".") {
		return ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > 253 || !watchName.MatchString(name) {
		return ""
	}
	return name
}

func (st *Store) SetCountryMute(ctx context.Context, dataset, code, target, action string) error {
	if !model.ValidID(dataset) || !watchCode.MatchString(code) {
		return errors.New("invalid country")
	}
	if ip, e := netip.ParseAddr(target); e == nil && ip.Zone() == "" {
		target = ip.String()
	} else if target = watchDomain(target); target == "" {
		return errors.New("expected exact hostname or IP")
	}
	if action == "restore" {
		_, err := st.db.ExecContext(ctx, "DELETE FROM country_mute WHERE dataset=? AND code=? AND target=?", dataset, code, target)
		return err
	}
	if action != "mute" {
		return errors.New("invalid action")
	}
	_, err := st.db.ExecContext(ctx, `INSERT OR IGNORE INTO country_mute SELECT ?,?,? WHERE (SELECT count(*) FROM country_mute WHERE dataset=?)<128`, dataset, code, target, dataset)
	if err != nil {
		return err
	}
	var ok int
	return st.db.QueryRowContext(ctx, "SELECT 1 FROM country_mute WHERE dataset=? AND code=? AND target=?", dataset, code, target).Scan(&ok)
}

func readMutes(ctx context.Context, tx *sql.Tx, dataset string) (out []model.CountryMute, err error) {
	rows, err := tx.QueryContext(ctx, "SELECT code,target FROM country_mute WHERE dataset=? ORDER BY code,target", dataset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m model.CountryMute
		if err = rows.Scan(&m.Code, &m.Target); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

const watchJoin = " FROM signature a LEFT JOIN alert_review r ON r.dataset=a.dataset AND r.id=a.id "
const watchOnly = " AND a.id GLOB 'packet/country/*' "
const watchVersion = "max(a.at)||'/'||count(*)||'/'||sum(a.hits)"

func countryCards(ctx context.Context, tx *sql.Tx, s *model.Summary, dataset, where string, args []any, mode string) error {
	// The newest matching record supplies context for the card. Break ties
	// by ID in the same order as CountryEvents, including in History.
	rows, err := tx.QueryContext(ctx, "SELECT a.title,count(*),sum(a.hits),max(a.at),substr(max(printf('%020d',a.at)||a.id),21),"+watchVersion+",max(q.token IS NOT NULL)"+watchJoin+quietJoin+where+watchOnly+" GROUP BY a.title ORDER BY max(a.at) DESC,a.title", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var lookup appLookup
	for rows.Next() {
		var title, version, id string
		var hidden bool
		var n, hits, last int64
		if err = rows.Scan(&title, &n, &hits, &last, &id, &version, &hidden); err != nil {
			return err
		}
		code := strings.TrimPrefix(title, "Country watch · ")
		if !watchCode.MatchString(code) {
			continue
		}
		s.Alerts = append(s.Alerts, model.Line{Label: title, Detail: fmt.Sprintf("%d matches · %d records · latest %s", hits, n, time.Unix(0, last).UTC().Format(time.RFC3339))})
		s.AlertKeys = append(s.AlertKeys, "")
		review := model.AlertReview{Country: code, ID: "country/" + code, Version: version, State: mode}
		if hidden {
			review.State = "hidden"
		} else {
			review.CanHide = mode == "open"
		}
		if len(s.Reviews) < 25 {
			event := model.CountryEvent{Last: time.Unix(0, last).UTC().Format(time.RFC3339Nano)}
			if tx.QueryRowContext(ctx, `SELECT a.src,a.dst,a.scope,d.peer,d.domain FROM signature a JOIN country_detail d ON d.dataset=a.dataset AND d.id=a.id WHERE a.dataset=? AND a.id=?`, dataset, id).Scan(&event.Src, &event.Dst, &event.Scope, &event.Peer, &event.Domain) == nil {
				review.Peer = event.Peer
				review.Estimate = lookup.estimate(ctx, tx, dataset, event)
				if event.Peer == event.Src || event.Peer == event.Dst {
					client := event.Src
					if event.Src == event.Peer {
						client = event.Dst
					}
					review.Brief = s.Alerts[len(s.Alerts)-1].Detail + " · " + client
				}
			}
		}
		s.Reviews = append(s.Reviews, review)
	}
	return rows.Err()
}

// Only review the bucket shown. A new match invalidates the displayed version.
func (st *Store) reviewCountry(ctx context.Context, dataset, code, state, version string) error {
	if !watchCode.MatchString(code) || state != "open" && state != "archived" && state != "acknowledged" {
		return errors.New("invalid review")
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	where := " WHERE a.dataset=? AND a.title=?" + watchOnly
	title := "Country watch · " + code
	filter := " AND r.state IS NULL"
	if state == "open" {
		filter = " AND r.state IS NOT NULL"
	}
	var current string
	if err = tx.QueryRowContext(ctx, "SELECT "+watchVersion+watchJoin+where+filter, dataset, title).Scan(&current); err != nil || current != version {
		return errors.New("country alerts changed")
	}
	if state == "open" {
		_, err = tx.ExecContext(ctx, "DELETE FROM alert_review WHERE dataset=? AND id IN (SELECT a.id FROM signature a"+where+")", dataset, dataset, title)
	} else {
		_, err = tx.ExecContext(ctx, "INSERT INTO alert_review SELECT a.dataset,a.id,a.at,a.hits,?"+watchJoin+where+filter, state, dataset, title)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (st *Store) CountryEvents(ctx context.Context, dataset, code, cursor string) (p model.CountryPage, err error) {
	if !model.ValidID(dataset) || code != "" && !watchCode.MatchString(code) {
		return p, errors.New("invalid country")
	}
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	p.Mutes, err = readMutes(ctx, tx, dataset)
	if err != nil || code == "" {
		return p, err
	}
	args := []any{dataset, "Country watch · " + code}
	where := " WHERE a.dataset=? AND a.title=?" + watchOnly
	if cursor != "" {
		raw, id, ok := strings.Cut(cursor, "/")
		ns, e := strconv.ParseInt(raw, 10, 64)
		if !ok || e != nil || len(id) > 512 || !strings.HasPrefix(id, "packet/country/") {
			return p, errors.New("invalid cursor")
		}
		where += " AND (a.at,a.id)<(?,?)"
		args = append(args, ns, id)
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.id,a.at,coalesce(a.first_ns,a.at),a.scope,a.src,a.dst,a.transport,a.service_port,a.hits,`+alertState+`,coalesce(d.peer,''),coalesce(d.domain,'')`+watchJoin+quietJoin+" LEFT JOIN country_detail d ON d.dataset=a.dataset AND d.id=a.id"+where+" ORDER BY a.at DESC,a.id DESC LIMIT 26", args...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	var lastCursor string
	for rows.Next() {
		if len(p.Events) == 25 {
			p.Next = lastCursor
			break
		}
		var v model.CountryEvent
		var first, last int64
		if err = rows.Scan(&v.ID, &last, &first, &v.Scope, &v.Src, &v.Dst, &v.Protocol, &v.Port, &v.Hits, &v.State, &v.Peer, &v.Domain); err != nil {
			return p, err
		}
		v.First = time.Unix(0, first).UTC().Format(time.RFC3339Nano)
		v.Last = time.Unix(0, last).UTC().Format(time.RFC3339Nano)
		lastCursor = fmt.Sprintf("%d/%s", last, v.ID)
		p.Events = append(p.Events, v)
	}
	if err = rows.Err(); err != nil {
		return p, err
	}
	rows.Close()
	// Legacy alerts lacked endpoint labels. Use only unambiguous, exact retained evidence.
	for i := range p.Events {
		v := &p.Events[i]
		if v.Peer != "" {
			continue
		}
		var peer, domain string
		err = tx.QueryRowContext(ctx, legacyCountryLabel, dataset, v.ID).Scan(&peer, &domain)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return p, err
		}
		v.Peer, v.Domain = peer, watchDomain(domain)
	}
	countryContext(ctx, tx, dataset, code, &p)
	var lookup appLookup
	for i, e := range p.Events {
		p.Events[i].Estimate = lookup.estimate(ctx, tx, dataset, e)
	}
	return p, nil
}

// Fix both join order and index. A dataset-only scan per record stalls large live stores.
const legacyCountryLabel = `SELECT min(c.peer),CASE WHEN min(c.domain)=max(c.domain) THEN min(c.domain) ELSE '' END
 FROM signature a CROSS JOIN contribution c INDEXED BY contribution_lookup ON c.dataset=a.dataset AND c.scope=a.scope AND c.end_ns=a.at
 WHERE a.dataset=? AND a.id=? AND c.proto=a.transport AND c.port IS a.service_port
 AND ((c.direction='upload' AND c.local_addr=a.src AND c.peer=a.dst) OR (c.direction='download' AND c.local_addr=a.dst AND c.peer=a.src))
 HAVING min(c.peer)=max(c.peer)`
