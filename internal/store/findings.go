package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

var ErrNoEvents = errors.New("no retained events")

func findingTitle(r policy.Rule, v policy.Event, fallback string) string {
	switch r.Kind {
	case "tracker":
		return "Matched your tracker list · " + r.Value
	case "cleartext":
		return "Possible unencrypted traffic · " + r.Value
	case "resolver":
		return "DNS request outside your chosen resolver · expected " + r.Value
	case "local-only":
		return "Local-only device contacted the internet"
	case "new-device":
		return "New device since learning ended"
	case "new-service":
		return "First service match on this device since learning · " + v.Service
	case "upload":
		amount := fmt.Sprintf("%d B", r.Threshold)
		for _, unit := range []struct {
			n    uint64
			name string
		}{{1000000000, "GB"}, {1000000, "MB"}, {1000, "KB"}} {
			if r.Threshold >= unit.n {
				amount = fmt.Sprintf("%.3g %s", float64(r.Threshold)/float64(unit.n), unit.name)
				break
			}
		}
		return fmt.Sprintf("Upload limit reached · %s in %d min", amount, r.WindowMinutes)
	}
	return fallback
}

func key(fields ...any) string {
	b, _ := json.Marshal(fields)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func events(ctx context.Context, tx *sql.Tx, id string, recent bool) ([]policy.Event, error) {
	var list []policy.Event
	query := `SELECT source,epoch,obs,scope,end_ns,coalesce(nullif(identity,''),local_addr),local_addr,peer,tag,domain,service,proto,coalesce(port,-1),direction,bytes_decimal,'','','' FROM contribution WHERE dataset=?
 UNION ALL SELECT CASE WHEN id LIKE 'packet/%' THEN 'packet' ELSE 'eve' END,'',id,scope,at,src,src,dst,'','','','',-1,'attempt','',title,action,verdict FROM signature WHERE dataset=?`
	if recent {
		query = "SELECT * FROM (" + query + " ORDER BY 5 DESC,1,2,3 LIMIT 1000) ORDER BY 5,1,2,3"
	} else {
		query += " ORDER BY 5,1,2,3 LIMIT 10001"
	}
	rows, e := tx.QueryContext(ctx, query, id, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var v policy.Event
		var epoch, obs string
		if e = rows.Scan(&v.Source, &epoch, &obs, &v.Scope, &v.At, &v.Device, &v.Address, &v.Peer, &v.Tag, &v.Domain, &v.Service, &v.Protocol, &v.Port, &v.Direction, &v.Bytes, &v.Signature, &v.Action, &v.Verdict); e != nil {
			return nil, e
		}
		v.ID = key(v.Source, epoch, obs)
		list = append(list, v)
	}
	if len(list) > 10000 {
		return nil, errors.New("policy run exceeds 10000 events, compact detail or isolate a smaller dataset")
	}
	return list, rows.Err()
}
func (st *Store) Evaluate(ctx context.Context, id string, c policy.Config, apply bool) (p policy.Preview, err error) {
	return st.evaluate(ctx, id, c, apply, false)
}
func (st *Store) EvaluateRecent(ctx context.Context, id string, c policy.Config, apply bool) (policy.Preview, error) {
	return st.evaluate(ctx, id, c, apply, true)
}
func (st *Store) LocalRules(ctx context.Context, id string) (string, error) {
	rows, e := st.db.QueryContext(ctx, `SELECT body FROM policy_revision p WHERE dataset=? AND revision=(SELECT max(revision) FROM policy_revision WHERE dataset=p.dataset AND rule=p.rule) ORDER BY rule LIMIT 16`, id)
	if e != nil {
		return "", e
	}
	defer rows.Close()
	var c policy.Config
	for rows.Next() {
		var b string
		var r policy.Rule
		if e = rows.Scan(&b); e != nil {
			return "", e
		}
		if json.Unmarshal([]byte(b), &r) == nil && len(r.Routes) == 0 {
			c.Rules = append(c.Rules, r)
		}
	}
	if len(c.Rules) == 0 || rows.Err() != nil {
		return "", rows.Err()
	}
	b, e := json.MarshalIndent(c, "", "  ")
	return string(b), e
}
func (st *Store) evaluate(ctx context.Context, id string, c policy.Config, apply, recent bool) (p policy.Preview, err error) {
	p.DryRun = !apply
	p.Reasons = map[string]int{}
	if !model.ValidID(id) {
		return p, model.ErrDataset
	}
	if err = c.Validate(); err != nil {
		return p, err
	}
	if err = st.reserve(); err != nil {
		return p, err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	var partial bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM receipt WHERE dataset=? AND (clock_uncertain OR disposition IN ('quarantined','baseline')))`, id).Scan(&partial); err != nil {
		return p, err
	}
	var health string
	err = tx.QueryRowContext(ctx, "SELECT stats FROM feed WHERE dataset=?", id).Scan(&health)
	p.Offline = errors.Is(err, sql.ErrNoRows)
	if !p.Offline {
		if err != nil {
			return p, err
		}
		var h source.FeedStats
		if err = json.Unmarshal([]byte(health), &h); err != nil {
			return p, err
		}
		partial = partial || h.Offload.Partial() || h.Rejected+h.Missing+h.Sampled+h.Skew+h.SequenceGaps+h.KernelDrops+h.QueueDrops > 0
	}
	var capturePartial bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM capture WHERE dataset=? AND (json_extract(stats,'$.Truncated')+json_extract(stats,'$.Malformed')+json_extract(stats,'$.Fragments')+json_extract(stats,'$.Unsupported'))>0)`, id).Scan(&capturePartial); err != nil {
		return p, err
	}
	partial = partial || capturePartial
	var live bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM live WHERE dataset=?)", id).Scan(&live); err != nil {
		return p, err
	}
	p.Offline = p.Offline || !live
	list, err := events(ctx, tx, id, recent)
	if err != nil {
		return p, err
	}
	if len(list) == 0 {
		return p, ErrNoEvents
	}
	routes := map[string]policy.Route{}
	for _, r := range c.Routes {
		routes[r.ID] = r
	}
	for _, r := range c.Rules {
		if !r.Enabled && !recent {
			continue
		}
		body, _ := json.Marshal(r)
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO policy_revision VALUES(?,?,?,?)", id, r.ID, r.Revision, string(body)); err != nil {
			return p, err
		}
		var saved string
		if err = tx.QueryRowContext(ctx, "SELECT body FROM policy_revision WHERE dataset=? AND rule=? AND revision=?", id, r.ID, r.Revision).Scan(&saved); err != nil {
			return p, err
		}
		if saved != string(body) {
			return p, errors.New("policy changed, increment its revision")
		}
		if !r.Enabled {
			continue
		}
		var engine policy.Engine
		for _, v := range list {
			v.Partial = partial
			result := engine.Evaluate(r, v)
			if result.Insufficient {
				p.Insufficient++
				p.Reasons[result.Reason]++
				continue
			}
			if !result.Match {
				continue
			}
			p.Matches++
			p.Reasons[result.Reason]++
			proof, _ := json.Marshal(v)
			res, e := tx.ExecContext(ctx, "INSERT OR IGNORE INTO evaluation VALUES(?,?,?,?,?,?)", id, r.ID, r.Revision, v.ID, "", string(proof))
			if e != nil {
				return p, e
			}
			if rows, _ := res.RowsAffected(); rows == 0 {
				p.Replayed++
				continue
			}
			group := key(id, r.ID, r.Revision, v.Scope, v.Device, v.Peer, v.Signature)
			var fid, state string
			var until int64
			e = tx.QueryRowContext(ctx, "SELECT id,state,until_ns FROM finding WHERE dataset=? AND group_key=? AND first_ns<=? ORDER BY first_ns DESC LIMIT 1", id, group, v.At).Scan(&fid, &state, &until)
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return p, e
			}
			suppressed := state == "suppressed" && until > v.At
			var first int64
			if fid != "" {
				if e = tx.QueryRowContext(ctx, "SELECT first_ns FROM finding WHERE id=?", fid).Scan(&first); e != nil {
					return p, e
				}
			}
			if fid == "" || !suppressed && (v.At-first >= int64(time.Duration(r.WindowMinutes)*time.Minute) || state == "resolved" || state == "archived") {
				fid = key(group, v.ID)
				_, e = tx.ExecContext(ctx, "INSERT INTO finding VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,'open',0)", fid, id, group, r.ID, r.Revision, r.Kind, r.Severity, v.Device, v.Peer, findingTitle(r, v, result.Reason), v.At, v.At)
				p.Findings++
			} else {
				if state == "suppressed" && !suppressed {
					state = "open"
				}
				_, e = tx.ExecContext(ctx, "UPDATE finding SET hits=hits+1,last_ns=max(last_ns,?),state=? WHERE id=?", v.At, state, fid)
			}
			if e != nil {
				return p, e
			}
			if _, e = tx.ExecContext(ctx, "UPDATE evaluation SET finding=? WHERE dataset=? AND rule=? AND revision=? AND event=?", fid, id, r.ID, r.Revision, v.ID); e != nil {
				return p, e
			}
			if suppressed {
				p.Suppressed++
				continue
			}
			for _, name := range r.Routes {
				route := routes[name]
				if route.MinimumSeverity > r.Severity || route.Category != "" && route.Category != r.Kind || route.Device != "" && route.Device != v.Device || route.Tag != "" && route.Tag != v.Tag {
					continue
				}
				due := route.Due(time.Unix(0, v.At), r.Severity).UnixNano()
				oid := key(group, name, v.ID)
				if route.Recovery && !p.Offline && v.Source != "eve" {
					if _, e = tx.ExecContext(ctx, "INSERT OR IGNORE INTO recovery VALUES(?,?)", fid, name); e != nil {
						return p, e
					}
				}
				if route.Mode == "immediate" {
					var cooling bool
					if e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM outbox WHERE dataset=? AND group_key=? AND route=? AND mode='immediate' AND created>? AND created<=?)`, id, group, name, v.At-int64(time.Duration(r.CooldownMinutes)*time.Minute), v.At).Scan(&cooling); e != nil {
						return p, e
					}
					if cooling {
						p.Suppressed++
						continue
					}
					p.Immediate++
				} else {
					oid = key(group, name, due)
					p.DigestEvents++
					res, e = tx.ExecContext(ctx, "UPDATE outbox SET count=count+1 WHERE id=? AND state IN ('pending','offline')", oid)
					if e != nil {
						return p, e
					}
					if n, _ := res.RowsAffected(); n > 0 {
						continue
					}
					p.Digests++
				}
				status := "pending"
				if p.Offline || v.Source == "eve" {
					status = "offline"
				}
				if _, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO outbox VALUES(?,?,?,?,?,?,?,?,1,?,0,0,'')`, oid, id, fid, name, route.Mode, group, v.At, due, status); e != nil {
					return p, e
				}
			}
		}
	}
	if apply {
		err = tx.Commit()
	}
	return p, err
}

func (st *Store) Action(ctx context.Context, id, state string, at, until time.Time) error {
	return st.action(ctx, "", id, state, at, until)
}

// Dashboard actions are scoped to the displayed dataset. The CLI uses a global finding ID.
func (st *Store) DatasetAction(ctx context.Context, dataset, id, state string, at, until time.Time) error {
	if dataset == "" {
		return errors.New("dataset required")
	}
	return st.action(ctx, dataset, id, state, at, until)
}

func (st *Store) action(ctx context.Context, dataset, id, state string, at, until time.Time) error {
	switch state {
	case "acknowledged", "archived", "resolved", "open":
	case "suppressed":
		if !until.After(at) {
			return errors.New("suppression needs a future expiry")
		}
	default:
		return errors.New("unknown finding action")
	}
	tx, e := st.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	ns := int64(0)
	if state == "suppressed" {
		ns = until.UnixNano()
	}
	res, e := tx.ExecContext(ctx, "UPDATE finding SET state=?,until_ns=? WHERE id=? AND (?='' OR dataset=?)", state, ns, id, dataset, dataset)
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("unknown finding")
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO action VALUES(?,?,?,?)", id, at.UnixNano(), state, ns); e != nil {
		return e
	}
	if state == "suppressed" || state == "archived" || state == "resolved" {
		if _, e = tx.ExecContext(ctx, "UPDATE outbox SET state='cancelled' WHERE finding=? AND state='pending' AND (mode!='recovery' OR ?!='resolved')", id, state); e != nil {
			return e
		}
	}
	if state == "resolved" {
		_, e = tx.ExecContext(ctx, `INSERT OR IGNORE INTO outbox SELECT 'recovery-'||o.id,o.dataset,o.finding,o.route,'recovery',o.group_key,?,?,1,'pending',0,0,'' FROM outbox o JOIN recovery r ON r.finding=o.finding AND r.route=o.route WHERE o.finding=? AND o.state='sent' AND o.mode='immediate'`, at.UnixNano(), at.UnixNano(), id)
		if e != nil {
			return e
		}
	}
	return tx.Commit()
}
