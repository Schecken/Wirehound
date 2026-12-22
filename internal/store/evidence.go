package store

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"wirehound/internal/evidence"
	"wirehound/internal/heavy"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

func (st *Store) FeedHealth(ctx context.Context, id string, stats source.FeedStats) error {
	raw, e := json.Marshal(stats)
	if e != nil {
		return e
	}
	_, e = st.db.ExecContext(ctx, "INSERT OR REPLACE INTO feed VALUES(?,?)", id, string(raw))
	return e
}

var labels = map[string]string{"lease": "identity", "fingerprint": "fingerprint", "dns": "domain", "service": "service", "category": "category", "country": "country", "tag": "tag"}

func annotate(ctx context.Context, tx *sql.Tx, id string, extra string, args ...any) error {
	var sets []string
	for kind, col := range labels {
		unknown := "Unknown"
		switch col {
		case "identity", "tag", "fingerprint":
			unknown = ""
		case "country":
			unknown = "Unlocated"
		}
		sets = append(sets, fmt.Sprintf(`%s=(SELECT CASE WHEN count(DISTINCT label)=1 THEN min(label) ELSE '%s' END FROM evidence e WHERE e.dataset=c.dataset AND e.scope=c.scope AND e.kind='%s' AND (e.client='' OR e.client=c.local_addr) AND (e.peer='' OR e.peer=c.peer) AND e.start<=c.end_ns AND e.stop>c.end_ns)`, col, unknown, kind))
	}
	_, e := tx.ExecContext(ctx, "UPDATE contribution AS c SET "+strings.Join(sets, ",")+" WHERE c.dataset=? "+extra, append([]any{id}, args...)...)
	return e
}

func (st *Store) Evidence(ctx context.Context, path, id, scope string, eve bool) (int, error) {
	if !model.ValidID(id) || !model.ValidID(scope) {
		return 0, errors.New("provide dataset and scope")
	}
	f, e := regular(path)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() > 8<<20 {
		return 0, errors.New("evidence file exceeds 8 MiB")
	}
	if e = st.reserve(); e != nil {
		return 0, e
	}
	tx, e := st.db.BeginTx(ctx, nil)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback()
	scan := bufio.NewScanner(f)
	count := 0
	for scan.Scan() {
		count++
		if count > 10000 {
			return 0, errors.New("limit 10000 records")
		}
		if eve {
			a, t, err := evidence.ParseAlert(scan.Bytes())
			if err != nil {
				return 0, fmt.Errorf("line %d: %w", count, err)
			}
			raw, _ := json.Marshal(a)
			key := fmt.Sprintf("%x", sha256.Sum256(append([]byte(scope), raw...)))
			_, e = tx.ExecContext(ctx, "INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,transport,service_port) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", id, key, t.UnixNano(), scope, a.Src, a.Dst, a.Alert.ID, a.Alert.Rev, a.Alert.Signature, a.Alert.Severity, a.Alert.Action, a.Verdict.Action, a.Protocol, a.DstPort)
		} else {
			var v evidence.Event
			if err := json.Unmarshal(scan.Bytes(), &v); err != nil {
				return 0, fmt.Errorf("line %d: invalid evidence", count)
			}
			if v.Scope == "" {
				v.Scope = scope
			}
			start, stop, err := v.Validate()
			if err != nil {
				return 0, fmt.Errorf("line %d: %w", count, err)
			}
			_, e = tx.ExecContext(ctx, "INSERT OR REPLACE INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?)", id, v.Kind, v.Scope, v.Client, v.Peer, start, stop, v.Label, v.Method, v.Confidence)
		}
		if e != nil {
			return 0, e
		}
	}
	if e = scan.Err(); e != nil {
		return 0, e
	}
	if !eve {
		if _, e = tx.ExecContext(ctx, "DELETE FROM history_block WHERE dataset=? AND stamp+span>=(SELECT min(end_ns)/1000000000 FROM contribution WHERE dataset=?)", id, id); e != nil {
			return 0, e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM breakdown WHERE dataset=? AND stamp>=(SELECT min(end_ns)/1000000000/60*60 FROM contribution WHERE dataset=?)", id, id); e != nil {
			return 0, e
		}
		if e = annotate(ctx, tx, id, ""); e != nil {
			return 0, e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE dataset SET revision=revision+1 WHERE id=?", id); e != nil {
			return 0, e
		}
	}
	err := tx.Commit()
	st.history.hour.epoch.Add(1)
	return count, err
}

// LiveAlerts persists only alert metadata. Traffic totals belong exclusively
// to the BPF accounting stream. The packet/ prefix shares live retention.
func (st *Store) LiveAlerts(dataset, scope string) heavy.Sink {
	return st.alertSink(dataset, scope, "packet/suricata/")
}
func (st *Store) ExternalAlerts(dataset, scope string) heavy.Sink {
	return st.alertSink(dataset, scope, "packet/external/")
}
func (st *Store) alertSink(dataset, scope, prefix string) heavy.Sink {
	return func(ctx context.Context, batch []heavy.Event) error {
		if !model.ValidID(dataset) || !model.ValidID(scope) || len(batch) > 128 {
			return errors.New("invalid live alert batch")
		}
		if err := st.reserve(); err != nil {
			return err
		}
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		// A fixed UTC window gives retries of the collector after a restart
		// the same group key. Each delivered EVE event counts exactly once.
		type identity struct {
			window                 int64
			src, dst, protocol     string
			port                   int
			sid                    int64
			revision, severity     int
			title, action, verdict string
		}
		type aggregate struct {
			first, last int64
			hits        int
		}
		groups := make(map[identity]aggregate)
		for _, event := range batch {
			a := event.Alert
			port := -1
			if a.DstPort != nil {
				port = int(*a.DstPort)
			}
			k := identity{event.At.Truncate(5 * time.Minute).Unix(), a.Src, a.Dst, a.Protocol, port, a.Alert.ID, a.Alert.Rev, a.Alert.Severity, a.Alert.Signature, a.Alert.Action, a.Verdict.Action}
			v := groups[k]
			at := event.At.UnixNano()
			if v.hits == 0 || at < v.first {
				v.first = at
			}
			if v.hits == 0 || at > v.last {
				v.last = at
			}
			v.hits++
			groups[k] = v
		}
		for k, v := range groups {
			id := prefix + key(scope, k.window, k.src, k.dst, k.protocol, k.port, k.sid, k.revision, k.severity, k.title, k.action, k.verdict)
			_, err = tx.ExecContext(ctx, `INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,nullif(?,-1))
             ON CONFLICT(dataset,id) DO UPDATE SET hits=signature.hits+excluded.hits,
             first_ns=min(coalesce(signature.first_ns,signature.at),excluded.first_ns),
             at=max(signature.at,excluded.at)`, dataset, id, v.last, scope, k.src, k.dst, k.sid, k.revision, k.title, k.severity, k.action, k.verdict, v.hits, v.first, k.protocol, k.port)
			if err != nil {
				return err
			}
		}
		return tx.Commit()
	}
}
