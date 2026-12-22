package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
	"wirehound/internal/delivery"
	"wirehound/internal/policy"
)

type Destination interface {
	Send(context.Context, policy.Route, delivery.Message) (time.Duration, error)
}

// Dispatch leases one logical delivery. No transaction is held during network I/O.
func (st *Store) Dispatch(ctx context.Context, c policy.Config, now time.Time, d Destination) (bool, error) {
	if e := st.DeliveryReady(); e != nil {
		return false, e
	}
	if e := c.Validate(); e != nil {
		return false, e
	}
	tx, e := st.db.BeginTx(ctx, nil)
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	var m delivery.Message
	var name string
	var tries int
	e = tx.QueryRowContext(ctx, `SELECT o.id,o.route,o.mode,o.count,o.tries,f.severity FROM outbox o JOIN finding f ON f.id=o.finding WHERE (o.state='pending' AND o.due<=?) OR (o.state='leased' AND o.lease<=?) ORDER BY o.due,o.id LIMIT 1`, now.UnixNano(), now.UnixNano()).Scan(&m.Key, &name, &m.Mode, &m.Count, &tries, &m.Severity)
	if errors.Is(e, sql.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var r policy.Route
	for _, route := range c.Routes {
		if route.ID == name {
			r = route
		}
	}
	if r.ID == "" {
		return false, errors.New("missing configured route")
	}
	// Recheck local quiet hours after an outage or delayed startup.
	check := r
	check.Mode = "immediate"
	if due := check.Due(now, m.Severity); due.After(now) {
		if _, e = tx.ExecContext(ctx, "UPDATE outbox SET due=?,state='pending',lease=0 WHERE id=?", due.UnixNano(), m.Key); e != nil {
			return false, e
		}
		return true, tx.Commit()
	}
	lease := now.Add(time.Minute).UnixNano()
	if _, e = tx.ExecContext(ctx, "UPDATE outbox SET state='leased',lease=?,tries=tries+1 WHERE id=?", lease, m.Key); e != nil {
		return false, e
	}
	if e = tx.Commit(); e != nil {
		return false, e
	}
	retry, sendErr := d.Send(ctx, r, m)
	state, reason := "sent", ""
	if sendErr != nil {
		state, reason = "pending", "provider unavailable"
		if tries >= 4 {
			state = "exhausted"
		}
		retry = max(retry, time.Minute<<min(tries, 4))
	}
	_, e = st.db.ExecContext(ctx, "UPDATE outbox SET state=?,due=?,last_error=?,lease=0 WHERE id=? AND state='leased' AND lease=?", state, now.Add(retry).UnixNano(), reason, m.Key, lease)
	return true, e
}
func (st *Store) Retry(ctx context.Context, key string, now time.Time) error {
	res, e := st.db.ExecContext(ctx, "UPDATE outbox SET state='pending',tries=0,due=? WHERE id=? AND state='exhausted'", now.UnixNano(), key)
	if e != nil {
		return e
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("no exhausted delivery with this ID")
	}
	return nil
}
