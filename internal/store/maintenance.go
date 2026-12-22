package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Maintenance is scoped to a direct interface. Its random process epoch and
// monotone sequence are never replayed. Offline and NetFlow receipts survive.
type Maintenance struct {
	Used, Budget int64
	Rows, Alerts int
	Pressure     bool
}

func (st *Store) occupied(ctx context.Context) (int64, error) {
	var n int64
	err := st.db.QueryRowContext(ctx, "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size").Scan(&n)
	return n, err
}

func (st *Store) Maintain(ctx context.Context, id string, now time.Time) (Maintenance, error) {
	r := Maintenance{Budget: st.budget}
	var authority string
	err := st.db.QueryRowContext(ctx, "SELECT authority FROM dataset JOIN live ON live.dataset=dataset.id WHERE id=?", id).Scan(&authority)
	if errors.Is(err, sql.ErrNoRows) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if !strings.HasPrefix(authority, "interface/") {
		return r, errors.New("automatic retention requires direct monitoring")
	}
	r.Used, err = st.occupied(ctx)
	if err != nil {
		return r, err
	}
	h := st.settings.History
	width := int64(time.Minute) * int64(h.Rollup)
	cut := now.Add(-time.Duration(h.Hours)*time.Hour).UnixNano() / width * width
	expiry := now.Add(-time.Duration(h.Days)*24*time.Hour).UnixNano() / width * width
	alertCut := now.Add(-time.Duration(h.Alerts) * 24 * time.Hour).UnixNano()
	// Prefer short detail over losing all collection. Preserve the newest
	// minute even under pressure, and publish the actual history boundaries.
	// A live SQLite journal and a single traffic burst can outrun the
	// usual ten percent reserve on RAM-only routers. Begin recycling sooner.
	soft, hard, window := int64(80), int64(90), 15*time.Minute
	if r.Budget <= 32<<20 {
		soft, hard, window = 55, 70, 5*time.Minute
	}
	if r.Used*100 >= soft*r.Budget {
		r.Pressure = true
		cut = now.Add(-window).UnixNano() / width * width
		if r.Used*100 >= hard*r.Budget {
			cut = now.Add(-time.Minute).UnixNano() / width * width
			var oldest sql.NullInt64
			if err = st.db.QueryRowContext(ctx, oldestTraffic, id, id).Scan(&oldest); err != nil {
				return r, err
			}
			if oldest.Valid {
				step := time.Hour
				if r.Budget <= 32<<20 {
					step = 5 * time.Minute
				}
				expiry = max(expiry, min(cut, oldest.Int64+int64(step)))
			}
			alertCut = max(alertCut, now.Add(-time.Hour).UnixNano())
		}
	}
	for i := 0; i < 8; i++ {
		n, e := st.compactBatch(ctx, id, width, cut, expiry)
		if e != nil {
			return r, e
		}
		r.Rows += n
		if n < 256 {
			break
		}
	}
	result, err := st.db.ExecContext(ctx, "DELETE FROM signature WHERE dataset=? AND id IN (SELECT id FROM signature WHERE dataset=? AND at<? AND id LIKE 'packet/%' ORDER BY at LIMIT 2048)", id, id, alertCut)
	if err != nil {
		return r, err
	}
	a, err := result.RowsAffected()
	if err != nil {
		return r, err
	}
	r.Alerts = int(a)
	trimmed, err := st.trimJournal(ctx, 200*time.Millisecond)
	if err != nil {
		return r, fmt.Errorf("journal checkpoint: %w", err)
	}
	if !trimmed {
		_, err = st.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
	}
	if err != nil {
		return r, fmt.Errorf("checkpoint: %w", err)
	}
	return r, nil
}

// Each branch seeks the first entry in its covering time index.
const oldestTraffic = `SELECT min(t) FROM (SELECT min(end_ns) t FROM contribution WHERE dataset=? UNION ALL SELECT min(end_ns) FROM rollup WHERE dataset=?)`
