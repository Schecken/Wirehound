package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"wirehound/internal/model"
)

const inboxSchema = quietSchema + `
CREATE TABLE IF NOT EXISTS alert_review(
 dataset TEXT,id TEXT,at INTEGER,hits INTEGER,state TEXT,
 PRIMARY KEY(dataset,id),FOREIGN KEY(dataset,id) REFERENCES signature(dataset,id) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS alert_again AFTER UPDATE OF at,hits ON signature
 WHEN new.at!=old.at OR new.hits!=old.hits BEGIN
 DELETE FROM alert_review WHERE dataset=new.dataset AND id=new.id;
END;`

func (st *Store) ReviewAlert(ctx context.Context, dataset, id, state, version string) error {
	if dataset == "" || id == "" || len(id) > 512 {
		return errors.New("invalid alert")
	}
	if state == "hide" {
		return st.hideRepeat(ctx, dataset, id, version)
	}
	if state == "restore" {
		result, err := st.db.ExecContext(ctx, "DELETE FROM inbox_quiet WHERE owner=? AND token=?", dataset, id)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return errors.New("unknown hidden alert")
		}
		return nil
	}
	if code, ok := strings.CutPrefix(id, "country/"); ok {
		return st.reviewCountry(ctx, dataset, code, state, version)
	}
	var r sql.Result
	var err error
	switch state {
	case "acknowledged", "archived":
		r, err = st.db.ExecContext(ctx, `INSERT OR REPLACE INTO alert_review SELECT dataset,id,at,hits,? FROM signature WHERE dataset=? AND id=? AND at||'/'||hits=?`, state, dataset, id, version)
	case "open":
		r, err = st.db.ExecContext(ctx, `DELETE FROM alert_review WHERE dataset=? AND id=? AND at||'/'||hits=?`, dataset, id, version)
	default:
		return errors.New("invalid review")
	}
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return errors.New("alert has changed")
	}
	return nil
}

func (st *Store) AlertInbox(ctx context.Context, f model.Filter, rolling, history bool, offset int) (s model.Summary, err error) {
	if offset < 0 || offset > 100000 {
		return s, errors.New("invalid offset")
	}
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	mode := "open"
	if history {
		mode = "history"
	}
	err = alertPanels(ctx, tx, &s, f, rolling, mode, offset)
	return
}
