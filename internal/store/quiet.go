package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"wirehound/internal/model"
)

// Independent of signature retention. Never accept a pattern from the browser.
const quietSchema = `
CREATE TABLE IF NOT EXISTS inbox_quiet(
 owner TEXT REFERENCES dataset(id) ON DELETE CASCADE, pattern TEXT NOT NULL,
 token TEXT NOT NULL UNIQUE, caption TEXT NOT NULL, PRIMARY KEY(owner,pattern)
) WITHOUT ROWID;`

// Keep different sources, rule revisions, priorities and endpoints separate.
// A country card represents the entire watch, including both directions.
const quietKey = `CASE
 WHEN a.severity>1 AND a.id GLOB 'packet/country/*' THEN a.title
 WHEN a.severity>1 AND a.rule>0 AND a.scope<>'' AND a.src<>'' AND a.dst<>''
 AND (a.id GLOB 'packet/behavior/*' OR a.id GLOB 'packet/upload/*' OR
      a.id GLOB 'packet/suricata/*' OR a.id GLOB 'packet/external/*')
 THEN json_array(substr(a.id,8,instr(substr(a.id,8),'/')-1),a.scope,a.src,a.dst,
 a.rule,a.revision,a.severity,a.transport,a.service_port,a.action,a.verdict,
 CASE WHEN a.id GLOB 'packet/behavior/*' THEN CASE
 WHEN a.rule IN (9900024,9900026,9900043) THEN ''
 WHEN a.rule=9900027 AND instr(a.title,' · New in 24 h · ')>0 THEN substr(a.title,1,instr(a.title,' · New in 24 h · ')-1)
 WHEN a.rule=9900025 AND a.title GLOB 'New destination in 24 h · * · *'
 THEN substr(a.title,1,length('New destination in 24 h · ')+instr(substr(a.title,length('New destination in 24 h · ')+1),' · ')-1)
 ELSE a.title END ELSE a.title END) END`
const quietJoin = " LEFT JOIN inbox_quiet q ON q.owner=a.dataset AND q.pattern=" + quietKey + " "
const alertState = "CASE WHEN q.token IS NOT NULL THEN 'hidden' ELSE coalesce(r.state,'open') END"

func (st *Store) hideRepeat(ctx context.Context, dataset, id, version string) error {
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var pattern, caption string
	if code, ok := strings.CutPrefix(id, "country/"); ok {
		if !watchCode.MatchString(code) {
			return errors.New("invalid country")
		}
		pattern = "Country watch · " + code
		caption = pattern
		var current string
		err = tx.QueryRowContext(ctx, "SELECT "+watchVersion+watchJoin+" WHERE a.dataset=? AND a.title=?"+watchOnly+" AND r.state IS NULL", dataset, pattern).Scan(&current)
		if err != nil || current != version {
			return errors.New("country watch changed")
		}
	} else {
		err = tx.QueryRowContext(ctx, `SELECT `+quietKey+`,substr(a.title,1,120)||' · '||a.scope||' · '||a.src||' → '||a.dst||coalesce(' · '||a.transport,'')||coalesce('/'||a.service_port,'')
 FROM signature a WHERE a.dataset=? AND a.id=? AND a.at||'/'||a.hits=?`, dataset, id, version).Scan(&pattern, &caption)
		if err != nil {
			return err
		}
	}
	if pattern == "" || len(pattern) > 1024 || len(caption) > 1024 {
		return errors.New("invalid repeat")
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO inbox_quiet(owner,pattern,token,caption)
 SELECT ?,?,lower(hex(randomblob(16))),? WHERE (SELECT count(*) FROM inbox_quiet WHERE owner=?)<128`, dataset, pattern, caption, dataset)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return errors.New("hidden alert limit")
	}
	return tx.Commit()
}

func hiddenRepeats(ctx context.Context, tx *sql.Tx, s *model.Summary, dataset string) error {
	rows, err := tx.QueryContext(ctx, "SELECT caption,token FROM inbox_quiet WHERE owner=? ORDER BY caption,token LIMIT 128", dataset)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v model.Line
		if err := rows.Scan(&v.Label, &v.Link); err != nil {
			return err
		}
		s.HiddenRepeats = append(s.HiddenRepeats, v)
	}
	return rows.Err()
}
