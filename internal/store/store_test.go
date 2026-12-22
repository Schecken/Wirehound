package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
	"wirehound/internal/config"
)

func settings(t *testing.T) config.Settings {
	t.Helper()
	s, err := config.Load(config.Options{DataDir: filepath.Join(t.TempDir(), "new ?# space")})
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func openTest(t *testing.T, s config.Settings) *Store {
	t.Helper()
	st, err := Open(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	return st
}
func TestMigration(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	if other, err := Open(ctx, s); err == nil {
		other.Close()
		t.Fatal("second writer")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openTest(t, s)
	for q, want := range map[string]string{"user_version": "6", "foreign_keys": "1", "journal_mode": "wal"} {
		var got string
		if err := st.db.QueryRow("PRAGMA " + q).Scan(&got); err != nil || got != want {
			t.Fatal(q, got, err)
		}
	}
	if _, err := st.db.Exec("PRAGMA user_version=7"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if other, err := Open(ctx, s); err == nil {
		other.Close()
		t.Fatal("accepted future migration")
	}
}

func TestCancelAndSnapshot(t *testing.T) {
	s := settings(t)
	st := openTest(t, s)
	defer st.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := st.db.ExecContext(ctx, "WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<100000000) SELECT sum(x) FROM seq")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err = st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES ('test','[]','fixture','ip')"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "copy.db")
	if _, err = st.db.Exec("VACUUM INTO ?", path); err != nil {
		t.Fatal(err)
	}
	snap, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	var id, check string
	if err = snap.QueryRow("PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
		t.Fatal(check, err)
	}
	if err = snap.QueryRow("SELECT id FROM dataset").Scan(&id); err != nil || id != "test" {
		t.Fatal(id, err)
	}
}
