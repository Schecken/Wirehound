package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"wirehound/contracts"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
)

func TestRestore(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	imp := source.Importer{Settings: s, Sink: st, Now: time.Now}
	if _, e := imp.Run(ctx, "../../contracts/flow.ndjson", "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); e != nil {
		t.Fatal(e)
	}
	if _, e := st.Evidence(ctx, "../../contracts/evidence.ndjson", "demo", "lan", false); e != nil {
		t.Fatal(e)
	}
	c, e := policy.Load("../../contracts/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = st.Evaluate(ctx, "demo", c, true); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "snapshot")
	if e = os.WriteFile(filepath.Join(s.DataDir, "wirehound.rules"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = st.Backup(ctx, path, &c); e != nil {
		t.Fatal(e)
	}
	if e = st.Backup(ctx, path, nil); e == nil {
		t.Fatal("backup overwritten")
	}
	if e = st.Close(); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"manifest.json", "wirehound.db", "policy.json", "wirehound.toml"} {
		info, e := os.Lstat(filepath.Join(path, name))
		if e != nil || info.Mode().Perm() != 0600 {
			t.Fatal(name, e)
		}
	}
	if e = Restore(ctx, path, s); e == nil {
		t.Fatal("restore into existing store")
	}
	copy := settings(t)
	if e = Restore(ctx, path, copy); e != nil {
		t.Fatal(e)
	}
	if b, err := os.ReadFile(filepath.Join(copy.DataDir, "wirehound.rules")); err != nil || string(b) != "fixture" {
		t.Fatal("missing monitor settings")
	}
	other := openTest(t, copy)
	defer other.Close()
	v, e := other.Summary(ctx, model.Filter{Dataset: "demo", Client: "Test TV"})
	if e != nil || v.Total != "5500" || len(v.Findings) != 1 || len(v.Deliveries) != 2 {
		t.Fatal(v, e)
	}
	if _, e = other.Dispatch(ctx, c, time.Now(), &fakeDestination{}); !errors.Is(e, ErrPaused) {
		t.Fatal(e)
	}
	if _, e = other.Review(ctx, false); e != nil || other.DeliveryReady() == nil {
		t.Fatal(e)
	}
	if _, e = other.Review(ctx, true); e != nil || other.DeliveryReady() != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(path, "policy.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	bad := settings(t)
	if e = Restore(ctx, path, bad); e == nil {
		t.Fatal("accepted corrupted backup")
	}
	if _, e = os.Stat(bad.DataDir); !os.IsNotExist(e) {
		t.Fatal("partial restore")
	}
}
func TestRollbackV2(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	st := openTest(t, s)
	if e := st.Close(); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(s.DataDir, "wirehound.db")
	if e := os.Truncate(path, 0); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, contracts.Migration+"\n"+contracts.CaptureMigration+"\nINSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('before','[]','fixture','ip');"); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	migrated := openTest(t, s)
	defer migrated.Close()
	ids, e := migrated.Datasets(ctx)
	if e != nil || len(ids) != 1 || ids[0] != "before" {
		t.Fatal(ids, e)
	}
	snapshots, _ := filepath.Glob(filepath.Join(s.DataDir, "rollback-v2-*.db"))
	if len(snapshots) != 1 {
		t.Fatal(snapshots)
	}
	db, e = sql.Open("sqlite", (&url.URL{Scheme: "file", Path: snapshots[0], RawQuery: "mode=ro"}).String())
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	var version int
	var id string
	if e = db.QueryRow("PRAGMA user_version").Scan(&version); e != nil || version != 2 {
		t.Fatal(version, e)
	}
	if e = db.QueryRow("SELECT id FROM dataset").Scan(&id); e != nil || id != "before" {
		t.Fatal(id, e)
	}
}

func TestReadSnapshotDoesNotBlockIntake(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	snap, e := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		t.Fatal(e)
	}
	defer snap.Rollback()
	var count int
	if e = snap.QueryRowContext(ctx, "SELECT count(*) FROM receipt").Scan(&count); e != nil || count != 0 {
		t.Fatal(e, count)
	}
	if _, e = snap.ExecContext(ctx, "DELETE FROM dataset"); e == nil {
		t.Fatal("read-only handle accepted a write")
	}
	imp := source.Importer{Settings: st.settings, Sink: st, Now: time.Now}
	if _, e = imp.Run(ctx, "../../contracts/flow.ndjson", "demo", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}); e != nil {
		t.Fatal(e)
	}
	if e = snap.QueryRowContext(ctx, "SELECT count(*) FROM receipt").Scan(&count); e != nil || count != 0 {
		t.Fatal(e, count)
	}
	if e = snap.Commit(); e != nil {
		t.Fatal(e)
	}
	if v, e := st.Summary(ctx, model.Filter{Dataset: "demo"}); e != nil || v.Total != "5500" {
		t.Fatal(e, v.Total)
	}
}

func TestUpgradeV5Signatures(t *testing.T) {
	s := settings(t)
	st := openTest(t, s)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.DataDir, "wirehound.db")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(contracts.Migration + "\n" + contracts.CaptureMigration + "\n" + contracts.ReceiverMigration + "\n" + contracts.UsageMigration + "\n" + contracts.PolicyMigration +
		`INSERT INTO signature VALUES('fixture','legacy',123,'lan','192.0.2.1','192.0.2.2',42,2,'original',3,'allowed','');`)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated := openTest(t, s)
	defer migrated.Close()
	var hits, first int
	if err = migrated.db.QueryRow("SELECT hits,coalesce(first_ns,at) FROM signature WHERE id='legacy'").Scan(&hits, &first); err != nil || hits != 1 || first != 123 {
		t.Fatal(hits, first, err)
	}
	copies, _ := filepath.Glob(filepath.Join(s.DataDir, "rollback-v5-*.db"))
	if len(copies) != 1 {
		t.Fatal(copies)
	}
	if err = checkSnapshot(t.Context(), copies[0]); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedDestinations(t *testing.T) {
	ctx := t.Context()
	s := settings(t)
	s.Storage.RequireEncryption = true
	if err := s.CheckStorage(s.DataDir); err == nil {
		t.Skip("requires unencrypted test storage")
	}
	if st, err := Open(ctx, s); err == nil {
		st.Close()
		t.Fatal("opened unencrypted history")
	}
	if _, err := os.Stat(s.DataDir); !os.IsNotExist(err) {
		t.Fatal("created history on denied volume")
	}
	s.Storage.RequireEncryption = false
	st := openTest(t, s)
	defer st.Close()
	dir := t.TempDir()
	dst := filepath.Join(dir, "copy")
	st.settings.Storage.RequireEncryption = true
	if err := st.Backup(ctx, dst, nil); err == nil {
		t.Fatal("allowed plaintext backup")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("created plaintext backup")
	}
	st.settings.Storage.RequireEncryption = false
	if err := st.Backup(ctx, dst, nil); err != nil {
		t.Fatal(err)
	}
	target := settings(t)
	target.Storage.RequireEncryption = true
	if err := Restore(ctx, dst, target); err == nil || !strings.Contains(err.Error(), "encrypted storage required") {
		t.Fatal("restore ignored target policy", err)
	}
	// Simulate a valid backup produced with encrypted storage enabled. The
	// archived policy applies even without the CLI flag on the restore command.
	file := filepath.Join(dst, "wirehound.toml")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("require_encryption = false"), []byte("require_encryption = true"), 1)
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dst, "manifest.json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err = json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m["wirehound.toml"] = fmt.Sprintf("%x", sha256.Sum256(raw))
	if data, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(manifest, data, 0600); err != nil {
		t.Fatal(err)
	}
	target.Storage.RequireEncryption = false
	if err = Restore(ctx, dst, target); err == nil || !strings.Contains(err.Error(), "encrypted storage required") {
		t.Fatal("restore ignored archived policy", err)
	}
	if _, err = os.Stat(target.DataDir); !os.IsNotExist(err) {
		t.Fatal("created plaintext restore")
	}
}
