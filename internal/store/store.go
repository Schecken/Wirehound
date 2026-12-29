package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
	"wirehound/contracts"
	"wirehound/internal/config"
)

type Store struct {
	yieldUntil    atomic.Int64
	book          dailyBook
	stream        streamBuffer
	monitor       endpointState
	archive       archiveState
	addresses     *addressIndex
	baseline      atomic.Pointer[baselineView]
	repairBefore  time.Time // owned by the history worker
	watch         addressWatch
	history       inspectorCache
	incidents     incidentCache
	roster        roster
	db            *sql.DB
	reader        *sql.DB
	historyReader *sql.DB
	lock          *os.File
	dir           string
	budget        int64
	settings      config.Settings
}

func Open(ctx context.Context, s config.Settings) (*Store, error) {
	dir := s.DataDir
	if err := s.CheckStorage(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := s.CheckStorage(dir); err != nil {
		return nil, err
	}
	for _, file := range []string{"wirehound.lock", "wirehound.db", "wirehound.db-shm", "wirehound.db-wal", "wirehound.db-journal"} {
		info, err := os.Lstat(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, fmt.Errorf("%s must be a private regular file (0600)", file)
		}
	}
	lock, err := os.OpenFile(filepath.Join(dir, "wirehound.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("data directory locked, stop the other Wirehound process: %w", err)
	}
	st := &Store{settings: s, lock: lock, dir: dir, budget: int64(s.History.Metadata) << 20}
	if st.detailEnabled() && s.ReceiverDataset != "" {
		st.addresses = newAddressIndex(s.ReceiverDataset)
	}
	if err = st.init(ctx); err != nil {
		st.Close()
		return nil, err
	}
	// Keep the single writer independent of the dashboard. WAL lets this
	// bounded, read-only connection hold a consistent snapshot during intake.
	u := url.URL{Scheme: "file", Path: filepath.Join(dir, "wirehound.db")}
	cache := "768"
	if s.Profile == "heavy" {
		// Reuse recent window pages between the topology and inspector scans.
		cache = "12288"
	}
	st.reader, err = sql.Open("sqlite", u.String()+"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(2000)&_pragma=cache_size(-"+cache+")")
	if err != nil {
		st.Close()
		return nil, err
	}
	st.reader.SetMaxOpenConns(1)
	// Split the existing Heavy cache allowance. Long history scans must not
	// hold the foreground reader while live pages and health checks wait.
	historyCache := "256"
	if s.Profile == "heavy" {
		historyCache = "4096"
	}
	st.historyReader, err = sql.Open("sqlite", u.String()+"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(2000)&_pragma=cache_size(-"+historyCache+")")
	if err != nil {
		st.Close()
		return nil, err
	}
	st.historyReader.SetMaxOpenConns(1)
	st.startBook(ctx)
	return st, nil
}

func (st *Store) init(ctx context.Context) error {
	path := filepath.Join(st.dir, "wirehound.db")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: path}
	st.db, err = sql.Open("sqlite", u.String()+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(2000)&_pragma=wal_autocheckpoint(128)&_pragma=cache_size(-1024)&_pragma=journal_size_limit(524288)")
	if err != nil {
		return err
	}
	// Serialize migrations, imports, live intake and policy updates.
	st.db.SetMaxOpenConns(1)
	var version int
	if err = st.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > 6 {
		return fmt.Errorf("unsupported database schema %d, expected 5", version)
	}
	if version == 0 {
		var count int
		if err = st.db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("refusing to migrate a nonempty unversioned database")
		}
		if err = st.reserve(); err != nil {
			return err
		}
	}
	var mode string
	if err = st.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return err
	}
	if mode != "wal" {
		return errors.New("SQLite WAL unavailable")
	}
	if version == 0 {
		if _, err = st.db.ExecContext(ctx, contracts.Migration); err != nil {
			return fmt.Errorf("migration: %w", err)
		}
	}
	if version >= 1 && version < 6 {
		info, e := os.Stat(path)
		if e != nil {
			return e
		}
		if e = config.Reserve(st.dir, info.Size()); e != nil {
			return e
		}
		backup, e := os.CreateTemp(st.dir, fmt.Sprintf("rollback-v%d-*.db", version))
		if e != nil {
			return e
		}
		if e = backup.Close(); e != nil {
			return e
		}
		if _, e = st.db.ExecContext(ctx, "VACUUM INTO ?", backup.Name()); e != nil {
			return e
		}
		snapshotURL := url.URL{Scheme: "file", Path: backup.Name(), RawQuery: "mode=ro"}
		snapshot, e := sql.Open("sqlite", snapshotURL.String())
		if e != nil {
			return e
		}
		defer snapshot.Close()
		var check string
		if e = snapshot.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); e != nil {
			return e
		}
		if check != "ok" {
			return errors.New("rollback snapshot failed SQLite integrity check")
		}
	}
	if version < 2 {
		if _, err = st.db.ExecContext(ctx, contracts.CaptureMigration); err != nil {
			return err
		}
	}
	if version < 3 {
		if _, err = st.db.ExecContext(ctx, contracts.ReceiverMigration); err != nil {
			return err
		}
	}
	if version < 4 {
		if _, err = st.db.ExecContext(ctx, contracts.UsageMigration); err != nil {
			return err
		}
	}
	if version < 5 {
		if _, err = st.db.ExecContext(ctx, contracts.PolicyMigration); err != nil {
			return err
		}
	}
	if version < 6 {
		if _, err = st.db.ExecContext(ctx, contracts.RepeatMigration); err != nil {
			return err
		}
	}
	if _, err = st.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS alert_observation(dataset TEXT,id TEXT,source TEXT,epoch TEXT,obs TEXT,PRIMARY KEY(dataset,id),FOREIGN KEY(dataset,id) REFERENCES signature(dataset,id) ON DELETE CASCADE) WITHOUT ROWID`); err != nil {
		return err
	}
	if _, err = st.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS named_address(dataset TEXT NOT NULL REFERENCES dataset(id) ON DELETE CASCADE,key TEXT NOT NULL,mac TEXT NOT NULL,candidate TEXT NOT NULL,stamp INTEGER NOT NULL,PRIMARY KEY(dataset,key)) WITHOUT ROWID"); err != nil {
		return err
	}
	if _, err = st.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS dashboard_minute(dataset TEXT NOT NULL REFERENCES dataset(id) ON DELETE CASCADE, stamp INTEGER NOT NULL, up TEXT NOT NULL, down TEXT NOT NULL, PRIMARY KEY(dataset,stamp)) WITHOUT ROWID"); err != nil {
		return err
	}
	if _, err = st.db.ExecContext(ctx, pulseSchema+protocolSchema+breakdownSchema+tierSchema+inboxSchema+countrySchema); err != nil {
		return err
	}
	_, err = st.db.ExecContext(ctx, "SELECT authority, basis, next_line FROM dataset, checkpoint LIMIT 0")
	return err
}

// SQLite can reuse a large WAL without shrinking its file while overlapping
// dashboard snapshots keep it pinned. Briefly borrow the sole reader slot so
// a new snapshot cannot race the checkpoint. Never delete journal files.
func (st *Store) trimJournal(ctx context.Context, wait time.Duration) (bool, error) {
	if st.reader == nil || st.settings.MonitorInterface == "" {
		return false, nil
	}
	info, err := os.Stat(filepath.Join(st.dir, "wirehound.db-wal"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Size() < min(16<<20, st.budget/16) {
		return false, nil
	}
	acquire, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	reader, err := st.reader.Conn(acquire)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	var busy, frames, done int
	err = st.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &done)
	return busy == 0 && err == nil, err
}

func (st *Store) reserve() error {
	if err := config.Reserve(st.dir, 512<<10); err != nil {
		return err
	}
	return st.checkBudget(true)
}

func (st *Store) checkBudget(retry bool) error {
	var total int64
	for _, suffix := range []string{"", "-shm", "-wal"} {
		info, err := os.Stat(filepath.Join(st.dir, "wirehound.db"+suffix))
		if err == nil {
			total += info.Size()
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if total+512*1024 > st.budget {
		if retry && st.settings.MonitorInterface != "" && st.reader != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			trimmed, err := st.trimJournal(ctx, 1200*time.Millisecond)
			if err != nil {
				return fmt.Errorf("metadata checkpoint: %w", err)
			}
			if trimmed {
				return st.checkBudget(false)
			}
		}
		// SQLite reuses pages released by compaction before growing its files.
		if st.settings.MonitorInterface != "" && total <= st.budget+(2<<20) && st.db != nil {
			if used, e := st.occupied(context.Background()); e == nil && used+(1<<20) < st.budget {
				return nil
			}
		}
		return errors.New("metadata budget exhausted, increase history.metadata_mib or use a new data directory")
	}
	return nil
}

func (st *Store) Close() error {
	if st.db != nil && st.reader != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		st.checkpointBook(ctx)
		st.checkpointBook(ctx)
		cancel()
	}
	var err error
	if st.reader != nil {
		err = st.reader.Close()
	}
	if st.historyReader != nil {
		err = errors.Join(err, st.historyReader.Close())
	}
	if st.db != nil {
		err = errors.Join(err, st.db.Close())
	}
	return errors.Join(err, st.lock.Close())
}

func (st *Store) Health(ctx context.Context) error {
	var n int
	return st.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM dataset)").Scan(&n)
}
