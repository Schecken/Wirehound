package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/sys/unix"
	"wirehound/internal/config"
	"wirehound/internal/policy"
)

var monitorFiles = map[string]int64{"suricata.rules": 8 << 20, "device-icons.json": 128 << 10, "wirehound.rules": 256 << 10, "updates.json": 2048, "directory.json": 12 << 20, "drop_v4.json": 4 << 20}

const paused = "delivery.paused"

var ErrPaused = errors.New("restored store has delivery paused, review routes and outbox before resume-delivery --apply")

func (st *Store) DeliveryReady() error {
	_, e := os.Lstat(filepath.Join(st.dir, paused))
	if os.IsNotExist(e) {
		return nil
	}
	return ErrPaused
}
func (st *Store) Review(ctx context.Context, apply bool) (int, error) {
	var pending int
	if e := st.db.QueryRowContext(ctx, "SELECT count(*) FROM outbox WHERE state IN ('pending','leased')").Scan(&pending); e != nil {
		return 0, e
	}
	if apply {
		return pending, os.Remove(filepath.Join(st.dir, paused))
	}
	return pending, nil
}

// Never merge a backup or a restore into a live directory.
func fresh(s config.Settings, path string, fill func(string) error) error {
	dst, e := filepath.Abs(path)
	if e != nil || path == "" {
		return errors.New("choose a new destination directory")
	}
	if e = s.CheckStorage(dst); e != nil {
		return e
	}
	if e = os.Mkdir(dst, 0700); e != nil {
		return e
	}
	if e = fill(dst); e != nil {
		// Remove only files we created in this invocation.
		for _, name := range []string{"wirehound.db", "wirehound.db-wal", "wirehound.db-shm", "wirehound.toml", "policy.json", "manifest.json", "wirehound.rules", "suricata.rules", "updates.json", "directory.json", "drop_v4.json", "device-icons.json", paused} {
			os.Remove(filepath.Join(dst, name))
		}
		os.Remove(dst)
	}
	return e
}
func copyHash(ctx context.Context, path string, limit int64, w io.Writer) (string, error) {
	return copyBackup(ctx, path, limit, 0, w)
}

// Check cancellation on compressed input as well as output. A deflate
// stream can contain many blocks without producing another byte.
type backupInput struct {
	ctx context.Context
	r   io.Reader
}

func (in backupInput) Read(p []byte) (int, error) {
	if err := in.ctx.Err(); err != nil {
		return 0, err
	}
	return in.r.Read(p)
}

func copyBackup(ctx context.Context, path string, limit, gzipBytes int64, w io.Writer) (string, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if e != nil {
		return "", e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 1 || st.Size() > limit {
		return "", errors.New("invalid backup file size or permissions")
	}
	var input io.Reader = f
	size := st.Size()
	var encoded *bufio.Reader
	var compressed *io.LimitedReader
	if gzipBytes > 0 {
		info, ok := st.Sys().(*syscall.Stat_t)
		if !ok || info.Nlink != 1 || int(info.Uid) != os.Geteuid() {
			return "", errors.New("gzip input must be a single private file owned by the restoring user")
		}
		if size > gzipBytes || gzipBytes > limit {
			return "", errors.New("compressed database exceeds restore budget")
		}
		// One byte beyond the observed file size detects a growing input.
		// A ByteReader preserves trailing bytes when Multistream is off.
		compressed = &io.LimitedReader{R: backupInput{ctx, f}, N: size + 1}
		encoded = bufio.NewReader(compressed)
		z, err := gzip.NewReader(encoded)
		if err != nil {
			return "", err
		}
		defer z.Close()
		z.Multistream(false)
		input, size = z, gzipBytes
	}
	sum := sha256.New()
	out := io.MultiWriter(w, sum)
	buf := make([]byte, 65536)
	for left := size; left > 0; {
		if e = ctx.Err(); e != nil {
			return "", e
		}
		n, e := io.ReadFull(input, buf[:min(int64(len(buf)), left)])
		if e != nil {
			return "", e
		}
		if _, e = out.Write(buf[:n]); e != nil {
			return "", e
		}
		left -= int64(n)
	}
	if encoded != nil {
		// Force the trailer and CRC check even if the final ReadFull filled
		// its buffer exactly. Never write an extra decoded byte to disk.
		if n, err := input.Read(buf[:1]); n != 0 || err != io.EOF {
			return "", errors.New("invalid gzip database length or checksum")
		}
		if _, err := encoded.ReadByte(); err != io.EOF || compressed.N != 1 {
			return "", errors.New("expected exactly one gzip database member")
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sum.Sum(nil)), nil
}
func checkSnapshot(ctx context.Context, path string) error {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1&_pragma=trusted_schema(0)"}
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		return e
	}
	defer db.Close()
	var version int
	var check string
	if e = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil || version != 5 && version != 6 {
		return errors.New("expected a schema 5 or 6 backup")
	}
	if e = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); e != nil || check != "ok" {
		return errors.New("SQLite integrity check failed")
	}
	if e = db.QueryRowContext(ctx, "SELECT count(*) FROM pragma_foreign_key_check").Scan(&version); e != nil || version != 0 {
		return errors.New("invalid backup references")
	}
	_, e = db.ExecContext(ctx, "SELECT dataset.id, outbox.state, policy_revision.body FROM dataset,outbox,policy_revision LIMIT 0")
	return e
}
func (st *Store) Backup(ctx context.Context, target string, rules *policy.Config) error {
	return fresh(st.settings, target, func(dir string) error {
		info, e := os.Stat(filepath.Join(st.dir, "wirehound.db"))
		if e != nil {
			return e
		}
		if e = config.Reserve(dir, info.Size()+1<<20); e != nil {
			return e
		}
		path := filepath.Join(dir, "wirehound.db")
		if e = os.WriteFile(path, nil, 0600); e != nil {
			return e
		}
		if _, e = st.db.ExecContext(ctx, "VACUUM INTO ?", path); e != nil {
			return e
		}
		if e = checkSnapshot(ctx, path); e != nil {
			return e
		}
		settings, e := toml.Marshal(st.settings.Config)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(dir, "wirehound.toml"), settings, 0600); e != nil {
			return e
		}
		names := []string{"wirehound.db", "wirehound.toml"}
		if rules != nil {
			for _, route := range rules.Routes {
				u, e := url.Parse(route.URL)
				if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
					return errors.New("use credential-free route URLs and TokenEnv")
				}
			}
			body, e := json.Marshal(rules)
			if e != nil || len(body) > 65536 {
				return errors.New("policy backup too large")
			}
			if e = os.WriteFile(filepath.Join(dir, "policy.json"), body, 0600); e != nil {
				return e
			}
			names = append(names, "policy.json")
		}
		for name, limit := range monitorFiles {
			src := filepath.Join(st.dir, name)
			if _, err := os.Lstat(src); os.IsNotExist(err) {
				continue
			}
			dest, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, err = copyHash(ctx, src, limit, dest)
			if err = errors.Join(err, dest.Sync(), dest.Close()); err != nil {
				return err
			}
			names = append(names, name)
		}
		manifest := map[string]string{}
		for _, name := range names {
			sum, e := copyHash(ctx, filepath.Join(dir, name), st.budget, io.Discard)
			if e != nil {
				return e
			}
			manifest[name] = sum
		}
		b, e := json.Marshal(manifest)
		if e != nil {
			return e
		}
		return os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0600)
	})
}
func Restore(ctx context.Context, src string, s config.Settings) error {
	return restore(ctx, src, s, 0)
}

// RestoreGzip accepts a single compressed database with its original
// manifest. All checks and output files are the same as a normal restore.
func RestoreGzip(ctx context.Context, src string, s config.Settings, databaseBytes int64) error {
	if databaseBytes <= 0 || databaseBytes > int64(s.History.Metadata)<<20 {
		return errors.New("invalid database byte count or restore exceeds profile budget")
	}
	return restore(ctx, src, s, databaseBytes)
}

func restore(ctx context.Context, src string, s config.Settings, gzipBytes int64) error {
	dir, e := filepath.Abs(src)
	if e != nil {
		return e
	}
	if e = config.CheckDir(dir); e != nil {
		return e
	}
	other := "wirehound.db.gz"
	if gzipBytes > 0 {
		if info, err := os.Lstat(dir); err != nil || info.Mode().Perm()&0077 != 0 {
			return errors.New("a private backup directory is required for gzip restore")
		}
		other = "wirehound.db"
	}
	if _, err := os.Lstat(filepath.Join(dir, other)); !os.IsNotExist(err) {
		return errors.New("provide only the requested database file in the backup")
	}
	var manifest map[string]string
	var b bytes.Buffer
	if _, e = copyHash(ctx, filepath.Join(dir, "manifest.json"), 2048, &b); e != nil {
		return e
	}
	if json.Unmarshal(b.Bytes(), &manifest) != nil || manifest["wirehound.db"] == "" || manifest["wirehound.toml"] == "" {
		return errors.New("incomplete backup manifest")
	}
	// Check the saved policy before copying even one database page. A restore
	// may be invoked without the original --config or command-line switch.
	saved := filepath.Join(dir, "wirehound.toml")
	var raw bytes.Buffer
	sum, err := copyHash(ctx, saved, 65536, &raw)
	if err != nil || sum != manifest["wirehound.toml"] {
		return errors.New("invalid backup settings or checksum")
	}
	var archived config.Config
	if err = toml.Unmarshal(raw.Bytes(), &archived); err != nil {
		return err
	}
	s.Storage.RequireEncryption = s.Storage.RequireEncryption || archived.Storage.RequireEncryption
	return fresh(s, s.DataDir, func(dst string) error {
		if e = os.WriteFile(filepath.Join(dst, paused), []byte("Review pending deliveries before enabling routes.\n"), 0600); e != nil {
			return e
		}
		for name, sum := range manifest {
			limit := int64(65536)
			var decoded int64
			path := filepath.Join(dir, name)
			switch name {
			case "wirehound.db":
				limit = int64(s.History.Metadata) << 20
				if gzipBytes > 0 {
					path += ".gz"
					decoded = gzipBytes
				}
			case "wirehound.toml", "policy.json":
			default:
				limit = monitorFiles[name]
				if limit == 0 {
					return errors.New("unexpected backup entry")
				}
			}
			info, e := os.Lstat(path)
			if e != nil || !info.Mode().IsRegular() || info.Size() > limit {
				return errors.New("missing file or restore exceeds profile budget")
			}
			if e = config.Reserve(dst, max(info.Size(), decoded)); e != nil {
				return e
			}
			out, e := os.OpenFile(filepath.Join(dst, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return e
			}
			got, e := copyBackup(ctx, path, limit, decoded, out)
			e = errors.Join(e, out.Sync(), out.Close())
			if e != nil {
				return e
			}
			if got != sum {
				return fmt.Errorf("checksum mismatch for %s", name)
			}
		}
		if _, e = config.Load(config.Options{File: filepath.Join(dst, "wirehound.toml"), DataDir: dst}); e != nil {
			return e
		}
		if manifest["policy.json"] != "" {
			if _, e = policy.Load(filepath.Join(dst, "policy.json")); e != nil {
				return e
			}
		}
		return checkSnapshot(ctx, filepath.Join(dst, "wirehound.db"))
	})
}
