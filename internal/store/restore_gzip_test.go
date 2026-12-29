package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRestoreGzip(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		must(err)
		return data
	}
	pack := func(data []byte) []byte {
		t.Helper()
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, err := z.Write(data)
		must(err)
		must(z.Close())
		return b.Bytes()
	}
	src := settings(t)
	st := openTest(t, src)
	saved := filepath.Join(t.TempDir(), "snapshot")
	must(os.WriteFile(filepath.Join(src.DataDir, "wirehound.rules"), []byte("fixture"), 0600))
	must(st.Backup(ctx, saved, nil))
	must(st.Close())
	raw := filepath.Join(saved, "wirehound.db")
	encoded := raw + ".gz"
	db := read(raw)
	size := int64(len(db))
	gz := pack(db)
	must(os.WriteFile(encoded, gz, 0600))
	reject := func(n int64) {
		t.Helper()
		dst := settings(t)
		if err := RestoreGzip(ctx, saved, dst, n); err == nil {
			t.Fatal("unsafe restore succeeded")
		}
		if _, err := os.Lstat(dst.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed restore left a partial destination", err)
		}
	}
	reject(size) // No ambiguous source when both database files exist.
	if Restore(ctx, saved, settings(t)) == nil {
		t.Fatal("raw restore silently selected one of two inputs")
	}
	must(os.Rename(raw, saved+".db"))
	if Restore(ctx, saved, settings(t)) == nil {
		t.Fatal("raw restore implicitly enabled compressed input")
	}
	dst := settings(t)
	must(RestoreGzip(ctx, saved, dst, size))
	for _, name := range []string{"wirehound.db", "wirehound.toml", "wirehound.rules", paused} {
		info, err := os.Lstat(filepath.Join(dst.DataDir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe or missing output", name, err)
		}
	}
	if !bytes.Equal(read(filepath.Join(dst.DataDir, "wirehound.db")), db) || !bytes.Equal(read(encoded), gz) ||
		string(read(filepath.Join(dst.DataDir, "wirehound.rules"))) != "fixture" {
		t.Fatal("restore changed source, database or settings")
	}
	if RestoreGzip(ctx, saved, dst, size) == nil {
		t.Fatal("overwrote existing destination")
	}
	restored := openTest(t, dst)
	if !errors.Is(restored.DeliveryReady(), ErrPaused) {
		t.Fatal("delivery was not paused")
	}
	must(restored.Close())
	for _, n := range []int64{-1, 0, size - 1, size + 1, int64(src.History.Metadata)<<20 + 1} {
		reject(n)
	}
	must(os.Chmod(encoded, 0644))
	reject(size)
	must(os.Chmod(encoded, 0600))
	must(os.Chmod(saved, 0755))
	reject(size)
	must(os.Chmod(saved, 0700))
	must(os.Link(encoded, saved+".other"))
	reject(size)
	must(os.Remove(saved + ".other"))
	must(os.Rename(encoded, saved+".gz"))
	must(os.Symlink(saved+".gz", encoded))
	reject(size)
	must(os.Remove(encoded))
	must(unix.Mkfifo(encoded, 0600))
	reject(size)
	must(os.Remove(encoded))
	badCRC := bytes.Clone(gz)
	badCRC[len(gz)-8] ^= 1
	for _, malformed := range [][]byte{
		gz[:len(gz)-1], badCRC, append(bytes.Clone(gz), 0), append(bytes.Clone(gz), pack(nil)...),
		pack(make([]byte, size)), make([]byte, size+1),
	} {
		must(os.WriteFile(encoded, malformed, 0600))
		reject(size)
	}
	// Even with the matching digest and length, a non-SQLite file must fail.
	invalid := make([]byte, size)
	must(os.WriteFile(encoded, pack(invalid), 0600))
	manifest := filepath.Join(saved, "manifest.json")
	var files map[string]string
	must(json.Unmarshal(read(manifest), &files))
	files["wirehound.db"] = fmt.Sprintf("%x", sha256.Sum256(invalid))
	body, err := json.Marshal(files)
	must(err)
	must(os.WriteFile(manifest, body, 0600))
	reject(size)
}

type cancelOnWrite struct{ cancel context.CancelFunc }

func (w cancelOnWrite) Write(data []byte) (int, error) {
	w.cancel()
	return len(data), nil
}

func TestRestoreGzipStreamBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wirehound.db.gz")
	const size = 256 << 10
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	if _, err := z.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, packed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := copyBackup(t.Context(), path, size, size/2, &out); err == nil || out.Len() != size/2 {
		t.Fatal("decoder exceeded the declared length or accepted a prefix", err, out.Len())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := copyBackup(ctx, path, size, size, cancelOnWrite{cancel}); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
}
