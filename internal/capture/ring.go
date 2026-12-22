package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"wirehound/internal/config"
)

// The recorder has a separate writer lock and never writes accounting data.
type Ring struct {
	Dir      string
	Budget   int64
	Files    int
	Interval time.Duration
}

func NewRing(s config.Settings) Ring {
	return Ring{filepath.Join(s.DataDir, "ring"), int64(s.Recording.Ring) << 20, 1024, time.Minute}
}

type Segment struct {
	ID, SHA256, Stream string
	First, Last        time.Time
	Bytes              int64
	Frames             int
	Interfaces         []int
	Pinned             bool
}
type Manifest struct {
	Segments    []Segment
	Expired     uint64
	Oldest      *time.Time
	Unavailable []string
}

var ErrGone = errors.New("segment expired, unavailable or changed")

func (r Ring) lock(name string) (*os.File, error) {
	if e := config.CheckDir(r.Dir); e != nil {
		return nil, e
	}
	if e := os.MkdirAll(r.Dir, 0700); e != nil {
		return nil, e
	}
	if e := config.CheckDir(r.Dir); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(r.Dir, name), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	// An incident pin briefly shares the manifest lock with segment closure.
	// Do not lose the recorder because a pin is being committed.
	for attempt := 0; ; attempt++ {
		e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			break
		}
		if name != "manifest.lock" || !errors.Is(e, unix.EWOULDBLOCK) || attempt >= 100 {
			f.Close()
			return nil, errors.New("ring busy")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return f, nil
}
func privateRead(path string, limit int64) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit || st.Mode().Perm()&0077 != 0 {
		return nil, ErrGone
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) != st.Size() {
		return nil, ErrGone
	}
	return b, e
}
func (r Ring) path(id string) string { return filepath.Join(r.Dir, id+".pcapng") }
func (r Ring) List() (m Manifest, err error) {
	if err = config.CheckDir(r.Dir); err != nil {
		return
	}
	b, e := privateRead(filepath.Join(r.Dir, "manifest.json"), 8<<20)
	if os.IsNotExist(e) {
		return m, nil
	}
	if e != nil {
		return m, e
	}
	if json.Unmarshal(b, &m) != nil || len(m.Segments) > 1088 {
		return Manifest{}, ErrGone
	}
	m.Oldest = nil
	m.Unavailable = nil
	for _, s := range m.Segments {
		if _, e = hex.DecodeString(s.ID); e != nil || len(s.ID) != 32 || s.Bytes < 1 || s.Bytes > 4<<20 || len(s.Interfaces) > 1024 || len(s.Stream) != 32 || len(s.SHA256) != 64 {
			return Manifest{}, ErrGone
		}
		st, e := os.Lstat(r.path(s.ID))
		if e != nil || !st.Mode().IsRegular() || st.Size() != s.Bytes || st.Mode().Perm()&0077 != 0 {
			m.Unavailable = append(m.Unavailable, s.ID)
			continue
		}
		if m.Oldest == nil || s.First.Before(*m.Oldest) {
			m.Oldest = &s.First
		}
	}
	return m, nil
}
func (r Ring) write(name string, b []byte) error {
	f, e := os.CreateTemp(r.Dir, ".stage-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(r.Dir, name))
}
func (r Ring) save(m Manifest) error {
	b, e := json.Marshal(Manifest{Segments: m.Segments, Expired: m.Expired})
	if e != nil || len(b) > 8<<20 {
		return errors.New("manifest limit")
	}
	return r.write("manifest.json", b)
}
func (r Ring) verified(s Segment) ([]byte, error) {
	b, e := privateRead(r.path(s.ID), s.Bytes)
	if e != nil || int64(len(b)) != s.Bytes || fmt.Sprintf("%x", sha256.Sum256(b)) != s.SHA256 {
		return nil, ErrGone
	}
	return b, nil
}
func (r Ring) Pin(id string, pin bool) error {
	lock, e := r.lock("manifest.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	m, e := r.List()
	if e != nil {
		return e
	}
	var count int
	var size int64
	for _, s := range m.Segments {
		if s.Pinned && s.ID != id {
			count++
			size += s.Bytes
		}
	}
	for i, s := range m.Segments {
		if s.ID != id {
			continue
		}
		if pin && (count >= 64 || size+s.Bytes > 64<<20) {
			return errors.New("incident quota exhausted")
		}
		if !pin && s.Pinned && len(m.Segments)-count > 1024 {
			return errors.New("rotate the ring before releasing another pin")
		}
		if pin {
			if _, e = r.verified(s); e != nil {
				return e
			}
		}
		m.Segments[i].Pinned = pin
		if e = r.Audit(fmt.Sprintf("pin=%t", pin), []string{id}); e != nil {
			return e
		}
		return r.save(m)
	}
	return ErrGone
}
func (r Ring) Audit(action string, ids []string) error {
	lock, e := r.lock("audit.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	path := filepath.Join(r.Dir, "audit.ndjson")
	if st, e := os.Lstat(path); e == nil && st.Size() >= 1<<20 {
		if e = os.Rename(path, path+".1"); e != nil {
			return e
		}
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	return errors.Join(json.NewEncoder(f).Encode(struct {
		At     time.Time
		Action string
		IDs    []string
	}{time.Now().UTC(), action, ids}), f.Close())
}
func newID() string { var id [16]byte; rand.Read(id[:]); return hex.EncodeToString(id[:]) }
func (r Ring) publish(stream string, frames []Frame) error {
	b := encode(frames)
	s := Segment{ID: newID(), Stream: stream, Frames: len(frames), Bytes: int64(len(b)), SHA256: fmt.Sprintf("%x", sha256.Sum256(b))}
	for _, f := range frames {
		t := time.Unix(0, f.NS).UTC()
		if s.First.IsZero() || t.Before(s.First) {
			s.First = t
		}
		if t.After(s.Last) {
			s.Last = t
		}
		if !slices.Contains(s.Interfaces, f.Interface) {
			s.Interfaces = append(s.Interfaces, f.Interface)
		}
	}
	if s.Bytes > r.Budget || s.Bytes > 4<<20 {
		return errors.New("segment exceeds ring budget")
	}
	if e := config.Reserve(r.Dir, s.Bytes+8<<20); e != nil {
		return e
	}
	lock, e := r.lock("manifest.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	m, e := r.List()
	if e != nil {
		return e
	}
	var size int64
	var count int
	for _, v := range m.Segments {
		if !v.Pinned {
			size += v.Bytes
			count++
		}
	}
	var retired []string
	m.Segments = slices.DeleteFunc(m.Segments, func(v Segment) bool {
		if v.Pinned || size+s.Bytes <= r.Budget && count < r.Files {
			return false
		}
		size -= v.Bytes
		count--
		m.Expired++
		retired = append(retired, v.ID)
		return true
	})
	if e = r.write(s.ID+".pcapng", b); e != nil {
		return e
	}
	m.Segments = append(m.Segments, s)
	if e = r.save(m); e != nil {
		os.Remove(r.path(s.ID))
		return e
	}
	for _, id := range retired {
		if e = os.Remove(r.path(id)); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return nil
}

// An interrupted publish may leave an untracked segment. Never remove an
// arbitrary file from the operator's directory. Refuse further growth until
// the operator has reconciled stray segments with the last atomic manifest.
func (r Ring) recoverRotation() error {
	lock, e := r.lock("manifest.lock")
	if e != nil {
		return e
	}
	defer lock.Close()
	m, e := r.List()
	if e != nil {
		return e
	}
	names := map[string]bool{}
	for _, s := range m.Segments {
		names[s.ID+".pcapng"] = true
	}
	dir, e := os.Open(r.Dir)
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.Readdirnames(1201)
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 1200 {
		return errors.New("too many files in recording directory")
	}
	for _, name := range entries {
		if strings.HasPrefix(name, ".stage-") || strings.HasSuffix(name, ".pcapng") && !names[name] {
			return errors.New("untracked packet data, review recording directory before restarting")
		}
	}
	return nil
}
func (r Ring) Record(ctx context.Context, in io.Reader) (Stats, error) {
	if r.Budget < 1 || r.Files < 1 || r.Files > 1024 || r.Interval < time.Second {
		return Stats{}, errors.New("set a positive ring budget, 1–1024 files and interval of at least one second")
	}
	lock, e := r.lock("writer.lock")
	if e != nil {
		return Stats{}, e
	}
	defer lock.Close()
	if e = r.recoverRotation(); e != nil {
		return Stats{}, e
	}
	stream := newID()
	var frames []Frame
	size := 28
	flush := func() error {
		if len(frames) == 0 {
			return nil
		}
		e := r.publish(stream, frames)
		frames = nil
		size = 28
		return e
	}
	stats, err := read(ctx, in, true, func(f Frame) error {
		n := 67 + len(f.Data)
		if len(frames) > 0 && (len(frames) >= 4096 || size+n > int(min(r.Budget, 4<<20)) || f.NS-frames[0].NS >= int64(r.Interval)) {
			if e := flush(); e != nil {
				return e
			}
		}
		f.Data = bytes.Clone(f.Data)
		frames = append(frames, f)
		size += n
		return nil
	})
	return stats, errors.Join(err, flush())
}
