package appdb

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"wirehound/internal/learn"
)

func (d *DB) Model() *learn.Model { return d.model.Load() }

func (d *DB) modelPath() string { return filepath.Join(filepath.Dir(d.file), "activity-model.json") }

// Optional estimates fail closed without interrupting the packet monitor.
const maxCheckpoint = 448 << 10

type checkpoint struct {
	Format int
	Model  *learn.Model
	Votes  []byte
	Last   [201]int64
}

func (d *DB) loadModel() {
	d.readState(nil)
}

func (d *DB) readState(history *learn.History) {
	st, e := os.Lstat(d.modelPath())
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > maxCheckpoint {
		return
	}
	f, e := os.Open(d.modelPath())
	if e != nil {
		return
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxCheckpoint+1))
	if e != nil || len(b) > maxCheckpoint {
		return
	}
	var state checkpoint
	if decode(b, &state) == nil && state.Format == 1 {
		var h learn.History
		if state.Model != nil && !state.Model.Valid() || !h.Unpack(state.Votes) {
			return
		}
		h.Last = state.Last
		if history != nil {
			*history = h
		}
		d.model.Store(state.Model)
		return
	}
	var m learn.Model
	if len(b) <= learn.MaxFile && decode(b, &m) == nil && m.Valid() {
		d.model.Store(&m)
	}
}
func (d *DB) ImportModel(b []byte) error {
	var m learn.Model
	if len(b) > learn.MaxFile || decode(b, &m) != nil || !m.Valid() {
		return invalid
	}
	return d.SetModel(&m)
}
func (d *DB) SetModel(m *learn.Model) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m == nil {
		if e := os.Remove(d.modelPath()); e != nil && !os.IsNotExist(e) {
			return e
		}
		d.model.Store(nil)
		return nil
	}
	if !m.Valid() {
		return invalid
	}
	b, e := json.Marshal(m)
	if e != nil || len(b) > learn.MaxFile {
		return invalid
	}
	if e = writePrivate(d.modelPath(), b); e != nil {
		return e
	}
	d.model.Store(m)
	return nil
}

// OpenLearner reads only the small model, independent of the optional catalog.
func OpenLearner(folder string) *DB { return OpenWithHistory(folder, nil) }
func OpenWithHistory(folder string, h *learn.History) *DB {
	if folder == "" {
		return nil
	}
	d := &DB{file: filepath.Join(folder, "applications.json")}
	d.readState(h)
	return d
}
func (d *DB) AutoLearn() bool {
	if d == nil {
		return false
	}
	st, err := os.Lstat(filepath.Join(filepath.Dir(d.file), "activity-auto"))
	return err == nil && st.Mode().IsRegular() && st.Size() == 0
}
func (d *DB) Schedule(on bool) error {
	path := filepath.Join(filepath.Dir(d.file), "activity-auto")
	if on {
		return writePrivate(path, nil)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Save the model and evidence together so a crash cannot split generations.
func (d *DB) Checkpoint(h learn.History, m *learn.Model) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m != nil && !m.Valid() || len(h.Samples) > learn.Limit {
		return invalid
	}
	raw, e := json.Marshal(checkpoint{1, m, h.Pack(), h.Last})
	if e != nil || len(raw) > maxCheckpoint {
		return invalid
	}
	if e = writePrivate(d.modelPath(), raw); e != nil {
		return e
	}
	d.model.Store(m)
	return nil
}
