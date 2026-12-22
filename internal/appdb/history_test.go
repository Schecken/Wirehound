package appdb

import (
	"encoding/json"
	"os"
	"testing"
	"time"
	"wirehound/internal/learn"
)

func TestCheckpointAcrossRestart(t *testing.T) {
	folder := t.TempDir()
	d := OpenLearner(folder)
	at := time.Unix(1700000000, 0)
	var rows []learn.Sample
	for i := int64(0); i < 40; i++ {
		for k, c := range []string{"Music", "AI"} {
			rows = append(rows, learn.Sample{Second: at.Unix() - 10*i, Shape: k + 1, Category: c})
		}
	}
	h, m := learn.History{}.Advance(rows[:8], nil, at)
	if m != nil || d.Checkpoint(h, m) != nil {
		t.Fatal("partial save")
	}
	var next learn.History
	d = OpenWithHistory(folder, &next)
	if len(next.Samples) != 8 {
		t.Fatal("lost pending votes")
	}
	next, m = next.Advance(rows, d.Model(), at)
	if m.Lookup(2) != "AI" || d.Checkpoint(next, m) != nil {
		t.Fatal(m)
	}
	var recovered learn.History
	d = OpenWithHistory(folder, &recovered)
	st, e := os.Stat(d.modelPath())
	if e != nil || st.Mode().Perm() != 0600 || d.Model().Lookup(1) != "Music" || len(recovered.Samples) != 80 || recovered.Last != next.Last {
		t.Fatal("restart")
	}
	if d.SetModel(nil) != nil {
		t.Fatal("clear")
	}
	var cleared learn.History
	if OpenWithHistory(folder, &cleared).Model() != nil || len(cleared.Samples) > 0 {
		t.Fatal("history survived reset")
	}
}

func TestLargestCheckpointAndImportReset(t *testing.T) {
	dir := t.TempDir()
	db := OpenLearner(dir)
	at := time.Unix(1700000000, 0)
	rows := make([]learn.Sample, learn.Limit)
	for i := range rows {
		rows[i] = learn.Sample{Second: at.Unix() - int64(10*i), Shape: 1 + i%200, Category: []string{"Music", "Streaming"}[i%2]}
	}
	h, m := learn.History{}.Advance(rows, nil, at)
	if !m.Valid() || len(m.Leaves) != 200 || db.Checkpoint(h, m) != nil {
		t.Fatal("largest checkpoint rejected")
	}
	info, e := os.Stat(db.modelPath())
	if e != nil || info.Size() > maxCheckpoint {
		t.Fatal(e)
	}
	t.Log("checkpoint bytes", info.Size())
	var loaded learn.History
	db = OpenWithHistory(dir, &loaded)
	if len(loaded.Samples) != learn.Limit || len(db.Model().Leaves) != 200 {
		t.Fatal("incomplete restore")
	}
	raw, e := json.Marshal(db.Model())
	if e != nil || len(raw) > learn.MaxFile || db.ImportModel(raw) != nil {
		t.Fatal("model-only round trip failed")
	}
	var after learn.History
	db = OpenWithHistory(dir, &after)
	if len(after.Samples) != 0 || !db.Model().Valid() {
		t.Fatal("import must reset private evidence")
	}
}
