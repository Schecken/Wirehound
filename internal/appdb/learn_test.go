package appdb

import (
	"os"
	"testing"
)

func TestActivityPersistence(t *testing.T) {
	dir := t.TempDir()
	open := func() *DB {
		d, e := Open(dir)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	d := open()
	if d.Model() != nil {
		t.Fatal("default")
	}
	raw := []byte(`{"Version":1,"Examples":15,"Validation":3,"Leaves":[{"Shape":25,"Category":"Streaming","Support":9,"Checked":3,"Correct":3}]}`)
	if err := d.ImportModel(raw); err != nil {
		t.Fatal(err)
	}
	d = open()
	if d.Model().Lookup(25) != "Streaming" {
		t.Fatal("restart")
	}
	for _, b := range [][]byte{[]byte("null"), []byte("{}"), append(raw, '0'), make([]byte, 32769), []byte(`{"Version":1,"Examples":15,"Validation":3,"Leaves":[{"Shape":25,"Category":"Example Inc","Support":9,"Checked":3,"Correct":3}]}`)} {
		if d.ImportModel(b) == nil || d.Model().Lookup(25) != "Streaming" {
			t.Fatal("invalid import changed active model")
		}
	}
	if err := os.WriteFile(d.modelPath(), []byte("{"), 0600); err != nil || open().Model() != nil {
		t.Fatal("bad model should fail closed")
	}
	if d.SetModel(nil) != nil || open().Model() != nil {
		t.Fatal("remove")
	}
}
