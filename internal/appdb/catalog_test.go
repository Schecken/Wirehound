package appdb

import (
	"bytes"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	dir := t.TempDir()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	db, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Log("heap delta", int64(after.HeapAlloc)-int64(before.HeapAlloc), "bytes", db.Status().Bytes)
	if db.Status().Services < 1000 || db.Status().Domains < 10000 || db.Status().Bytes >= 5<<20 || int64(after.HeapAlloc)-int64(before.HeapAlloc) > 15<<20 {
		t.Fatal(db.Status())
	}
	for _, tc := range []struct{ host, want string }{{"disney.images.edge.bamgrid.com", "Disney"}, {"other.edge.bamgrid.com", "Bamtech"}, {"cdn.netflix.com", "Netflix"}, {"x.github.com", "GitHub"}, {"fakegithub.com", ""}, {"tenant.cloudfront.net", ""}, {"tenant.github.io", ""}} {
		if r, _ := db.Match(tc.host); r.Service != tc.want {
			t.Fatal(tc, r)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !strings.HasPrefix(Provider(netip.MustParseAddr(ip)), "AS13335 ") {
			t.Fatal(ip)
		}
	}
	if Provider(netip.MustParseAddr("10.0.0.1")) != "" {
		t.Fatal("private range")
	}
	if e = db.Change("save", []byte(`{"Domain":"Radio.Example","Service":"Music","Category":"Audio","Icon":"music"}`)); e != nil {
		t.Fatal(e)
	}
	exported, e := db.Export()
	if e != nil {
		t.Fatal(e)
	}
	if e = db.Change("import", bytes.Replace(exported, []byte("00cdn.com"), []byte("co.uk"), 1)); e == nil {
		t.Fatal("imported catalog accepted a public suffix")
	}
	db, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	if r, local := db.Match("cdn.radio.example"); !local || r.Icon != "music" {
		t.Fatal(r)
	}
	for _, v := range []string{`{"Domain":"co.uk","Service":"bad","Category":"test"}`, `{"Domain":"*.test"}`, `{"Domain":"127.0.0.1","Service":"A","Category":"test"}`} {
		if db.Change("save", []byte(v)) == nil {
			t.Fatal(v)
		}
	}
	if db.Change("import", []byte("{}")) == nil || db.Change("rollback", nil) != nil || len(db.Status().Custom) != 0 {
		t.Fatal("rollback")
	}
	if db.Change("import", exported) != nil || len(db.Status().Custom) != 1 {
		t.Fatal("import")
	}
	if db.Change("delete", []byte(`{"Domain":"radio.example"}`)) != nil || len(db.Status().Custom) != 0 {
		t.Fatal("delete")
	}
}
func TestRebuild(t *testing.T) {
	path := os.Getenv("WIREHOUND_COMMUNITY")
	if path == "" {
		t.Skip("requires source snapshot")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Compile(raw)
	if e != nil || !bytes.Equal(b, []byte(builtin)) {
		t.Fatal("snapshot differs", e)
	}
	if _, e = Compile(raw[:len(raw)/2]); e == nil {
		t.Fatal("truncated input")
	}
}

func TestLegacyCatalogSuffix(t *testing.T) {
	data := Data{Catalog: builtin + "1cooldns.com\tDynu\n"}
	idx, err := parse(data, false)
	if err != nil || idx.names["1cooldns.com"] != "" {
		t.Fatal("retired mapping", err)
	}
	if _, err = parse(data, true); err == nil {
		t.Fatal("public suffix imported")
	}
}

func TestServiceLabels(t *testing.T) {
	const host = "disney.images.edge.bamgrid.com"
	for _, tc := range []struct {
		parent      string
		supplied    bool
		label, want string
	}{
		{"bamtech", false, "", "disney"},
		{"new-owner", false, "", ""},
		{"bamtech", true, "explicit", "explicit"},
		{"bamtech", true, "", ""},
	} {
		owners := map[string]string{"bamgrid.com": tc.parent}
		if tc.supplied {
			owners[host] = tc.label
		}
		applyServiceLabels(owners)
		if owners[host] != tc.want || owners["bamgrid.com"] != tc.parent {
			t.Fatal(owners)
		}
	}
}
