package store

import (
	"reflect"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestAddressWindows(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "test0"
	cfg.History.Rollup = 1
	cfg.ReceiverDataset = "grid"
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('grid','[]','interface/test0','ip')")
	start := time.Unix(6001, 0).UTC()
	end := start.Add(30 * time.Minute)
	peer := "198.51.100.1"
	for i := 0; i <= 30; i++ {
		name := "198.51.100.10"
		if i%2 == 0 {
			name = peer
		}
		exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port) VALUES('grid',?,?,'lab','192.0.2.1',?,'unknown','10','1','test.example','Test','UDP',53)", i, start.Add(time.Duration(i)*time.Minute).UnixNano(), name)
	}
	exec("INSERT INTO receipt VALUES('grid','src','e','raw','x',1,2,0,'accepted')")
	exec("INSERT INTO contribution(dataset,source,epoch,obs,end_ns,scope,local_addr,peer,direction,basis,bytes_decimal,packets_decimal) VALUES('grid','src','e','raw',?,'lab','2001:db8::1',?,'internal','ip','10','1')", start.Add(3*time.Minute).UnixNano(), peer)
	ix := st.addresses
	if ix == nil {
		t.Fatal("missing index")
	}
	if err := ix.fill(ctx, st.reader, 100, 131); err != nil {
		t.Fatal(err)
	}
	// Missing, unfinished and saturated slots must all fall back to SQL.
	ix.slots[104] = nil
	ix.slots[106].complete = false
	for j := range ix.slots[109].bits {
		ix.slots[109].bits[j] = ^uint64(0)
	}
	f := model.Filter{Dataset: "grid", From: &start, To: &end}
	for _, term := range []string{peer, "198.51.100.10", "192.0.2.1", "2001:db8:0::1", "203.0.113.25", "test.example"} {
		f.Search = term
		st.addresses = nil
		want, err := st.Investigation(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		st.addresses = ix
		got, err := st.Investigation(ctx, f)
		if err != nil || !reflect.DeepEqual(want, got) {
			t.Fatalf("%s: %v, activities %d vs %d", term, err, len(got.Activity), len(want.Activity))
		}
		if term == peer && len(got.Activity) != 16 {
			t.Fatal(len(got.Activity))
		}
	}
	f.Search = peer
	if windows, ok := ix.windows(f); !ok || len(windows) < 2 {
		t.Fatal(windows)
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = ix.commit(tx, []model.Flow{{Dataset: "grid", End: start.Add(time.Minute)}}); err != nil || ix.slots[101] != nil {
		t.Fatal(err, "late arrival not invalidated")
	}
	if err = ix.fill(ctx, st.reader, 100, 131); err != nil {
		t.Fatal(err)
	}
	f.Search = "203.0.113.25"
	if windows, ok := ix.windows(f); !ok || len(windows) > 0 {
		t.Fatal(windows)
	}
	f.Dataset = "other"
	if _, ok := ix.windows(f); ok {
		t.Fatal("wrong dataset")
	}
}
