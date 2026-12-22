//go:build qualification

package store

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"wirehound/internal/model"
)

// Compare the same 48 investigation windows, including a hit near the
// oldest boundary. No stored data or gateway connection is needed.
func TestExactIPDayQualification(t *testing.T) {
	cfg := settings(t)
	st := openTest(t, cfg)
	defer st.Close()
	ctx := t.Context()
	end := time.Unix(1800000000, 0).UTC()
	stop := end.Unix() / 60
	_, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('grid','[]','interface/demo','ip')")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port)
 VALUES('grid',?,?,'lab','192.0.2.5',?,'upload','128','1','test.example','Demo','TCP',443)`)
	if err != nil {
		t.Fatal(err)
	}
	target := "203.0.113.11"
	for m := stop - 1440; m < stop; m++ {
		for n := 0; n < 96; n++ {
			peer := fmt.Sprintf("198.51.100.%d", n+1)
			if n == 0 && (m-(stop-1440))%89 == 0 {
				peer = target
			}
			if _, err = stmt.Exec(m*100+int64(n), m*minuteNS, peer); err != nil {
				t.Fatal(err)
			}
		}
	}
	stmt.Close()
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	search := func() []model.Summary {
		var got []model.Summary
		for t1 := end; t1.After(end.Add(-24 * time.Hour)); t1 = t1.Add(-30 * time.Minute) {
			t0 := t1.Add(-30 * time.Minute)
			s, e := st.Investigation(ctx, model.Filter{Dataset: "grid", From: &t0, To: &t1, Search: target})
			if e != nil {
				t.Fatal(e)
			}
			got = append(got, s)
		}
		return got
	}
	clock := time.Now()
	want := search()
	raw := time.Since(clock)
	ix := newAddressIndex("grid")
	clock = time.Now()
	for i := stop - 1440; i < stop; i += 6 {
		if err = ix.fill(ctx, st.reader, i, i+6); err != nil {
			t.Fatal(err)
		}
	}
	build := time.Since(clock)
	st.addresses = ix
	clock = time.Now()
	got := search()
	warm := time.Since(clock)
	if !reflect.DeepEqual(got, want) || len(got) != 48 || len(got[47].Activity) != 1 {
		t.Fatal("results differ")
	}
	t.Logf("138240 rows, 48 windows. Original %v, one-time filter construction %v, warm %v", raw, build, warm)
}
