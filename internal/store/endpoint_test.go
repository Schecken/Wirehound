package store

import (
	"compress/zlib"
	"io"
	"math/big"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestEndpointEvidence(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	now := time.Unix(1800000000, 0).UTC()
	exec := func(s string, a ...any) {
		t.Helper()
		if _, err := st.db.Exec(s, a...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('grid','[]','interface/test0','ip')")
	q := model.EndpointQuery{Dataset: "grid", Client: "192.0.2.1", Peer: "198.51.100.1", Scope: "lab", At: now}
	for i, sec := range []int{29, 31, 1, 86000} {
		client := q.Client
		if i == 2 {
			client = "192.0.2.2"
		}
		exec("INSERT INTO rollup(dataset,obs,end_ns,scope,local_addr,peer,direction,bytes_decimal,packets_decimal,domain,service,proto,port) VALUES('grid',?,?,'lab',?,?,'upload','123','1','abc.example','Test','UDP',53)", i, now.Add(-time.Duration(sec)*time.Second).UnixNano(), client, q.Peer)
	}
	b := detailBuild{}
	b.add(1, detailKey{"lab", q.Client, "abc.example", "Test", q.Peer}, "upload", big.NewInt(111))
	b.add(1, detailKey{"lab", "192.0.2.2", "other.example", "Other", q.Peer}, "download", big.NewInt(22))
	b.add(1, detailKey{"lab", q.Client, "bad.example", "Other", q.Peer + "0"}, "download", big.NewInt(5))
	b.add(1, detailKey{"wan", q.Client, "bad.example", "Other", q.Peer}, "download", big.NewInt(5))
	body := b[1].pack(zlib.NewWriter(io.Discard))
	for _, sec := range []int64{60, 0, 86460} {
		exec("INSERT INTO dashboard_minute VALUES('grid',?,'111','22')", now.Unix()-sec)
		exec("INSERT INTO breakdown VALUES('grid',?,?)", now.Unix()-sec, body)
	}
	exec("INSERT INTO history_block VALUES('grid',?,900,?)", now.Unix()-1800, body)
	r, err := st.Endpoint(t.Context(), q, now)
	if err != nil || len(r.Nearby) != 1 || r.Nearby[0].Count != 1 || len(r.History) != 2 || r.Upload != "222" || r.Download != "44" || r.Samples != 4 || len(r.Devices) != 2 || r.Intervals != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	exec("DELETE FROM breakdown")
	exec("DELETE FROM history_block")
	r, err = st.Endpoint(t.Context(), q, now)
	if err != nil || r.Upload != "492" || r.Samples != 4 {
		t.Fatal(r, err)
	}
	start := now.Add(-time.Hour)
	s, err := st.Investigation(t.Context(), model.Filter{Dataset: q.Dataset, Search: q.Peer, From: &start, To: &now})
	if err != nil || len(s.Trace) != 3 || s.PreviousNS == nil || *s.PreviousNS != now.Add(-86000*time.Second).UnixNano() {
		t.Fatal(s, err)
	}
}
