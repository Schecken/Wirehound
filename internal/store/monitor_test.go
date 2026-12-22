package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"
	"wirehound/internal/capture"
	"wirehound/internal/model"
	"wirehound/internal/signature"
	"wirehound/internal/source"
	"wirehound/internal/testcapture"
)

type loopDevice struct {
	block  []byte
	cancel context.CancelFunc
}

func (d loopDevice) ReadBlock() ([]byte, uint32, error) { d.cancel(); return d.block, 0, nil }
func (d loopDevice) Close() error                       { return nil }

func TestDirectAccounting(t *testing.T) {
	s := settings(t)
	s.ReceiverDataset = "direct"
	s.MonitorInterface = "test0"
	s.History.Rollup = 1
	st := openTest(t, s)
	defer st.Close()
	var buf bytes.Buffer
	_, err := capture.Read(t.Context(), bytes.NewReader(testcapture.Classic(12)), func(f capture.Frame) error {
		data := f.Data[:min(signature.SnapLen, len(f.Data))]
		header := make([]byte, 26)
		binary.LittleEndian.PutUint32(header[16:], uint32(len(data)))
		binary.LittleEndian.PutUint32(header[20:], uint32(f.Original))
		binary.LittleEndian.PutUint16(header[24:], 26)
		buf.Write(header)
		buf.Write(data)
		buf.Write(make([]byte, (-buf.Len())&7))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	rules, err := signature.Open(t.TempDir(), nets)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../contracts/packet-test.rules")
	if err != nil {
		t.Fatal(err)
	}
	if err = rules.Replace(raw); err != nil {
		t.Fatal(err)
	}
	run := func(iface string) error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		m := source.Monitor{Rules: rules, Dataset: "direct", Scope: "lan", Interface: iface, Limit: 8192, Reader: loopDevice{buf.Bytes(), cancel}}
		return m.Receive(ctx, "", []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, st)
	}
	for range 2 {
		if err := run("test0"); err != nil {
			t.Fatal(err)
		}
	}
	if err := run("test1"); err == nil {
		t.Fatal("mixed interface accepted")
	}
	if st.book.today == nil {
		t.Fatal("missing daily counters")
	}
	var total uint64
	for _, d := range st.book.today.Devices {
		total += d.Up + d.Down
	}
	if total != 3456 || len(st.stream.bins) == 0 {
		t.Fatalf("daily=%d bins=%d", total, len(st.stream.bins))
	}
	st.flushStream(t.Context(), "direct", time.Unix(st.book.today.Last+120, 0), time.Minute)
	var bins int
	if e := st.reader.QueryRow("SELECT count(*) FROM protocol_cache WHERE dataset='direct'").Scan(&bins); e != nil || bins == 0 {
		t.Fatal(bins, e)
	}
	overview, err := st.Summary(t.Context(), model.Filter{Dataset: "direct"})
	if len(overview.Alerts) != 24 {
		t.Fatalf("got %d packet alerts", len(overview.Alerts))
	}
	for _, key := range overview.AlertKeys {
		caseData, e := st.AlertFlows(t.Context(), "direct", key)
		if e != nil || len(caseData.Flows) != 1 || caseData.Match != "Triggering observation" || caseData.Event == nil || caseData.Event.Kind != "Exact" {
			t.Fatalf("case %s %+v %v", key, caseData, e)
		}
	}
	for sid, want := range map[int]int{9900001: 4, 9900002: 8, 9900003: 8, 9900004: 0, 9900005: 4} {
		var count int
		if e := st.db.QueryRow("SELECT count(*) FROM signature WHERE rule=?", sid).Scan(&count); e != nil || count != want {
			t.Fatal(sid, count, want, e)
		}
	}
	if err != nil || overview.Total != "3456" || overview.Upload != "864" || overview.Download != "2592" {
		t.Fatal(overview.Overview, err)
	}
}

func TestAlertCandidates(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	_, err := st.db.Exec(`
 INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('demo','[]','a','ip');
 INSERT INTO signature(dataset,id,at,scope,src,dst,transport,service_port) VALUES('demo','eve',10000000000,'lan','192.0.2.1','198.51.100.1','TCP',443);
 INSERT INTO receipt SELECT 'demo','interface/x','x',value,'digest',0,10000000000,0,'accepted' FROM json_each('["yes","port","proto","other","late"]');
 INSERT INTO contribution(dataset,source,epoch,obs,scope,end_ns,local_addr,peer,direction,basis,bytes_decimal,packets_decimal,proto,port)
 SELECT 'demo','interface/x','x',id,'lan',ns,'192.0.2.1',addr,'upload','ip','100','2',protocol,p FROM (
 SELECT 'yes' id,10000000000 ns,'198.51.100.1' addr,'TCP' protocol,443 p
 UNION ALL SELECT 'port',10000000000,'198.51.100.1','TCP',22
 UNION ALL SELECT 'proto',10000000000,'198.51.100.1','UDP',443
 UNION ALL SELECT 'other',10000000000,'198.51.100.2','TCP',443
 UNION ALL SELECT 'late',14000000000,'198.51.100.1','TCP',443);`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.AlertFlows(t.Context(), "demo", "eve")
	if err != nil || len(got.Flows) != 1 || got.Flows[0].To != "198.51.100.1" {
		t.Fatal(err, got)
	}
	if _, err = st.db.Exec("INSERT INTO alert_observation VALUES('demo','eve','interface/x','x','expired')"); err != nil {
		t.Fatal(err)
	}
	got, err = st.AlertFlows(t.Context(), "demo", "eve")
	if err != nil || len(got.Flows) != 0 {
		t.Fatal("expired trigger broadened", err, got)
	}
	if _, err = st.AlertFlows(t.Context(), "other", "eve"); err == nil {
		t.Fatal("wrong dataset")
	}
}
