package store

import (
	"math/big"
	"strings"
	"testing"
	"wirehound/internal/model"
)

func TestAppCoverageAndGaps(t *testing.T) {
	if identified("SSH") || identified("STUN") || identified(portHint("TCP", 21)) || identified(portHint("UDP", 443)) || appEvidence("TLS SNI App match", "Radio", "radio.example") != "Direct" {
		t.Fatal("protocol or evidence classification")
	}
	var s siteTotals
	for _, name := range []string{"Radio", "HTTPS"} {
		v := &siteCount{service: name}
		n := int64(70)
		if name == "HTTPS" {
			n = 30
		}
		v.add("download", big.NewInt(n))
		s.finish(v, 1)
	}
	u := s.result()
	if u.Identified != "70" || u.ProtocolOnly != "30" || u.UnmatchedDomain != "0" || u.NoLabel != "0" || u.Total != "100" {
		t.Fatal(u)
	}
	var g gaps
	g.add("Unknown", "192.0.2.5", big.NewInt(12))
	g.add("radio.test", "192.0.2.4", big.NewInt(9))
	g.add("radio.test", "192.0.2.3", big.NewInt(9))
	g.finish(u)
	if len(u.Gaps) != 2 || u.Gaps[0].Destination != "radio.test" || u.Gaps[0].Bytes != "18" || u.Partial {
		t.Fatal(u)
	}
	for _, v := range []struct {
		port       uint16
		size, hint string
	}{{443, "128000", "Bulk"}, {3478, "12000", "Possible call"}, {3074, "25000", "Possible gaming"}} {
		f := model.LocalFlow{Protocol: "UDP", Packets: "100", Bytes: v.size, Port: &v.port, Direction: "download"}
		if !strings.HasPrefix(activity(f), v.hint) {
			t.Fatal(v)
		}
		f.Service = "Radio"
		if activity(f) != "" {
			t.Fatal("replaced known service")
		}
	}
}

func TestTrainingSelection(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	_, e := st.db.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('live','[]','interface','ip')`)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct{ reason, port string }{{"TLS SNI App match", "443"}, {"App override", "443"}, {"DNS answer", "443"}, {"nDPI", "443"}, {"HTTP Host", "22"}} {
		_, e = st.db.Exec(`INSERT INTO receipt VALUES('live','interface/test','1',?,'d',0,1,0,'accepted')`, v.reason)
		if e != nil {
			t.Fatal(e)
		}
		_, e = st.db.Exec(`INSERT INTO contribution(dataset,source,epoch,obs,scope,end_ns,local_addr,peer,direction,basis,bytes_decimal,packets_decimal,proto,port,category,fingerprint) VALUES('live','interface/test','1',?,'lab',1000000000,'192.0.2.1','198.51.100.1','download','ip','1500000','1000','TCP',?,'Streaming',?)`, v.reason, v.port, v.reason)
		if e != nil {
			t.Fatal(e)
		}
	}
	s, e := st.Training(t.Context(), "live")
	if e != nil || len(s) != 2 || s[0].Shape != 25 {
		t.Fatal(s, e)
	}
}

func TestConfidence(t *testing.T) {
	for _, tc := range [][3]string{{"DNS answer TLS SNI", "TLS SNI", "Observed"}, {"QUIC SNI", "QUIC SNI", "Observed"}, {"HTTP Host", "HTTP Host", "Observed"}, {"DNS association", "DNS", "Probable"}, {"Pi-hole · DNS association", "Pi-hole DNS", "Probable"}, {"nDPI", "nDPI", "Classified"}, {"DNS answer App override", "Manual", "Assigned"}, {"", "Unknown", "Unknown"}} {
		if m, c := identification(tc[0], "HTTPS", ""); m != tc[1] || c != tc[2] {
			t.Fatal(tc, m, c)
		}
	}
}
