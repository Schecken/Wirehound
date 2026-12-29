package store

import (
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestHideRepeat(t *testing.T) {
	ctx := t.Context()
	cfg := settings(t)
	cfg.ReceiverDataset = "lab"
	st := openTest(t, cfg)
	defer func() { st.Close() }()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	at := time.Unix(1800000000, 0)
	add := func(id, name, peer string, severity int) {
		exec(`INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport)
 VALUES('lab',?,?,'lan','192.0.2.1',?,9900027,2,?,?,'alert','observed',1,1,'')`, "packet/behavior/"+id, at.UnixNano(), peer, name+" · New in 24 h · "+id+" MB sent in 5 min", severity)
	}
	read := func(history bool, n int) model.Summary {
		t.Helper()
		s, err := st.AlertInbox(ctx, model.Filter{Dataset: "lab"}, true, history, 0)
		if err != nil || len(s.Reviews) != n {
			t.Fatal(err, s.Reviews)
		}
		return s
	}
	peer := "198.51.100.2"
	add("60", "Video", peer, 3)
	r := read(false, 1).Reviews[0]
	if err := st.ReviewAlert(ctx, "lab", r.ID, "hide", "stale"); err == nil {
		t.Fatal("stale")
	}
	if err := st.ReviewAlert(ctx, "lab", r.ID, "acknowledged", r.Version); err != nil {
		t.Fatal(err)
	}
	if err := st.ReviewAlert(ctx, "lab", r.ID, "hide", r.Version); err != nil {
		t.Fatal(err)
	}
	exec("DELETE FROM signature")
	st.Close()
	st = openTest(t, cfg)
	s := read(true, 0)
	if len(s.HiddenRepeats) != 1 {
		t.Fatal("lost preference")
	}
	add("61", "Video", peer, 3)
	exec("UPDATE signature SET hits=2")
	read(false, 0)
	if read(true, 1).Reviews[0].State != "hidden" {
		t.Fatal("not in history")
	}
	add("62", "Other", peer, 3)
	add("63", "Video", "198.51.100.3", 3)
	add("64", "Video", peer, 1)
	for _, v := range read(false, 3).Reviews {
		if v.Priority == "High priority" && (v.CanHide || st.ReviewAlert(ctx, "lab", v.ID, "hide", v.Version) == nil) {
			t.Fatal("hid urgent")
		}
	}
	n := st.NewNotifier("http://127.0.0.1/alerts")
	n.Notification("on", at.Add(-time.Minute))
	d := new(fakeDestination)
	n.send(ctx, d, at.Add(time.Minute))
	if len(d.messages) != 1 || d.messages[0].Count != 3 || d.messages[0].Severity != 1 {
		t.Fatal(d.messages)
	}
	token := s.HiddenRepeats[0].Link
	if st.ReviewAlert(ctx, "other", token, "restore", "") == nil {
		t.Fatal("cross dataset")
	}
	if err := st.ReviewAlert(ctx, "lab", token, "restore", ""); err != nil {
		t.Fatal(err)
	}
	read(false, 4)
}

func TestHiddenCountry(t *testing.T) {
	ctx := t.Context()
	st := openTest(t, settings(t))
	defer st.Close()
	_, err := st.db.Exec(`INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip');
 INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport)
 VALUES('lab','packet/country/a',2,'lan','192.0.2.1','198.51.100.4',9900023,1,'Country watch · HK',3,'alert','observed',1,1,'TCP')`)
	if err != nil {
		t.Fatal(err)
	}
	f := model.Filter{Dataset: "lab"}
	if err = st.ReviewAlert(ctx, "lab", "country/HK", "hide", "2/1/1"); err != nil {
		t.Fatal(err)
	}
	if _, err = st.db.Exec("UPDATE signature SET hits=2"); err != nil {
		t.Fatal(err)
	}
	s, err := st.AlertInbox(ctx, f, true, false, 0)
	if err != nil || len(s.Alerts) != 0 {
		t.Fatal(err, s)
	}
	s, err = st.AlertInbox(ctx, f, true, true, 0)
	if err != nil || len(s.Reviews) != 1 || s.Reviews[0].State != "hidden" {
		t.Fatal(err, s)
	}
	events, err := st.CountryEvents(ctx, "lab", "HK", "")
	if err != nil || len(events.Events) != 1 || events.Events[0].State != "hidden" {
		t.Fatal(err, events)
	}
}

func TestRepeatDestinationIdentity(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	pattern := func(name, amount string) string {
		t.Helper()
		var result string
		err := st.reader.QueryRowContext(t.Context(), "SELECT "+quietKey+` FROM (SELECT 'packet/behavior/sample' id,3 severity,
   9900025 rule,2 revision,'lan' scope,'192.0.2.1' src,'198.51.100.2' dst,'' transport,NULL service_port,
   'alert' action,'observed' verdict,? title) a`, "New destination in 24 h · "+name+" · "+amount+" MB sent in 5 min").Scan(&result)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	a := pattern("one.example", "50")
	if a != pattern("one.example", "200") || a == pattern("two.example", "50") {
		t.Fatal("destination grouping changed")
	}
}
