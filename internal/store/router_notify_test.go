package store

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"wirehound/internal/delivery"
)

func TestRouterNotifications(t *testing.T) {
	s := settings(t)
	s.ReceiverDataset = "lab"
	st := openTest(t, s)
	defer st.Close()
	n := st.NewNotifier("http://127.0.0.1/alerts")
	ctx := t.Context()
	at := time.Unix(1800000000, 0)
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("INSERT INTO signature(dataset,id,at,severity) VALUES('lab','a',?,2),('lab','b',?,1)", at.Add(time.Second).UnixNano(), at.Add(-time.Second).UnixNano()); err != nil {
		t.Fatal(err)
	}
	d := new(fakeDestination)
	n.send(ctx, d, at.Add(time.Minute))
	if len(d.messages) > 0 {
		t.Fatal("default sent")
	}
	n.Notification("on", at)
	d.outage = true
	for i := 1; i <= 3; i++ {
		n.send(ctx, d, at.Add(time.Duration(i)*time.Minute))
	}
	if len(d.messages) != 1 || d.messages[0].Count != 1 || d.messages[0].Severity != 2 {
		t.Fatal(d.messages)
	}
	n.Notification("off", at)
	if on, _ := n.Notification("", at); on {
		t.Fatal("still on")
	}
	if on, _ := n.Notification("ntfy", at); !on || n.route.Channel != "ntfy" {
		t.Fatal("private ntfy")
	}
	n.Notification("off", at)
	if on, _ := n.Notification("on", at); !on || n.route.Channel != "webhook" {
		t.Fatal("reset webhook")
	}
}

func TestRouterWebhook(t *testing.T) {
	payload := make(chan []byte, 1)
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		payload <- b
		w.WriteHeader(204)
	}))
	defer endpoint.Close()
	s := settings(t)
	s.ReceiverDataset = "lab"
	st := openTest(t, s)
	defer st.Close()
	at := time.Unix(1800000000, 0)
	if _, err := st.db.Exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("INSERT INTO signature(dataset,id,at,severity,src,title) VALUES('lab','sensitive',?,2,'192.0.2.4','private alert')", at.Add(time.Second).UnixNano()); err != nil {
		t.Fatal(err)
	}
	n := st.NewNotifier(endpoint.URL)
	n.Notification("on", at)
	n.send(t.Context(), delivery.HTTP{}, at.Add(time.Minute))
	select {
	case b := <-payload:
		var body map[string]any
		if json.Unmarshal(b, &body) != nil || len(body) != 4 || body["Count"] != float64(1) || body["Severity"] != float64(2) || body["Mode"] != "digest" || len(fmt.Sprint(body["Key"])) != 64 {
			t.Fatal("invalid webhook")
		}
	default:
		t.Fatal("missing delivery")
	}
}
