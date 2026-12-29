package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

func TestSharedDiagram(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), ReceiverDataset: "live"}
	handler, _ := New(host, s, &fake{}, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	call := func(method, src, tag, body string, want int) string {
		r := httptest.NewRequest(method, origin+"/api/v1/workspace", strings.NewReader(body))
		r.Header.Set("Origin", src)
		r.Header.Set("If-Match", tag)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %d %s", method, w.Code, w.Body.String())
		}
		return w.Header().Get("ETag")
	}
	tag := call("GET", "", "", "", 200)
	body := `{"devices":{"` + strings.Repeat("a", 64) + `":{"name":"Office","icon":"laptop"}},"groups":[{"name":"Lab","icon":"server","members":["` + strings.Repeat("a", 64) + `"],"route":true}]}`
	call("PUT", "", tag, body, 403)
	call("PUT", "https://wrong.invalid", tag, body, 403)
	call("PUT", origin, tag, "["+body+"]", 400)
	call("PUT", origin, tag, strings.Replace(body, "laptop", "invalid", 1), 400)
	call("PUT", origin, tag, strings.Replace(body, `"route":true`, `"gateway":"`+strings.Repeat("b", 64)+`","route":true`, 1), 400)
	body = strings.Replace(body, "laptop", "vm", 1)
	body = strings.Replace(body, `"route":true`, `"gateway":"`+strings.Repeat("a", 64)+`","route":true`, 1)
	call("PUT", origin, tag, strings.Replace(body, `"groups"`, `"order":["bad"],"groups"`, 1), 400)
	body = strings.Replace(body, `"groups"`, `"order":["`+strings.Repeat("a", 64)+`"],"groups"`, 1)
	body = strings.Replace(body, `"groups"`, `"vpn":["10.8.0.0/24"],"positions":{"`+strings.Repeat("a", 64)+`":{"x":3,"y":4}},"groups"`, 1)
	body = strings.Replace(body, `"route":true`, `"columns":3,"rows":2,"position":{"x":0,"y":2},"route":true`, 1)
	for _, bad := range [][2]string{{"10.8.0.0", "203.0.113.0"}, {"10.8.0.0", "10.8.0.1"}, {`"x":3`, `"x":64`}, {`"rows":2`, `"rows":33`}} {
		call("PUT", origin, tag, strings.Replace(body, bad[0], bad[1], 1), 400)
	}
	body = strings.Replace(body, `"groups"`, `"space":{"x":60,"y":120,"columns":4,"rows":8},"groups"`, 1)
	for _, bad := range []string{`"columns":0`, `"columns":5`, `"columns":-1`, `"columns":9223372036854775807`} {
		call("PUT", origin, tag, strings.Replace(body, `"columns":4`, bad, 1), 400)
	}
	for _, bad := range []string{`{"192.0.2.1/24":"Lab"}`, `{"invalid":"Lab"}`, `{"192.0.2.0/24":" "}`, `{"192.0.2.0/24":"` + strings.Repeat("x", 49) + `"}`} {
		call("PUT", origin, tag, strings.Replace(body, `"groups"`, `"subnetNames":`+bad+`,"groups"`, 1), 400)
	}
	body = strings.Replace(body, `"groups"`, `"subnetNames":{"192.0.2.0/24":"Cameras","2001:db8::/64":"Lab"},"groups"`, 1)
	next := call("PUT", origin, tag, body, 200)
	call("PUT", origin, tag, "[]", 412)
	handler, _ = New(host, s, &fake{}, time.Now)
	h = handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	if call("GET", "", "", "", 200) != next || next == tag {
		t.Fatal("lost edit")
	}
	if _, _, saved := h.readDiagram(); saved == nil || saved.SubnetNames["192.0.2.0/24"] != "Cameras" || saved.SubnetNames["2001:db8::/64"] != "Lab" {
		t.Fatal("lost subnet labels")
	}
}

func TestScheduledReputation(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir()}
	s.Profile = "lite"
	now := time.Now()
	handler, code := New(host, s, &fake{}, func() time.Time { return now })
	h := handler.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	calls := 0
	h.reputation.transport = mockFeed(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != dropURL {
			t.Fatal("source")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(sampleFeed))}, nil
	})
	change := func(action string) {
		r := httptest.NewRequest("POST", origin+schedulePath, nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", h.csrf)
		r.Header.Set("X-Wirehound-Source", action)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	tick := func(n int) {
		h.scheduledDownload(context.Background())
		if calls != n {
			t.Fatal(calls)
		}
	}
	tick(0)
	change("spamhaus-daily")
	tick(1)
	tick(1)
	change("offline")
	now = now.Add(25 * time.Hour)
	tick(1)
}

type namedHosts struct{ fake }

func (*namedHosts) Local(context.Context, model.LocalQuery) (model.LocalSnapshot, error) {
	return model.LocalSnapshot{Hosts: []model.LocalHost{
		{Scope: "lan", Address: "192.0.2.5", Name: "observed", MAC: "02:00:00:00:00:01"},
		{Scope: "lan", Address: "192.0.2.6", MAC: "02:00:00:00:00:01"},
		{Scope: "guest", Address: "192.0.2.5"},
	}}, nil
}

func TestSharedNamesByIP(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir(), ReceiverDataset: "live"}
	var h *server
	start := func() {
		handler, _ := New(host, s, &namedHosts{}, time.Now)
		h = handler.(*server)
		h.lan = &lanAccess{plain: true, host: host}
	}
	start()
	read := func(dataset string) []model.LocalHost {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/api/v1/local?dataset="+dataset+"&layout=wires", nil))
		var snapshot model.LocalSnapshot
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &snapshot) != nil || len(snapshot.Hosts) != 3 {
			t.Fatal(w.Code, w.Body.String())
		}
		return snapshot.Hosts
	}
	write := func(body string) {
		const url = origin + "/api/v1/workspace"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		r := httptest.NewRequest("PUT", url, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("If-Match", w.Header().Get("ETag"))
		r.Header.Set("Content-Type", "application/json")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	first := read("live")
	write(`{"groups":[],"devices":{"` + first[0].AddressKey + `":{"name":"Host"},"` + first[1].AddressKey + `":{"name":"Guest VM"}}}`)
	check := func() {
		got := read("live")
		if got[0].Alias != "Host" || got[1].Alias != "Guest VM" || got[2].Alias != "" || got[0].Name != "observed" {
			t.Fatal(got)
		}
	}
	check()
	start()
	check()
	if h.sharedDevices("archive") != nil {
		t.Fatal("cross-dataset alias")
	}
	write(`{"groups":[],"devices":{}}`)
	if read("live")[0].Alias != "" {
		t.Fatal("reset name reappeared")
	}
}

type consoleHosts struct{ fake }

func (*consoleHosts) Local(context.Context, model.LocalQuery) (model.LocalSnapshot, error) {
	return model.LocalSnapshot{Hosts: []model.LocalHost{
		{Scope: "lan", Address: "192.0.2.1", Icon: "device"},
		{Scope: "lan", Address: "192.0.2.2", Icon: "computer"},
		{Scope: "lan", Address: "192.0.2.3", Icon: "device", Manual: true},
	}}, nil
}
func (*consoleHosts) SeenApps(string, string, string) []string {
	return []string{"PlayStation", "SSDP"}
}
func TestRecentConsoleHint(t *testing.T) {
	handler, _ := New(host, config.Settings{DataDir: t.TempDir(), ReceiverDataset: "live"}, &consoleHosts{}, time.Now)
	h := handler.(*server)
	h.lan = &lanAccess{plain: true, host: host}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/api/v1/local?dataset=live&layout=wires", nil))
	var s model.LocalSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil || len(s.Hosts) != 3 {
		t.Fatal(w.Code)
	}
	if s.Hosts[0].Icon != "console" || s.Hosts[0].Name != "" || s.Hosts[1].Icon != "computer" || s.Hosts[2].Icon != "device" {
		t.Fatal(s.Hosts)
	}
}
