package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/capture"
	"wirehound/internal/config"
	"wirehound/internal/testcapture"
)

func TestRecordingSession(t *testing.T) {
	s, e := config.Load(config.Options{DataDir: t.TempDir() + "/case", Profile: "medium"})
	if e != nil {
		t.Fatal(e)
	}
	ring := capture.NewRing(s)
	ring.Files = 2
	ring.Interval = time.Minute
	record := func() {
		t.Helper()
		if _, e := ring.Record(t.Context(), bytes.NewReader(testcapture.Classic(120))); e != nil {
			t.Fatal(e)
		}
	}
	record()
	m, e := ring.List()
	if e != nil || len(m.Segments) != 2 {
		t.Fatal(m, e)
	}
	handler, code := New(host, s, &fake{}, time.Now)
	h := handler.(*server)
	if request(h, "/api/v1/recordings", nil).Code != 401 {
		t.Fatal("unauthenticated manifest")
	}
	cookie := login(h, code, origin).Result().Cookies()[0]
	call := func(method, path, body, csrf string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("X-Wirehound-CSRF", csrf)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	raw := fmt.Sprintf(`{"Segments":[%q,%q]}`, m.Segments[0].ID, m.Segments[1].ID)
	call("POST", jobPath, raw, "", 403)
	start := func() string {
		var result struct{ ID string }
		w := call("POST", jobPath, raw, h.csrf, 202)
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.ID == "" {
			t.Fatal("missing ID")
		}
		h.mu.Lock()
		done := h.active[result.ID].done
		h.mu.Unlock()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("job hung")
		}
		return jobPath + "/" + result.ID
	}
	url := start()
	call("POST", jobPath, raw, h.csrf, 429)
	call("POST", url, "[1,2]", h.csrf, 403)
	record() // The selected segments have now expired. The job owns verified copies.
	got := call("GET", url+"?offset=50&packet=60", "", "", 200)
	var page struct {
		Total   int
		Packets []capture.Packet
		Hex     string
	}
	if json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Packets) != 50 || page.Total != 120 || page.Hex == "" {
		t.Fatal("bad page")
	}
	h.settings.AllowRingExport = true
	call("POST", url, "[1,1]", h.csrf, 400)
	w := call("POST", url, "[0,60]", h.csrf, 200)
	var timestamps []int64
	stats, e := capture.Read(t.Context(), w.Body, func(f capture.Frame) error { timestamps = append(timestamps, f.NS); return nil })
	if e != nil || stats.Accepted != 2 || timestamps[1]-timestamps[0] != int64(time.Minute) {
		t.Fatal(stats, e)
	}
	call("DELETE", url, "", h.csrf, 204)
	call("GET", url, "", "", 410)
	stale := start()
	call("GET", stale, "", "", 422)
	call("DELETE", stale, "", h.csrf, 204)
}

func TestLocalRoles(t *testing.T) {
	for _, role := range []string{"view", "inspect", "export", "admin"} {
		s, e := config.Load(config.Options{DataDir: t.TempDir() + "/data"})
		if e != nil {
			t.Fatal(e)
		}
		s.Role = role
		handler, code := New(host, s, &fake{}, time.Now)
		cookie := login(handler, code, origin).Result().Cookies()[0]
		check := func(path string, deny bool) {
			t.Helper()
			w := request(handler, path, cookie)
			if (w.Code == 403) != deny {
				t.Fatalf("%s %s %d", role, path, w.Code)
			}
		}
		check("/api/v1/recordings", role == "view")
		check("/export", role == "view" || role == "inspect")
		req := httptest.NewRequest("POST", origin+"/action", strings.NewReader("csrf="+handler.(*server).csrf))
		req.AddCookie(cookie)
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if (w.Code == 403) != (role != "admin") {
			t.Fatal(role, w.Code)
		}
	}
}
