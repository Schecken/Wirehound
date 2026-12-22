package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
)

type mockFeed func(*http.Request) (*http.Response, error)

func (f mockFeed) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const sampleFeed = `{"cidr":"198.51.100.0/24"}
{"copyright":"Example","timestamp":1700000000}`

func TestManualReputation(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir()}
	s.Profile = "lite"
	handler, code := New(host, s, &fake{}, time.Now)
	h := handler.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	calls := 0
	h.reputation.transport = mockFeed(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != dropURL || r.Method != "GET" || r.Body != nil || len(r.Header) != 1 || r.UserAgent() != "Wirehound" {
			t.Fatal("unexpected request")
		}
		resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(sampleFeed))}
		if calls == 1 {
			resp.StatusCode = 302
			resp.Header = http.Header{"Location": {"https://other.invalid"}}
		}
		return resp, nil
	})
	call := func(mode, csrf, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", origin+updatePath, strings.NewReader(body))
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", csrf)
		r.Header.Set("X-Wirehound-Source", mode)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	request(h, "/", cookie)
	call("internet-once", "", "", 403)
	call("", h.csrf, "", 400)
	h.settings.Role = "view"
	call("internet-once", h.csrf, "", 403)
	h.settings.Role = "admin"
	if calls != 0 {
		t.Fatal("implicit download")
	}
	call("internet-once", h.csrf, "", 502)
	call("internet-once", h.csrf, "", 200)
	call("internet-once", h.csrf, "", 429)
	call("offline-file", h.csrf, sampleFeed, 200)
	for _, bad := range []string{"", sampleFeed + "\n{}", strings.Repeat("x", maxFeed+1), `{"cidr":"0.0.0.0/0"}`, `{"cidr":"192.0.2.0/24"}`} {
		call("offline-file", h.csrf, bad, 422)
	}
	var restored reputation
	restored.load(s.DataDir)
	snap := restored.current.Load()
	if calls != 2 || !snap.matches("198.51.100.1") || snap.matches("192.0.2.1") {
		t.Fatal("cache or consent failure")
	}
}
