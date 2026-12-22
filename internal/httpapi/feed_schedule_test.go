package httpapi

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/config"
	"wirehound/internal/passive"
)

func TestWeeklyCatalog(t *testing.T) {
	db, err := appdb.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := config.Settings{DataDir: t.TempDir(), Plugins: trainingPlugins{&passive.Applications{Database: db}}}
	now := time.Now()
	start := func() *server {
		api, _ := New(host, settings, &fake{}, func() time.Time { return now })
		return api.(*server)
	}
	h := start()
	cookie := login(h, h.code, origin).Result().Cookies()[0]
	change := func(action, token string, want int) {
		r := httptest.NewRequest("POST", origin+appSchedulePath, nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("X-Wirehound-Source", action)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
	}
	calls := 0
	raw := []byte("broken")
	tick := func(n int) {
		h.scheduledApps(t.Context(), mockFeed(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != appdb.Source || r.Method != "GET" || r.ContentLength != 0 {
				t.Fatal("unexpected request")
			}
			calls++
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		}))
		if calls != n {
			t.Fatalf("calls %d want %d", calls, n)
		}
	}
	change("github-weekly", "bad", 403)
	change("spamhaus-daily", h.csrf, 400)
	tick(0)
	change("github-weekly", h.csrf, 200)
	if h.scheduleEnabled() {
		t.Fatal("other feed activated")
	}
	before := db.Status().Version
	tick(1)
	h = start()
	now = now.Add(7*24*time.Hour - time.Second)
	tick(1)
	now = now.Add(time.Second)
	raw = make([]byte, appdb.Limit+1)
	tick(2)
	if db.Status().Version != before {
		t.Fatal("bad update replaced catalog")
	}
	h = start()
	cookie = login(h, h.code, origin).Result().Cookies()[0]
	change("offline", h.csrf, 200)
	now = now.Add(8 * 24 * time.Hour)
	tick(2)
	if path := os.Getenv("WIREHOUND_SCHEDULE_ARCHIVE"); path != "" {
		h = start()
		cookie = login(h, h.code, origin).Result().Cookies()[0]
		raw, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		change("github-weekly", h.csrf, 200)
		tick(3)
		tick(3)
		if s, e := h.feedStatus(appPlan); e != nil || s.Result != "Checked successfully" {
			t.Fatal(s, e)
		}
	}
}

func TestDailyFeedFailureRestart(t *testing.T) {
	s := config.Settings{DataDir: t.TempDir()}
	now := time.Now()
	calls := 0
	var raw []byte
	if path := os.Getenv("WIREHOUND_SCHEDULE_DROP"); path != "" {
		var err error
		raw, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		raw = []byte(sampleFeed)
	}
	tick := func(want int) {
		api, _ := New(host, s, &fake{}, func() time.Time { return now })
		h := api.(*server)
		h.reputation.transport = mockFeed(func(r *http.Request) (*http.Response, error) {
			calls++
			b := raw
			if calls == 1 {
				b = []byte("invalid")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}, nil
		})
		h.scheduledDownload(t.Context())
		if calls != want || (want == 2 && h.reputation.current.Load() == nil) {
			t.Fatalf("daily schedule %d want %d", calls, want)
		}
	}
	tick(0)
	if err := os.WriteFile(s.DataDir+"/drop-daily.enabled", nil, 0600); err != nil {
		t.Fatal(err)
	}
	tick(1)
	now = now.Add(23 * time.Hour)
	tick(1)
	now = now.Add(time.Hour)
	tick(2)
	tick(2)
}
