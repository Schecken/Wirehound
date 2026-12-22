package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/model"
)

type fake struct{ err error }

func (f *fake) Health(context.Context) error { return f.err }

const host = "127.0.0.1:8080"
const origin = "http://" + host

func request(h http.Handler, path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", origin+path, nil)
	if c != nil {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
func login(h http.Handler, code, src string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", origin+"/session", strings.NewReader("code="+code))
	req.Header.Set("Origin", src)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
func TestSession(t *testing.T) {
	data := &fake{}
	s := config.Settings{}
	s.Profile = "lite"
	h, code := New(host, s, data, time.Now)
	for _, path := range []string{"/api/v1/health", "/api/v1/capabilities", "/api/v1/overview?dataset=demo"} {
		if w := request(h, path, nil); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	req := httptest.NewRequest("GET", "http://wrong.invalid/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	if login(h, code, "").Code != 403 || login(h, code, "http://wrong.invalid").Code != 403 || login(h, "wrong", origin).Code != 403 {
		t.Fatal("invalid bootstrap accepted")
	}
	res := login(h, code, origin).Result()
	if res.StatusCode != 303 || login(h, code, origin).Code != 403 {
		t.Fatal("bootstrap must be single use")
	}
	c := res.Cookies()[0]
	if c.Name != "wirehound_session" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("cookie")
	}
	for path, expected := range map[string]string{"/api/v1/health": "ready", "/api/v1/capabilities": "lite", "/": "Wirehound"} {
		w := request(h, path, c)
		if w.Code != 200 || !strings.Contains(w.Body.String(), expected) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code, w.Body)
		}
	}
	data.err = errors.New("private detail")
	if w := request(h, "/api/v1/health", c); w.Code != 503 || strings.Contains(w.Body.String(), "private") {
		t.Fatal(w.Code)
	}
}

func (f *fake) Datasets(context.Context) ([]string, error) { return nil, f.err }
func (f *fake) Summary(context.Context, model.Filter) (model.Summary, error) {
	return model.Summary{}, f.err
}
