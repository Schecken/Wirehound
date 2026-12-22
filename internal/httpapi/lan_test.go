package httpapi

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
)

func TestLANLogin(t *testing.T) {
	now := time.Now()
	handler, local := New(host, config.Settings{}, &fake{}, func() time.Time { return now })
	h := handler.(*server)
	code := strings.Repeat("b", 32)
	sum := sha256.Sum256([]byte(code))
	h.lan = &lanAccess{host: "192.168.42.1:8787", digest: sum[:], sessions: map[string]time.Time{}}
	url := "https://" + h.lan.host
	post := func(value, src string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", url+"/session", strings.NewReader("code="+value))
		r.Header.Set("Origin", src)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if post(local, url).Code != 403 || post(code, origin).Code != 403 || login(h, code, origin).Code != 403 {
		t.Fatal("listener isolation")
	}
	first := post(code, url)
	if first.Code != 303 || post(code, url).Code != 303 {
		t.Fatal("reusable code")
	}
	c := first.Result().Cookies()[0]
	r := httptest.NewRequest("GET", url+"/", nil)
	r.AddCookie(c)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || !h.authenticated(r) {
		t.Fatal("session")
	}
	if login(h, local, origin).Code != 303 || login(h, local, origin).Code != 403 {
		t.Fatal("loopback single use")
	}
	for i := 0; i < 12; i++ {
		post("bad", url)
	}
	if post(code, url).Code != 429 {
		t.Fatal("rate limit")
	}
	now = now.Add(25 * time.Hour)
	if h.authenticated(r) || post(code, url).Code != 303 {
		t.Fatal("expiry")
	}
	for i := 0; i < 20; i++ {
		post(code, url)
	}
	if len(h.lan.sessions) != 16 {
		t.Fatal("session limit")
	}
}
func TestLANBounds(t *testing.T) {
	for _, spec := range []string{"0.0.0.0/0", "192.168.0.1/16", "203.0.113.1/24", "127.0.0.1/24", "::1/128"} {
		t.Setenv("WIREHOUND_HTTPS_LAN", spec)
		if _, err := (&server{}).lanListener(8787); err == nil || !strings.Contains(err.Error(), "private LAN") {
			t.Fatal(spec, err)
		}
	}
}
