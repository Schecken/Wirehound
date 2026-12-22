package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
)

func TestViewer(t *testing.T) {
	now := time.Unix(1800000000, 0)
	app, _ := New(host, config.Settings{ReceiverDataset: "live"}, &fake{}, func() time.Time { return now })
	h := app.(*server)
	a := &lanAccess{host: "192.168.42.1:8787", digest: make([]byte, 32), sessions: map[string]time.Time{}, viewer: true}
	h.lan = a
	get := func(path, grant string) *httptest.ResponseRecorder {
		scheme := "https://"
		if a.plain {
			scheme = "http://"
		}
		req := httptest.NewRequest("GET", scheme+a.host+path, nil)
		if grant != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-wh-grant", Value: grant})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, a.plain = range []bool{true, false} {
		w := get("/", "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "Access code") || strings.Contains(w.Body.String(), h.csrf) {
			t.Fatal(w.Code)
		}
		for _, path := range []string{"/?dataset=private", "/export", "/api/v1/report", "/admin"} {
			if get(path, "").Code != 403 {
				t.Fatal(path)
			}
		}
	}
	grant := "1800000000." + strings.Repeat("1", 32)
	mac := hmac.New(sha256.New, a.digest)
	mac.Write([]byte(grant))
	grant += fmt.Sprintf(".%x", mac.Sum(nil))
	if get("/admin", grant+"x").Code != 403 || get("/admin", grant).Code != 303 || get("/admin", grant).Code != 403 {
		t.Fatal("grant verification")
	}
	a.used = nil
	now = now.Add(45 * time.Second)
	if get("/admin", grant).Code != 403 {
		t.Fatal("expired")
	}
}

func TestDeviceAliasPersistence(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("a", 64)
	for _, v := range []string{"line\nbreak", strings.Repeat("x", 49), string([]byte{255})} {
		if validName(key, v) {
			t.Fatal("unsafe name")
		}
	}
	for _, name := range []string{"Kitchen TV", "auto", ""} {
		s := iconSettings{names: true}
		s.load(dir)
		if !validName(key, name) || s.save(key, name) != nil {
			t.Fatal(name)
		}
		restored := iconSettings{names: true}
		restored.load(dir)
		if restored.invalid || restored.choices[key] != name {
			t.Fatal("restore")
		}
	}
}
