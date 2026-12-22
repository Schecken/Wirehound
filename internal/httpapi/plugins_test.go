package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/plugins"
)

func TestPluginAdmin(t *testing.T) {
	pm, err := plugins.Open("", t.TempDir(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	api, code := New(host, config.Settings{Plugins: pm}, &fake{}, time.Now)
	h := api.(*server)
	c := login(h, code, origin).Result().Cookies()[0]
	for _, a := range []struct {
		path, method, key, body string
		want                    int
	}{
		{"", "GET", "", "", 200}, {"/athar/install", "POST", "wrong", "", 403}, {"/athar/install", "POST", h.csrf, "unsigned", 422}, {"/athar/remove", "POST", h.csrf, "", 400}, {"/apps/install", "POST", h.csrf, "bad", 422}, {"/other/install", "POST", h.csrf, "", 404}, {"/suricata/enable", "POST", h.csrf, "", 422},
	} {
		r := httptest.NewRequest(a.method, origin+pluginPath+a.path, strings.NewReader(a.body))
		r.AddCookie(c)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", a.key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != a.want {
			t.Fatal(a.path, w.Code, w.Body.String())
		}
	}
}

func TestApplicationAdmin(t *testing.T) {
	for _, role := range []string{"admin", "viewer"} {
		api, code := New(host, config.Settings{Role: role}, &fake{}, time.Now)
		h := api.(*server)
		c := login(h, code, origin).Result().Cookies()[0]
		r := httptest.NewRequest("GET", origin+"/api/v1/applications", nil)
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if role == "admin" && w.Code != 409 || role == "viewer" && w.Code != 403 {
			t.Fatal(role, w.Code)
		}
	}
}
