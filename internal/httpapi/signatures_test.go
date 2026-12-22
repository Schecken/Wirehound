package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/signature"
)

func TestRuleSession(t *testing.T) {
	m, err := signature.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h0, code := New(host, config.Settings{PacketRules: m}, &fake{}, time.Now)
	h := h0.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	call := func(method, csrf, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, origin+signaturePath, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", csrf)
		r.AddCookie(cookie)
		if method == "DELETE" && body == "yes" {
			r.Header.Set("X-Wirehound-Remove", "confirm")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	rule := `alert icmp any any -> any any (msg:"echo"; itype:8; sid:1;)`
	call("POST", "", rule, 403)
	h.settings.Role = "view"
	call("POST", h.csrf, rule, 403)
	h.settings.Role = "admin"
	call("POST", h.csrf, rule, 200)
	r := httptest.NewRequest("POST", origin+signaturePath, nil)
	r.AddCookie(cookie)
	r.Header.Set("Origin", origin)
	r.Header.Set("X-Wirehound-CSRF", h.csrf)
	r.Header.Set("X-Wirehound-Source", "read-current")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != rule {
		t.Fatal("editor did not load the active rule", w.Code)
	}
	call("POST", h.csrf, "no", 422)
	call("POST", h.csrf, strings.Repeat("x", signature.MaxBytes+1), 413)
	call("DELETE", h.csrf, "", 400)
	if m.Active().Count() != 1 {
		t.Fatal("lost active rules")
	}
	call("DELETE", h.csrf, "yes", 200)
	if m.Active() != nil {
		t.Fatal("still enabled")
	}
}
