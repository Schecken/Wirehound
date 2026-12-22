package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/signature"
)

func TestRuleFeed(t *testing.T) {
	dir := t.TempDir()
	m, err := signature.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	source := ruleSource{"https://example.invalid/current.rules", hex.EncodeToString(pub)}
	file := filepath.Join(dir, "rule-source.json")
	save := func() {
		b, _ := json.Marshal(source)
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	now := time.Now()
	handler, code := New(host, config.Settings{DataDir: dir, PacketRules: m}, &fake{}, func() time.Time { return now })
	h := handler.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	action := func(pin string, want int) {
		r := httptest.NewRequest("POST", origin+signaturePath, nil)
		r.AddCookie(cookie)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", h.csrf)
		r.Header.Set("X-Wirehound-Publisher", pin)
		r.Header.Set("X-Wirehound-Source", "schedule-on")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	good := "# Wirehound rules v1 2\n" + `alert icmp any any -> any any (msg:"fixture"; itype:8; sid:1;)`
	data := good
	invalid := false
	calls := 0
	fetch := mockFeed(func(r *http.Request) (*http.Response, error) {
		calls++
		body := data
		switch r.URL.String() {
		case source.URL:
		case source.URL + ".sig":
			d := sha256.Sum256([]byte(body))
			body = hex.EncodeToString(ed25519.Sign(priv, append([]byte("Wirehound artifact SHA256 v1\x00"), d[:]...)))
			if invalid {
				body = "invalid"
			}
		default:
			t.Fatal("unexpected source")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	tick := func(n int) {
		h.scheduledRules(context.Background(), fetch)
		if calls != n {
			t.Fatal(calls, n)
		}
	}
	tick(0)
	action("wrong", 409)
	tick(0)
	action(source.pin(), 200)
	tick(2)
	tick(2)
	for i, raw := range []string{strings.Replace(good, "v1 2", "v1 1", 1), "# Wirehound rules v1 3\ninvalid", strings.Replace(good, "v1 2", "v1 4", 1)} {
		now = now.Add(25 * time.Hour)
		data = raw
		invalid = i == 2
		tick(4 + i*2)
		b, err := m.CurrentRules()
		if err != nil || string(b) != good {
			t.Fatal("lost active rules")
		}
	}
	source.URL = "https://other.invalid/current.rules"
	save()
	now = now.Add(25 * time.Hour)
	tick(8)
}
