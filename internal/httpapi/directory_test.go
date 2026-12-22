package httpapi

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/intel"
)

func TestDirectorySession(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "updates.json"), []byte(fmt.Sprintf(`{"PublicKey":"%x"}`, pub)), 0600); err != nil {
		t.Fatal(err)
	}
	cat, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h0, code := New(host, config.Settings{Directory: cat}, &fake{}, time.Now)
	h := h0.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	call := func(action, token string, body []byte, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", origin+directoryPath, bytes.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", token)
		r.Header.Set("X-Wirehound-Source", action)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	call("internet-once", h.csrf, nil, 400)
	call("offline-file", "", nil, 403)
	call("offline-file", h.csrf, []byte("bad"), 422)
	call("offline-file", h.csrf, make([]byte, intel.Limit+1), 413)
	for i := 1; i < 3; i++ {
		pack, e := intel.Sign([]byte(fmt.Sprintf(`{"Version":%d,"Published":"2025-12-01T00:00:00Z","Titles":{"printer":"Printer"}}`, i)), key)
		if e != nil {
			t.Fatal(e)
		}
		call("offline-file", h.csrf, pack, 200)
	}
	call("rollback", h.csrf, nil, 200)
}

// Run this test alone so the process reads a fresh system trust pool.
// It exercises the real HTTPS client using a disposable loopback publisher.
func TestLoopbackPublisher(t *testing.T) {
	if os.Getenv("WIREHOUND_TEST_TLS") != "loopback" {
		t.Skip("optional isolated TLS test")
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	body, err := intel.Sign([]byte(`{"Version":1,"Published":"2025-12-01T00:00:00Z","Titles":{"fixture":"Example"}}`), key)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	publisher := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/labels" || r.ContentLength != 0 || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.UserAgent() != "Wirehound" {
			t.Error("unexpected publisher request")
		}
		switch requests.Add(1) {
		case 1:
			w.Write(body)
		case 2:
			http.Redirect(w, r, "/redirected", http.StatusFound)
		default:
			w.Write([]byte("corrupted"))
		}
	}))
	defer publisher.Close()
	dir := t.TempDir()
	trust := filepath.Join(dir, "publisher.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publisher.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", trust)
	t.Setenv("SSL_CERT_DIR", t.TempDir())
	if err := os.WriteFile(filepath.Join(dir, "updates.json"), []byte(fmt.Sprintf(`{"PublicKey":"%x","URL":"%s/labels"}`, pub, publisher.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := intel.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h0, code := New(host, config.Settings{Directory: c}, &fake{}, time.Now)
	h := h0.(*server)
	cookie := login(h, code, origin).Result().Cookies()[0]
	for i, want := range []int{400, 200, 502, 422} {
		r := httptest.NewRequest("POST", origin+directoryPath, nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Wirehound-CSRF", h.csrf)
		if i > 0 {
			r.Header.Set("X-Wirehound-Source", "internet-once")
		}
		r.AddCookie(cookie)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, r)
		if rw.Code != want || int(requests.Load()) != i {
			t.Fatalf("publisher calls %d, response %d %s", requests.Load(), rw.Code, rw.Body.String())
		}
	}
	if len(c.Status().History) != 1 {
		t.Fatal("unexpected replacement after failed request")
	}
}
