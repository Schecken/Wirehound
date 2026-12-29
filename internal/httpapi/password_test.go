package httpapi

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"wirehound/internal/model"
	"wirehound/internal/source"
)

func TestSlatePassword(t *testing.T) {
	var b strings.Builder
	const pass = " sample ' $ test + "
	if PasswordVerifier(strings.NewReader("short"), &b) == nil || PasswordVerifier(strings.NewReader(pass), &b) != nil || b.Len() != 96 {
		t.Fatal("password validation")
	}
	h := &server{host: "127.0.0.1:8787", now: time.Now}
	t.Setenv("WIREHOUND_HTTPS_LAN", "192.168.8.1/24")
	t.Setenv("WIREHOUND_LAN_MODE", "password")
	t.Setenv("WIREHOUND_VERIFIER", "bad")
	if _, err := h.lanListener(8787); err == nil {
		t.Fatal("accepted invalid verifier")
	}
	const origin = "https://192.168.8.1:8787"
	h.lan = &lanAccess{host: strings.TrimPrefix(origin, "https://"), viewer: true, password: &passwordGate{verifier: parseVerifier(t, b.String())}, sessions: map[string]time.Time{}}
	request := func(path, pass string, cookie *http.Cookie) *httptest.ResponseRecorder {
		method := "GET"
		if pass != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, origin+path, strings.NewReader(url.Values{"code": {pass}}.Encode()))
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if cookie != nil {
			r.AddCookie(cookie)
			if h.authenticated(r) {
				t.Fatal("viewer became operator")
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if !strings.Contains(request("/", "", nil).Body.String(), "Dashboard password") && !strings.Contains(request("/", "", nil).Body.String(), "dashboard password") {
		t.Fatal("no login")
	}
	for _, u := range []string{"/api/v1/local", "/api/v1/workspace", "/api/v1/plugins", "/rules", "/api/v1/device-name"} {
		if request(u, "", nil).Code != 401 || request(u, "write", nil).Code != 401 {
			t.Fatal(u)
		}
	}
	if request("/session", "bad", nil).Code != 403 {
		t.Fatal("password")
	}
	w := request("/session", pass, nil)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("secure session")
	}
	assets := map[string]string{"/app.js": "text/javascript", "/settings.js": "text/javascript", "/settings.css": "text/css", "/privacy.js": "text/javascript", "/privacy.css": "text/css", "/behaviour.css": "text/css"}
	for path, mime := range assets {
		got := request(path, "", c)
		if got.Code != 200 || got.Body.Len() == 0 || got.Header().Get("Content-Type") != mime {
			t.Errorf("missing or mistyped embedded asset %s", path)
		}
		if request(path, "", nil).Code != 401 {
			t.Errorf("%s accessible before sign-in", path)
		}
	}
	h.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	for path := range assets {
		if request(path, "", c).Code != 401 {
			t.Errorf("%s accessible after session expired", path)
		}
	}
	h.lan.password.window = h.now().Add(time.Minute)
	h.lan.password.attempts = 6
	if request("/session", pass, nil).Code != 429 {
		t.Fatal("throttle")
	}
}
func parseVerifier(t *testing.T, s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestCountrySignalAndECM(t *testing.T) {
	v := view{Result: &model.Summary{MapTotals: map[string]string{"HK": "101"}}}
	if v.OpenCountry("HK") {
		t.Fatal("traffic alone is not an alert")
	}
	v.Result.Reviews = []model.AlertReview{{Country: "HK", State: "open"}}
	if !v.OpenCountry("HK") || v.OpenCountry("CN") {
		t.Fatal("country mismatch")
	}
	v.Result.Reviews[0].State = "reviewed"
	if v.OpenCountry("HK") {
		t.Fatal("stale alert")
	}
	v.visibility(source.FeedStats{Offload: source.OffloadStats{State: "ecm"}})
	if v.CaptureWarning == "" {
		t.Fatal("no warning")
	}
}

func TestPasswordListener(t *testing.T) {
	var b strings.Builder
	if err := PasswordVerifier(strings.NewReader("only in a local test"), &b); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WIREHOUND_VERIFIER", b.String())
	h := &server{now: time.Now}
	l, err := h.passwordLAN(netip.MustParsePrefix("127.0.0.1/32"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	h.lan.host = l.Addr().String()
	srv := http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	defer srv.Close()
	go srv.Serve(l)
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // The GL panel supplies the exact certificate fingerprint.
		VerifyConnection: func(s tls.ConnectionState) error {
			fp := sha256.Sum256(s.PeerCertificates[0].Raw)
			if hex.EncodeToString(fp[:]) != h.lan.password.fingerprint {
				return errors.New("fingerprint")
			}
			return s.PeerCertificates[0].VerifyHostname("127.0.0.1")
		},
	}}}
	resp, err := client.Get("https://" + h.lan.host + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), "dashboard password") {
		t.Fatal("login unavailable")
	}
}

func TestPasswordVerifierFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verifier")
	t.Setenv("WIREHOUND_VERIFIER_FILE", path)
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 96)), 0600); err != nil {
		t.Fatal(err)
	}
	h := &server{now: time.Now}
	l, err := h.passwordLAN(netip.MustParsePrefix("127.0.0.1/32"), 0)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	os.Chmod(path, 0644)
	if l, err = h.passwordLAN(netip.MustParsePrefix("127.0.0.1/32"), 0); err == nil {
		l.Close()
		t.Fatal("public verifier accepted")
	}
}
