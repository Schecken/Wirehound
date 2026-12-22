package delivery

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
	"wirehound/internal/policy"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAdapters(t *testing.T) {
	for _, channel := range []string{"matrix", "webhook", "ntfy"} {
		calls := 0
		h := HTTP{Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
			calls++
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("Idempotency-Key") != "stable" || !strings.Contains(string(body), "3") || strings.Contains(string(body), "192.168.") {
				t.Fatal(string(body))
			}
			if channel == "matrix" && (r.Method != "PUT" || r.URL.Path != "/notify/stable") {
				t.Fatal(r.URL)
			}
			if channel == "webhook" && r.Method != "POST" {
				t.Fatal(r.Method)
			}
			code := 200
			if calls == 1 {
				code = 429
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {"120"}}, Body: http.NoBody}, nil
		})}}
		route := policy.Route{Channel: channel, URL: "https://10.0.0.10/notify"}
		m := Message{Key: "stable", Mode: "digest", Count: 3, Severity: 2}
		if delay, e := h.Send(t.Context(), route, m); e == nil || delay != 2*time.Minute {
			t.Fatal(delay, e)
		}
		if _, e := h.Send(t.Context(), route, m); e != nil {
			t.Fatal(e)
		}
	}
}

func TestLocalOnly(t *testing.T) {
	h := HTTP{Client: &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected outbound request"); return nil, nil })}}
	for _, url := range []string{"https://test.invalid", "https://203.0.113.1", "https://[2001:db8::1]", "http://10.0.0.1"} {
		if _, e := h.Send(t.Context(), policy.Route{URL: url}, Message{}); e == nil {
			t.Fatal(url)
		}
	}
}
