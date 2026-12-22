// Package delivery sends a fixed, redacted payload only to configured routes.
package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"
	"wirehound/internal/policy"
)

type Message struct {
	Key, Mode       string
	Count, Severity int
}
type HTTP struct{ Client *http.Client }

func (h HTTP) Send(ctx context.Context, r policy.Route, m Message) (time.Duration, error) {
	u, e := url.Parse(r.URL)
	if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return 0, errors.New("invalid destination")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if !ip.IsLoopback() && !ip.Unmap().IsPrivate() {
		return 0, errors.New("use a private or loopback IP literal")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return 0, errors.New("HTTPS required")
	}
	method := "POST"
	var body any = m
	if r.Channel == "matrix" {
		method = "PUT"
		u.Path += "/" + m.Key
		body = map[string]string{"msgtype": "m.text", "body": "Wirehound · " + m.Mode + " · " + strconv.Itoa(m.Count) + " events · severity " + strconv.Itoa(m.Severity)}
	}
	b, _ := json.Marshal(body)
	if r.Channel == "ntfy" {
		b = []byte("Wirehound · " + strconv.Itoa(m.Count) + " alerts · severity " + strconv.Itoa(m.Severity))
	}
	req, e := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(b))
	if e != nil {
		return 0, errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	if r.Channel == "ntfy" {
		req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}
	req.Header.Set("Idempotency-Key", m.Key)
	if r.TokenEnv != "" {
		token := os.Getenv(r.TokenEnv)
		if token == "" {
			return 0, errors.New("missing route credential")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	if h.Client != nil {
		client = *h.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 8 * time.Second
	res, e := client.Do(req)
	if e != nil {
		return 0, errors.New("provider unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 2 {
		return 0, nil
	}
	retry := res.Header.Get("Retry-After")
	seconds, _ := strconv.Atoi(retry)
	if stamp, e := http.ParseTime(retry); e == nil {
		seconds = int(time.Until(stamp).Seconds()) + 1
	}
	return time.Duration(min(max(seconds, 0), 86400)) * time.Second, errors.New("provider rejected delivery")
}
