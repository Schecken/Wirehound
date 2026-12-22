package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const dropURL = "https://www.spamhaus.org/drop/drop_v4.json"
const maxFeed = 2 << 20
const updatePath = "/api/v1/reputation"

type reputation struct {
	file      string
	transport http.RoundTripper
	writing   sync.Mutex
	current   atomic.Pointer[snapshot]
}
type snapshot struct {
	networks         map[netip.Prefix]struct{}
	saved, published time.Time
}

func (s *snapshot) status() string {
	if s == nil {
		return "No local copy · matching unavailable"
	}
	if s.networks == nil {
		return "Unreadable local copy · matching unavailable"
	}
	return fmt.Sprintf("IPv4 ranges: %d · published %s · saved %s UTC", len(s.networks), s.published.Format("2006-01-02"), s.saved.UTC().Format("2006-01-02 15:04"))
}
func (s *snapshot) matches(peer string) bool {
	if s == nil || s.networks == nil {
		return false
	}
	ip, err := netip.ParseAddr(peer)
	if err != nil || !ip.Is4() {
		return false
	}
	for bits := 32; bits >= 1; bits-- {
		if _, ok := s.networks[netip.PrefixFrom(ip, bits).Masked()]; ok {
			return true
		}
	}
	return false
}

var badFeed = errors.New("invalid DROP file")

func parseFeed(r io.Reader, now time.Time) (*snapshot, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxFeed+1))
	if err != nil || len(raw) > maxFeed {
		return nil, nil, badFeed
	}
	s := &snapshot{networks: make(map[netip.Prefix]struct{}), saved: now}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	meta := false
	for scan.Scan() {
		var row struct {
			CIDR, Copyright string
			Timestamp       int64
		}
		if json.Unmarshal(scan.Bytes(), &row) != nil {
			return nil, nil, badFeed
		}
		if meta {
			return nil, nil, badFeed
		}
		if row.Copyright != "" && row.CIDR == "" && row.Timestamp > 0 {
			meta = true
			s.published = time.Unix(row.Timestamp, 0).UTC()
			continue
		}
		p, e := netip.ParsePrefix(row.CIDR)
		if e != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() || len(s.networks) >= 32768 {
			return nil, nil, badFeed
		}
		s.networks[p] = struct{}{}
	}
	if scan.Err() != nil || len(s.networks) == 0 || !meta {
		return nil, nil, badFeed
	}
	return s, raw, nil
}
func (d *reputation) load(dir string) {
	if dir == "" {
		return
	}
	d.file = filepath.Join(dir, "drop_v4.json")
	f, err := os.Open(d.file)
	if os.IsNotExist(err) {
		return
	}
	d.current.Store(&snapshot{})
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if s, _, err := parseFeed(f, info.ModTime()); err == nil {
		d.current.Store(s)
	}
}
func (d *reputation) save(raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(d.file), ".drop-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), d.file)
}
func (d *reputation) download(ctx context.Context) (io.ReadCloser, error) {
	transport := d.transport
	if transport == nil {
		transport = &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	}
	client := http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", dropURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Wirehound")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, badFeed
	}
	return res.Body, nil
}
func (h *server) updateReputation(w http.ResponseWriter, r *http.Request, origin string) {
	if r.Method != "POST" || r.URL.RawQuery != "" || !h.settings.Admin() || !h.configure(r) || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Reload Settings and check dashboard permissions.")
		return
	}
	d := &h.reputation
	if !d.writing.TryLock() {
		fail(w, 409, "busy", "An update is already running.")
		return
	}
	defer d.writing.Unlock()
	var input io.Reader
	switch r.Header.Get("X-Wirehound-Source") {
	case "internet-once":
		if r.ContentLength != 0 {
			fail(w, 400, "body", "Expected an empty request.")
			return
		}
		if old := d.current.Load(); old != nil && old.networks != nil && h.now().Sub(old.saved) < time.Hour {
			fail(w, 429, "recent", "Local copy saved within the last hour. Try again later.")
			return
		}
		body, err := d.download(r.Context())
		if err != nil {
			fail(w, 502, "download", "Download failed. Local data unchanged.")
			return
		}
		defer body.Close()
		input = body
	case "offline-file":
		input = r.Body
	default:
		fail(w, 400, "source", "Choose an offline file or confirm internet access.")
		return
	}
	s, raw, err := parseFeed(input, h.now())
	if err != nil {
		fail(w, 422, "format", "Expected a complete Spamhaus DROP IPv4 JSON file up to 2 MiB. Local data unchanged.")
		return
	}
	if d.save(raw) != nil {
		fail(w, 500, "storage", "Could not save the file. Local data unchanged.")
		return
	}
	d.current.Store(s)
	reply(w, 200, map[string]string{"message": s.status()})
}
