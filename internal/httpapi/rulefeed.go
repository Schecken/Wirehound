package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"wirehound/internal/heavy"
	"wirehound/internal/signature"
)

type ruleSource struct{ URL, PublicKey string }
type ruleSchedule struct {
	Source   string
	Enabled  bool
	Last     time.Time
	Revision uint64
	Result   string
}

func (s ruleSource) pin() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(s.URL+"\n"+s.PublicKey)))
}

func readSmall(path string, v any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return errors.New("invalid settings")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return errors.New("unreadable settings")
	}
	return json.Unmarshal(raw, v)
}

func (h *server) ruleSettings() (ruleSource, ruleSchedule, error) {
	var src ruleSource
	var state ruleSchedule
	dir := h.settings.DataDir
	if dir == "" || !h.settings.Admin() || readSmall(filepath.Join(dir, "rule-source.json"), &src) != nil {
		return src, state, errors.New("no publisher")
	}
	u, err := url.Parse(src.URL)
	key, e := hex.DecodeString(src.PublicKey)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || e != nil || len(key) != ed25519.PublicKeySize {
		return src, state, errors.New("invalid publisher")
	}
	if err = readSmall(filepath.Join(dir, "rule-schedule.json"), &state); err != nil && !os.IsNotExist(err) {
		return src, state, err
	}
	if state.Source != src.pin() {
		state = ruleSchedule{Source: src.pin()}
	}
	return src, state, nil
}
func (h *server) saveRulesState(s ruleSchedule) error {
	return h.saveFeedState("rule-schedule.json", s)
}
func (h *server) saveFeedState(name string, s any) error {
	f, e := os.CreateTemp(h.settings.DataDir, ".feed-state-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(s)
	if e == nil {
		e = f.Sync()
	}
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(h.settings.DataDir, name))
}

// The caller owns ruleLock and has checked the administrator session and origin.
func (h *server) ruleFeedAction(w http.ResponseWriter, r *http.Request, action string) {
	src, state, err := h.ruleSettings()
	if err != nil {
		fail(w, 409, "source", "Configure a trusted HTTPS publisher in rule-source.json first.")
		return
	}
	if action != "schedule-status" {
		if r.Header.Get("X-Wirehound-Publisher") != state.Source {
			fail(w, 409, "source", "Publisher changed. Reload to review.")
			return
		}
		state.Enabled = action == "schedule-on"
		if h.saveRulesState(state) != nil {
			fail(w, 503, "storage", "Could not save schedule.")
			return
		}
	}
	reply(w, 200, struct {
		ruleSchedule
		URL string
	}{state, src.URL})
}

func fetchRuleFile(ctx context.Context, c *http.Client, address string, limit int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Wirehound")
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("download rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("invalid download")
	}
	return raw, nil
}

func (h *server) scheduledRules(ctx context.Context, transport http.RoundTripper) {
	if !h.ruleLock.TryLock() {
		return
	}
	defer h.ruleLock.Unlock()
	src, state, err := h.ruleSettings()
	if err != nil || !state.Enabled || h.now().Sub(state.Last) < 24*time.Hour {
		return
	}
	var replace func([]byte) error
	limit := signature.MaxBytes
	if m := h.settings.Heavy; m != nil && m.Status() != "" {
		replace = m.Replace
		limit = heavy.Limit
	} else if m := h.settings.PacketRules; m != nil {
		replace = m.Replace
	} else {
		return
	}
	state.Last = h.now().UTC()
	state.Result = "Update incomplete. Check active rules."
	if h.saveRulesState(state) != nil {
		return
	}
	defer func() { _ = h.saveRulesState(state) }()
	if transport == nil {
		transport = &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	state.Result = "Download failed. Current rules retained."
	raw, e := fetchRuleFile(ctx, client, src.URL, limit)
	if e != nil {
		return
	}
	encoded, e := fetchRuleFile(ctx, client, src.URL+".sig", 256)
	if e != nil {
		return
	}
	key, _ := hex.DecodeString(src.PublicKey)
	sig, _ := hex.DecodeString(strings.TrimSpace(string(encoded)))
	digest := sha256.Sum256(raw)
	state.Result = "Invalid signature or revision. Current rules retained."
	if !ed25519.Verify(key, append([]byte("Wirehound artifact SHA256 v1\x00"), digest[:]...), sig) {
		return
	}
	line, _, ok := bytes.Cut(raw, []byte("\n"))
	value, found := strings.CutPrefix(string(line), "# Wirehound rules v1 ")
	revision, e := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	if !ok || !found || e != nil || revision == 0 {
		return
	}
	if revision <= state.Revision {
		state.Result = "No newer signed revision."
		return
	}
	latest, _, err := h.ruleSettings()
	if err != nil || latest != src || ctx.Err() != nil {
		return
	}
	if replace(raw) != nil {
		state.Result = "Engine rejected the update. Current rules retained."
		return
	}
	state.Revision = revision
	state.Result = "Signed rules installed."
}
