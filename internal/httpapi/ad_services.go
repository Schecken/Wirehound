package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"wirehound/contracts"
	"wirehound/internal/appdb"
	"wirehound/internal/policy"
)

const adLimit = 64 << 10

func decodeAds(raw []byte, saved policy.AdList) (policy.AdList, bool) {
	var list policy.AdList
	if len(raw) > adLimit || json.Unmarshal(raw, &list) != nil || list == nil || len(list) > 256 {
		return nil, false
	}
	if b, _ := json.Marshal(list); len(b) >= adLimit {
		return nil, false
	}
	builtin := policy.BuiltinAds()
	for name, v := range list {
		// A pre-upgrade file may already assign this host. Allow retaining
		// or removing its original entry, never adding a new override.
		if _, ok := builtin[name]; ok && (name != policy.GoogleTagHost || saved != nil && saved[name] != v) {
			return nil, false
		}
		if !appdb.ValidDomain(name) || strings.TrimSpace(v.Provider) == "" || len(v.Provider) > 64 || strings.IndexFunc(v.Provider, unicode.IsControl) >= 0 {
			return nil, false
		}
		switch v.Category {
		case "Ads", "Ad measurement", "Analytics":
		default:
			return nil, false
		}
	}
	return list, true
}
func (h *server) readAds() (policy.AdList, bool) {
	if h.settings.DataDir == "" {
		return policy.AdList{}, true
	}
	path := filepath.Join(h.settings.DataDir, "ad-services.json")
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return policy.AdList{}, true
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > adLimit {
		return nil, false
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, false
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, adLimit+1))
	if e != nil {
		return nil, false
	}
	return decodeAds(b, nil)
}
func (h *server) installAds(list policy.AdList) {
	if s, ok := h.data.(interface{ ReplaceAdList(policy.AdList) }); ok {
		s.ReplaceAdList(list)
	}
}
func (h *server) loadAds() {
	if list, ok := h.readAds(); ok && len(list) > 0 {
		h.installAds(list)
	}
}

func (h *server) adServices(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.URL.RawQuery != "" || h.csrf == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf || r.Method != "GET" && r.Header.Get("Origin") != origin {
		fail(w, 403, "access", "Reload Settings.")
		return
	}
	if !h.directoryLock.TryLock() {
		fail(w, 409, "busy", "Another update is in progress.")
		return
	}
	defer h.directoryLock.Unlock()
	if r.Method == "POST" {
		if r.Header.Get("X-Wirehound-Confirm") != "github-once" || r.ContentLength != 0 {
			fail(w, 400, "confirm", "Confirm a one-time download.")
			return
		}
		if h.now().Before(h.adRefresh) {
			fail(w, 429, "busy", "Wait a minute before checking again.")
			return
		}
		h.adRefresh = h.now().Add(time.Minute)
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		body, err := catalogDownload(ctx, nil)
		if err == nil {
			defer body.Close()
			if raw, e := io.ReadAll(io.LimitReader(body, appdb.Limit+1)); e == nil {
				if rows, e := appdb.AdSuggestions(raw); e == nil {
					reply(w, 200, string(rows))
					return
				}
			}
		}
		fail(w, 502, "source", "Unable to read suggestions. Your list is unchanged.")
		return
	}
	list, ok := h.readAds()
	if !ok {
		fail(w, 503, "list", "Cannot read saved ad services.")
		return
	}
	tag := func() string { b, _ := json.Marshal(list); return fmt.Sprintf("\"%x\"", sha256.Sum256(b)) }
	switch r.Method {
	case "GET":
	case "PUT":
		if h.settings.DataDir == "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("If-Match") != tag() {
			fail(w, 412, "version", "Reload Settings to get the current list.")
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, adLimit))
		list, ok = decodeAds(b, list)
		if !ok || err != nil {
			fail(w, 400, "invalid", "Use valid domains, short provider names and up to 256 additions.")
			return
		}
		e := savePreferences(h.settings.DataDir, "ad-services.json", list)
		if e != nil {
			fail(w, 503, "write", "Cannot save the list.")
			return
		}
		h.installAds(list)
	default:
		fail(w, 405, "method", "Unsupported method.")
		return
	}
	w.Header().Set("ETag", tag())
	positive, hit := list.Lookup("check.ad.doubleclick.net")
	_, falseHit := list.Lookup("notdoubleclick.invalid")
	builtin := policy.BuiltinAds()
	if _, exact := list[policy.GoogleTagHost]; exact {
		delete(builtin, policy.GoogleTagHost)
	} else if service, _ := list.Lookup(policy.GoogleTagHost); service != builtin[policy.GoogleTagHost] {
		delete(builtin, policy.GoogleTagHost)
	}
	reply(w, 200, map[string]any{"Check": hit && !falseHit && positive.Provider != "", "Builtin": builtin, "Custom": list, "Pack": json.RawMessage(contracts.AdPrivacy), "Signatures": contracts.AdSignatures})
}

func savePreferences(dir, name string, list any) error {
	tmp, e := os.CreateTemp(dir, ".ads-*")
	if e == nil {
		defer os.Remove(tmp.Name())
		e = json.NewEncoder(tmp).Encode(list)
		if e == nil {
			e = tmp.Sync()
		}
		if ce := tmp.Close(); e == nil {
			e = ce
		}
		if e == nil {
			e = os.Rename(tmp.Name(), filepath.Join(dir, name))
		}
	}
	return e
}
