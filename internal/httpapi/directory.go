package httpapi

import (
	"io"
	"net/http"
	"time"
	"wirehound/internal/intel"
)

const directoryPath = "/api/v1/directory"

func (h *server) directory(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Reload Settings.")
		return
	}
	c := h.settings.Directory
	if r.Method != "POST" || r.URL.RawQuery != "" || c == nil || !c.Status().Configured {
		fail(w, 409, "unconfigured", "Configure a trusted directory key first.")
		return
	}
	if !h.directoryLock.TryLock() {
		fail(w, 409, "busy", "Another update is running.")
		return
	}
	defer h.directoryLock.Unlock()
	var input io.Reader
	action := r.Header.Get("X-Wirehound-Source")
	switch action {
	case "internet-once":
		if c.URL == "" || r.ContentLength != 0 {
			fail(w, 400, "source", "No source configured or unexpected body.")
			return
		}
		client := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, e := http.NewRequestWithContext(r.Context(), "GET", c.URL, nil)
		if e != nil {
			fail(w, 400, "source", "Invalid configured URL.")
			return
		}
		req.Header.Set("User-Agent", "Wirehound")
		res, e := client.Do(req)
		if e != nil {
			fail(w, 502, "download", "Download failed. Directory unchanged.")
			return
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			fail(w, 502, "download", "Source rejected download. Directory unchanged.")
			return
		}
		input = res.Body
	case "offline-file":
		input = r.Body
	case "rollback":
		if r.ContentLength != 0 {
			fail(w, 400, "body", "Unexpected body.")
			return
		}
	default:
		fail(w, 400, "source", "Confirm a local import, rollback or one-time download.")
		return
	}
	var raw []byte
	if input != nil {
		var e error
		raw, e = io.ReadAll(io.LimitReader(input, intel.Limit+1))
		if e != nil || len(raw) > intel.Limit {
			fail(w, 413, "size", "Maximum directory size is 4 MiB.")
			return
		}
	}
	if e := c.Install(raw, action == "rollback"); e != nil {
		fail(w, 422, "directory", e.Error()+". Directory unchanged.")
		return
	}
	reply(w, 200, c.Status())
}
