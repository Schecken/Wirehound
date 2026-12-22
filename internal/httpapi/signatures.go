package httpapi

import (
	"io"
	"net/http"
	"wirehound/internal/heavy"
	"wirehound/internal/signature"
)

const signaturePath = "/api/v1/packet-rules"

func (h *server) packetRules(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Reload Settings.")
		return
	}
	if !h.ruleLock.TryLock() {
		fail(w, 409, "busy", "A rule update is running.")
		return
	}
	defer h.ruleLock.Unlock()
	var m interface {
		Status() string
		Replace([]byte) error
		Disable() error
	}
	limit := signature.MaxBytes
	if h.settings.Heavy != nil && h.settings.Heavy.Status() != "" {
		m = h.settings.Heavy
		limit = heavy.Limit
	} else if h.settings.PacketRules != nil {
		m = h.settings.PacketRules
	} else {
		fail(w, 409, "inactive", "Start the direct monitor with packet rules enabled.")
		return
	}
	if r.URL.RawQuery != "" {
		fail(w, 400, "query", "Unexpected query.")
		return
	}
	if r.Method == "POST" && r.ContentLength == 0 {
		switch action := r.Header.Get("X-Wirehound-Source"); action {
		case "schedule-on", "schedule-off", "schedule-status":
			h.ruleFeedAction(w, r, action)
			return
		}
	}
	if r.Method == "POST" && r.Header.Get("X-Wirehound-Source") == "read-current" && r.ContentLength == 0 {
		reader, ok := m.(interface{ CurrentRules() ([]byte, error) })
		if !ok {
			fail(w, 409, "inactive", "Rule editor unavailable.")
			return
		}
		raw, err := reader.CurrentRules()
		if err != nil {
			fail(w, 503, "storage", "Could not read active rules.")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(raw)
		return
	}
	if _, state, err := h.ruleSettings(); err == nil && state.Enabled {
		fail(w, 409, "schedule", "Turn off scheduled packet rules before manual changes.")
		return
	}
	switch r.Method {
	case "POST":
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
		if err != nil {
			fail(w, 413, "size", "Could not read a rules file within the active engine limit.")
			return
		}
		if err = m.Replace(raw); err != nil {
			fail(w, 422, "rules", err.Error()+". Active rules unchanged.")
			return
		}
	case "DELETE":
		if r.Header.Get("X-Wirehound-Remove") != "confirm" {
			fail(w, 400, "confirm", "Confirm removal first.")
			return
		}
		if err := m.Disable(); err != nil {
			fail(w, 500, "storage", "Could not remove the saved file.")
			return
		}
	default:
		fail(w, 405, "method", "Use POST or DELETE.")
		return
	}
	reply(w, 200, map[string]string{"message": m.Status()})
}
