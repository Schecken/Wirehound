package httpapi

import "net/http"

func (h *server) notify(w http.ResponseWriter, r *http.Request, origin string) {
	n := h.settings.Notifier
	if n == nil || !h.configure(r) || !h.settings.Admin() || h.csrf == "" || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Local webhook unavailable.")
		return
	}
	action := r.Header.Get("X-Wirehound-Notify")
	if r.URL.RawQuery != "" || r.ContentLength != 0 || !(r.Method == "GET" && action == "" || r.Method == "POST" && r.Header.Get("Origin") == origin && (action == "on" || action == "ntfy" || action == "off")) {
		fail(w, 400, "notification", "Invalid request.")
		return
	}
	on, status := n.Notification(action, h.now())
	w.Header().Set("Cache-Control", "no-store")
	reply(w, 200, map[string]any{"enabled": on, "status": status})
}
