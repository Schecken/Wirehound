package httpapi

import (
	"io"
	"net/http"
	"strings"
	"wirehound/internal/plugins"
)

const pluginPath = "/api/v1/plugins"

func (h *server) pluginAction(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() {
		fail(w, 403, "permission", "Configuration unavailable.")
		return
	}
	p := h.settings.Plugins
	if p == nil {
		fail(w, 409, "disabled", "Plugin management is unavailable on this collector.")
		return
	}
	if r.URL.RawQuery != "" {
		fail(w, 400, "query", "Unexpected query.")
		return
	}
	if r.Method == "GET" && r.URL.Path == pluginPath {
		reply(w, 200, p.List())
		return
	}
	if r.Method != "POST" {
		fail(w, 405, "method", "Use POST for changes.")
		return
	}
	if r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf || h.csrf == "" {
		fail(w, 403, "permission", "Reload Settings.")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, pluginPath+"/"), "/")
	if len(parts) != 2 || parts[0] != "suricata" && parts[0] != "athar" && parts[0] != "apps" && parts[0] != "ndpi" {
		fail(w, 404, "plugin", "Unknown plugin.")
		return
	}
	if parts[1] == "remove" && r.Header.Get("X-Wirehound-Remove") != "confirm" {
		fail(w, 400, "confirm", "Confirm removal first.")
		return
	}
	var src io.Reader
	if r.ContentLength != 0 {
		if parts[1] != "install" || r.ContentLength > plugins.MaxPackage {
			fail(w, 413, "size", "Only installation accepts a package up to 20 MiB.")
			return
		}
		src = http.MaxBytesReader(w, r.Body, plugins.MaxPackage)
	}
	if err := p.Change(parts[0], parts[1], src); err != nil {
		fail(w, 422, "plugin", "Change failed. Check the matching offline package, free space and current plugin state.")
		return
	}
	reply(w, 200, p.List())
}
