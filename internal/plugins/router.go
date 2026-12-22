package plugins

import (
	"runtime"
	"strings"
	"wirehound/internal/config"
)

// Router payloads use a private loader. Never accept desktop engine files on a router.
func routerManifest(name string) string {
	if !config.Router || runtime.GOARCH != "arm64" {
		return ""
	}
	switch name {
	case "suricata":
		return routerIDS
	case "ndpi":
		return routerDPI
	}
	return ""
}
func manifest(name string) (string, string, int) {
	if data := routerManifest(name); data != "" {
		return data, data, len(strings.Fields(data))/2 - 1
	}
	return archives, files, map[string]int{"apps": 1, "athar": 1, "suricata": 13, "ndpi": 6}[name]
}
func (m *Manager) RouterIDS() bool      { e := m.engine.Load(); return e != nil && e.Active() }
func (m *Manager) RouterHTTP() bool     { return m.fingerprints.Load() != nil }
func (m *Manager) RouterSampling() bool { return m.dpi.Load() != nil }
