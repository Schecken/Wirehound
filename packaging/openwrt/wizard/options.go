package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

var loadPlugin = signedPlugin

type selection struct {
	NDPI     bool `json:"ndpi"`
	Suricata bool `json:"suricata"`
}

type pluginFiles map[string][]byte

func (s selection) has(name string) bool {
	return name == "ndpi" && s.NDPI || name == "suricata" && s.Suricata
}

var engines = []string{"ndpi", "suricata"}

// A ticket covers the exact signed bytes reviewed, not just the plugin names.
// Never use a request string as a filename or as shell input.
func (p router) options(s selection, r *report) pluginFiles {
	files := pluginFiles{}
	delete(p, "ndpi")
	delete(p, "suricata")
	if !r.Ready || !strings.HasPrefix(p["arch"], "aarch64_") || p["kernel"] != "aarch64" {
		if s != (selection{}) {
			r.Ready = false
			r.Removable = false
			r.Error = "Optional engines require a fresh ARM64 installation."
		}
		return files
	}
	r.Options = true
	ram, tmp := 80, 40
	for _, name := range engines {
		data, err := loadPlugin(name)
		available := err == nil && len(data) > 0
		if name == "ndpi" {
			r.Available.NDPI = available
		} else {
			r.Available.Suricata = available
		}
		if !s.has(name) {
			continue
		}
		if !available {
			r.Ready = false
			r.Error = "A selected plugin is missing or could not be verified. Check the signed files or deselect it."
			continue
		}
		files[name] = data
		p[name] = fmt.Sprintf("%x", sha256.Sum256(data))
		size := (len(data) + (1 << 20) - 1) >> 20
		r.Required += size
		tmp += size
		// Allow space for extraction in RAM and a conservative process reserve.
		if name == "ndpi" {
			ram += 32
			tmp += 10
		} else {
			// Keep the 224 MiB runtime guard plus unpacking headroom.
			ram += 192
			tmp += 40
		}
	}
	if len(files) > 0 {
		ok := r.Free >= r.Required && r.RAM >= ram && number(p["tmp"])/1024 >= tmp
		r.Ready = r.Ready && ok
		r.Checks = append(r.Checks, check{"Optional plugins", ok, fmt.Sprintf("With plugins, allow %d MiB storage, %d MiB available RAM, and %d MiB temporary space. You can deselect plugins.", r.Required, ram, tmp)})
	}
	return files
}
