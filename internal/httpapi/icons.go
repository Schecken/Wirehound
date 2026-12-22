package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"wirehound/internal/model"
)

const iconNames = "device computer phone tv printer camera server vm router console laptop tablet watch speaker headphones bulb plug thermostat fan ac heater fridge oven microwave kettle coffee washer dryer dishwasher tracking vacuum doorbell lock garage sensor smoke car charger solar aquarium clock"

type iconSettings struct {
	sync.RWMutex
	path    string
	choices map[string]string
	invalid bool
	names   bool
}

func validIcon(key, icon string) bool { return validDeviceKey(key) && validArtwork(icon) }
func validDeviceKey(key string) bool {
	_, err := hex.DecodeString(key)
	return err == nil && len(key) == 64 && strings.ToLower(key) == key
}
func validArtwork(icon string) bool {
	return icon != "" && !strings.Contains(icon, " ") && strings.Contains(" "+iconNames+" ", " "+icon+" ")
}
func validName(key, name string) bool {
	return validDeviceKey(key) && validDisplayName(name)
}
func validDisplayName(name string) bool {
	return len(name) <= 128 && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 48 && strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func (s *iconSettings) load(dir string) {
	s.choices = map[string]string{}
	if dir == "" {
		s.invalid = true
		return
	}
	s.path = filepath.Join(dir, "device-icons.json")
	if s.names {
		s.path = filepath.Join(dir, "device-names.json")
	}
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	s.invalid = true
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 512<<10 {
		return
	}
	f, err := os.Open(s.path)
	if err != nil {
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 512<<10+1))
	var choices map[string]string
	if err != nil || len(raw) > 512<<10 || json.Unmarshal(raw, &choices) != nil || choices == nil || len(choices) > 1024 {
		return
	}
	for k, v := range choices {
		if s.names && !validName(k, v) || !s.names && !validIcon(k, v) {
			return
		}
	}
	s.choices = choices
	s.invalid = false
}
func (h *server) applyIcon(dataset string, host *model.LocalHost) {
	id := "ip/" + host.Address
	host.AddressKey = model.AddressKey(dataset, host.Scope, host.Address)
	if mac, e := net.ParseMAC(host.MAC); e == nil && len(mac) == 6 && mac[0]&1 == 0 {
		id = "mac/" + mac.String()
		host.Hardware = true
	}
	raw, _ := json.Marshal([3]string{dataset, host.Scope, id})
	digest := sha256.Sum256(raw)
	host.IconKey = host.AddressKey
	if host.Hardware {
		host.LegacyKey = hex.EncodeToString(digest[:])
	}
	h.names.RLock()
	host.Alias = h.names.choices[host.IconKey]
	h.names.RUnlock()
	h.icons.RLock()
	icon := h.icons.choices[host.IconKey]
	if icon == "" && host.LegacyKey != "" {
		icon = h.icons.choices[host.LegacyKey]
	}
	h.icons.RUnlock()
	if icon != "" {
		host.Icon = icon
		host.Manual = true
	}
}
func (s *iconSettings) save(key, icon string) error {
	s.Lock()
	defer s.Unlock()
	if s.invalid {
		return errors.New("invalid settings")
	}
	next := map[string]string{}
	for k, v := range s.choices {
		next[k] = v
	}
	if s.names && icon == "" || !s.names && icon == "auto" {
		delete(next, key)
	} else {
		next[key] = icon
	}
	if len(next) > 1024 {
		return errors.New("icon limit")
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".icons-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(next)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.choices = next
	return nil
}
func (h *server) deviceIcon(w http.ResponseWriter, r *http.Request, origin string) {
	if !h.configure(r) || !h.settings.Admin() || r.Header.Get("Origin") != origin || r.Header.Get("X-Wirehound-CSRF") != h.csrf {
		fail(w, 403, "permission", "Reload Settings.")
		return
	}
	if r.Method != "POST" {
		fail(w, 405, "method", "Use POST.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.URL.Path == "/api/v1/device-name" {
		if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm) != 2 || len(r.PostForm["key"]) != 1 || len(r.PostForm["name"]) != 1 {
			fail(w, 400, "name", "Choose a device and name.")
			return
		}
		key, name := r.PostForm.Get("key"), strings.TrimSpace(r.PostForm.Get("name"))
		if !validName(key, name) {
			fail(w, 400, "name", "Choose a printable name of up to 48 characters and 128 bytes.")
			return
		}
		if err := h.names.save(key, name); err != nil {
			fail(w, 503, "storage", "Could not save name.")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm) != 2 || len(r.PostForm["key"]) != 1 || len(r.PostForm["icon"]) != 1 {
		fail(w, 400, "icon", "Choose a device and icon.")
		return
	}
	key, icon := r.PostForm.Get("key"), r.PostForm.Get("icon")
	if !validIcon(key, icon) && !(icon == "auto" && validIcon(key, "device")) {
		fail(w, 400, "icon", "Invalid device or icon.")
		return
	}
	if err := h.icons.save(key, icon); err != nil {
		fail(w, 503, "storage", "Could not save this icon. Check settings and capacity.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
