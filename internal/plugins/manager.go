// Package plugins manages fixed, offline Wirehound capabilities. There is no
// arbitrary executable, URL, filename or command entry point in the web API.
package plugins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wirehound/internal/appdb"
	"wirehound/internal/athar"
	"wirehound/internal/capture"
	"wirehound/internal/config"
	"wirehound/internal/heavy"
	"wirehound/internal/intel"
	"wirehound/internal/ndpi"
	"wirehound/internal/passive"
	"wirehound/internal/resolver"
	"wirehound/internal/whpsign"
)

//go:embed packages.sha256
var archives string

//go:embed files.sha256
var files string

//go:embed router_ndpi.sha256
var routerDPI string

//go:embed router_ids.sha256
var routerIDS string

const MaxPackage = 20 << 20

var invalid = errors.New("plugin verification failed, use the matching offline package")
var unavailable = errors.New("plugin unavailable or state changed, refresh Settings")

type Manager struct {
	cat                *intel.Catalog
	root, source, data string
	nets               []netip.Prefix
	sink               heavy.Sink
	changes            sync.Mutex
	engine             atomic.Pointer[heavy.Engine]
	fingerprints       atomic.Pointer[[]*athar.Rule]
	apps               atomic.Pointer[passive.Applications]
	appsOnly, appsDPI  bool
	router             bool
	fallback           *passive.Applications
	dpi                atomic.Pointer[ndpi.Worker]
	failed             map[string]bool
	closed             bool
}

func Open(source, data string, nets []netip.Prefix, cat *intel.Catalog, sink heavy.Sink) (*Manager, error) {
	return OpenCatalog(source, data, nets, cat, sink, false)
}

func OpenCatalog(source, data string, nets []netip.Prefix, cat *intel.Catalog, sink heavy.Sink, appsOnly bool) (*Manager, error) {
	return OpenRestricted(source, data, nets, cat, sink, appsOnly, false)
}
func (m *Manager) allowed(name string) bool {
	if m.router {
		return name == "apps" || name == "athar" || routerManifest(name) != ""
	}
	return name == "apps" || !m.appsOnly && (name == "ndpi" || !m.appsDPI && (name == "athar" || name == "suricata"))
}
func (m *Manager) Classify(f capture.Frame, at time.Time) string {
	if w := m.dpi.Load(); w != nil {
		return w.Sample(f, at)
	}
	return ""
}
func OpenRestricted(source, data string, nets []netip.Prefix, cat *intel.Catalog, sink heavy.Sink, appsOnly, appsDPI bool) (*Manager, error) {
	return openManager(source, data, nets, cat, sink, appsOnly, appsDPI, false)
}
func OpenRouter(source, data string, nets []netip.Prefix, cat *intel.Catalog, sink heavy.Sink) (*Manager, error) {
	if !config.Router {
		return nil, unavailable
	}
	return openManager(source, data, nets, cat, sink, false, false, true)
}
func openManager(source, data string, nets []netip.Prefix, cat *intel.Catalog, sink heavy.Sink, appsOnly, appsDPI, router bool) (*Manager, error) {
	root, err := filepath.Abs(filepath.Join(data, "plugins"))
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("expected private plugins directory")
	}
	m := &Manager{router: router, appsOnly: appsOnly, appsDPI: appsDPI, root: root, source: source, data: data, nets: nets, cat: cat, sink: sink, failed: map[string]bool{}}
	if router {
		m.fallback = passive.NewSessions()
	}
	for _, name := range []string{"athar", "ndpi", "apps", "suricata"} {
		if !m.allowed(name) {
			continue
		}
		if err := m.setup(name); err != nil {
			m.failed[name] = true
		}
		if marker, err := os.Lstat(filepath.Join(root, name+".enabled")); err == nil && marker.Mode().IsRegular() {
			if err = m.activate(name, false); err != nil {
				m.failed[name] = true
			}
		}
	}
	return m, nil
}

func pin(manifest, name string) string {
	for _, row := range strings.Split(manifest, "\n") {
		f := strings.Fields(row)
		if len(f) == 2 && f[1] == name {
			return f[0]
		}
	}
	return ""
}
func regular(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, invalid
	}
	return raw, nil
}
func (m *Manager) install(name string, src io.Reader) error {
	var raw []byte
	var err error
	if src == nil {
		raw, err = regular(filepath.Join(m.source, name+".whp"), MaxPackage)
	} else {
		raw, err = io.ReadAll(io.LimitReader(src, MaxPackage+1))
	}
	archives, files, _ := manifest(name)
	// Uploaded engines must be signed. Offline packages in the trusted
	// local catalog are still checked against the exact release digest.
	if src != nil && (name == "ndpi" || name == "suricata") && !bytes.HasPrefix(raw, []byte(whpsign.Header)) {
		return invalid
	}
	if err == nil && len(raw) <= MaxPackage && bytes.HasPrefix(raw, []byte(whpsign.Header)) {
		raw, err = whpsign.Verify(raw, pin(archives, name+".whp"))
	}
	if err != nil || len(raw) > MaxPackage || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin(archives, name+".whp") {
		return invalid
	}
	dir, err := os.MkdirTemp(m.root, ".install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var source io.Reader = bytes.NewReader(raw)
	if routerManifest(name) != "" && name == "suricata" {
		gz, err := gzip.NewReader(source)
		if err != nil {
			return invalid
		}
		defer gz.Close()
		source = io.LimitReader(gz, 48<<20)
	}
	r := tar.NewReader(source)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > MaxPackage || filepath.Base(h.Name) != h.Name || pin(files, h.Name) == "" {
			return invalid
		}
		mode := os.FileMode(0600)
		if h.Name == "suricata" || h.Name == "ndpiReader" || h.Name == "ld-linux-aarch64.so.1" {
			mode = 0700
		}
		f, err := os.OpenFile(filepath.Join(dir, h.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return invalid
		}
		_, err = io.Copy(f, r)
		if errors.Join(err, f.Sync(), f.Close()) != nil {
			return invalid
		}
	}
	if !verified(dir, name) {
		return invalid
	}
	return os.Rename(dir, filepath.Join(m.root, name))
}

// Verify installed libraries without buffering a second copy of each
// executable. Retain the file type, length and manifest checks.
func matchesFile(path, digest string, buf []byte) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > MaxPackage {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.CopyBuffer(hash, io.LimitReader(f, MaxPackage+1), buf)
	return err == nil && n == info.Size() && fmt.Sprintf("%x", hash.Sum(nil)) == digest
}

func verified(dir, name string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	items, err := os.ReadDir(dir)
	_, files, count := manifest(name)
	if err != nil || len(items) != count {
		return false
	}
	buf := make([]byte, 32<<10)
	for _, item := range items {
		isDPI := strings.Contains(" ndpiReader ndpi-NOTICES libndpi.so.5 libjson-c.so.5 libgcrypt.so.20 libgpg-error.so.0 ", " "+item.Name()+" ")
		if routerManifest(name) != "" {
			if item.Name() == name+".whp" {
				return false
			}
		} else if isDPI != (name == "ndpi") || (item.Name() == "apps.tsv") != (name == "apps") || (item.Name() == "athar.json") != (name == "athar") {
			return false
		}
		if !matchesFile(filepath.Join(dir, item.Name()), pin(files, item.Name()), buf) {
			return false
		}
	}
	return true
}

func (m *Manager) activate(name string, save bool) error {
	dir := filepath.Join(m.root, name)
	if !verified(dir, name) {
		return invalid
	}
	var apps *passive.Applications
	var engine *heavy.Engine
	var list []*athar.Rule
	if name == "ndpi" {
		if !ndpi.Supported() {
			return unavailable
		}
	} else if name == "suricata" {
		var err error
		engine, err = heavy.Open(dir, m.data, m.nets, m.sink)
		if err != nil {
			return err
		}
	} else if name == "apps" {
		raw, err := regular(filepath.Join(dir, "apps.tsv"), 64<<10)
		if err != nil {
			return invalid
		}
		apps, err = passive.NewApplications(raw)
		if err != nil {
			return invalid
		}
		apps.Database, err = appdb.Open(m.root)
		if err != nil {
			return err
		}
		path := filepath.Join(m.root, "dns.conf")
		if info, e := os.Lstat(path); !os.IsNotExist(e) {
			// The optional feed must never prevent local classification.
			if e == nil && info.Mode().IsRegular() {
				if c, err := resolver.Load(path); err == nil {
					apps.Resolver, _ = resolver.Listen(c, m.nets)
				}
			}
			apps.FeedUnavailable = apps.Resolver == nil
		}
	} else {
		raw, err := regular(filepath.Join(dir, "athar.json"), 256<<10)
		var input []string
		if err != nil || json.Unmarshal(raw, &input) != nil || len(input) != 10 {
			return invalid
		}
		for _, v := range input {
			r, err := athar.Compile(v)
			if err != nil {
				return invalid
			}
			list = append(list, r)
		}
	}
	if save {
		tmp, err := os.CreateTemp(m.root, ".switch-")
		if err == nil {
			defer os.Remove(tmp.Name())
			if err = tmp.Close(); err == nil {
				err = os.Rename(tmp.Name(), filepath.Join(m.root, name+".enabled"))
			}
		}
		if err != nil {
			if apps != nil && apps.Resolver != nil {
				apps.Resolver.Close()
			}
			if engine != nil {
				engine.Close()
			}
			return err
		}
	}
	if name == "ndpi" {
		m.dpi.Store(ndpi.Start(dir))
	} else if engine != nil {
		m.engine.Store(engine)
	} else if apps != nil {
		m.apps.Store(apps)
	} else {
		m.fingerprints.Store(&list)
	}
	delete(m.failed, name)
	return nil
}
func (m *Manager) running(name string) bool {
	return name == "ndpi" && m.dpi.Load() != nil || name == "apps" && m.apps.Load() != nil || name == "suricata" && m.engine.Load() != nil || name == "athar" && m.fingerprints.Load() != nil
}
func (m *Manager) List() []config.Plugin {
	m.changes.Lock()
	defer m.changes.Unlock()
	result := []config.Plugin{}
	for _, p := range []config.Plugin{
		{ID: "suricata", Name: "Suricata", Version: "8.0.6", Description: "Checks traffic against security rules and sends matches to Alerts. It does not block connections."},
		{ID: "athar", Name: "Athar", Version: "Passive HTTP · 1", Description: "Recognises software such as a web server from details it shares openly. Encrypted pages stay private."},
		{ID: "apps", Name: "Applications", Version: "Offline · 2", Description: "Puts familiar app names beside new connections by matching visible website names against a list on this device."},
		{ID: "ndpi", Name: "nDPI", Version: "5.0 · FreeBSD amd64", Description: "Checks a small sample of a connection for clues about the app or type of traffic. It cannot read encrypted messages."},
	} {
		if !m.allowed(p.ID) {
			continue
		}
		_, err := os.Lstat(filepath.Join(m.root, p.ID))
		p.Installed = err == nil
		info, err := os.Lstat(filepath.Join(m.source, p.ID+".whp"))
		p.Local = m.source != "" && err == nil && info.Mode().IsRegular()
		if m.router && p.ID == "suricata" {
			p.Version = "8.0.8 · ARM64"
			p.Description = "Optional local threat checks. Uses additional memory and CPU. Pauses under resource pressure."
		}
		if m.router && p.ID == "ndpi" {
			p.Version = "4.2 · ARM64"
		}
		if !m.router && p.ID == "ndpi" && !p.Local && !p.Installed && !m.appsDPI && !ndpi.Supported() {
			continue
		}
		p.Enabled = m.running(p.ID)
		p.State = "Not installed"
		if p.Installed {
			p.State = "Disabled"
		}
		if p.Enabled {
			p.State = "Enabled"
			if m.router && p.ID == "suricata" {
				p.State = m.engine.Load().Status()
			}
			if p.ID == "ndpi" {
				p.State = m.dpi.Load().Status()
			}
			if a := m.apps.Load(); p.ID == "apps" && a != nil && a.Resolver != nil {
				p.State = "Enabled · Pi-hole listener"
			} else if p.ID == "apps" && a != nil && a.FeedUnavailable {
				p.State = "Enabled · DNS feed unavailable"
			}
			if p.ID == "suricata" {
				p.State = m.Status()
			}
		}
		if m.failed[p.ID] {
			p.State = "Start failed · verify or reinstall this version"
		}
		result = append(result, p)
	}
	return result
}
func (m *Manager) Change(name, action string, src io.Reader) error {
	if !m.allowed(name) || !m.changes.TryLock() {
		return unavailable
	}
	defer m.changes.Unlock()
	if m.closed {
		return unavailable
	}
	dir := filepath.Join(m.root, name)
	_, err := os.Lstat(dir)
	if action == "install" && os.IsNotExist(err) {
		if src == nil && m.source == "" {
			return unavailable
		}
		return m.install(name, src)
	}
	if err != nil || src != nil {
		return unavailable
	}
	switch action {
	case "enable":
		if m.running(name) {
			return unavailable
		}
		return m.activate(name, true)
	case "disable", "remove":
		if action == "remove" && m.running(name) {
			return errors.New("disable the plugin before removal")
		}
		if err := os.Remove(dir + ".enabled"); err != nil && !os.IsNotExist(err) {
			return err
		}
		delete(m.failed, name)
		if name == "apps" {
			m.stopApps()
		} else if name == "ndpi" {
			m.stopDPI()
		} else if name == "athar" {
			m.fingerprints.Store(nil)
		} else if e := m.engine.Swap(nil); e != nil {
			e.Close()
		}
		if action == "remove" {
			return os.RemoveAll(dir)
		}
		return nil
	}
	return unavailable
}
func (m *Manager) stopDPI() {
	if w := m.dpi.Swap(nil); w != nil {
		w.Close()
	}
}
func (m *Manager) stopApps() {
	if a := m.apps.Swap(nil); a != nil && a.Resolver != nil {
		a.Resolver.Close()
	}
}
func (m *Manager) Close() {
	m.changes.Lock()
	defer m.changes.Unlock()
	m.closed = true
	m.stopDPI()
	m.stopApps()
	if e := m.engine.Swap(nil); e != nil {
		e.Close()
	}
	m.fingerprints.Store(nil)
}
func (m *Manager) Applications() *passive.Applications {
	if a := m.apps.Load(); a != nil {
		return a
	}
	return m.fallback
}
func (m *Manager) Enrich(l *passive.Labels, ip netip.Addr, title string) { m.cat.Enrich(l, ip, title) }
func (m *Manager) EnrichHTTP(l *passive.Labels, b []byte) {
	if rules := m.fingerprints.Load(); rules != nil {
		if r := athar.Observe(b, *rules); r != nil {
			l.Service = r.Service
			if l.Category == "" {
				l.Category = r.Category
			}
			l.Reason = strings.TrimSpace(l.Reason + " Athar · " + r.Author + " · " + r.Confidence + " · " + r.ID)
		}
		m.cat.EnrichHTTP(l, b)
	}
}
func (m *Manager) Submit(at time.Time, wire int, data []byte) {
	if e := m.engine.Load(); e != nil {
		e.Submit(at, wire, data)
	}
}
func (m *Manager) Stats() (int, int, int) {
	if e := m.engine.Load(); e != nil {
		return e.Stats()
	}
	return 0, 0, 0
}
func (m *Manager) Status() string {
	if e := m.engine.Load(); e != nil {
		return e.Status()
	}
	return ""
}
func (m *Manager) Replace(raw []byte) error {
	if !m.changes.TryLock() {
		return unavailable
	}
	defer m.changes.Unlock()
	if e := m.engine.Load(); e != nil {
		return e.Replace(raw)
	}
	return unavailable
}
func (m *Manager) Disable() error {
	if !m.changes.TryLock() {
		return unavailable
	}
	defer m.changes.Unlock()
	if e := m.engine.Load(); e != nil {
		return e.Disable()
	}
	return unavailable
}

func (m *Manager) CurrentRules() ([]byte, error) {
	if e := m.engine.Load(); e != nil {
		return e.CurrentRules()
	}
	return nil, errors.New("inactive")
}
