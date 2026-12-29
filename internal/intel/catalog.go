// Package intel validates a signed, offline-first directory. It contains
// only inert labels and network ranges, never code or remote query templates.
package intel

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wirehound/internal/athar"
	"wirehound/internal/passive"
)

const Limit = 4 << 20

type Network struct{ Country, ASN, Reputation string }
type Device struct{ Name, Category string }
type Domain struct{ Service, Category, Reputation string }
type Definition struct {
	Version   uint64
	Published time.Time
	Networks  map[string]Network
	Vendors   map[string]string
	Devices   map[string]Device
	Domains   map[string]Domain
	Titles    map[string]string
	Athar     []string `json:",omitempty"`
}
type snapshot struct {
	Definition
	prefixes map[netip.Prefix]Network
	rules    []*athar.Rule
}
type document struct{ Payload, Signature []byte }
type saved struct {
	Current, Previous []byte
	Highest           uint64
	History           []string
}
type Catalog struct {
	mu     sync.Mutex
	state  saved
	file   string
	pub    ed25519.PublicKey
	URL    string
	active atomic.Pointer[snapshot]
}

func decode(data []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid or unsupported directory format")
	}
	return nil
}
func read(path string, n int) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > int64(n) {
		return nil, errors.New("expected bounded regular data file")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(n)+1))
}
func Open(dir string) (*Catalog, error) {
	c := &Catalog{file: filepath.Join(dir, "directory.json")}
	raw, err := read(filepath.Join(dir, "updates.json"), 2048)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var trust struct{ PublicKey, URL string }
	if err = decode(raw, &trust); err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(trust.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("expected a trusted Ed25519 public key")
	}
	c.pub = key
	if trust.URL != "" {
		u, err := url.Parse(trust.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return nil, errors.New("use a fixed HTTPS directory URL without credentials, query or fragment")
		}
		c.URL = u.String()
	}
	data, err := read(c.file, 3*Limit)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if e := decode(data, &c.state); e != nil {
		return nil, e
	}
	s, e := c.verify(c.state.Current)
	if e != nil {
		return nil, e
	}
	c.active.Store(s)
	return c, nil
}
func Sign(raw []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	b, err := json.Marshal(document{raw, ed25519.Sign(key, raw)})
	if err != nil {
		return nil, err
	}
	c := Catalog{pub: key.Public().(ed25519.PublicKey)}
	_, err = c.verify(b)
	return b, err
}
func (c *Catalog) verify(raw []byte) (*snapshot, error) {
	var doc document
	if len(c.pub) == 0 || len(raw) > Limit || decode(raw, &doc) != nil || !ed25519.Verify(c.pub, doc.Payload, doc.Signature) {
		return nil, errors.New("directory signature verification failed")
	}
	s := &snapshot{prefixes: map[netip.Prefix]Network{}}
	if decode(doc.Payload, &s.Definition) != nil || s.Version == 0 || s.Published.IsZero() || s.Published.After(time.Now().Add(time.Hour)) {
		return nil, errors.New("invalid directory version or publication date")
	}
	if len(s.Athar) > 32 {
		return nil, errors.New("at most 32 passive Athar rules")
	}
	ids := map[string]bool{}
	for i, raw := range s.Athar {
		rule, e := athar.Compile(raw)
		if e != nil {
			return nil, fmt.Errorf("Athar rule %d: %w", i+1, e)
		}
		if ids[rule.ID] {
			return nil, errors.New("duplicate Athar rule identifier")
		}
		ids[rule.ID] = true
		s.rules = append(s.rules, rule)
	}
	count := len(s.Athar) + len(s.Networks) + len(s.Vendors) + len(s.Devices) + len(s.Domains) + len(s.Titles)
	if count == 0 || count > 32768 || len(s.Titles) > 128 {
		return nil, errors.New("expected 1 to 32768 entries and at most 128 title labels")
	}
	check := func(values ...string) bool {
		for _, v := range values {
			if len(v) > 128 || strings.ContainsAny(v, "\x00\r\n") {
				return false
			}
		}
		return true
	}
	for k, v := range s.Networks {
		p, e := netip.ParsePrefix(k)
		if e != nil || p != p.Masked() || p.String() != k || !check(v.Country, v.ASN, v.Reputation) || v.Country != "" && len(v.Country) != 2 {
			return nil, errors.New("invalid network entry")
		}
		s.prefixes[p] = v
	}
	for k, v := range s.Devices {
		mac, e := net.ParseMAC(k)
		if e != nil || len(mac) != 6 || mac.String() != k || !check(v.Name, v.Category) {
			return nil, errors.New("invalid device")
		}
	}
	for k, v := range s.Vendors {
		mac, e := net.ParseMAC(k + ":00:00:00")
		if e != nil || len(k) != 8 || mac.String()[:8] != k || !check(v) {
			return nil, errors.New("invalid vendor")
		}
	}
	for k, v := range s.Domains {
		if k == "" || k != strings.ToLower(k) || !check(k, v.Category, v.Service, v.Reputation) {
			return nil, errors.New("invalid domain")
		}
	}
	for k, v := range s.Titles {
		if k == "" || v == "" || !check(k, v) || strings.ToLower(k) != k {
			return nil, errors.New("invalid title label")
		}
	}
	return s, nil
}

type Status struct {
	Configured   bool
	URL, Version string
	History      []string
	Rollback     bool
}

func (c *Catalog) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := Status{Configured: len(c.pub) > 0, URL: c.URL, Version: "No directory installed", History: append([]string(nil), c.state.History...), Rollback: len(c.state.Previous) > 0}
	if s := c.active.Load(); s != nil {
		st.Version = fmt.Sprintf("Version %d · published %s · %d networks · %d domains · %d devices · %d vendors · %d title labels", s.Version, s.Published.UTC().Format("2006-01-02"), len(s.Networks), len(s.Domains), len(s.Devices), len(s.Vendors), len(s.Titles))
		st.Version += fmt.Sprintf(" · %d passive Athar rules", len(s.rules))
		if time.Since(s.Published) > 30*24*time.Hour {
			st.Version += " · over 30 days old"
		}
	}
	return st
}
func (c *Catalog) Install(raw []byte, rollback bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := c.state
	action := "installed"
	if rollback {
		raw = state.Previous
		action = "restored"
	}
	s, err := c.verify(raw)
	if err != nil {
		return err
	}
	if !rollback && s.Version <= state.Highest {
		return errors.New("version already installed or superseded")
	}
	state.Highest = max(state.Highest, s.Version)
	state.Previous, state.Current = state.Current, bytes.Clone(raw)
	state.History = append([]string{fmt.Sprintf("%s · %s v%d", time.Now().UTC().Format(time.RFC3339), action, s.Version)}, state.History...)
	state.History = state.History[:min(12, len(state.History))]
	f, e := os.CreateTemp(filepath.Dir(c.file), ".directory-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(state)
	if e == nil {
		e = f.Sync()
	}
	if x := f.Close(); e == nil {
		e = x
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), c.file); e != nil {
		return e
	}
	c.state = state
	c.active.Store(s)
	return nil
}
func (c *Catalog) Enrich(l *passive.Labels, peer netip.Addr, title string) {
	if l.Country == "" {
		l.Country = countryFor(peer)
	}
	s := c.active.Load()
	if s == nil {
		return
	}
	if len(l.MAC) == 17 {
		if d, ok := s.Devices[l.MAC]; ok {
			l.Name = d.Name
			l.Category = d.Category
			// A device label does not replace evidence about its peer.
			l.Reason = strings.TrimSpace(l.Reason + " configured device")
		}
		if strings.Contains("048c", l.MAC[1:2]) {
			l.Vendor = s.Vendors[l.MAC[:8]]
		}
	}
	if len(s.prefixes) > 0 {
		for i := peer.BitLen(); i >= 0; i-- {
			if n, ok := s.prefixes[netip.PrefixFrom(peer, i).Masked()]; ok {
				if n.Country != "" {
					l.Country = n.Country
				}
				l.ASN = n.ASN
				if n.Reputation != "" {
					l.ASN += " · " + n.Reputation
				}
				break
			}
		}
	}
	if d, ok := s.Domains[l.Domain]; ok {
		l.Service = d.Service
		if l.Category == "" {
			l.Category = d.Category
		}
		if d.Reputation != "" {
			l.ASN += " · " + d.Reputation
		}
	}
	if title != "" {
		var match string
		for needle, name := range s.Titles {
			if strings.Contains(title, needle) {
				if match != "" && match != name {
					return
				}
				match = name
			}
		}
		if match != "" {
			l.Service = match
			l.Reason += " · passive title match"
		}
	}
}

func (c *Catalog) EnrichHTTP(l *passive.Labels, response []byte) {
	s := c.active.Load()
	if s == nil {
		return
	}
	if hit := athar.Observe(response, s.rules); hit != nil {
		l.Service = hit.Service
		if l.Category == "" {
			l.Category = hit.Category
		}
		l.Reason = strings.TrimSpace(l.Reason + " Athar · " + hit.Author + " · " + hit.Confidence + " · " + hit.ID)
	}
}

func AddRules(raw []byte, rules []string) ([]byte, error) {
	var def Definition
	if err := decode(raw, &def); err != nil {
		return nil, err
	}
	def.Athar = append(def.Athar, rules...)
	return json.Marshal(def)
}
