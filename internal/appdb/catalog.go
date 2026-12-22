package appdb

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"wirehound/internal/learn"
)

//go:embed catalog.tsv
var builtin string

type Rule struct{ Domain, Service, Category, Icon string }
type Status struct {
	Version                             string
	Bytes, Services, Domains, Providers int
	Custom                              []Rule
	CanRollback                         bool
	History                             []string
}
type Data struct {
	Catalog string
	Custom  []Rule
}
type saved struct {
	Current  Data
	Previous *Data
	History  []string
}
type index struct {
	Status
	names  map[string]string
	custom map[string]Rule
}
type DB struct {
	file   string
	mu     sync.Mutex
	state  saved
	active atomic.Pointer[index]
	model  atomic.Pointer[learn.Model]
}

func clean(s string, n int) bool {
	return s != "" && len(s) <= n && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func parse(data Data, strictCatalog bool) (*index, error) {
	src := data.Catalog
	if src == "" {
		src = builtin
	}
	if len(src) > Limit || len(data.Custom) > 256 {
		return nil, invalid
	}
	idx := &index{names: make(map[string]string, 23000), custom: map[string]Rule{}}
	services := map[string]bool{}
	for s := range strings.Lines(src) {
		d, n, ok := strings.Cut(strings.TrimSuffix(s, "\n"), "\t")
		if !ok || !domainSyntax(d) || !clean(n, 64) || idx.names[d] != "" || len(idx.names) >= 40000 {
			return nil, invalid
		}
		// Older saved lists may contain a name that is now a public suffix.
		// Ignore that mapping locally, but reject it in new imports.
		if !domain(d) {
			if strictCatalog {
				return nil, invalid
			}
			continue
		}
		idx.names[d] = n
		services[n] = true
	}
	if len(idx.names) < 10000 || len(services) < 1000 {
		return nil, invalid
	}
	for _, r := range data.Custom {
		if !domain(r.Domain) || !clean(r.Service, 64) || !clean(r.Category, 40) || r.Icon != "" && !clean(r.Icon, 64) || idx.custom[r.Domain].Domain != "" {
			return nil, invalid
		}
		idx.custom[r.Domain] = r
	}
	idx.Status = Status{Version: fmt.Sprintf("%x", sha256.Sum256([]byte(src)))[:12], Bytes: len(src) + len(v4) + len(v6) + len(owners), Domains: len(idx.names), Services: len(services), Providers: len(labels), Custom: append([]Rule{}, data.Custom...)}
	return idx, nil
}
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}
func Open(folder string) (*DB, error) {
	d := &DB{file: filepath.Join(folder, "applications.json")}
	if st, e := os.Lstat(d.file); !os.IsNotExist(e) {
		if e != nil || !st.Mode().IsRegular() || st.Size() > 6*Limit {
			return nil, invalid
		}
		f, e := os.Open(d.file)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, 6*Limit+1))
		if e != nil || len(b) > 6*Limit || decode(b, &d.state) != nil || len(d.state.History) > 6 {
			return nil, invalid
		}
	}
	idx, e := parse(d.state.Current, false)
	if e != nil {
		return nil, e
	}
	idx.CanRollback = d.state.Previous != nil
	idx.History = d.state.History
	d.active.Store(idx)
	d.loadModel()
	return d, nil
}
func (d *DB) Status() Status { return d.active.Load().Status }
func (d *DB) Match(host string) (Rule, bool) {
	idx := d.active.Load()
	var best Rule
	for s := host; s != ""; {
		if r, ok := idx.custom[s]; ok {
			return r, true
		}
		if name := idx.names[s]; name != "" && best.Domain == "" {
			best = Rule{Domain: s, Service: name}
		}
		_, s, _ = strings.Cut(s, ".")
	}
	return best, false
}
func (d *DB) Export() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	x := d.state.Current
	if x.Catalog == "" {
		x.Catalog = builtin
	}
	return json.Marshal(x)
}
func (d *DB) Change(action string, b []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := d.state.Current
	switch action {
	case "internet-once":
		raw, err := Compile(b)
		if err != nil {
			return err
		}
		next.Catalog = string(raw)
	case "import":
		next = Data{}
		if len(b) > 3*Limit || decode(b, &next) != nil || next.Catalog == "" {
			return invalid
		}
	case "rollback":
		if d.state.Previous == nil || len(b) != 0 {
			return invalid
		}
		next = *d.state.Previous
	case "save", "delete":
		var rule Rule
		if len(b) > 2048 || decode(b, &rule) != nil {
			return invalid
		}
		rule.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rule.Domain), "."))
		if !domain(rule.Domain) {
			return invalid
		}
		next.Custom = nil
		for _, r := range d.state.Current.Custom {
			if r.Domain != rule.Domain {
				next.Custom = append(next.Custom, r)
			}
		}
		if action == "save" {
			next.Custom = append(next.Custom, rule)
		}
		sort.Slice(next.Custom, func(i, j int) bool { return next.Custom[i].Domain < next.Custom[j].Domain })
	default:
		return invalid
	}
	idx, err := parse(next, action == "import")
	if err != nil {
		return err
	}
	if idx.Version == d.Status().Version && action == "internet-once" {
		return nil
	}
	old := d.state.Current
	history := append([]string{time.Now().UTC().Format("2006-01-02 15:04 UTC") + " · " + action + " · " + idx.Version}, d.state.History...)
	state := saved{next, &old, history[:min(6, len(history))]}
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > 6*Limit {
		return invalid
	}
	if err := writePrivate(d.file, raw); err != nil {
		return err
	}
	idx.History = state.History
	idx.CanRollback = true
	d.state = state
	d.active.Store(idx)
	return nil
}

func writePrivate(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".applications-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return nil
}
