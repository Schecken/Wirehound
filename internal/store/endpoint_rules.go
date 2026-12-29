package store

import (
	"context"
	"fmt"
	"math/bits"
	"sync"
	"sync/atomic"
	"wirehound/internal/model"
	"wirehound/internal/policy"
)

type endpointState struct {
	rules    atomic.Pointer[policy.EndpointRules]
	ads      atomic.Pointer[policy.AdList]
	mu       sync.Mutex
	activity map[contactKey]uint16
}
type contactKey struct {
	dataset, scope, client, provider string
	window                           int64
}
type watchedContact struct {
	mask        uint16
	flow        model.Flow
	peer, proto string
	port        *uint16
}
type contactBatch struct {
	rules    *policy.EndpointRules
	ads      policy.AdList
	contacts map[contactKey]watchedContact
	alerts   map[string]watchedContact
}

func (st *Store) SetEndpoints(p policy.EndpointRules) {
	st.monitor.rules.Store(&p)
}

// CheckAdFields gates inspection before parsing. Only the built-in list
// can opt a host in. A user-defined label or a watch cannot expand scope.
func (st *Store) CheckAdFields(host string) bool {
	rules := st.monitor.rules.Load()
	if rules == nil || !rules.AdFields || st.settings.MonitorInterface == "" {
		return false
	}
	builtin, ok := policy.AdEndpoint(host)
	if !ok {
		return false
	}
	if local := st.monitor.ads.Load(); local != nil {
		current, found := local.Lookup(host)
		return found && current == builtin
	}
	return true
}
func (w *flowWriter) watchEndpoint(f model.Flow, peer, dir, proto, domain string, port *uint16) {
	b := &w.endpoint
	if b.rules == nil {
		return
	}
	client := f.Src.String()
	if dir == "download" {
		client = f.Dst.String()
	}
	hit := watchedContact{flow: f, peer: peer, proto: proto, port: port}
	target := peer
	if b.rules.Watch[domain] {
		target = domain
	}
	if b.rules.Watch[target] {
		if b.alerts == nil {
			b.alerts = map[string]watchedContact{}
		}
		id := key(f.Scope, client, target, f.End.Unix()/3600)
		hit.peer = target
		if len(b.alerts) < 512 {
			b.alerts[id] = hit
		}
	}
	// A watched endpoint is still actionable, but a VPN server's name
	// does not imply a visit to the provider behind it.
	if dir != "upload" || domain == "" || b.rules.AdMinutes == 0 ||
		proto == "UDP" && (w.watchLabels != nil && w.watchLabels.Service == "WireGuard" ||
			w.labels != nil && w.labels.Service == "WireGuard") {
		return
	}
	svc, ok := b.ads.Lookup(domain)
	if !ok {
		return
	}
	if b.contacts == nil {
		b.contacts = map[contactKey]watchedContact{}
	}
	k := contactKey{f.Dataset, f.Scope, client, svc.Provider, f.End.Unix() / 600}
	prior, exists := b.contacts[k]
	if !exists && len(b.contacts) >= 512 {
		return
	}
	hit.mask = prior.mask | 1<<uint(f.End.Unix()/60%10)
	b.contacts[k] = hit
}

// Stage distinct active minutes until the corresponding accounting transaction commits.
func (w *flowWriter) saveEndpoints(ctx context.Context, st *Store) (func(bool), error) {
	b := &w.endpoint
	insert := func(id, title string, sid int, v watchedContact) error {
		f := v.flow
		_, err := w.tx.ExecContext(ctx, `INSERT OR IGNORE INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 VALUES(?,?,?,?,?,?,?,1,?,3,'alert','observed',1,?,?,?)`, f.Dataset, id, f.End.UnixNano(), f.Scope, f.Src.String(), f.Dst.String(), sid, title, f.End.UnixNano(), v.proto, v.port)
		return err
	}
	for id, v := range b.alerts {
		if e := insert("packet/watch/"+id, "Endpoint watch · "+v.peer, 9900031, v); e != nil {
			return nil, e
		}
	}
	if len(b.contacts) == 0 {
		return nil, nil
	}
	m := &st.monitor
	m.mu.Lock()
	if m.activity == nil {
		m.activity = map[contactKey]uint16{}
	}
	for k, v := range b.contacts {
		before := m.activity[k]
		v.mask |= before
		b.contacts[k] = v
		if bits.OnesCount16(v.mask) >= b.rules.AdMinutes && bits.OnesCount16(before) < b.rules.AdMinutes {
			id := "packet/privacy/" + key(k.scope, k.client, k.provider, k.window)
			if err := insert(id, fmt.Sprintf("Repeated ad or analytics traffic · %s · %d active minutes in 10", k.provider, b.rules.AdMinutes), 9900032, v); err != nil {
				m.mu.Unlock()
				return nil, err
			}
		}
	}
	return func(committed bool) {
		defer m.mu.Unlock()
		if !committed {
			return
		}
		for k, v := range b.contacts {
			if len(m.activity) >= 512 {
				for old := range m.activity {
					if old.window < k.window-1 {
						delete(m.activity, old)
					}
				}
			}
			if len(m.activity) < 512 || m.activity[k] != 0 {
				m.activity[k] = v.mask
			}
		}
	}, nil
}
