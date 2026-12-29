// Package passive associates short-lived, locally observed evidence. It never
// sends packets or stores HTTP bodies, DNS messages or DHCP option blocks.
package passive

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type Labels struct {
	MAC, Name, Domain, Vendor, Category, Service, Country, ASN, Reason string
	// Only a paired exchange seen on this monitored link supplies a role.
	WireGuardRole string `json:"-"`
	// Retain the outer hostname for explicit watches and country exceptions only.
	PeerWatch string `json:"-"`
	// These flags describe an outbound HTTP request only. Never use a
	// cached connection or a display name as evidence of request fields.
	AdFields AdFields `json:"-"`
	// A mixed accounting window cannot be attributed to one hostname.
	MixedHTTP bool `json:"-"`
}
type Directory interface {
	Enrich(*Labels, netip.Addr, string)
}
type key struct {
	client, peer netip.Addr
	mac          string
	vlan         int
}
type request struct {
	key
	id, port uint16
	tcp      bool
	typ      dnsmessage.Type
}
type entry struct {
	name  string
	until time.Time
}

type dnsBinding struct {
	name         string
	since, until time.Time
}

const (
	maxDNSRequests = 1024
	maxDNSAnswers  = 4096
	maxDNSPairs    = 256
)

type dnsPair struct {
	first, second entry
	occupied      [4]uint64 // Conservative port filter. A collision only withholds a hint.
	newOnly       bool      // After recovery, an existing socket must not adopt the new name.
}

type station struct {
	mac    string
	vlan   int
	client netip.Addr // mDNS proves one address. DHCP can precede assignment.
}
type Observer struct {
	Directory   Directory
	EVE         *EVE
	offers      map[webKey]entry
	names       map[station]entry
	dns         map[key]dnsBinding
	requests    map[request]entry
	dnsPairs    map[key]dnsPair
	dnsSweep    time.Time
	reqSweep    time.Time
	connections map[webKey]webEntry
	next        time.Time
}

func (o *Observer) applications() *Applications {
	if d, ok := o.Directory.(interface{ Applications() *Applications }); ok {
		return d.Applications()
	}
	return nil
}

func clean(v string) string {
	if len(v) > 253 || len(v) == 0 {
		return ""
	}
	for _, c := range v {
		if !(c == '-' || c == '.' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return ""
		}
	}
	return strings.ToLower(strings.TrimSuffix(v, "."))
}
func sweep[K comparable](m map[K]entry, t time.Time) {
	for k, v := range m {
		if !t.Before(v.until) {
			delete(m, k)
		}
	}
}

// In a busy minute a full table can contain many expired entries. Never
// evict a live association or rescan either table for every new question.
func (o *Observer) sweepDNS(t time.Time, periodic bool) {
	if (periodic || len(o.requests) >= maxDNSRequests) && !t.Before(o.reqSweep) {
		sweep(o.requests, t)
		o.reqSweep = t.Add(time.Second)
	}
	if (periodic || len(o.dns) >= maxDNSAnswers || len(o.dnsPairs) >= maxDNSPairs) && !t.Before(o.dnsSweep) {
		for k, v := range o.dns {
			if !t.Before(v.until) {
				delete(o.dns, k)
				delete(o.dnsPairs, k)
			}
		}
		o.dnsSweep = t.Add(time.Second)
	}
}

// Two conflicting names stay unknown until a fresh question and answer
// for one of them after the competitor's expiry. A third name, clock
// reversal, missing station or insufficient space keeps the full hold.
func (o *Observer) recoverDNS(k key, old dnsBinding, answer entry, asked, t time.Time) bool {
	pair, known := o.dnsPairs[k]
	switch {
	case k.mac == "" || t.Before(old.since) || pair.newOnly:
		delete(o.dnsPairs, k)
	case old.name != "":
		if len(o.dnsPairs) < maxDNSPairs {
			if o.dnsPairs == nil {
				o.dnsPairs = make(map[key]dnsPair)
			}
			o.dnsPairs[k] = dnsPair{first: entry{old.name, old.until}, second: answer}
		}
	case known:
		if pair.first.name != answer.name {
			pair.first, pair.second = pair.second, pair.first
		}
		if pair.first.name != answer.name {
			delete(o.dnsPairs, k)
		} else if !asked.Before(pair.second.until) {
			o.dnsPairs[k] = dnsPair{newOnly: true, occupied: pair.occupied}
			return true
		} else if answer.until.After(pair.first.until) {
			pair.first.until = answer.until
			o.dnsPairs[k] = pair
		}
	}
	return false
}

// A SYN retransmission or an ACK in another QUIC Initial is not proof that
// a socket used during the conflict is new. A small port filter preserves
// that uncertainty through the recovered binding. Direct names still win.
func (o *Observer) holdDNS(k key, proto, src, dst int, down bool, b []byte, apps *Applications, t time.Time) bool {
	pair, ok := o.dnsPairs[k]
	if !ok {
		return false
	}
	local, peer := src, dst
	if down {
		local, peer = dst, src
	}
	if local <= 0 || peer <= 0 {
		return true
	}
	i, bit := local>>6&3, uint64(1)<<(local&63)
	if pair.occupied[i]&bit != 0 {
		return true
	}
	block := !pair.newOnly
	if !block && apps != nil {
		id := webKey{k, local, peer}
		s := apps.dnsSessions[id]
		if proto == 17 {
			s = apps.udpNames[id]
		}
		block = t.Before(s.until) && (s.origin == nil || s.origin != apps.dnsOrigins[k])
	}
	if block {
		pair.occupied[i] |= bit
		o.dnsPairs[k] = pair
		return true
	}
	return !dnsBoundary(proto, src, dst, down, b)
}

func dnsBoundary(proto, src, dst int, down bool, b []byte) bool {
	if down || src <= 0 || dst <= 0 {
		return false
	}
	if proto == 6 && len(b) >= 20 {
		h := int(b[12]>>4) * 4
		return h >= 20 && h <= len(b) && b[13]&0x17 == 2
	}
	return proto == 17 && dst == 443 && completeInitial(b)
}

// CNAMEResource follows compression pointers within the whole packet. Check
// that the encoded name also ends exactly at this record's declared boundary.
func cnameTarget(p *dnsmessage.Parser, length uint16) string {
	if length < 2 || length > 255 {
		return ""
	}
	wire := *p
	raw, err := wire.UnknownResource()
	if err != nil {
		return ""
	}
	alias, err := p.CNAMEResource()
	if err != nil {
		return ""
	}
	for b := raw.Data; len(b) > 0; {
		n := int(b[0])
		if n == 0 && len(b) == 1 || n >= 192 && len(b) == 2 {
			return clean(alias.CNAME.String())
		}
		if n == 0 || n > 63 || n >= len(b) {
			break
		}
		b = b[n+1:]
	}
	return ""
}

func (o *Observer) observeDNS(k key, port int, tcp, reply bool, b []byte, t time.Time) {
	var parser dnsmessage.Parser
	h, e := parser.Start(b)
	if e != nil || h.Response != reply || h.Truncated || h.OpCode != 0 ||
		h.RCode != 0 && !(reply && h.RCode == dnsmessage.RCodeNameError) {
		return
	}
	q, e := parser.Question()
	if e != nil || q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return
	}
	if _, e = parser.Question(); e != dnsmessage.ErrSectionDone {
		return
	}
	name := clean(q.Name.String())
	if name == "" {
		return
	}
	const requestLifetime = 15 * time.Second
	req := request{k, h.ID, uint16(port), tcp, q.Type}
	if !reply {
		if parser.SkipAnswer() != dnsmessage.ErrSectionDone || parser.SkipAllAuthorities() != nil || parser.SkipAllAdditionals() != nil {
			return
		}
		if len(o.requests) >= maxDNSRequests {
			o.sweepDNS(t, false)
		}
		if len(o.requests) < maxDNSRequests {
			o.requests[req] = entry{name, t.Add(requestLifetime)}
		}
		return
	}
	pending := o.requests[req]
	asked := pending.until.Add(-requestLifetime)
	if pending.name != name || !t.Before(pending.until) || t.Before(asked) {
		return
	}
	if h.RCode == dnsmessage.RCodeNameError {
		// Retire a matching empty NXDOMAIN response without publishing
		// an address or disturbing any live name. Ignore malformed replies.
		if parser.SkipAnswer() == dnsmessage.ErrSectionDone && parser.SkipAllAuthorities() == nil && parser.SkipAllAdditionals() == nil {
			delete(o.requests, req)
		}
		return
	}
	delete(o.requests, req)
	// Validate the complete answer section before publishing any association.
	// Addresses may precede their aliases, and a later record can contradict one.
	type alias struct {
		target string
		ttl    uint32
	}
	type address struct {
		owner string
		ip    netip.Addr
		ttl   uint32
	}
	const limit = 32
	aliases := make(map[string]alias)
	var addresses [limit]address
	n := 0
answers:
	for i := 0; ; i++ {
		hdr, err := parser.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || i == limit {
			return
		}
		if hdr.Class != dnsmessage.ClassINET || hdr.Type != dnsmessage.TypeCNAME && hdr.Type != dnsmessage.TypeA && hdr.Type != dnsmessage.TypeAAAA {
			if parser.SkipAnswer() != nil {
				return
			}
			continue
		}
		owner := clean(hdr.Name.String())
		if owner == "" {
			return
		}
		var addr netip.Addr
		switch hdr.Type {
		case dnsmessage.TypeCNAME:
			target := cnameTarget(&parser, hdr.Length)
			if target == "" {
				return
			}
			if prev, ok := aliases[owner]; ok {
				if prev.target != target {
					return
				}
				hdr.TTL = min(hdr.TTL, prev.ttl)
			}
			aliases[owner] = alias{target, hdr.TTL}
			continue
		case dnsmessage.TypeA:
			v, err := parser.AResource()
			if err != nil || hdr.Length != 4 {
				return
			}
			addr = netip.AddrFrom4(v.A)
		case dnsmessage.TypeAAAA:
			v, err := parser.AAAAResource()
			if err != nil || hdr.Length != 16 {
				return
			}
			addr = netip.AddrFrom16(v.AAAA)
		}
		for j := range n {
			if a := &addresses[j]; a.owner == owner && a.ip == addr {
				a.ttl = min(a.ttl, hdr.TTL)
				continue answers
			}
		}
		addresses[n] = address{owner, addr, hdr.TTL}
		n++
	}
	if parser.SkipAllAuthorities() != nil || parser.SkipAllAdditionals() != nil {
		return
	}
	for _, a := range addresses[:n] {
		if _, ok := aliases[a.owner]; ok {
			return // A CNAME cannot also own an address.
		}
	}
	canonical, ttl := name, uint32(3600)
	for hops := 0; ; hops++ {
		next, ok := aliases[canonical]
		if !ok {
			break
		}
		if hops >= len(aliases) || next.ttl == 0 {
			return
		}
		canonical = next.target
		ttl = min(ttl, next.ttl)
	}
	apps := o.applications()
	if len(o.dns) >= maxDNSAnswers || len(o.dnsPairs) >= maxDNSPairs {
		o.sweepDNS(t, false)
	}
	for _, a := range addresses[:n] {
		if a.owner != canonical || a.ip.Is4() != (q.Type == dnsmessage.TypeA) || a.ttl == 0 {
			continue
		}
		k.peer = a.ip
		old, known := o.dns[k]
		conflict := t.Before(old.until) && old.name != name
		if apps != nil {
			if origin := apps.dnsOrigins[k]; origin != nil && (conflict || origin.name != name) {
				delete(apps.dnsOrigins, k)
			}
		}
		if (!known && len(o.dns) >= maxDNSAnswers) || (!conflict && t.Before(old.since)) {
			continue
		}
		next := dnsBinding{name, t, t.Add(time.Duration(min(a.ttl, ttl)) * time.Second)}
		if !t.Before(old.until) {
			delete(o.dnsPairs, k)
		} else if conflict && !o.recoverDNS(k, old, entry{name, next.until}, asked, t) {
			next.name = ""
			if old.until.After(next.until) {
				next.until = old.until
			}
			if old.since.After(t) {
				next.since = old.since
			}
		}
		o.dns[k] = next
	}
}

// A malformed transport keeps address metadata but cannot support a name.
const invalidTransport = -1

func (o *Observer) Observe(frame, transport []byte, client, peer netip.Addr, down bool, vlan, proto, src, dst int, t time.Time) Labels {
	if proto == 17 && (src == 443 || dst == 443) && transport != nil &&
		(len(transport) < 8 || int(binary.BigEndian.Uint16(transport[4:])) != len(transport)) {
		proto = invalidTransport
	}
	return o.observe(frame, transport, transport, client, peer, down, vlan, proto, src, dst, t)
}

// ObserveHeader maintains connection state for a clipped snapshot. The header
// contains no TCP payload and at most a bounded public QUIC reply header.
// Leave complete transport nil for DNS, QUIC and HTTP message inspection.
func (o *Observer) ObserveHeader(frame, header []byte, client, peer netip.Addr, down bool, vlan, proto, src, dst int, t time.Time) Labels {
	if proto == 6 && (len(header) < 20 || int(header[12]>>4)*4 != len(header)) ||
		proto == 17 && (src == 443 || dst == 443) && (len(header) != 9 && len(header) != 13 && !(down && src == 443 && replyHeader(header) != nil) ||
			header[8]&0x40 == 0 || len(header) == 13 && header[8]&0x80 == 0 ||
			int(binary.BigEndian.Uint16(header[4:])) <= len(header)) {
		proto = invalidTransport
	}
	return o.observe(frame, nil, header, client, peer, down, vlan, proto, src, dst, t)
}

func (o *Observer) observe(frame, transport, connection []byte, client, peer netip.Addr, down bool, vlan, proto, src, dst int, t time.Time) Labels {
	if o.names == nil {
		o.offers = map[webKey]entry{}
		o.connections = map[webKey]webEntry{}
		o.names = map[station]entry{}
		o.dns = map[key]dnsBinding{}
		o.requests = map[request]entry{}
	}
	if !t.Before(o.next) {
		for id, v := range o.connections {
			if !t.Before(v.until) {
				delete(o.connections, id)
			}
		}
		sweep(o.offers, t)
		sweep(o.names, t)
		o.sweepDNS(t, true)
		o.next = t.Add(time.Minute)
	}
	var l Labels
	var announced string
	if len(frame) >= 12 {
		mac := frame[6:12]
		if down {
			mac = frame[:6]
		}
		if mac[0]&1 == 0 && !bytes.Equal(mac, []byte{0, 0, 0, 0, 0, 0}) {
			l.MAC = net.HardwareAddr(mac).String()
		}
	}
	k := key{client, peer, l.MAC, vlan}
	if proto == 6 && (src == 53 || dst == 53) && len(transport) >= 20 {
		h := int(transport[12]>>4) * 4
		// A TCP segment can contain several independent DNS messages.
		// Do not scan for a new length inside a partial or malformed frame.
		for i := 0; i < 16 && h >= 20 && h+2 <= len(transport); i++ {
			n := int(binary.BigEndian.Uint16(transport[h:]))
			if n < 12 || h+2+n > len(transport) {
				break
			}
			msg := transport[h+2 : h+2+n]
			h += 2 + n
			if !down && dst == 53 {
				o.observeDNS(k, src, true, false, msg, t)
			}
			if src == 53 {
				if down {
					o.observeDNS(k, dst, true, true, msg, t)
				} else if len(frame) >= 12 {
					o.observeDNS(key{peer, client, net.HardwareAddr(frame[:6]).String(), vlan}, dst, true, true, msg, t)
				}
			}
		}
	}
	if proto == 17 && len(transport) >= 8 {
		n := int(binary.BigEndian.Uint16(transport[4:]))
		if n >= 8 && n <= len(transport) {
			b := transport[8:n]
			if !down && src == 5353 && dst == 5353 && peer.IsMulticast() {
				var host string
				announced, host = announcedDevice(b, client)
				if host != "" && l.MAC != "" && len(o.names) < 1024 {
					o.names[station{l.MAC, vlan, client}] = entry{host, t.Add(5 * time.Minute)}
				}
			}
			if !down && dst == 53 {
				o.observeDNS(k, src, false, false, b, t)
			}
			if src == 53 {
				// When both endpoints are local, accounting retains the resolver as
				// source. Match its response using the requesting station instead.
				if down {
					o.observeDNS(k, dst, false, true, b, t)
				} else if len(frame) >= 12 {
					reply := key{peer, client, net.HardwareAddr(frame[:6]).String(), vlan}
					o.observeDNS(reply, dst, false, true, b, t)
				}
			}
			if src == 68 && dst == 67 && len(b) >= 240 && b[0] == 1 && b[1] == 1 && b[2] == 6 && bytes.Equal(b[236:240], []byte{99, 130, 83, 99}) && net.HardwareAddr(b[28:34]).String() == l.MAC && l.MAC != "" {
				for rest := b[240:]; len(rest) > 0; {
					typ := rest[0]
					rest = rest[1:]
					if typ == 255 {
						break
					}
					if typ == 0 {
						continue
					}
					if len(rest) < 1 || int(rest[0]) >= len(rest) {
						break
					}
					v := rest[1 : 1+int(rest[0])]
					rest = rest[1+len(v):]
					if typ == 12 && len(o.names) < 1024 {
						if host := clean(string(v)); host != "" {
							o.names[station{mac: l.MAC, vlan: vlan}] = entry{host, t.Add(time.Hour)}
						}
					}
				}
			}
		}
	}
	if e := o.names[station{l.MAC, vlan, client}]; t.Before(e.until) {
		l.Name, l.Reason = e.name, "mDNS · hostname"
	} else if e := o.names[station{mac: l.MAC, vlan: vlan}]; t.Before(e.until) {
		l.Name, l.Reason = e.name, "DHCP · self-reported"
	}
	// A conflicting binding or a clock reversal must not revive a DNS
	// association via a socket hint. Direct connection evidence still wins.
	binding := o.dns[k]
	active := t.Before(binding.until)
	ambiguous := proto == invalidTransport || active && (binding.name == "" || t.Before(binding.since))
	// A recovered address may seed only a new connection. A matching
	// active session can still supply its own independently scoped hint.
	apps := o.applications()
	held := active && len(o.dnsPairs) > 0 && o.holdDNS(k, proto, src, dst, down, connection, apps, t)
	if active && !ambiguous && !held {
		l.Domain = binding.name
		l.Reason += " DNS answer"
	}
	if proto == 6 {
		o.web(&l, k, down, src, dst, connection, t, apps)
		if o.EVE != nil && vlan == 0 && !strings.Contains(l.Reason, " SNI") && !strings.Contains(l.Reason, " HTTP Host") {
			if name := o.EVE.lookup(client, peer, src, dst, down, t); name != "" {
				l.Domain = name
				l.Reason += " EVE hostname"
			}
		}
	}
	if apps != nil && proto == 17 {
		if transport == nil && !down && dst == 443 && len(connection) > 8 && QUICInitial(connection[8:]) {
			// A clipped client Initial can invalidate an old name, never
			// establish one for a new connection on the same tuple.
			id := webKey{k, src, dst}
			if apps.flows[id].until.Sub(t) <= 2*time.Minute {
				delete(apps.flows, id)
			}
		} else {
			apps.quic(&l, k, down, src, dst, connection, t)
		}
	}
	if apps != nil && apps.Resolver != nil && !ambiguous && !held && l.Domain == "" && vlan == 0 && !peer.IsPrivate() {
		if name := apps.Resolver.Lookup(client, peer, l.MAC, t); name != "" {
			l.Domain = name
			l.Reason += " Pi-hole · DNS association"
		}
	}
	if apps != nil && proto == 17 {
		apps.udpDNS(&l, k, down, src, dst, connection, t, ambiguous)
	}
	if apps != nil && proto == 6 {
		apps.sessionDNS(&l, k, down, src, dst, connection, t, ambiguous)
	}
	var appCategory string
	if l.Domain != "" {
		if brand := serviceName(l.Domain); brand != "" {
			l.Service = brand
		}
		if apps != nil {
			appCategory = apps.classify(&l)
		}
	}
	if !down && proto == 6 {
		switch src {
		case 631, 9100:
			l.Reason += " LAN printer"
		case 445, 2049:
			l.Reason += " LAN server"
		case 554:
			l.Reason += " LAN camera"
		case 8008, 8009:
			l.Reason += " LAN display"
		}
	}
	if o.Directory != nil {
		title := ""
		var response []byte
		if !down && proto == 6 && len(transport) >= 20 {
			h := int(transport[12]>>4) * 4
			if h >= 20 && h < len(transport) && bytes.HasPrefix(transport[h:], []byte("HTTP/1.")) {
				response = transport[h:]
				if _, body, ok := bytes.Cut(transport[h:], []byte("\r\n\r\n")); ok {
					if _, after, ok := strings.Cut(strings.ToLower(string(body)), "<title>"); ok {
						if v, _, ok := strings.Cut(after, "</title>"); ok && len(v) <= 256 {
							title = v
						}
					}
				}
			}
		}
		o.Directory.Enrich(&l, peer, title)
		if d, ok := o.Directory.(interface{ EnrichHTTP(*Labels, []byte) }); ok && len(response) > 0 {
			d.EnrichHTTP(&l, response)
		}
	}
	if l.Category == "" {
		l.Category = appCategory
	}
	if announced != "" {
		l.Reason = strings.TrimSpace(l.Reason + " mDNS · " + announced)
	}
	return l
}
