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

type Labels struct{ MAC, Name, Domain, Vendor, Category, Service, Country, ASN, Reason string }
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
}
type entry struct {
	name  string
	until time.Time
}
type station struct {
	mac  string
	vlan int
}
type Observer struct {
	Directory   Directory
	EVE         *EVE
	offers      map[webKey]entry
	names       map[station]entry
	dns         map[key]entry
	requests    map[request]entry
	connections map[webKey]webEntry
	next        time.Time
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
func (o *Observer) observeDNS(k key, port int, tcp, reply bool, b []byte, t time.Time) {
	var parser dnsmessage.Parser
	h, e := parser.Start(b)
	if e != nil || h.Response != reply || h.Truncated || h.RCode != 0 || h.OpCode != 0 {
		return
	}
	q, e := parser.Question()
	if e != nil || q.Class != dnsmessage.ClassINET {
		return
	}
	if _, e = parser.Question(); e != dnsmessage.ErrSectionDone {
		return
	}
	name := clean(q.Name.String())
	if name == "" {
		return
	}
	req := request{k, h.ID, uint16(port), tcp}
	if !reply {
		if len(o.requests) < 1024 {
			o.requests[req] = entry{name, t.Add(15 * time.Second)}
		}
		return
	}
	pending := o.requests[req]
	delete(o.requests, req)
	if !t.Before(pending.until) || pending.name != name {
		return
	}
	canonical := name
	ttl := uint32(3600)
	for range 32 {
		answer, e := parser.Answer()
		if e != nil {
			return
		}
		if answer.Header.TTL == 0 || answer.Header.Class != dnsmessage.ClassINET || clean(answer.Header.Name.String()) != canonical {
			continue
		}
		if alias, ok := answer.Body.(*dnsmessage.CNAMEResource); ok {
			ttl = min(ttl, answer.Header.TTL)
			canonical = clean(alias.CNAME.String())
			if canonical == "" {
				return
			}
			continue
		}
		if answer.Header.Type != q.Type {
			continue
		}
		var addr netip.Addr
		switch v := answer.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(v.AAAA)
		default:
			continue
		}
		k.peer = addr
		if len(o.dns) >= 4096 {
			return
		}
		label := name
		until := t.Add(time.Duration(min(answer.Header.TTL, ttl)) * time.Second)
		if old := o.dns[k]; t.Before(old.until) && old.name != name {
			label = ""
			if old.until.After(until) {
				until = old.until
			}
		}
		o.dns[k] = entry{label, until}
	}
}
func (o *Observer) Observe(frame, transport []byte, client, peer netip.Addr, down bool, vlan, proto, src, dst int, t time.Time) Labels {
	if o.names == nil {
		o.offers = map[webKey]entry{}
		o.connections = map[webKey]webEntry{}
		o.names = map[station]entry{}
		o.dns = map[key]entry{}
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
		sweep(o.dns, t)
		sweep(o.requests, t)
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
		if h >= 20 && h+2 <= len(transport) {
			n := int(binary.BigEndian.Uint16(transport[h:]))
			if n >= 12 && h+2+n <= len(transport) {
				msg := transport[h+2 : h+2+n]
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
	}
	if proto == 17 && len(transport) >= 8 {
		n := int(binary.BigEndian.Uint16(transport[4:]))
		if n >= 8 && n <= len(transport) {
			b := transport[8:n]
			if !down && src == 5353 && dst == 5353 && peer.IsMulticast() {
				announced = announcedRole(b, client)
				if host := announcedHost(b, client); host != "" && l.MAC != "" && len(o.names) < 1024 {
					o.names[station{l.MAC, vlan}] = entry{host, t.Add(5 * time.Minute)}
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
							o.names[station{l.MAC, vlan}] = entry{host, t.Add(time.Hour)}
						}
					}
				}
			}
		}
	}
	if e := o.names[station{l.MAC, vlan}]; t.Before(e.until) {
		l.Name = e.name
		l.Reason = "DHCP · self-reported"
		if strings.HasSuffix(l.Name, ".local") {
			l.Reason = "mDNS · hostname"
		}
	}
	if e := o.dns[k]; t.Before(e.until) {
		l.Domain = e.name
		if l.Domain != "" {
			l.Reason += " DNS answer"
		}
	}
	var apps *Applications
	if d, ok := o.Directory.(interface{ Applications() *Applications }); ok {
		apps = d.Applications()
	}
	if proto == 6 {
		o.web(&l, k, down, src, dst, transport, t, apps)
		if o.EVE != nil && vlan == 0 && !strings.Contains(l.Reason, " SNI") && !strings.Contains(l.Reason, " HTTP Host") {
			if name := o.EVE.lookup(client, peer, src, dst, down, t); name != "" {
				l.Domain = name
				l.Reason += " EVE hostname"
			}
		}
	}
	if apps != nil && proto == 17 {
		apps.quic(&l, k, down, src, dst, transport, t)
	}
	if apps != nil && apps.Resolver != nil && l.Domain == "" && vlan == 0 && !peer.IsPrivate() {
		if name := apps.Resolver.Lookup(client, peer, l.MAC, t); name != "" {
			l.Domain = name
			l.Reason += " Pi-hole · DNS association"
		}
	}
	if apps != nil && proto == 17 {
		e := o.dns[k]
		apps.udpDNS(&l, k, down, src, dst, transport, t, t.Before(e.until) && e.name == "")
	}
	if apps != nil && proto == 6 {
		if e := o.dns[k]; t.Before(e.until) && e.name == "" {
			left, right := src, dst
			if down {
				left, right = right, left
			}
			delete(apps.dnsSessions, webKey{k, left, right})
		} else {
			apps.sessionDNS(&l, k, down, src, dst, transport, t)
		}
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
