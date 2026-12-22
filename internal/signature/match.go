package signature

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

type Packet struct {
	Src, Dst                   netip.Addr
	Protocol, SrcPort, DstPort int
	Ports                      bool
	// Transport aliases a complete IP body and must not escape Match.
	Transport []byte
}
type Hit struct {
	SID, Rev, Priority int
	Message            string
}

func (s *Set) local(ip netip.Addr) bool {
	for _, n := range s.home {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
func (e endpoint) accepts(a netip.Addr, home bool, p int) bool {
	var match bool
	switch e.ip.kind {
	case "any":
		match = true
	case "$HOME_NET":
		match = home
	case "$EXTERNAL_NET":
		match = !home
	default:
		match = e.ip.prefix.Contains(a)
	}
	return match != e.ip.neg && p >= e.port.lo && p <= e.port.hi
}
func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func (p Packet) payload() ([]byte, bool) {
	b := p.Transport
	switch p.Protocol {
	case 17:
		if len(b) < 8 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b[4:]))
		if n < 8 || n > len(b) {
			return nil, false
		}
		return b[8:n], true
	case 6:
		if len(b) < 20 {
			return nil, false
		}
		n := int(b[12]>>4) * 4
		if n < 20 || n > len(b) {
			return nil, false
		}
		return b[n:], true
	}
	return nil, false
}

func (r *condition) content(b []byte) bool {
	if r.re != nil {
		// Restrict the compatibility subset to ASCII. Go decodes other
		// payloads as UTF-8 while PCRE normally inspects individual bytes.
		for _, c := range b {
			if c >= 128 {
				return false
			}
		}
		return r.re.Match(b)
	}
	n := len(r.pattern)
	if n == 0 {
		return true
	}
	if r.offset+n > len(b) {
		return false
	}
	b = b[r.offset:]
	if r.depth > 0 && len(b) > r.depth {
		b = b[:r.depth]
	}
	if r.start && r.end && len(b) != n {
		return false
	}
	if r.start {
		b = b[:n]
	}
	if r.end {
		b = b[len(b)-n:]
	}
	// Keep the scratch buffer out of the regexp path. Passing it to
	// regexp.Match makes Go allocate an 8 KiB buffer on every packet.
	if r.nocase {
		var folded [streamLimit]byte
		if len(b) > len(folded) {
			return false
		}
		for k, v := range b {
			folded[k] = lower(v)
		}
		return bytes.Contains(folded[:len(b)], r.pattern)
	}
	return bytes.Contains(b, r.pattern)
}

// Hash collisions only select extra candidates. The exact content check
// still runs, and decoded or reassembled buffers never use packet hints.
func pairIndex(a, b byte) uint16 { return (uint16(lower(a))*31 + uint16(lower(b))) & 1023 }

// Match performs packet-local comparisons. No bytes or packet references
// are stored in the rule set or returned to alert storage.
func (s *Set) Match(p Packet, emit func(Hit)) {
	s.match(p, inspection{}, emit)
}
func (s *Set) match(p Packet, view inspection, emit func(Hit)) {
	if s == nil {
		return
	}
	src, dst := s.local(p.Src), s.local(p.Dst)
	payload, valid := p.payload()
	var http map[string][]byte
	var query []byte
	var decode string
	var dns dnsView
	if s.events {
		decode = decoderEvent(p)
	}
	if p.Protocol == 17 && valid && (s.events || s.dnsDirection) {
		dns = inspectDNS(p, payload)
		view.direction = dns.direction
	}
	var seen [16]uint64
	if s.prefilter && valid {
		for i := 1; i < len(payload); i++ {
			bit := pairIndex(payload[i-1], payload[i])
			seen[bit>>6] |= 1 << (bit & 63)
		}
	}
	for i := range s.rules {
		r := &s.rules[i]
		if s.prefilter && r.hint != 0 {
			bit := r.hint - 1
			if seen[bit>>6]&(1<<(bit&63)) == 0 {
				continue
			}
		}
		if r.event != "" && r.event != decode && r.event != dns.event {
			continue
		}
		if r.proto != -1 && r.proto != p.Protocol {
			continue
		}
		if (r.proto == 6 || r.proto == 17) && !p.Ports {
			continue
		}
		if !(r.src.accepts(p.Src, src, p.SrcPort) && r.dst.accepts(p.Dst, dst, p.DstPort)) &&
			!(r.both && r.src.accepts(p.Dst, dst, p.DstPort) && r.dst.accepts(p.Src, src, p.SrcPort)) {
			continue
		}
		if r.itype >= 0 || r.icode >= 0 {
			if len(p.Transport) < 4 || r.itype >= 0 && int(p.Transport[0]) != r.itype || r.icode >= 0 && int(p.Transport[1]) != r.icode {
				continue
			}
		}
		if r.established && !view.established || r.direction != "" && r.direction != view.direction {
			continue
		}
		if r.size >= 0 && (!valid || len(payload) != r.size) {
			continue
		}
		if r.stream && (len(view.data) == 0 || view.hits[i]) {
			continue
		}
		matched := true
		for j := range r.parts {
			c := &r.parts[j]
			b := payload
			if r.stream {
				b = view.data
			}
			if c.buffer == "dns.query" {
				if query == nil {
					query = dnsQuestion(payload)
				}
				b = query
			} else if c.buffer != "" {
				if http == nil {
					http = httpFields(view.data)
				}
				b = http[c.buffer]
			}
			if !valid || len(b) == 0 || len(b) > streamLimit {
				matched = false
				break
			}
			if !c.content(b) {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		if r.stream {
			view.hits[i] = true
		}
		emit(Hit{r.SID, r.Rev, r.Priority, r.Message})
	}
}
