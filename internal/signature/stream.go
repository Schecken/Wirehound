package signature

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"time"
)

const streamLimit = 8192

type inspection struct {
	direction   string
	established bool
	data        []byte
	hits        *[MaxRules]bool
}
type half struct {
	next    uint32
	started bool
	data    []byte
	pending map[uint32][]byte
	hits    [MaxRules]bool
}
type connection struct {
	last                time.Time
	server, client      half
	synack, established bool
}
type pair struct {
	a, b netip.AddrPort
	vlan int
}

// Tracker belongs to one collector and is discarded on ruleset replacement.
type Tracker struct {
	set     *Set
	flows   map[pair]*connection
	sweep   time.Time
	Limited int
}

func (t *Tracker) Inspect(s *Set, p Packet, vlan int, at time.Time, emit func(Hit)) {
	if t.set != s {
		t.set = s
		t.flows = nil
	}
	if s == nil || !s.tracked || p.Protocol != 6 || len(p.Transport) < 20 || !p.Ports {
		s.Match(p, emit)
		return
	}
	if t.flows == nil {
		t.flows = make(map[pair]*connection)
	}
	if !at.Before(t.sweep) {
		for key, c := range t.flows {
			if at.Sub(c.last) > 2*time.Minute {
				delete(t.flows, key)
			}
		}
		t.sweep = at.Add(15 * time.Second)
	}
	a := netip.AddrPortFrom(p.Src, uint16(p.SrcPort))
	b := netip.AddrPortFrom(p.Dst, uint16(p.DstPort))
	key := pair{a, b, vlan}
	rev := pair{b, a, vlan}
	flags := p.Transport[13]
	syn, ack := flags&2 != 0, flags&16 != 0
	seq := binary.BigEndian.Uint32(p.Transport[4:])
	if syn {
		seq++
	}
	c := t.flows[key]
	if syn && !ack {
		delete(t.flows, rev)
		if c == nil && len(t.flows) >= 512 {
			t.Limited++
			s.Match(p, emit)
			return
		}
		c = &connection{}
		t.flows[key] = c
	}
	forward := true
	if c == nil {
		c = t.flows[rev]
		key = rev
		forward = false
	}
	if c == nil {
		s.Match(p, emit)
		return
	}
	c.last = at
	d := &c.server
	direction := "to_server"
	if !forward {
		d = &c.client
		direction = "to_client"
		if syn && ack && binary.BigEndian.Uint32(p.Transport[8:]) == c.server.next {
			c.synack = true
		}
	} else if ack && c.synack && binary.BigEndian.Uint32(p.Transport[8:]) == c.client.next {
		c.established = true
	}
	if syn && !d.started {
		d.next = seq
		d.started = true
	}
	body, valid := p.payload()
	view := inspection{direction: direction, established: c.established, hits: &d.hits}
	if valid && len(body) > 0 && d.started {
		old := len(d.data)
		if !d.push(seq, body) {
			t.Limited++
		}
		if len(d.data) > old {
			view.data = d.data
		}
	}
	s.match(p, view, emit)
	if flags&4 != 0 {
		delete(t.flows, key)
	}
}
func (d *half) push(seq uint32, b []byte) bool {
	if len(d.data) >= streamLimit {
		return false
	}
	delta := int(int32(seq - d.next))
	if delta > 0 {
		if delta+len(b)+len(d.data) > streamLimit || len(d.pending) >= 4 {
			return false
		}
		if d.pending == nil {
			d.pending = make(map[uint32][]byte)
		}
		if _, ok := d.pending[seq]; !ok {
			d.pending[seq] = bytes.Clone(b)
		}
		return true
	}
	if -delta >= len(b) {
		return true
	}
	b = b[-delta:]
	if len(b) > streamLimit-len(d.data) {
		return false
	}
	if d.data == nil {
		d.data = make([]byte, 0, streamLimit)
	}
	d.data = append(d.data, b...)
	d.next += uint32(len(b))
	for k, v := range d.pending {
		if int32(k-d.next) <= 0 {
			delete(d.pending, k)
			return d.push(k, v)
		}
	}
	return true
}
func dnsQuestion(b []byte) []byte {
	var parser dnsmessage.Parser
	h, err := parser.Start(b)
	if err != nil || h.Response {
		return nil
	}
	q, err := parser.Question()
	if err != nil {
		return nil
	}
	return bytes.TrimSuffix([]byte(q.Name.String()), []byte("."))
}
func httpFields(b []byte) map[string][]byte {
	fields := map[string][]byte{}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return fields
	}
	lines := bytes.SplitN(b[:end], []byte("\r\n"), 100)
	f := bytes.Fields(lines[0])
	response := len(f) >= 2 && bytes.HasPrefix(f[0], []byte("HTTP/1."))
	if response {
		fields["http.protocol"] = f[0]
		fields["http.response_line"] = lines[0]
		fields["http.stat_code"] = f[1]
		if len(f) > 2 {
			fields["http.stat_msg"] = bytes.TrimSpace(lines[0][bytes.Index(lines[0], f[1])+len(f[1]):])
		}
	} else if len(f) != 3 || !bytes.HasPrefix(f[2], []byte("HTTP/1.")) {
		return fields
	}
	if !response {
		fields["http.protocol"] = f[2]
		fields["http.request_line"] = lines[0]
		fields["http.method"] = f[0]
		fields["http.uri.raw"] = f[1]
	}
	for _, line := range lines[1:] {
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		v = bytes.TrimSpace(v)
		switch string(bytes.ToLower(k)) {
		case "accept", "accept-encoding", "accept-language", "referer":
			if !response {
				switch string(bytes.ToLower(k)) {
				case "accept":
					fields["http.accept"] = v
				case "accept-encoding":
					fields["http.accept_enc"] = v
				case "accept-language":
					fields["http.accept_lang"] = v
				case "referer":
					fields["http.referer"] = v
				}
			}
		case "location":
			if response {
				fields["http.location"] = v
			}
		case "connection":
			fields["http.connection"] = v
		case "content-length":
			fields["http.content_len"] = v
		case "server":
			if response {
				fields["http.server"] = v
			}
		case "content-type":
			fields["http.content_type"] = v
		case "host":
			if response {
				continue
			}
			fields["http.host.raw"] = v
			host, _, _ := bytes.Cut(v, []byte(":"))
			fields["http.host"] = bytes.ToLower(host)
		case "user-agent":
			if !response {
				fields["http.user_agent"] = v
			}
		}
	}
	return fields
}
