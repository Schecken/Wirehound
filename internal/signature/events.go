package signature

import (
	"encoding/binary"
	"golang.org/x/net/dns/dnsmessage"
)

// These events require complete captured datagrams. Never treat capture
// truncation as a malformed packet. Unknown event names fail at import.
var decoderEvents = map[string]bool{
	"udp.hlen_too_small": true, "udp.pkt_too_small": true, "udp.len_invalid": true,
	"tcp.pkt_too_small": true, "tcp.hlen_too_small": true,
	"icmpv4.pkt_too_small": true, "icmpv6.pkt_too_small": true,
}
var dnsEvents = map[string]bool{
	"dns.malformed_data": true, "dns.not_request": true, "dns.not_response": true, "dns.z_flag_set": true,
}

func decoderEvent(p Packet) string {
	b := p.Transport
	switch p.Protocol {
	case 17:
		if len(b) < 8 {
			return "udp.hlen_too_small"
		}
		n := int(binary.BigEndian.Uint16(b[4:]))
		if n > len(b) {
			return "udp.pkt_too_small"
		}
		if n < 8 {
			return "udp.len_invalid"
		}
	case 6:
		if len(b) < 20 {
			return "tcp.pkt_too_small"
		}
		if n := int(b[12]>>4) * 4; n < 20 || n > len(b) {
			return "tcp.hlen_too_small"
		}
	case 1:
		if len(b) < 8 {
			return "icmpv4.pkt_too_small"
		}
	case 58:
		if len(b) < 8 {
			return "icmpv6.pkt_too_small"
		}
	}
	return ""
}

type dnsView struct{ direction, event string }

func inspectDNS(p Packet, b []byte) dnsView {
	var d dnsView
	if p.Protocol != 17 || !p.Ports || len(b) < 12 || (p.SrcPort == 53) == (p.DstPort == 53) {
		return d
	}
	d.direction = "to_server"
	if p.SrcPort == 53 {
		d.direction = "to_client"
	}
	var parser dnsmessage.Parser
	h, err := parser.Start(b)
	if err != nil {
		return dnsView{}
	}
	switch {
	case h.Response && d.direction == "to_server":
		d.event = "dns.not_request"
	case !h.Response && d.direction == "to_client":
		d.event = "dns.not_response"
	case b[3]&64 != 0:
		d.event = "dns.z_flag_set"
	case parser.SkipAllQuestions() != nil || parser.SkipAllAnswers() != nil || parser.SkipAllAuthorities() != nil || parser.SkipAllAdditionals() != nil:
		d.event = "dns.malformed_data"
	}
	return d
}
