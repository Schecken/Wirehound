package passive

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Accept only a complete, bounded local announcement containing an SRV
// record and an address for its target that agrees with the packet source.
// Never treat an ordinary question or another host's advertisement as proof.
func announcedRole(b []byte, src netip.Addr) string {
	if len(b) < 12 || len(b) > 2048 {
		return ""
	}
	count := 0
	for i := 4; i < 12; i += 2 {
		count += int(binary.BigEndian.Uint16(b[i:]))
	}
	if count > 32 {
		return ""
	}
	var msg dnsmessage.Message
	if msg.Unpack(b) != nil || !msg.Response || msg.Truncated || msg.OpCode != 0 || msg.RCode != 0 {
		return ""
	}
	records := append(msg.Answers, msg.Additionals...)
	addresses := map[string]bool{}
	for _, rr := range records {
		if rr.Header.Class&0x7fff != dnsmessage.ClassINET || rr.Header.TTL == 0 {
			continue
		}
		var addr netip.Addr
		switch a := rr.Body.(type) {
		case *dnsmessage.AResource:
			addr = netip.AddrFrom4(a.A)
		case *dnsmessage.AAAAResource:
			addr = netip.AddrFrom16(a.AAAA)
		}
		if addr.IsValid() && addr == src {
			addresses[strings.ToLower(rr.Header.Name.String())] = true
		}
	}
	role := ""
	for _, rr := range records {
		v, ok := rr.Body.(*dnsmessage.SRVResource)
		if !ok || v.Port == 0 || rr.Header.Class&0x7fff != dnsmessage.ClassINET || rr.Header.TTL == 0 || !addresses[strings.ToLower(v.Target.String())] {
			continue
		}
		name := strings.ToLower(rr.Header.Name.String())
		var candidate string
		switch {
		case strings.HasSuffix(name, "._ipp._tcp.local."), strings.HasSuffix(name, "._ipps._tcp.local."):
			candidate = "printer"
		case strings.HasSuffix(name, "._smb._tcp.local."):
			candidate = "server"
		case strings.HasSuffix(name, "._googlecast._tcp.local."):
			candidate = "display"
		default:
			continue
		}
		if role != "" && candidate != role {
			return ""
		}
		role = candidate
	}
	return role
}

func announcedHost(b []byte, src netip.Addr) string {
	if len(b) < 12 || len(b) > 2048 {
		return ""
	}
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.Truncated || h.RCode != 0 || p.SkipAllQuestions() != nil {
		return ""
	}
	for i := 0; i < 32; i++ {
		rr, e := p.Answer()
		if e != nil {
			return ""
		}
		name := clean(rr.Header.Name.String())
		if rr.Header.TTL == 0 || rr.Header.Class&0x7fff != dnsmessage.ClassINET || !strings.HasSuffix(name, ".local") {
			continue
		}
		switch v := rr.Body.(type) {
		case *dnsmessage.AResource:
			if netip.AddrFrom4(v.A) == src {
				return name
			}
		case *dnsmessage.AAAAResource:
			if netip.AddrFrom16(v.AAAA) == src {
				return name
			}
		}
	}
	return ""
}
