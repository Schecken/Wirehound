package passive

import (
	"encoding/binary"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Decode the bounded announcement once for both device role and hostname.
// A matching address is required for either hint. An additional address
// alone is insufficient unless a service in this response names its owner.
func announcedDevice(b []byte, src netip.Addr) (role, host string) {
	if len(b) < 12 || len(b) > 2048 {
		return "", ""
	}
	count := 0
	for i := 4; i < 12; i += 2 {
		count += int(binary.BigEndian.Uint16(b[i:]))
	}
	if count > 32 {
		return "", ""
	}
	var msg dnsmessage.Message
	if msg.Unpack(b) != nil || !msg.Response || msg.Truncated || msg.OpCode != 0 || msg.RCode != 0 {
		return "", ""
	}
	records := append(msg.Answers, msg.Additionals...)
	// Only record names whose A or AAAA address matches the sender.
	// Mark direct answers immediately, then check SRV targets in either order.
	addresses := map[string]bool{}
	for i, rr := range records {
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
			name := strings.ToLower(rr.Header.Name.String())
			addresses[name] = addresses[name] || i < len(msg.Answers)
		}
	}
	conflict := false
	for _, rr := range records {
		v, ok := rr.Body.(*dnsmessage.SRVResource)
		if !ok || v.Port == 0 || rr.Header.Class&0x7fff != dnsmessage.ClassINET || rr.Header.TTL == 0 {
			continue
		}
		target := strings.ToLower(v.Target.String())
		if _, matched := addresses[target]; !matched {
			continue
		}
		name := strings.ToLower(rr.Header.Name.String())
		if strings.HasSuffix(name, "._tcp.local.") || strings.HasSuffix(name, "._udp.local.") {
			addresses[target] = true
		}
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
			conflict = true
		}
		role = candidate
	}
	if conflict {
		role = ""
	}
	for name, eligible := range addresses {
		name = clean(name)
		if !eligible || !strings.HasSuffix(name, ".local") {
			continue
		}
		if host != "" && host != name {
			return role, ""
		}
		host = name
	}
	return role, host
}
