package store

import (
	"context"
	"strings"
	"sync"
	"time"
)

// Keep just the last few open buckets. Only committed deltas reach this
// buffer. The durable minute ledger validates each bin before it can be used.
type streamBuffer struct {
	sync.Mutex
	bins map[int64]protocolBin
}

func layer(proto string, p uint16, note string) string {
	switch proto {
	case "TCP":
		if strings.Contains(note, "HTTP Host") {
			return "HTTP"
		}
		if strings.Contains(note, "TLS SNI") {
			return "TLS / HTTPS"
		}
		switch p {
		case 443, 8443:
			return "HTTPS ?"
		case 80, 8080:
			return "HTTP ?"
		case 22:
			return "SSH ?"
		case 25, 465, 587:
			return "SMTP ?"
		case 143, 993:
			return "IMAP ?"
		case 110, 995:
			return "POP3 ?"
		case 20, 21:
			return "FTP ?"
		case 445:
			return "SMB ?"
		case 1883, 8883:
			return "MQTT ?"
		case 554:
			return "RTSP ?"
		}
	case "UDP":
		if strings.Contains(note, "QUIC SNI") {
			return "QUIC"
		}
		switch p {
		case 443:
			return "QUIC ?"
		case 51820:
			return "WireGuard ?"
		case 123:
			return "NTP ?"
		case 500, 4500:
			return "IPsec ?"
		case 5353:
			return "mDNS ?"
		case 1900:
			return "SSDP ?"
		case 67, 68:
			return "DHCP ?"
		case 161:
			return "SNMP ?"
		}
	default:
		return proto
	}
	switch p {
	case 1194:
		return "OpenVPN ?"
	case 53:
		return "DNS ?"
	case 853:
		return "Encrypted DNS ?"
	case 3478, 5349:
		return "STUN / TURN ?"
	case 5060, 5061:
		return "SIP ?"
	case 3389:
		return "RDP ?"
	}
	return proto
}

func (s *streamBuffer) merge(bins map[int64]protocolBin) {
	s.Lock()
	defer s.Unlock()
	if s.bins == nil {
		s.bins = make(map[int64]protocolBin)
	}
	for stamp, bin := range bins {
		if s.bins[stamp] == nil {
			s.bins[stamp] = bin
		} else {
			for label, add := range bin {
				pair := s.bins[stamp][label]
				pair.up += add.up
				pair.down += add.down
				s.bins[stamp][label] = pair
			}
		}
		if len(s.bins) > 4 {
			oldest := stamp
			for k := range s.bins {
				oldest = min(oldest, k)
			}
			delete(s.bins, oldest)
		}
	}
}

func (st *Store) flushStream(ctx context.Context, id string, end time.Time, align time.Duration) {
	closed := map[int64]protocolBin{}
	st.stream.Lock()
	for stamp, b := range st.stream.bins {
		if stamp < end.Unix() {
			closed[stamp] = b
			delete(st.stream.bins, stamp)
		}
	}
	st.stream.Unlock()
	st.saveProtocols(ctx, id, int64(align/time.Second), closed)
}
