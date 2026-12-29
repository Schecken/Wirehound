package passive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

func initialName(b []byte) string { return readInitial(b, nil, nil) }

// Only a complete supported client Initial can start a DNS association.
// The public header is a framing check. It cannot supply a hostname.
func initialHeader(b []byte) (destination, header, packet int) {
	if len(b) < 1200 || len(b) > 2048 {
		return 0, 0, 0
	}
	v := binary.BigEndian.Uint32(b[1:])
	if !(v == 1 && b[0]&0xf0 == 0xc0 || v == 0x6b3343cf && b[0]&0xf0 == 0xd0) {
		return 0, 0, 0
	}
	n := int(b[5])
	if n < 8 || n > 20 || b[6+n] > 20 {
		return 0, 0, 0
	}
	rest := b[7+n+int(b[6+n]):]
	token := quicInt(&rest)
	if token < 0 || token > len(rest) {
		return 0, 0, 0
	}
	rest = rest[token:]
	size := quicInt(&rest)
	if size < 20 || size > len(rest) {
		return 0, 0, 0
	}
	return n, len(b) - len(rest), size
}

func completeInitial(udp []byte) bool {
	if len(udp) < 1208 || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) {
		return false
	}
	n, _, _ := initialHeader(udp[8:])
	return n != 0
}

// RFC 9001 and RFC 9369 public Initial keys. No application data.
func readInitial(b, original []byte, receive initialReceiver) string {
	n, headerLen, size := initialHeader(b)
	if n == 0 {
		return ""
	}
	v := binary.BigEndian.Uint32(b[1:])
	connection := b[1 : 6+n]
	if original != nil {
		connection = original
	}
	dcid := connection[5:]
	rest := b[headerLen : headerLen+size]
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	labelPrefix := "quic "
	if v != 1 {
		salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
		labelPrefix = "quicv2 "
	}
	secret, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return ""
	}
	expand := func(label string, n int) []byte {
		label = "tls13 " + label
		info := string([]byte{0, byte(n), byte(len(label))}) + label + "\x00"
		v, _ := hkdf.Expand(sha256.New, secret, info, n)
		return v
	}
	secret = expand("client in", 32)
	hp, _ := aes.NewCipher(expand(labelPrefix+"hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], rest[4:20])
	first := b[0] ^ mask[0]&15
	if first&12 != 0 {
		return ""
	}
	pn := int(first&3) + 1
	header := append([]byte(nil), b[:headerLen+pn]...)
	header[0] = first
	nonce := expand(labelPrefix+"iv", 12)
	for i := 0; i < pn; i++ {
		header[headerLen+i] ^= mask[1+i]
		nonce[12-pn+i] ^= header[headerLen+i]
	}
	block, _ := aes.NewCipher(expand(labelPrefix+"key", 16))
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	plain, err := aead.Open(nil, nonce, rest[pn:], header)
	if err != nil {
		return ""
	}
	return initialFrames(plain, connection, receive)
}

type initialPart struct {
	offset int
	data   []byte
}

// The receiver only sees fully validated frame sequences. No parts means
// an ACK with optional padding or PINGs. Empty packets cannot renew a name.
type initialReceiver func(string, []initialPart) string

func initialFrames(plain, connection []byte, receive initialReceiver) string {
	var parts [32]initialPart
	n, ack := 0, false
	for len(plain) > 0 {
		frame := quicInt(&plain)
		switch frame {
		case 0, 1:
			continue // PADDING or PING
		case 2, 3:
			if !skipInitialACK(&plain, frame == 3) {
				return ""
			}
			ack = true
		case 6:
			offset := quicInt(&plain)
			if offset < 0 {
				return ""
			}
			length := quicInt(&plain)
			if length < 1 || length > len(plain) || n == len(parts) {
				return ""
			}
			for _, prev := range parts[:n] {
				lo, hi := max(prev.offset, offset), min(prev.offset+len(prev.data), offset+length)
				if hi > lo && !bytes.Equal(prev.data[lo-prev.offset:hi-prev.offset], plain[lo-offset:hi-offset]) {
					return ""
				}
			}
			parts[n] = initialPart{offset, plain[:length]}
			n++
			plain = plain[length:]
		default:
			return ""
		}
	}
	if n == 0 && !ack {
		return ""
	}
	if receive != nil {
		return receive(string(connection), parts[:n])
	}
	if n == 0 || parts[0].offset != 0 {
		return ""
	}
	b := parts[0].data
	return helloName(append([]byte{22, 3, 3, byte(len(b) >> 8), byte(len(b))}, b...))
}

// RFC 9000 section 19.3. A client can acknowledge a reply before the next
// part of its ClientHello. ACK delays and counters are full 62-bit values,
// unlike the bounded offsets and lengths accepted by quicInt.
func skipInitialACK(b *[]byte, ecn bool) bool {
	field := func() int64 {
		if len(*b) == 0 {
			return -1
		}
		n := 1 << ((*b)[0] >> 6)
		if n > len(*b) {
			return -1
		}
		v := int64((*b)[0] & 63)
		for _, x := range (*b)[1:n] {
			v = v<<8 | int64(x)
		}
		*b = (*b)[n:]
		return v
	}
	largest, delay, ranges, first := field(), field(), field(), field()
	if largest < 0 || delay < 0 || ranges < 0 || ranges > 32 || first < 0 || first > largest {
		return false
	}
	lowest := largest - first
	for range ranges {
		gap, ack := field(), field()
		if gap < 0 || gap+2 > lowest || ack < 0 || ack > lowest-gap-2 {
			return false
		}
		lowest -= gap + 2 + ack
	}
	if ecn {
		for range 3 {
			if field() < 0 {
				return false
			}
		}
	}
	return true
}

// All lengths and offsets used here must fit in one bounded datagram.
func quicInt(b *[]byte) int {
	if len(*b) == 0 {
		return -1
	}
	n := 1 << ((*b)[0] >> 6)
	if n > len(*b) {
		return -1
	}
	v := int((*b)[0] & 63)
	for _, x := range (*b)[1:n] {
		v = v<<8 | int(x)
		if v > 2048 {
			return -1
		}
	}
	*b = (*b)[n:]
	return v
}

// QUICInitial checks the UDP payload, excluding the UDP header. Long
// header types moved between v1 and v2. A marker without a known version
// is only a reason to invalidate stale state, never proof of a hostname.
func QUICInitial(payload []byte) bool {
	if len(payload) == 0 || payload[0]&0xe0 != 0xc0 {
		return false
	}
	if len(payload) >= 5 {
		switch binary.BigEndian.Uint32(payload[1:]) {
		case 1:
			return payload[0]&0xf0 == 0xc0
		case 0x6b3343cf:
			return payload[0]&0xf0 == 0xd0
		}
	}
	return true
}

type quicFlow struct {
	entry
	connection     string // Initial version and destination ID, transient only.
	client, server string
	pairUntil      time.Time
}

// Only the public IDs of a supported server Initial are needed. A short
// snapshot must end exactly at the public header boundary. No other
// response fields or protected bytes are used to establish this pairing.
func replyHeader(udp []byte) []byte {
	if len(udp) < 17 || !QUICInitial(udp[8:]) {
		return nil
	}
	v := binary.BigEndian.Uint32(udp[9:])
	if v != 1 && v != 0x6b3343cf {
		return nil
	}
	n := int(binary.BigEndian.Uint16(udp[4:]))
	i := 14 + int(udp[13])
	if n < len(udp) || n > 2056 || i > 34 || i >= len(udp) || udp[i] < 8 || udp[i] > 20 {
		return nil
	}
	end := i + 1 + int(udp[i])
	if end+2 > len(udp) || udp[end] != 0 {
		return nil
	}
	b := udp[end+1:]
	size := quicInt(&b)
	if size < 20 || size > n-(len(udp)-len(b)) || n != len(udp) && len(b) != 0 {
		return nil
	}
	return udp[9:end:end]
}

// RFC 9000 §7.2. A client can adopt a server-issued destination ID
// during the same handshake. Require matching reverse evidence and keep
// the original Initial context for that exchange only. Never try alternate
// IDs after a validation failure. Retry and conflicting replies start over.
func (q *quicFlow) noteReply(header []byte, t time.Time) {
	if !t.Before(q.pairUntil) || len(q.connection) < 13 || len(header) < 6 || string(header[:4]) != q.connection[:4] {
		return
	}
	i := 5 + int(header[4])
	if i >= len(header) || string(header[5:i]) != q.client {
		return
	}
	server := string(header[i+1:])
	if q.server != "" && q.server != server {
		q.server, q.pairUntil = "", time.Time{}
		return
	}
	q.server = server
}

func (q quicFlow) original(b []byte, t time.Time) []byte {
	if q.server == "" || !t.Before(q.pairUntil) || len(q.connection) < 13 {
		return nil
	}
	n, _, _ := initialHeader(b)
	if n == 0 || string(b[1:5]) != q.connection[:4] || string(b[6:6+n]) != q.server || string(b[7+n:7+n+int(b[6+n])]) != q.client {
		return nil
	}
	return []byte(q.connection)
}

// A validated ACK-only Initial or later part of the same ClientHello can
// retain an active direct name. Offset zero requires fresh evidence.
func (a *Applications) initialParts(id webKey, old quicFlow, t time.Time, cid string, parts []initialPart) string {
	continuation := cid != "" && cid == old.connection && t.Before(old.until) && old.until.Sub(t) <= 2*time.Minute
	for _, p := range parts {
		if p.offset == 0 {
			continuation = false
			break
		}
	}
	if continuation {
		return old.name
	}
	for _, p := range parts {
		// cid contains a length-prefixed destination ID. Its suffix is
		// the client's source ID, so simultaneous flights never splice.
		if name := a.prefix(fragmentKey{id, cid + old.client}, p.offset, p.data, 0, t); name != "" {
			return name
		}
	}
	return ""
}

func (a *Applications) quic(l *Labels, k key, down bool, src, dst int, b []byte, t time.Time) {
	if down {
		src, dst = dst, src
	}
	if dst != 443 {
		return
	}
	if !t.Before(a.next) {
		a.budget = 128
		a.next = t.Add(time.Second)
		for id, v := range a.flows {
			if !t.Before(v.until) {
				delete(a.flows, id)
			}
		}
	}
	id := webKey{k, src, dst}
	old := a.flows[id]
	if old.until.Sub(t) > 2*time.Minute {
		return
	}
	if b != nil && (len(b) < 9 || b[8]&0x40 == 0) {
		// This datagram cannot support a QUIC association.
		return
	}
	if down && k.mac != "" && t.Before(old.pairUntil) && len(b) > 13 {
		old.noteReply(replyHeader(b), t)
		a.flows[id] = old
	}
	if !down && len(b) > 8 && QUICInitial(b[8:]) {
		// A new or unreadable Initial must never inherit the previous
		// connection's name on a reused UDP port, even under load.
		delete(a.flows, id)
		n := int(binary.BigEndian.Uint16(b[4:]))
		if n < 1208 || n != len(b) || len(a.flows) >= 2048 || a.budget == 0 {
			return
		}
		a.budget--
		var connection string
		body := b[8:n]
		var client string
		name := readInitial(body, old.original(body, t), func(cid string, parts []initialPart) string {
			connection = cid
			i := 6 + int(body[5])
			client = string(body[i+1 : i+1+int(body[i])])
			if client != old.client {
				old = quicFlow{client: client}
			}
			return a.initialParts(id, old, t, cid, parts)
		})
		if _, err := netip.ParseAddr(name); err != nil && strings.Contains(name, ".") {
			if connection != old.connection || name != old.name {
				old = quicFlow{connection: connection, client: client, pairUntil: t.Add(3 * time.Second)}
			}
			old.entry = entry{name, t.Add(2 * time.Minute)}
			a.flows[id] = old
		}
	}
	if e := a.flows[id]; t.Before(e.until) {
		l.Domain = e.name
		l.Service = "QUIC"
		l.Reason += " QUIC SNI"
		e.until = t.Add(2 * time.Minute)
		a.flows[id] = e
	}
}
