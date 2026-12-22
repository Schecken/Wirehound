package passive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

func initialName(b []byte) string { return readInitial(b, nil) }

// RFC 9001 and RFC 9369 public Initial keys. No application data.
func readInitial(b []byte, join func(string, int, []byte) string) string {
	if len(b) < 1200 || len(b) > 2048 {
		return ""
	}
	v := binary.BigEndian.Uint32(b[1:])
	if !(v == 1 && b[0]&0xf0 == 0xc0 || v == 0x6b3343cf && b[0]&0xf0 == 0xd0) {
		return ""
	}
	n := int(b[5])
	if n < 8 || n > 20 || b[6+n] > 20 {
		return ""
	}
	dcid := b[6 : 6+n]
	rest := b[7+n+int(b[6+n]):]
	token := quicInt(&rest)
	if token < 0 || token > len(rest) {
		return ""
	}
	rest = rest[token:]
	size := quicInt(&rest)
	if size < 20 || size > len(rest) {
		return ""
	}
	headerLen := len(b) - len(rest)
	rest = rest[:size]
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
	for len(plain) > 0 {
		switch quicInt(&plain) {
		case 0, 1:
			continue // PADDING or PING
		case 6:
			offset := quicInt(&plain)
			if offset < 0 {
				return ""
			}
			length := quicInt(&plain)
			if length < 1 || length > len(plain) {
				return ""
			}
			if join != nil {
				if name := join(string(b[1:6+n]), offset, plain[:length]); name != "" {
					return name
				}
				plain = plain[length:]
				continue
			}
			if offset != 0 {
				return ""
			}
			return helloName(append([]byte{22, 3, 3, byte(length >> 8), byte(length)}, plain[:length]...))
		default:
			return ""
		}
	}
	return ""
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
		if len(a.flows) > 0 {
			sweep(a.flows, t)
		}
	}
	id := webKey{k, src, dst}
	if !down && len(b) > 12 && (b[8]&0xf0 == 0xc0 && b[12] == 1 || b[8]&0xf0 == 0xd0 && b[12] == 0xcf) {
		n := int(binary.BigEndian.Uint16(b[4:]))
		if n < 1208 || n > len(b) || len(a.flows) >= 2048 || a.budget == 0 {
			return
		}
		a.budget--
		name := readInitial(b[8:n], func(cid string, offset int, part []byte) string {
			if offset == 0 {
				delete(a.flows, id)
			}
			return a.prefix(fragmentKey{id, cid}, offset, part, 0, t)
		})
		if _, err := netip.ParseAddr(name); err != nil && strings.Contains(name, ".") {
			a.flows[id] = entry{name, t.Add(2 * time.Minute)}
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
