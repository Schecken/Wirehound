// Package capture streams bounded classic PCAP and PCAPNG records.
package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/netip"
)

const MaxFrame = 262144
const MaxFile = 1 << 30

type Stats struct{ Frames, Accepted, Unsupported, Truncated, Fragments, Malformed int }
type Frame struct {
	Stacked                                                                      bool // Multiple VLAN tags cannot be represented by a single passive identity.
	bodyStart, bodyEnd                                                           int
	Tagged, HasPorts                                                             bool
	Number, Link, Interface, Original, Protocol, IPBytes, SrcPort, DstPort, VLAN int
	Offset, NS                                                                   int64
	Src, Dst                                                                     netip.Addr
	Data                                                                         []byte
	Fragment                                                                     bool
}
type iface struct {
	link, snap, id int
	units          uint64
	offset         int64
}

var invalid = errors.New("invalid or oversized capture record")

// Data aliases a reusable block and is valid only during emit.
func Read(ctx context.Context, r io.Reader, emit func(Frame) error) (s Stats, err error) {
	return read(ctx, r, false, emit)
}

// Stream mode rotates independently of import limits and retains non-IP frames.
func read(ctx context.Context, r io.Reader, stream bool, emit func(Frame) error) (s Stats, err error) {
	in := bufio.NewReaderSize(r, 65536)
	buf := make([]byte, 1<<20)
	var pos int64
	take := func(n int) ([]byte, error) {
		if n < 0 || n > len(buf) || !stream && pos+int64(n) > MaxFile {
			return nil, invalid
		}
		pos += int64(n)
		_, e := io.ReadFull(in, buf[:n])
		return buf[:n], e
	}
	var order binary.ByteOrder = binary.LittleEndian
	var interfaces []iface
	ng := false
	magic, e := in.Peek(4)
	if e != nil {
		return s, e
	}
	switch binary.BigEndian.Uint32(magic) {
	case 0x0a0d0d0a:
		ng = true
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
	default:
		return s, errors.New("expected PCAP or PCAPNG")
	}
	u := func(b []byte) int { return int(order.Uint32(b)) }
	if !ng {
		h, e := take(24)
		if e != nil {
			return s, e
		}
		if order.Uint16(h[4:]) != 2 || order.Uint16(h[6:]) != 4 {
			return s, invalid
		}
		a := iface{link: u(h[20:]) & 65535, snap: u(h[16:]), units: 1e6}
		if order.Uint32(h) == 0xa1b23c4d {
			a.units = 1e9
		}
		interfaces = append(interfaces, a)
	}
	nextID := 0
	for blocks := 0; ; blocks++ {
		if err = ctx.Err(); err != nil {
			return s, err
		}
		if _, e = in.Peek(1); e == io.EOF {
			return s, nil
		} else if e != nil {
			return s, e
		}
		if !stream && blocks >= 500000 {
			return s, errors.New("capture block limit exceeded")
		}
		var f Frame
		var a iface
		var ticks uint64
		if !ng {
			h, e := take(16)
			if e != nil {
				return s, e
			}
			a = interfaces[0]
			if uint64(order.Uint32(h[4:])) >= a.units {
				return s, invalid
			}
			ticks = uint64(order.Uint32(h))*a.units + uint64(order.Uint32(h[4:]))
			f.Original = u(h[12:])
			f.Offset = pos
			n := u(h[8:])
			if n < 0 || n > MaxFrame {
				return s, invalid
			}
			f.Data, e = take(n)
			if e != nil {
				return s, e
			}
		} else {
			h, e := take(12)
			if e != nil {
				return s, e
			}
			kind := u(h)
			if kind == 0x0a0d0d0a {
				switch binary.BigEndian.Uint32(h[8:]) {
				case 0x1a2b3c4d:
					order = binary.BigEndian
				case 0x4d3c2b1a:
					order = binary.LittleEndian
				default:
					return s, invalid
				}
			}
			size, first := u(h[4:]), u(h[8:])
			if size < 16 || size%4 != 0 {
				return s, invalid
			}
			b, e := take(size - 12)
			if e != nil {
				return s, e
			}
			if u(b[len(b)-4:]) != size {
				return s, invalid
			}
			b = b[:len(b)-4]
			switch kind {
			case 0x0a0d0d0a:
				if len(b) < 12 || order.Uint16(b) != 1 {
					return s, invalid
				}
				interfaces = nil
				continue
			case 1:
				if len(b) < 4 || nextID >= 1024 {
					return s, invalid
				}
				link := first & 65535
				if order == binary.BigEndian {
					link = first >> 16
				}
				a = iface{link: link, snap: u(b), id: nextID, units: 1e6}
				nextID++
				for opts := b[4:]; len(opts) > 0; {
					if len(opts) < 4 {
						return s, invalid
					}
					code, n := order.Uint16(opts), int(order.Uint16(opts[2:]))
					opts = opts[4:]
					if n > len(opts) {
						return s, invalid
					}
					if code == 0 {
						break
					}
					if code == 9 {
						if n != 1 {
							return s, invalid
						}
						x := opts[0]
						if x&128 != 0 {
							if x&127 > 63 {
								return s, invalid
							}
							a.units = uint64(1) << (x & 127)
						} else {
							if x > 18 {
								return s, invalid
							}
							a.units = 1
							for range x {
								a.units *= 10
							}
						}
					}
					if code == 14 {
						if n != 8 {
							return s, invalid
						}
						a.offset = int64(order.Uint64(opts))
					}
					opts = opts[(n+3)&^3:]
				}
				interfaces = append(interfaces, a)
				continue
			case 2, 3:
				s.Frames++
				s.Unsupported++
				continue
			case 6:
				if first < 0 || first >= len(interfaces) || len(b) < 16 {
					return s, invalid
				}
				a = interfaces[first]
				ticks = uint64(order.Uint32(b))<<32 | uint64(order.Uint32(b[4:]))
				n := u(b[8:])
				f.Original = u(b[12:])
				if n < 0 || n > MaxFrame || n > len(b)-16 {
					return s, invalid
				}
				f.Data = b[16 : 16+n]
				f.Offset = pos - int64(size) + 28
			default:
				continue
			}
		}
		if len(f.Data) > f.Original || a.snap != 0 && len(f.Data) > a.snap {
			return s, invalid
		}
		sec := ticks / a.units
		if sec > math.MaxInt64 || a.offset > math.MaxInt64-int64(sec) {
			return s, invalid
		}
		seconds := int64(sec) + a.offset
		hi, lo := bits.Mul64(ticks%a.units, 1e9)
		frac, _ := bits.Div64(hi, lo, a.units)
		if seconds < 0 || seconds > (math.MaxInt64-int64(frac))/1e9 {
			return s, invalid
		}
		f.NS = seconds*1e9 + int64(frac)
		s.Frames++
		f.Number = s.Frames
		f.Link = a.link
		f.Interface = a.id
		Decode(&f, &s)
		if !stream && f.IPBytes == 0 {
			continue
		}
		if err = emit(f); err != nil {
			return s, fmt.Errorf("packet %d: %w", f.Number, err)
		}
		s.Accepted++
	}
}

// Transport returns a transient view of the IP body without Ethernet padding.
func (f Frame) Transport() ([]byte, bool) {
	if f.Fragment || f.bodyStart == 0 || f.bodyStart > f.bodyEnd || f.bodyEnd > len(f.Data) {
		return nil, false
	}
	return f.Data[f.bodyStart:f.bodyEnd], true
}

// DatagramPrefix bounds UDP metadata to the transport header and the first
// twelve bytes. A short snapshot must agree with the original IP datagram.
// The result aliases the capture buffer and must never be retained.
func (f Frame) DatagramPrefix() []byte {
	if f.Protocol != 17 || f.Fragment || !f.HasPorts || f.bodyStart <= 0 ||
		f.bodyEnd > f.Original || f.bodyEnd-f.bodyStart < 8 || len(f.Data)-f.bodyStart < 8 {
		return nil
	}
	end := min(f.bodyStart+20, f.bodyEnd, len(f.Data))
	b := f.Data[f.bodyStart:end:end]
	if int(binary.BigEndian.Uint16(b[4:])) != f.bodyEnd-f.bodyStart {
		return nil
	}
	return b
}

// ClippedHeader exposes only connection metadata from a short snapshot.
// TCP needs its flags. UDP/443 uses a marker and version, plus at most
// the public Initial header of a reply. Neither exposes a message body.
func (f Frame) ClippedHeader() []byte {
	if f.Fragment || !f.HasPorts || f.bodyStart <= 0 || f.bodyStart > len(f.Data) ||
		f.bodyEnd <= len(f.Data) || f.bodyEnd > f.Original {
		return nil
	}
	b := f.Data[f.bodyStart:]
	switch f.Protocol {
	case 6:
		if len(b) >= 20 {
			if n := int(b[12]>>4) * 4; n >= 20 && n <= len(b) {
				return b[:n:n]
			}
		}
	case 17:
		if f.SrcPort == 443 || f.DstPort == 443 {
			p := f.DatagramPrefix()
			if len(p) >= 13 && p[8]&0x80 != 0 {
				// A server can issue a new connection ID. Expose only its
				// bounded ID fields, empty token and public packet length.
				if f.SrcPort == 443 && p[8]&0xe0 == 0xc0 && len(b) >= 15 && b[13] <= 20 {
					i := 14 + int(b[13])
					if i < len(b) && b[i] <= 20 {
						end := i + 1 + int(b[i])
						if end+2 <= len(b) && b[end] == 0 {
							width := 1 << (b[end+1] >> 6)
							if width <= 2 && end+1+width <= len(b) {
								end += 1 + width
								return b[:end:end]
							}
						}
					}
				}
				return p[:13:13]
			}
			if len(p) >= 9 {
				return p[:9:9]
			}
		}
	}
	return nil
}

func Decode(f *Frame, s *Stats) {
	b := f.Data
	truncated := len(b) < f.Original
	if truncated {
		s.Truncated++
	}
	bad := func() {
		if !truncated {
			s.Malformed++
		}
	}
	read := func(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
	var typ int
	switch f.Link {
	case 1, 113, 276:
		n, off := 14, 12
		if f.Link == 113 {
			n, off = 16, 14
		} else if f.Link == 276 {
			n, off = 20, 0
		}
		if len(b) < n {
			bad()
			return
		}
		typ = read(b[off:])
		b = b[n:]
		for typ == 0x8100 || typ == 0x88a8 {
			if len(b) < 4 {
				bad()
				return
			}
			f.Stacked = f.Tagged
			f.Tagged = true
			f.VLAN = read(b) & 4095
			typ = read(b[2:])
			b = b[4:]
		}
	case 101, 12, 228, 229:
		if len(b) == 0 {
			bad()
			return
		}
		if b[0]>>4 == 4 {
			typ = 0x800
		} else if b[0]>>4 == 6 {
			typ = 0x86dd
		}
	default:
		s.Unsupported++
		return
	}
	var n, h int
	switch typ {
	case 0x800:
		if len(b) < 20 || b[0]>>4 != 4 {
			bad()
			return
		}
		h = int(b[0]&15) * 4
		n = read(b[2:])
		if h < 20 || h > len(b) || n < h {
			bad()
			return
		}
		f.Src, _ = netip.AddrFromSlice(b[12:16])
		f.Dst, _ = netip.AddrFromSlice(b[16:20])
		f.Protocol = int(b[9])
		f.Fragment = read(b[6:])&0x3fff != 0
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			bad()
			return
		}
		n = 40 + read(b[4:])
		h = 40
		f.Protocol = int(b[6])
		f.Src, _ = netip.AddrFromSlice(b[8:24])
		f.Dst, _ = netip.AddrFromSlice(b[24:40])
		for f.Protocol == 0 || f.Protocol == 43 || f.Protocol == 60 {
			if h+2 > min(n, len(b)) {
				bad()
				return
			}
			f.Protocol = int(b[h])
			h += 8 * (1 + int(b[h+1]))
		}
		f.Fragment = f.Protocol == 44
	default:
		s.Unsupported++
		return
	}
	if h > n || n > f.Original-len(f.Data)+len(b) {
		bad()
		return
	}
	f.IPBytes = n
	f.bodyStart = len(f.Data) - len(b) + h
	f.bodyEnd = len(f.Data) - len(b) + n
	if f.Fragment {
		s.Fragments++
		return
	}
	if (f.Protocol == 6 || f.Protocol == 17 || f.Protocol == 132) && min(n, len(b)) >= h+4 {
		f.HasPorts = true
		f.SrcPort = read(b[h:])
		f.DstPort = read(b[h+2:])
	}
}
