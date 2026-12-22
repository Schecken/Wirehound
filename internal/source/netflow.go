package source

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
	"wirehound/internal/model"
)

type field struct{ kind, width int }
type template struct {
	fields []field
	size   int
	seen   time.Time
}
type OffloadStats struct {
	Sequence                              uint64 `json:"-"`
	Gap                                   bool
	State                                 string
	Hardware, Software, Missing, Compared int
	Upload, Download                      uint64
}
type FeedStats struct {
	Offload                                                                      OffloadStats
	StreamLimited                                                                int
	SignatureMatches, SignatureSkipped, SignatureDrops                           int
	KernelDrops, QueueDrops                                                      int
	Datagrams, Missing, Rejected, Sampled, SequenceGaps, Restarts, Skew, Records int
	Last                                                                         time.Time
}
type NetFlow struct {
	Dataset, Scope, Exporter string
	SourceID                 uint32
	templates                map[int]template
	seq, uptime, seconds     uint32
	Stats                    FeedStats
}

var badPacket = errors.New("invalid NetFlow v9 datagram")

func word(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
func value(b []byte) uint64 {
	var n uint64
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

// Each decoder belongs to one exporter and source ID. Never share templates
// between observation domains. This adapter expects unsampled delta exports.
func (n *NetFlow) Decode(data []byte, now time.Time) (flows []model.Flow, err error) {
	n.Stats.Datagrams++
	defer func() {
		if err != nil {
			n.Stats.Rejected++
			flows = nil
		}
	}()
	if len(data) < 20 || len(data) > 65535 || word(data) != 9 || binary.BigEndian.Uint32(data[16:]) != n.SourceID {
		return nil, badPacket
	}
	up := binary.BigEndian.Uint32(data[4:])
	sec := binary.BigEndian.Uint32(data[8:])
	seq := binary.BigEndian.Uint32(data[12:])
	if n.templates == nil {
		n.templates = map[int]template{}
	} else {
		if seq != n.seq+1 && seq != n.seq {
			n.Stats.SequenceGaps++
		}
		if sec >= n.seconds && up < n.uptime && n.uptime-up < 1<<31 {
			clear(n.templates)
			n.Stats.Restarts++
		}
	}
	n.seq, n.uptime, n.seconds = seq, up, sec
	stamp := time.Unix(int64(sec), 0).UTC()
	if now.Sub(stamp) > 5*time.Minute || stamp.Sub(now) > 5*time.Minute {
		n.Stats.Skew++
	}
	for b := data[20:]; len(b) > 0; {
		if len(b) < 4 {
			return nil, badPacket
		}
		id, length := word(b), word(b[2:])
		if length < 4 || length > len(b) {
			return nil, badPacket
		}
		payload := b[4:length]
		b = b[length:]
		if id == 0 {
			for len(payload) >= 4 {
				key, count := word(payload), word(payload[2:])
				payload = payload[4:]
				if key < 256 || count < 1 || count > 96 || len(payload) < count*4 {
					return nil, badPacket
				}
				t := template{seen: now}
				for range count {
					k, w := word(payload), word(payload[2:])
					payload = payload[4:]
					if w == 0 || w > 1024 {
						return nil, badPacket
					}
					t.size += w
					t.fields = append(t.fields, field{k, w})
				}
				if t.size < 8 || len(n.templates) >= 256 && n.templates[key].size == 0 {
					return nil, badPacket
				}
				n.templates[key] = t
			}
			continue
		}
		if id < 256 {
			continue
		}
		t, ok := n.templates[id]
		if !ok || now.Sub(t.seen) > 30*time.Minute {
			n.Stats.Missing++
			continue
		}
		for len(payload) >= t.size {
			if len(flows) >= 1024 {
				return nil, badPacket
			}
			var fields [65][]byte
			for _, f := range t.fields {
				if f.kind < len(fields) {
					fields[f.kind] = payload[:f.width]
				}
				payload = payload[f.width:]
			}
			if value(fields[34]) > 1 || value(fields[35]) > 0 || value(fields[49]) > 0 || value(fields[50]) > 1 {
				n.Stats.Sampled++
				continue
			}
			src, dst := fields[8], fields[12]
			if len(src) == 0 {
				src, dst = fields[27], fields[28]
			}
			a, ok := netip.AddrFromSlice(src)
			d, valid := netip.AddrFromSlice(dst)
			if !ok || !valid || a.BitLen() != d.BitLen() || len(fields[1]) < 1 || len(fields[1]) > 8 || len(fields[2]) < 1 || len(fields[2]) > 8 || len(fields[4]) != 1 || len(fields[21]) != 4 || len(fields[22]) != 4 {
				return nil, badPacket
			}
			at := func(k int) time.Time {
				return stamp.Add(-time.Duration(up-uint32(value(fields[k]))) * time.Millisecond)
			}
			start, end := at(22), at(21)
			if start.After(end) {
				return nil, badPacket
			}
			key := fmt.Sprintf("%d-%d-%d", sec, up, seq)
			f := model.Flow{Version: 1, Kind: "flow", Dataset: n.Dataset, Scope: n.Scope, Source: fmt.Sprintf("v9/%s/%d", n.Exporter, n.SourceID), Epoch: "delta", ID: fmt.Sprintf("%s-%d-%d", key, len(data)-len(b), len(payload)), Generation: key, Start: start, End: end, Received: now.UTC(), Src: a, Dst: d, Protocol: fields[4][0], Bytes: value(fields[1]), Packets: value(fields[2]), Counter: "delta", Final: true, Basis: "ip"}
			if len(fields[10]) > 0 {
				f.Interface = strconv.FormatUint(value(fields[10]), 10)
			}
			if len(fields[58]) == 2 {
				x := uint16(word(fields[58]))
				f.VLAN = &x
			}
			if len(fields[7]) == 2 && len(fields[11]) == 2 {
				x, y := uint16(word(fields[7])), uint16(word(fields[11]))
				f.SrcPort = &x
				f.DstPort = &y
			}
			flows = append(flows, f)
		}
		if len(payload) > 3 {
			return nil, badPacket
		}
	}
	n.Stats.Last = now.UTC()
	n.Stats.Records += len(flows)
	return flows, nil
}

type ReceiverSink interface {
	Commit(context.Context, Batch) (Stats, error)
	FeedHealth(context.Context, string, FeedStats) error
}

func (n *NetFlow) Receive(ctx context.Context, listen string, nets []netip.Prefix, sink ReceiverSink) error {
	if !model.ValidID(n.Dataset) || !model.ValidID(n.Scope) {
		return errors.New("invalid dataset or scope")
	}
	addr, e := netip.ParseAddrPort(listen)
	if e != nil || !(addr.Addr().IsLoopback() || addr.Addr().Unmap().IsPrivate()) {
		return errors.New("choose a private or loopback receiver IP and port")
	}
	peer, e := netip.ParseAddr(n.Exporter)
	if e != nil || !(peer.IsLoopback() || peer.Unmap().IsPrivate()) {
		return errors.New("specify a private or loopback exporter IP")
	}
	conn, e := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if e != nil {
		return e
	}
	defer conn.Close()
	var lastWarning time.Time
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		conn.SetReadDeadline(time.Now().Add(time.Second))
		count, from, e := conn.ReadFromUDPAddrPort(buf)
		if e != nil {
			if errors.Is(e, context.DeadlineExceeded) {
				continue
			}
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				continue
			}
			return e
		}
		if from.Addr().Unmap() != peer.Unmap() {
			continue
		}
		if count >= 20 && word(buf) == 9 {
			if actual := binary.BigEndian.Uint32(buf[16:]); actual != n.SourceID && time.Since(lastWarning) >= time.Minute {
				fmt.Fprintf(os.Stderr, "Ignoring exporter source ID %d, configured --source-id %d\n", actual, n.SourceID)
				lastWarning = time.Now()
			}
		}
		flows, e := n.Decode(buf[:count], time.Now())
		if e == nil && len(flows) > 0 {
			_, e = sink.Commit(ctx, Batch{Live: true, Dataset: n.Dataset, Networks: nets, Flows: flows, Digest: "netflow-v9", Start: Position{Line: 1}, Next: Position{Line: 1}})
			if e != nil {
				return e
			}
		}
		if e = sink.FeedHealth(ctx, n.Dataset, n.Stats); e != nil {
			return e
		}
	}
	return nil
}
