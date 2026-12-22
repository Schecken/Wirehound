package source

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/resolver"
	"wirehound/internal/signature"
)

// HeaderReader yields a bounded block of FreeBSD amd64 BPF records, including
// the cumulative kernel drop count. Idle reads return within 250 ms.
type HeaderReader interface {
	ReadBlock() ([]byte, uint32, error)
	Close() error
}

type PacketAlert struct {
	signature.Hit
	ID   string
	At   time.Time
	Flow int
}
type Inspector interface {
	Submit(time.Time, int, []byte)
	Stats() (int, int, int)
}
type Monitor struct {
	EVE                       *passive.EVE
	Inspector                 Inspector
	Directory                 passive.Directory
	Rules                     *signature.Manager
	GuestPrefix               netip.Prefix
	Dataset, Scope, Interface string
	Limit                     int
	Reader                    HeaderReader
}
type directionKey struct {
	src, dst                  netip.Addr
	proto, sport, dport, vlan int
	ports, tagged             bool
}
type window struct {
	captured uint64
	observer passive.Observer
	nets     []netip.Prefix
	labels   []passive.Labels
	tracker  signature.Tracker
	uploads  uploadWatch
	alerts   []PacketAlert
	flows    []model.Flow
	index    map[directionKey]int
	seq      uint64
	epoch    string
	stats    FeedStats
}

// The FreeBSD amd64 default BPF header has a timeval followed by caplen,
// datalen and hdrlen. Record alignment is sizeof(long), independent of hdrlen.
func walkBlock(b []byte, emit func(capture.Frame)) error {
	return inspectBlock(b, nil, time.Time{}, emit)
}
func inspectBlock(b []byte, inspector Inspector, at time.Time, emit func(capture.Frame)) error {
	return inspectLAN(b, inspector, at, emit, nil)
}
func inspectLAN(b []byte, inspector Inspector, at time.Time, emit func(capture.Frame), accept func(capture.Frame) bool) error {
	for len(b) > 0 {
		if len(b) < 26 {
			return errors.New("short BPF header")
		}
		le := binary.LittleEndian
		size, wire, h := int(le.Uint32(b[16:])), int(le.Uint32(b[20:])), int(le.Uint16(b[24:]))
		if h < 26 || h > len(b) || size > len(b)-h || size > wire || size > 16384 {
			return errors.New("invalid BPF record bounds")
		}
		f := capture.Frame{Link: 1, Original: wire, Data: b[h : h+size]}
		var stats capture.Stats
		capture.Decode(&f, &stats)
		keep := accept == nil || accept(f)
		if keep && inspector != nil {
			stamp := at
			if sec, usec := int64(le.Uint64(b)), int64(le.Uint64(b[8:])); sec > 0 && sec <= 1<<32-1 && usec >= 0 && usec < 1000000 {
				stamp = time.Unix(sec, usec*1000)
			}
			inspector.Submit(stamp, wire, f.Data)
		}
		// Non-IP Ethernet traffic (including ARP) is outside the IP byte basis.
		if keep && stats.Unsupported == 0 {
			// The callback is synchronous. Only decoded metadata may escape.
			emit(f)
		}
		next := (h + size + 7) &^ 7
		if next >= len(b) {
			break
		}
		b = b[next:]
	}
	return nil
}

func webMetadata(f capture.Frame, o *passive.Observer) bool {
	b, ok := f.Transport()
	if !ok || len(b) < 20 {
		return false
	}
	off := int(b[12]>>4) * 4
	if off < 20 || len(b) <= off {
		return false
	}
	if d, ok := o.Directory.(interface{ RouterHTTP() bool }); ok && d.RouterHTTP() && len(b) >= off+7 && string(b[off:off+7]) == "HTTP/1." {
		return true
	}
	if passive.WebPrefix(b[off:]) {
		return true
	}
	// Continue a fragmented handshake even after the first few packets.
	return (f.DstPort == 443 || f.DstPort == 8443) && o.PendingPrefix()
}

func (m Monitor) add(w *window, f capture.Frame, at time.Time) {
	w.stats.Datagrams++
	if f.Protocol == 17 && f.DstPort == resolver.Port {
		if d, ok := w.observer.Directory.(interface{ Applications() *passive.Applications }); ok {
			if a := d.Applications(); a != nil && a.Resolver != nil && a.Resolver.IsTransport(f.Src, f.Dst) {
				return
			}
		}
	}
	if f.IPBytes == 0 {
		w.stats.Rejected++
		return
	}
	k := directionKey{f.Src, f.Dst, f.Protocol, f.SrcPort, f.DstPort, f.VLAN, f.HasPorts, f.Tagged}
	i, found := w.index[k]
	if !found {
		if len(w.flows) >= m.Limit {
			w.stats.QueueDrops++
			return
		}
		w.seq++
		i = len(w.flows)
		w.index[k] = i
		id := strconv.FormatUint(w.seq, 10)
		flow := model.Flow{
			Version: 1, Kind: "flow", Dataset: m.Dataset, Scope: m.Scope,
			Source: "interface/" + m.Interface, Interface: m.Interface, Epoch: w.epoch,
			ID: id, Generation: id, Start: at, Src: f.Src, Dst: f.Dst, Protocol: uint8(f.Protocol),
			Counter: "delta", Final: true, Basis: "ip",
		}
		if f.HasPorts {
			a, b := uint16(f.SrcPort), uint16(f.DstPort)
			flow.SrcPort, flow.DstPort = &a, &b
		}
		if f.Tagged {
			v := uint16(f.VLAN)
			flow.VLAN = &v
		}
		w.flows = append(w.flows, flow)
		w.labels = append(w.labels, passive.Labels{})
	}
	udpNames := f.Protocol == 17 && (f.SrcPort == 53 || f.DstPort == 53 || f.SrcPort == 68 || f.SrcPort == 5353)
	// Recheck a busy unknown TCP flow periodically for late DNS hints.
	// New protocol headers, handshakes and connection boundaries always
	// get inspected. Accounting and signature inputs still see every frame.
	packets := w.flows[i].Packets
	webStart := f.Protocol == 6 && packets >= 6 && webMetadata(f, &w.observer)
	tcpNames := f.Protocol == 6 && (f.SrcPort == 53 || f.DstPort == 53 || packets < 6 || webStart ||
		w.observer.Directory != nil && w.labels[i].Service == "" && packets%128 == 0)
	quicInitial := false
	if f.Protocol == 17 && f.DstPort == 443 && len(f.Data) >= 1242 {
		body, _ := f.Transport()
		quicInitial = len(body) > 8 && body[8]&0xe0 == 0xc0
	}
	previous := w.labels[i].Service
	previousDPI := previous != "" && strings.Contains(w.labels[i].Reason, " nDPI")
	boundary := false
	if f.Protocol == 6 {
		if b, ok := f.Transport(); ok && len(b) > 13 {
			boundary = b[13]&7 != 0
		}
	}
	if !found || udpNames || tcpNames || quicInitial || boundary {
		client, peer := f.Src, f.Dst
		down := false
		local := func(ip netip.Addr) bool {
			for _, n := range w.nets {
				if n.Contains(ip) {
					return true
				}
			}
			return false
		}
		if !local(client) && local(peer) {
			client, peer = peer, client
			down = true
		}
		var label passive.Labels
		if local(client) || f.Src.IsUnspecified() && f.SrcPort == 68 {
			body, _ := f.Transport()
			label = w.observer.Observe(f.Data, body, client, peer, down, f.VLAN, f.Protocol, f.SrcPort, f.DstPort, at)
		}
		w.labels[i] = label
	}
	// A specific application name already outranks nDPI. Still pass
	// TCP boundaries so the classifier can invalidate a reused tuple.
	service := w.labels[i].Service
	generic := service == "" || service == "HTTPS" || service == "HTTP" || service == "QUIC"
	if (packets < 6 || webStart || quicInitial) && generic || boundary {
		if c, ok := w.observer.Directory.(interface {
			Classify(capture.Frame, time.Time) string
		}); ok {
			if name := c.Classify(f, at); name != "" {
				l := &w.labels[i]
				if generic {
					l.Service = name
					l.Reason += " nDPI"
				}
			}
		}
	} else if found && generic && previousDPI {
		w.labels[i].Service = previous
		w.labels[i].Reason += " nDPI"
	}
	if f.Protocol == 6 && f.DstPort == 22 && f.HasPorts && w.uploads.observe(f, at, w.nets) && len(w.alerts) < 128 {
		w.alerts = append(w.alerts, PacketAlert{Hit: signature.Hit{SID: 9900022, Rev: 1, Priority: 2, Message: "Large public TCP/22 upload · possible SSH · ≥50 MB in 60 s across destinations"}, ID: "packet/upload/" + w.epoch + "/" + strconv.Itoa(w.stats.Datagrams), At: at, Flow: i})
	}
	if rules := m.Rules.Active(); rules != nil {
		packet, ok := PacketFromFrame(f)
		if !ok {
			w.stats.SignatureSkipped++
		} else {
			w.tracker.Inspect(rules, packet, f.VLAN, at, func(hit signature.Hit) {
				w.stats.SignatureMatches++
				if len(w.alerts) >= 128 {
					w.stats.SignatureDrops++
					return
				}
				id := "packet/" + w.epoch + "/" + strconv.Itoa(w.stats.Datagrams) + "/" + strconv.Itoa(hit.SID)
				w.alerts = append(w.alerts, PacketAlert{Hit: hit, ID: id, At: at, Flow: i})
			})
		}
	}
	if m.Rules.Active() == nil {
		w.tracker = signature.Tracker{}
	}
	flow := &w.flows[i]
	flow.End, flow.Received = at, at
	w.captured += uint64(f.IPBytes)
	flow.Bytes += uint64(f.IPBytes)
	flow.Packets++
	w.stats.Last = at
}

func PacketFromFrame(f capture.Frame) (signature.Packet, bool) {
	b, ok := f.Transport()
	if !ok {
		return signature.Packet{}, false
	}
	return signature.Packet{Src: f.Src, Dst: f.Dst, Protocol: f.Protocol, SrcPort: f.SrcPort, DstPort: f.DstPort, Ports: f.HasPorts, Transport: b}, true
}

func (m Monitor) run(ctx context.Context, nets []netip.Prefix, sink ReceiverSink, now func() time.Time) error {
	if !model.ValidID(m.Dataset) || !model.ValidID(m.Scope) || m.Limit < 1 || m.Limit > 8192 || len(nets) == 0 {
		return errors.New("invalid monitor settings")
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	all := nets
	if m.GuestPrefix.IsValid() {
		all = append(append([]netip.Prefix{}, nets...), m.GuestPrefix)
	}
	w := window{nets: all, observer: passive.Observer{Directory: m.Directory, EVE: m.EVE}, index: make(map[directionKey]int), epoch: hex.EncodeToString(nonce[:])}
	if d, ok := m.Reader.(interface {
		naming(passive.Directory) passive.Directory
	}); ok && m.Directory != nil {
		w.observer.Directory = d.naming(m.Directory)
	}
	last := now()
	var published FeedStats
	var coverage coverageCheck
	var counters func() OffloadStats
	if d, ok := m.Reader.(interface {
		startCounters(context.Context, []netip.Prefix) (func() OffloadStats, func())
	}); ok {
		var stop func()
		counters, stop = d.startCounters(ctx, nets)
		defer stop()
	}
	// Keep reading BPF during SQLite checkpoints. Only one writer can own
	// a detached metadata window. If it runs late, coalesce subsequent
	// observations in the same bounded foreground window. No packet payload
	// or device buffer belongs to the writer.
	var pending chan error
	wait := func() error {
		if pending == nil {
			return nil
		}
		err := <-pending
		pending = nil
		return err
	}
	var q *readAhead
	if d, ok := m.Reader.(blockDevice); ok {
		q = startReader(ctx, d)
		defer q.stop()
	}
	for {
		var block []byte
		var drops uint32
		var err error
		guest := false
		stopping := false
		if q != nil {
			// Drain every completed read on cancellation, then flush once.
			s, ok := q.next()
			stopping = !ok
			if ok {
				guest = s.guest
				block, drops, err = s.data, s.drops, s.err
			} else {
				drops = uint32(w.stats.KernelDrops)
			}
		} else {
			block, drops, err = m.Reader.ReadBlock()
			stopping = ctx.Err() != nil
		}
		if err != nil {
			return errors.Join(err, wait())
		}
		at := now().UTC()
		w.stats.KernelDrops = int(drops)
		var filter func(capture.Frame) bool
		if m.GuestPrefix.IsValid() {
			filter = func(f capture.Frame) bool { return ownsFrame(guest, nets, m.GuestPrefix, f) }
		}
		if err := inspectLAN(block, m.Inspector, at, func(f capture.Frame) { m.add(&w, f, at) }, filter); err != nil {
			return errors.Join(err, wait())
		}
		w.stats.StreamLimited = w.tracker.Limited
		if m.Inspector != nil {
			w.stats.SignatureMatches, w.stats.SignatureSkipped, w.stats.SignatureDrops = m.Inspector.Stats()
		}
		var drain context.Context
		if stopping {
			// Share the remaining shutdown budget between the in-flight
			// transaction and the last window. The rc stop waits ten seconds.
			var cancel context.CancelFunc
			drain, cancel = context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
			defer cancel()
		}
		if pending != nil {
			if stopping {
				if err := wait(); err != nil {
					return err
				}
			} else {
				select {
				case err := <-pending:
					pending = nil
					if err != nil {
						return err
					}
				default:
					continue
				}
			}
		}
		if !stopping && at.Sub(last) < time.Second && !at.Before(last) {
			continue
		}
		last = at
		if counters != nil {
			w.stats.Offload = coverage.observe(counters(), w.captured)
		}
		if len(w.flows) != 0 || ((w.stats.Records > 0 || counters != nil) && published != w.stats) {
			w.stats.Records += len(w.flows)
			published = w.stats
			b := Batch{Labels: w.labels, Alerts: w.alerts, Live: true, Dataset: m.Dataset,
				Networks: nets, Flows: w.flows, Digest: "interface", Start: Position{Line: 1}, Next: Position{Line: 1}}
			w.flows, w.labels, w.alerts = nil, nil, nil
			clear(w.index)
			if stopping {
				return writeWindow(drain, sink, b, published)
			}
			pending = make(chan error, 1)
			go func(done chan<- error, stats FeedStats) {
				done <- writeWindow(context.WithoutCancel(ctx), sink, b, stats)
			}(pending, published)
		}
		if stopping {
			return nil
		}
	}
}

// Each commit is atomic. Retrying exactly the same source, epoch, observation
// IDs and alert IDs is safe even if SQLite committed before reporting timeout.
// FeedHealth replaces a snapshot and must not replay the preceding commit.
func writeWindow(parent context.Context, sink ReceiverSink, b Batch, stats FeedStats) error {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	retry := func(write func(context.Context) error) error {
		attempt, stop := context.WithTimeout(ctx, 4*time.Second)
		err := write(attempt)
		stop()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return write(ctx)
		}
		return err
	}
	for len(b.Flows) > 0 {
		n := min(256, len(b.Flows))
		chunk := b
		chunk.Flows, chunk.Labels, chunk.Alerts = b.Flows[:n], b.Labels[:n], nil
		pending := b.Alerts[:0]
		for _, a := range b.Alerts {
			if a.Flow < n {
				chunk.Alerts = append(chunk.Alerts, a)
			} else {
				a.Flow -= n
				pending = append(pending, a)
			}
		}
		if err := retry(func(c context.Context) error {
			_, err := sink.Commit(c, chunk)
			return err
		}); err != nil {
			return fmt.Errorf("monitor commit: %w", err)
		}
		b.Flows, b.Labels, b.Alerts = b.Flows[n:], b.Labels[n:], pending
	}
	if err := retry(func(c context.Context) error { return sink.FeedHealth(c, b.Dataset, stats) }); err != nil {
		return fmt.Errorf("monitor health: %w", err)
	}
	return nil
}
func (m Monitor) Receive(ctx context.Context, _ string, nets []netip.Prefix, sink ReceiverSink) error {
	return m.run(ctx, nets, sink, time.Now)
}

// The parent can see both tagged VLAN frames and routed LAN copies.
// Assign inter-LAN traffic to the untagged primary side exactly once.
func ownsFrame(secondary bool, primary []netip.Prefix, guest netip.Prefix, f capture.Frame) bool {
	guestIP := guest.Contains(f.Src) || guest.Contains(f.Dst)
	if !guestIP {
		return !secondary
	}
	if f.Tagged && !secondary {
		return false
	}
	for _, p := range primary {
		if p.Contains(f.Src) || p.Contains(f.Dst) {
			return !secondary
		}
	}
	return secondary
}
