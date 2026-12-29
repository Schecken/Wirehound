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
	CheckAdFields             func(string) bool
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
	ports, tagged, stacked    bool
}
type window struct {
	captured  uint64
	observer  passive.Observer
	nets      []netip.Prefix
	labels    []passive.Labels
	tracker   signature.Tracker
	uploads   uploadWatch
	wireguard wireGuardTracker
	alerts    []PacketAlert
	flows     []model.Flow
	index     map[directionKey]int
	seq       uint64
	epoch     string
	stats     FeedStats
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

func webMetadata(f capture.Frame, b []byte, o *passive.Observer) bool {
	if len(b) < 20 {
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

func genericWebService(service string) bool {
	return service == "" || service == "HTTPS" || service == "HTTP" || service == "QUIC"
}

func frameDirection(f capture.Frame) directionKey {
	return directionKey{f.Src, f.Dst, f.Protocol, f.SrcPort, f.DstPort, f.VLAN, f.HasPorts, f.Tagged, f.Stacked}
}

func (k directionKey) reverse() directionKey {
	k.src, k.dst = k.dst, k.src
	k.sport, k.dport = k.dport, k.sport
	return k
}

// Both directions share a socket, but the byte counters are independent.
// A busy reply direction may never be sampled again in this window. Mark
// both counters immediately, leaving the raw labels for watch evaluation.
func (w *window) checkNames(k directionKey, i int, label *passive.Labels, restart bool) {
	old := w.labels[i]
	// A retransmitted QUIC Initial can repeat a directly observed name.
	// Only matching direct evidence on both sides can keep that counter.
	reset := func(previous passive.Labels) bool {
		return restart && !(k.proto == 17 && label.Domain != "" && label.Domain == previous.Domain &&
			label.MAC != "" && label.MAC == previous.MAC && strings.Contains(label.Reason, " QUIC SNI") &&
			strings.Contains(previous.Reason, " QUIC SNI"))
	}
	conflict := w.flows[i].Packets > 0 &&
		(old.MAC != label.MAC || old.Domain != "" && (reset(old) || old.Domain != label.Domain))
	// Propagate a change only to a direction that already held bytes at
	// the change. A new reply counter can start under the latest direct
	// host even when the older request counter spans multiple hosts.
	if conflict || restart || old.Domain != label.Domain {
		if j, ok := w.index[k.reverse()]; ok && j != i {
			other := &w.labels[j]
			conflict = conflict || other.Domain != "" &&
				(reset(*other) || other.MAC != label.MAC || label.Domain != "" && other.Domain != label.Domain)
			if conflict {
				other.MixedHTTP, other.AdFields = true, 0
			}
		}
	}
	if old.MixedHTTP || conflict {
		label.MixedHTTP, label.AdFields = true, 0
	}
}

// A reply direction may have been sampled before a direct client name was
// available. Require a single matching host on the reverse counter before
// rechecking the observer. A later DNS answer alone cannot name earlier bytes.
func (w *window) lateHost(k directionKey, prior passive.Labels) string {
	if prior.Domain != "" || prior.MAC == "" || prior.MixedHTTP || !genericWebService(prior.Service) {
		return ""
	}
	if j, ok := w.index[k.reverse()]; ok {
		other := w.labels[j]
		if other.MAC == prior.MAC && !other.MixedHTTP &&
			(strings.Contains(other.Reason, " SNI") || strings.Contains(other.Reason, " HTTP Host")) {
			return other.Domain
		}
	}
	return ""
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
	k := frameDirection(f)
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
	// New protocol headers, handshakes and connection boundaries always
	// get inspected. Accounting and signature inputs still see every frame.
	packets := w.flows[i].Packets
	body, complete := f.Transport()
	webStart := f.Protocol == 6 && packets >= 6 && webMetadata(f, body, &w.observer)
	tcpNames := f.Protocol == 6 && (f.SrcPort == 53 || f.DstPort == 53 || packets < 6 || webStart)
	wasWireGuard := w.labels[i].WireGuardRole != ""
	previous := w.labels[i].Service
	previousDPI := previous != "" && strings.Contains(w.labels[i].Reason, " nDPI")
	connection := body
	if !complete && (f.Protocol == 6 || f.Protocol == 17 && (f.SrcPort == 443 || f.DstPort == 443)) {
		connection = f.ClippedHeader()
	}
	quicInitial := f.Protocol == 17 && f.DstPort == 443 && f.Original >= 1242 &&
		len(connection) > 8 && passive.QUICInitial(connection[8:])
	boundary := f.Protocol == 6 && len(connection) > 13 && connection[13]&7 != 0
	quicReply := f.Protocol == 17 && f.SrcPort == 443 && len(connection) > 13 && passive.QUICInitial(connection[8:])
	inspect := !found || udpNames || tcpNames || quicInitial || quicReply || boundary
	late := ""
	if !inspect && packets%128 == 0 && (f.Protocol == 6 || f.Protocol == 17 && f.SrcPort == 443) {
		late = w.lateHost(k, w.labels[i])
	}
	if inspect || late != "" {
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
		if !f.Stacked && (local(client) || f.Src.IsUnspecified() && f.SrcPort == 68) {
			vlan := f.VLAN
			if f.Tagged && vlan == 0 {
				vlan = 4096 // Distinguish a priority tag from the untagged passive cache.
			}
			if complete {
				label = w.observer.Observe(f.Data, body, client, peer, down, vlan, f.Protocol, f.SrcPort, f.DstPort, at)
			} else {
				label = w.observer.ObserveHeader(f.Data, connection, client, peer, down, vlan, f.Protocol, f.SrcPort, f.DstPort, at)
			}
			// Keep one counter and the original watch label per direction.
			// Never spend another queue slot or assign an ambiguous window
			// to the last host. A later ACK cannot undo the ambiguity.
			old := w.labels[i]
			if late != "" && (label.Domain != late || label.MAC != old.MAC ||
				!strings.Contains(label.Reason, " SNI") && !strings.Contains(label.Reason, " HTTP Host")) {
				label = old
			}
			if f.Protocol == 6 || f.Protocol == 17 && (f.SrcPort == 443 || f.DstPort == 443) {
				newTCP := f.Protocol == 6 && len(connection) >= 20 && connection[13]&0x12 == 2
				w.checkNames(k, i, &label, !down && (newTCP || quicInitial))
			}
			if !label.MixedHTTP && m.CheckAdFields != nil && !down && f.Protocol == 6 && strings.Contains(label.Reason, "HTTP Host") &&
				!local(peer) && m.CheckAdFields(label.Domain) {
				// Scope evidence to this direction, device and request host.
				// A later ACK can refresh the label but cannot create fields.
				if old.Domain == label.Domain && old.MAC == label.MAC && len(connection) >= 20 && connection[13]&6 == 0 {
					label.AdFields = old.AdFields
				}
				if complete && f.Original > 0 && len(f.Data) >= f.Original {
					label.AdFields |= passive.AdRequestFields(body, label.Domain)
				}
			}
		}
		w.labels[i] = label
	}
	// A specific application name already outranks nDPI. Still pass
	// TCP boundaries so the classifier can invalidate a reused tuple.
	service := w.labels[i].Service
	generic := genericWebService(service)
	if !f.Stacked && ((packets < 6 || webStart || quicInitial) && generic || boundary) {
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
	} else if found && generic && previousDPI && !strings.Contains(w.labels[i].Reason, " nDPI") {
		w.labels[i].Service = previous
		w.labels[i].Reason += " nDPI"
	}
	if f.Protocol == 17 && f.HasPorts {
		w.wireguard.observe(w, f, i, at, wasWireGuard)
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
