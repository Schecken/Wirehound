package source

import (
	"encoding/binary"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/passive"
)

const (
	wgHandshakeAge = 10 * time.Second
	wgSessionAge   = 180 * time.Second
	wgMaxPeers     = 512
)

// This tracker is private to one monitored link. The key is always in
// local-to-remote order. Direction 0 means local sender, 1 remote sender.
// Keep only public header indexes and timing, never a slice of a packet.
type wireGuardTracker struct {
	peers map[directionKey]*wgPeer
	sweep time.Time
}

type wgRequest struct {
	at      time.Time
	index   uint32
	flow    string
	crossed bool
}
type wgSession struct {
	until    time.Time
	receiver [2]uint32
}
type wgPeer struct {
	mac              [6]byte
	last             time.Time
	pending          [2]wgRequest
	active, previous wgSession
	role             string
	// IDs stay unique across flushes. Never keep references into a batch
	// that the asynchronous writer may already be committing.
	marked [2]string
}

// UDP length includes the eight-byte transport header. The message type
// must include all three reserved zero bytes. Only a matching response can
// promote an initiation, even on the usual listening port.
func wgHeader(f capture.Frame) (kind, first, second uint32) {
	b := f.DatagramPrefix()
	if len(b) < 16 {
		return 0, 0, 0
	}
	n := binary.BigEndian.Uint16(b[4:]) - 8
	le := binary.LittleEndian
	switch le.Uint32(b[8:]) {
	case 1:
		if n == 148 {
			return 1, le.Uint32(b[12:]), 0
		}
	case 2:
		if n == 92 && len(b) >= 20 {
			return 2, le.Uint32(b[12:]), le.Uint32(b[16:])
		}
	case 4:
		if n >= 32 {
			return 4, le.Uint32(b[12:]), 0
		}
	}
	return 0, 0, 0
}

func wgSocket(w *window, f capture.Frame) (directionKey, [6]byte, int, bool) {
	if f.Link != 1 || f.Stacked || len(f.Data) < 12 || f.SrcPort == 0 || f.DstPort == 0 ||
		!f.Src.IsGlobalUnicast() || !f.Dst.IsGlobalUnicast() {
		return directionKey{}, [6]byte{}, 0, false
	}
	var localSrc, localDst bool
	for _, n := range w.nets {
		localSrc = localSrc || n.Contains(f.Src)
		localDst = localDst || n.Contains(f.Dst)
	}
	if localSrc == localDst {
		return directionKey{}, [6]byte{}, 0, false
	}
	k := frameDirection(f)
	side := 0
	mac := [6]byte(f.Data[6:12])
	if localDst {
		k, side, mac = k.reverse(), 1, [6]byte(f.Data[:6])
	}
	return k, mac, side, mac[0]&1 == 0 && mac != [6]byte{}
}

func (p *wgPeer) expired(at time.Time) bool {
	return at.Before(p.last) || !at.Before(p.active.until) &&
		at.Sub(p.pending[0].at) >= wgHandshakeAge && at.Sub(p.pending[1].at) >= wgHandshakeAge
}

func (p *wgPeer) pair(side int, index, receiver uint32, at time.Time) (wgRequest, bool) {
	init := 1 - side
	r := p.pending[init]
	if r.at.IsZero() || r.index != receiver || at.Before(r.at) || at.Sub(r.at) >= wgHandshakeAge {
		return wgRequest{}, false
	}
	p.pending[init] = wgRequest{}
	// Either side may initiate a refresh. Keep the first observed direction
	// while that session is live. Two crossed and answered initiations are
	// ambiguous. Preserve one earlier pair for data still in flight.
	if !at.Before(p.active.until) {
		p.role = "client"
		if init == 1 {
			p.role = "server"
		}
		p.pending[side].crossed = true
	} else if r.crossed {
		p.role = "mixed"
	}
	p.previous, p.active = p.active, wgSession{until: at.Add(wgSessionAge)}
	p.active.receiver[side], p.active.receiver[init] = receiver, index
	return r, true
}

func wgMixed(l *passive.Labels) {
	l.Service, l.Category, l.Domain, l.WireGuardRole, l.PeerWatch = "", "", "", "", ""
	l.MixedHTTP, l.AdFields, l.Reason = true, 0, "Ambiguous connection"
}

// allowed counts already observed packets this pair can identify (one for
// the initiation, zero for a new response or data). Any other bytes must
// already be known to belong to this tunnel. Never relabel a mixed counter.
func (p *wgPeer) mark(w *window, i, side int, allowed uint64) {
	l, flow := &w.labels[i], &w.flows[i]
	if l.MixedHTTP || flow.Packets > allowed && p.marked[side] != flow.ID {
		p.marked[side] = ""
		wgMixed(l)
		return
	}
	if l.WireGuardRole == p.role && l.Service == "WireGuard" {
		return
	}
	// A hostname learned for this peer's address never establishes an inner
	// destination. Preserve device identity and the peer's network metadata.
	if l.Domain != "" {
		l.PeerWatch = l.Domain
	}
	l.Domain, l.Category, l.AdFields = "", "", 0
	l.Service, l.WireGuardRole = "WireGuard", p.role
	l.Reason = "WireGuard handshake · " + p.role
	p.marked[side] = flow.ID
}

func (g *wireGuardTracker) expire(at time.Time) {
	if len(g.peers) == 0 || at.Before(g.sweep) {
		return
	}
	g.sweep = at.Add(time.Second)
	for k, p := range g.peers {
		if p.expired(at) {
			delete(g.peers, k)
			continue
		}
		for i, r := range p.pending {
			if at.Sub(r.at) >= wgHandshakeAge {
				p.pending[i] = wgRequest{}
			}
		}
		if !at.Before(p.previous.until) {
			p.previous = wgSession{}
		}
	}
}

func (g *wireGuardTracker) peer(k directionKey, mac [6]byte, start bool, at time.Time) *wgPeer {
	p := g.peers[k]
	if p != nil && (p.mac != mac || p.expired(at)) {
		delete(g.peers, k)
		p = nil
	}
	if p == nil {
		if !start || len(g.peers) >= wgMaxPeers {
			return nil
		}
		if g.peers == nil {
			g.peers = make(map[directionKey]*wgPeer)
		}
		p = &wgPeer{mac: mac}
		g.peers[k] = p
	}
	p.last = at
	return p
}

func (g *wireGuardTracker) observe(w *window, f capture.Frame, i int, at time.Time, markedBefore bool) {
	g.expire(at)
	kind, first, second := wgHeader(f)
	l, flow := &w.labels[i], &w.flows[i]
	if !markedBefore && l.WireGuardRole == "" && kind != 1 && (len(g.peers) == 0 || kind == 0) {
		return
	}
	k, mac, side, ok := wgSocket(w, f)
	var p *wgPeer
	if ok && !at.IsZero() {
		p = g.peer(k, mac, kind == 1, at)
	}
	if (markedBefore || l.WireGuardRole != "") && (p == nil || p.marked[side] != flow.ID) {
		wgMixed(l)
	}
	if p == nil {
		return
	}
	marked := p.marked[side] == flow.ID
	switch kind {
	case 1:
		p.pending[side] = wgRequest{at: at, index: first, flow: flow.ID}
		if !marked {
			return
		}
		if at.Before(p.active.until) {
			p.mark(w, i, side, 0)
			return
		}
	case 2:
		if r, valid := p.pair(side, first, second, at); valid {
			// The initiation may already be with the writer. Only credit
			// a counter still containing that single observed request.
			reverse := k
			if side == 0 {
				reverse = k.reverse()
			}
			if j, found := w.index[reverse]; found && w.flows[j].ID == r.flow {
				p.mark(w, j, 1-side, 1)
			}
			p.mark(w, i, side, 0)
			return
		}
	case 4:
		if at.Before(p.active.until) && p.active.receiver[side] == first ||
			at.Before(p.previous.until) && p.previous.receiver[side] == first {
			p.mark(w, i, side, 0)
			return
		}
	}
	if marked {
		p.marked[side] = ""
		wgMixed(l)
	}
}
