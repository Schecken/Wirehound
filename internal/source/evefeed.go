package source

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"wirehound/internal/evidence"
	"wirehound/internal/heavy"
)

// LocalEVE accepts alert metadata from a co-located IDS. It has no route to
// the traffic writer. UDP is best effort, so count rejects and failed writes.
type LocalEVE struct {
	conn                   *net.UDPConn
	saved, ignored, failed atomic.Uint64
}

func ListenEVE(port int) (*LocalEVE, error) {
	if port < 1024 || port > 65535 {
		return nil, errors.New("choose an unprivileged local EVE port")
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return nil, err
	}
	return &LocalEVE{conn: c}, nil
}
func (l *LocalEVE) Status() string {
	return fmt.Sprintf("UDP %s · %d saved · %d ignored · %d write failures", l.conn.LocalAddr(), l.saved.Load(), l.ignored.Load(), l.failed.Load())
}
func (l *LocalEVE) Run(ctx context.Context, sink heavy.Sink) error {
	defer l.conn.Close()
	stop := context.AfterFunc(ctx, func() { l.conn.Close() })
	defer stop()
	buf := make([]byte, 32769)
	batch := make([]heavy.Event, 0, 128)
	for ctx.Err() == nil {
		deadline := time.Now().Add(500 * time.Millisecond)
		if err := l.conn.SetReadDeadline(deadline); err != nil {
			return err
		}
		for i := 0; i < 256; i++ {
			n, src, err := l.conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				if e, ok := err.(net.Error); ok && e.Timeout() {
					break
				}
				return err
			}
			if !src.Addr().IsLoopback() || n == len(buf) || len(batch) == cap(batch) {
				l.ignored.Add(1)
				continue
			}
			a, t, err := evidence.ParseAlert(buf[:n])
			if err != nil || t.After(deadline.Add(5*time.Minute)) || t.Before(deadline.Add(-24*time.Hour)) {
				l.ignored.Add(1)
				continue
			}
			batch = append(batch, heavy.Event{Alert: a, At: t})
		}
		if len(batch) > 0 {
			work, cancel := context.WithTimeout(ctx, time.Second)
			err := sink(work, batch)
			cancel()
			if err != nil {
				l.failed.Add(uint64(len(batch)))
			} else {
				l.saved.Add(uint64(len(batch)))
			}
			clear(batch)
			batch = batch[:0]
		}
		if wait := time.Until(deadline); wait > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
		}
	}
	return nil
}
