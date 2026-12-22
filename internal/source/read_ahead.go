package source

import "context"

// The device reads directly into reusable blocks. One belongs
// to the decoder, the others can absorb bursts during signature processing.
// If all are in use, leave loss accounting to the kernel. Never overwrite.
type blockDevice interface {
	blockSize() int
	readInto([]byte) ([]byte, uint32, error)
}
type sample struct {
	guest bool
	data  []byte
	drops uint32
	err   error
}
type readAhead struct {
	free   chan []byte
	ready  chan sample
	done   chan struct{}
	cancel context.CancelFunc
	held   []byte
}

func startReader(ctx context.Context, d blockDevice) *readAhead {
	ctx, cancel := context.WithCancel(ctx)
	depth := 4
	// Full-size frames can fill a block in milliseconds. Keep up to
	// 8 MiB queued during decoder stalls without growing the kernel pool.
	if f, ok := d.(interface{ fullCapture() bool }); ok && f.fullCapture() {
		depth = 16
	} else if f, ok := d.(interface{ sampledCapture() bool }); ok && f.sampledCapture() {
		depth = 8
	}
	q := &readAhead{free: make(chan []byte, depth), ready: make(chan sample, depth), done: make(chan struct{}), cancel: cancel}
	for range cap(q.free) {
		q.free <- make([]byte, d.blockSize())
	}
	go func() {
		defer close(q.done)
		defer close(q.ready)
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case buf := <-q.free:
				b, drops, err := d.readInto(buf)
				// Taking a free block guarantees a slot, even on shutdown.
				s := sample{data: b, drops: drops, err: err}
				if dual, ok := d.(interface{ secondaryBlock() bool }); ok {
					s.guest = dual.secondaryBlock()
				}
				q.ready <- s
				if err != nil {
					return
				}
			}
		}
	}()
	return q
}

func (q *readAhead) next() (sample, bool) {
	if q.held != nil {
		clear(q.held)
		q.free <- q.held[:cap(q.held)]
		q.held = nil
	}
	s, ok := <-q.ready
	q.held = s.data
	return s, ok
}
func (q *readAhead) stop() {
	q.cancel()
	<-q.done
	clear(q.held)
	for s := range q.ready {
		clear(s.data)
	}
}
