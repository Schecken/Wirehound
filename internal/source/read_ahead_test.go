package source

import (
	"context"
	"io"
	"testing"
	"time"
)

type blockFixture struct {
	reads chan byte
	n     byte
	fail  byte
}

func (d *blockFixture) blockSize() int { return 512 }
func (d *blockFixture) readInto(b []byte) ([]byte, uint32, error) {
	d.n++
	if d.n == d.fail {
		return nil, 0, io.ErrUnexpectedEOF
	}
	b[0] = d.n
	d.reads <- d.n
	return b[:1], uint32(d.n), nil
}
func TestReadAheadBackpressureAndDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &blockFixture{reads: make(chan byte, 8)}
	q := startReader(ctx, d)
	defer q.stop()
	for i := 1; i <= 4; i++ {
		select {
		case <-d.reads:
		case <-time.After(3 * time.Second):
			t.Fatal("reader stalled")
		}
	}
	first, ok := q.next()
	if !ok || first.data[0] != 1 {
		t.Fatal(first)
	}
	cancel()
	<-q.done
	for i := 2; i <= 4; i++ {
		s, ok := q.next()
		if !ok || s.err != nil || s.drops != uint32(i) || s.data[0] != byte(i) {
			t.Fatal(i, s)
		}
	}
	if _, ok = q.next(); ok || d.n != 4 || first.data[0] != 0 {
		t.Fatal("unbounded or stale block")
	}
}
func TestReadAheadError(t *testing.T) {
	q := startReader(context.Background(), &blockFixture{reads: make(chan byte, 8), fail: 7})
	defer q.stop()
	for i := 1; i <= 6; i++ {
		s, ok := q.next()
		if !ok || s.data[0] != byte(i) {
			t.Fatal(i, s)
		}
	}
	if s, ok := q.next(); !ok || s.err != io.ErrUnexpectedEOF {
		t.Fatal(s)
	}
	if _, ok := q.next(); ok {
		t.Fatal("read past failure")
	}
}

type fullFixture struct{ *blockFixture }

func (fullFixture) fullCapture() bool { return true }
func TestFullBurstDrain(t *testing.T) {
	d := fullFixture{&blockFixture{reads: make(chan byte, 17)}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q := startReader(ctx, d)
	defer q.stop()
	for i := 0; i < 16; i++ {
		select {
		case <-d.reads:
		case <-time.After(time.Second):
			t.Fatal("burst stalled")
		}
	}
	cancel()
	<-q.done
	for i := 1; i <= 16; i++ {
		s, ok := q.next()
		if !ok || s.data[0] != byte(i) {
			t.Fatal("burst ordering", i)
		}
	}
	if _, ok := q.next(); ok || d.n != 16 {
		t.Fatal("unbounded burst")
	}
}

type sampledFixture struct{ *blockFixture }

func (sampledFixture) sampledCapture() bool { return true }
func TestSampledBurstDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := sampledFixture{&blockFixture{reads: make(chan byte, 9)}}
	q := startReader(ctx, d)
	defer q.stop()
	for range 8 {
		select {
		case <-d.reads:
		case <-time.After(3 * time.Second):
			t.Fatal("sampled reader stalled")
		}
	}
	cancel()
	<-q.done
	for i := 1; i <= 8; i++ {
		s, ok := q.next()
		if !ok || s.data[0] != byte(i) {
			t.Fatal(i)
		}
	}
	if _, ok := q.next(); ok || d.n != 8 {
		t.Fatal("sampled buffer bound")
	}
}
