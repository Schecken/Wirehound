package heavy

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"wirehound/internal/testcapture"
)

const example = `alert udp any any -> any any (msg:"Synthetic datagram"; sid:9900098; rev:1;)`

func TestInputs(t *testing.T) {
	for _, s := range []string{"", disabled, "include other.rules", "alert udp any any -> any any (lua:test; sid:42;)", "alert ip any any -> any any (dataset:isset,abc; sid:42;)", example + "\\", example + "\x00", strings.Repeat("X", Limit+1)} {
		if validate([]byte(s)) == nil {
			t.Fatalf("accepted invalid %d bytes", len(s))
		}
	}
	if validate([]byte(example)) != nil {
		t.Fatal("valid rule rejected")
	}
}
func TestBackpressure(t *testing.T) {
	w := &worker{free: make(chan []byte, 1), queue: make(chan []byte, 1), done: make(chan struct{})}
	w.free <- nil
	e := Engine{active: w}
	p := testcapture.Classic(1)[40:]
	for range 1000 {
		e.Submit(time.Now(), len(p), p)
	}
	p[1] = 1
	if b := <-w.queue; b[17] != 0 || len(b) != len(p)+16 || e.skipped.Load() != 999 {
		t.Fatal("frame retention or drop accounting")
	}
}
func TestPrivateEngine(t *testing.T) {
	dir := os.Getenv("WIREHOUND_PRIVATE_ENGINE")
	if dir == "" {
		t.Skip("requires private Suricata bundle")
	}
	data := t.TempDir()
	hits := make(chan int64, 100)
	sink := func(_ context.Context, batch []Event) error {
		for _, ev := range batch {
			hits <- ev.Alert.Alert.ID
		}
		return nil
	}
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	e, err := Open(dir, data, nets, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	t.Log(e.Status())
	if e.active.count != 427 {
		t.Fatal(e.Status())
	}
	if err = e.Replace([]byte(example)); err != nil {
		t.Fatal(err)
	}
	if err = e.Replace([]byte("alert udp any any -> any any (invalid_option:yes; sid:9900099;)")); err == nil {
		t.Fatal("invalid rules replaced active list")
	}
	packet := testcapture.Classic(1)[40:]
	check := func() {
		e.Submit(time.Now(), len(packet), packet)
		select {
		case id := <-hits:
			if id != 9900098 {
				t.Fatal(id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no live alert", e.Status())
		}
	}
	check()
	e.mu.RLock()
	old := e.active
	e.mu.RUnlock()
	if err = old.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(17 * time.Second)
	for {
		e.mu.RLock()
		restarted := e.active != nil && e.active != old
		e.mu.RUnlock()
		if restarted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("engine did not restart", e.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	check()
	if err = e.Disable(); err != nil {
		t.Fatal(err)
	}
	e.Close()
	paused, err := Open(dir, data, nets, sink)
	if err != nil {
		t.Fatal(err)
	}
	defer paused.Close()
	if paused.active != nil {
		t.Fatal("disable state lost")
	}
}

func TestAlertQueueDrain(t *testing.T) {
	for _, abort := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		busy, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var count int
		e := Engine{sink: func(ctx context.Context, events []Event) error {
			if count == 0 {
				close(busy)
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			for _, v := range events {
				count++
				if v.Alert.Alert.ID != int64(count) {
					t.Errorf("out of order at %d", count)
				}
			}
			return nil
		}}
		q := make(chan Event, alertCapacity)
		go func() { defer close(done); e.persist(ctx, q) }()
		for i := 1; i <= 128+alertCapacity; i++ {
			if i == 129 {
				<-busy
			}
			var v Event
			v.Alert.Alert.ID = int64(i)
			q <- v
		}
		close(q)
		if abort {
			cancel()
		} else {
			close(release)
		}
		<-done
		cancel()
		stored, _, dropped := e.Stats()
		if stored != count || stored+dropped != 128+alertCapacity || (abort && stored != 0) || (!abort && dropped != 0) {
			t.Fatalf("abort=%t stored=%d lost=%d", abort, stored, dropped)
		}
	}
}

type packetPipe struct {
	bytes.Buffer
	calls int
}

func (p *packetPipe) Write(b []byte) (int, error) { p.calls++; return p.Buffer.Write(b) }
func (p *packetPipe) Close() error                { return nil }

func TestCoalescedPipe(t *testing.T) {
	w := worker{queue: make(chan []byte, 100), free: make(chan []byte, 100)}
	var expected bytes.Buffer
	for i := range 100 {
		frame := bytes.Repeat([]byte{byte(i)}, []int{80, 512, 1516, Snap + 16}[i%4])
		w.queue <- frame
		expected.Write(frame)
	}
	close(w.queue)
	var out packetPipe
	var engine Engine
	engine.write(&w, &out)
	if !bytes.Equal(expected.Bytes(), out.Bytes()) || out.calls >= 100 || len(w.free) != 100 {
		t.Fatal(out.calls, len(w.free))
	}
}

func TestRouterPressure(t *testing.T) {
	var g loadGuard
	if !g.check(150*1024, 0, 0, 0) || !g.check(400*1024, 145*1024, 0, 0) {
		t.Fatal("memory protection")
	}
	for i := uint64(1); i <= 4; i++ {
		if g.check(300*1024, 64*1024, 2*i, 100*i) != (i == 4) {
			t.Fatal("busy CPU", i)
		}
	}
}
