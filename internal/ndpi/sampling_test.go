package ndpi

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
	"wirehound/internal/capture"
)

// 128 short TCP starts interleaved with 128 six-packet DNS exchanges.
// Keep the exact same input order and queue budget for comparisons.
func burst() []capture.Frame {
	var frames []capture.Frame
	add := func(packet string, port int) {
		b, err := hex.DecodeString(packet)
		if err != nil {
			panic(err)
		}
		binary.BigEndian.PutUint16(b[34:], uint16(port))
		f := capture.Frame{Data: b, Link: 1, Original: len(b)}
		capture.Decode(&f, &capture.Stats{})
		frames = append(frames, f)
	}
	for i := 0; i < 128; i++ {
		for _, flags := range []string{"02", "10", "10"} {
			add("1122334455665566778899aa0800450000280001000040060000c0000201c6336402c00001bb000000000000000050"+flags+"000000000000", 49000+i)
		}
		for j := 0; j < 6; j++ {
			add("1122334455665566778899aa0800450000390000000040110000c0a8010208080808c000003500250000121201000001000000000000076578616d706c6503636f6d0000010001", 50000+i)
		}
	}
	return frames
}

func testWorker() *Worker {
	return &Worker{pending: map[tuple]record{}, cache: map[tuple]record{}, attempts: map[tuple]int{}, queue: make(chan sample, 384), results: make(chan map[tuple]record, 1)}
}

func replay(w *Worker, frames []capture.Frame) {
	at := time.Unix(1000, 0)
	for _, f := range frames {
		w.Sample(f, at)
	}
}

func TestBurstCoverage(t *testing.T) {
	w := testWorker()
	replay(w, burst())
	keys := map[tuple]bool{}
	n := len(w.queue)
	for i := 0; i < n; i++ {
		s := <-w.queue
		if s.k.protocol == 17 {
			keys[s.k] = true
		}
	}
	if len(keys) != 128 || n > 384 || w.emptyTCP.Load() != 384 || w.repeats.Load() == 0 || w.full.Load() != 0 {
		t.Fatal(len(keys), n, w.Status())
	}
	t.Logf("DNS flows sampled %d/128, samples %d, %s", len(keys), n, w.Status())
}

func BenchmarkBurst(b *testing.B) {
	frames := burst()
	w := testWorker()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clear(w.attempts)
		clear(w.pending)
		replay(w, frames)
		for len(w.queue) > 0 {
			<-w.queue
		}
	}
}

func TestAdmissionLimits(t *testing.T) {
	w := testWorker()
	f := burst()[3]
	at := time.Unix(1000, 0)
	for i := 0; i < 385; i++ {
		f.SrcPort = i + 1000
		w.Sample(f, at)
	}
	if w.full.Load() != 1 || len(w.queue) != 384 {
		t.Fatal(w.Status())
	}
	for len(w.queue) > 0 {
		<-w.queue
	}
	w.Sample(f, at)
	if w.tracked.Load() != 1 {
		t.Fatal(w.Status())
	}
	// A full flow table still allows a known tuple after a drain.
	f.SrcPort = 1000
	w.Sample(f, at)
	if len(w.queue) != 1 {
		t.Fatal("existing flow starved")
	}
	// Saturate the pending table without expiring the sampling window.
	for i := 0; i < 1536; i++ {
		w.pending[keyForTest(f, i)] = record{expires: at.Add(time.Minute)}
	}
	f.SrcPort = 30000
	w.Sample(f, at.Add(5*time.Second))
	if w.waiting.Load() != 1 {
		t.Fatal(w.Status())
	}
	w.Sample(f, at.Add(time.Minute))
	if len(w.queue) != 2 {
		t.Fatal("expired entries not reclaimed")
	}
}

func keyForTest(f capture.Frame, i int) tuple {
	return key(netip.AddrPortFrom(f.Src, uint16(i+1000)), netip.AddrPortFrom(f.Dst, uint16(f.DstPort)), f.Protocol)
}

func TestEmptyTCPAndPayload(t *testing.T) {
	f := burst()[0]
	at := time.Unix(1000, 0)
	w := testWorker()
	w.Sample(f, at)
	if len(w.queue) != 0 {
		t.Fatal("empty SYN queued")
	}
	// TCP Fast Open may carry payload on SYN.
	f.Data = append(f.Data, 42)
	f.Original++
	f.Data[17]++
	capture.Decode(&f, &capture.Stats{})
	w.Sample(f, at)
	if len(w.queue) != 1 {
		t.Fatal("SYN payload ignored")
	}
	s := <-w.queue
	w.results <- map[tuple]record{s.k: {s.generation, "Video", at.Add(time.Minute)}}
	ack := burst()[1]
	if w.Sample(ack, at) != "Video" {
		t.Fatal("cache unavailable on ACK")
	}
	w.Sample(burst()[0], at)
	if w.Sample(ack, at) != "" || len(w.queue) != 0 {
		t.Fatal("stale label after SYN")
	}
}

func TestDelayedHelloGetsPriority(t *testing.T) {
	w := testWorker()
	f := burst()[0]
	f.Data = append(f.Data, 22, 3, 1, 0, 4, 1)
	f.Data[47] = 0x18
	binary.BigEndian.PutUint16(f.Data[16:], 46)
	f.Original = len(f.Data)
	capture.Decode(&f, &capture.Stats{})
	w.Sample(f, time.Unix(20, 0))
	for len(w.queue) < 300 {
		w.queue <- sample{}
	}
	f.Data[54] = 23
	w.Sample(f, time.Unix(20, 0))
	if len(w.queue) != 300 {
		t.Fatal("bulk repeat")
	}
	f.Data[54] = 22
	w.Sample(f, time.Unix(20, 0))
	if len(w.queue) != 301 {
		t.Fatal("delayed hello")
	}
	for len(w.queue) < 336 {
		w.queue <- sample{}
	}
	w.Sample(f, time.Unix(20, 0))
	if len(w.queue) != 336 {
		t.Fatal("lost reserve")
	}
}
