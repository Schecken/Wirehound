package ndpi

import (
	"archive/tar"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"wirehound/internal/capture"
)

func TestMatching(t *testing.T) {
	k := key(netip.MustParseAddrPort("10.0.0.1:5222"), netip.MustParseAddrPort("192.0.2.1:443"), 6)
	input := "src_ip|src_port|dst_ip|dst_port|ndpi_proto_num|ndpi_proto|\n1|6|0|0|0|192.0.2.1|443|10.0.0.1|5222|1|TLS.YouTube|x\n2|6|0|0|0|192.0.2.1|443|10.0.0.1|5221|1|TLS.Other|x"
	got, err := parse(input, map[tuple]time.Time{k: time.Now()})
	if err != nil || len(got) != 1 || got[k].label != "YouTube" {
		t.Fatal(got, err)
	}
}
func TestReader(t *testing.T) {
	dir := os.Getenv("WIREHOUND_PLUGIN_CATALOG")
	if dir == "" || !Supported() {
		t.Skip("native plugin test")
	}
	file, err := os.Open(filepath.Join(dir, "ndpi.whp"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := tar.NewReader(file)
	d := t.TempDir()
	for {
		h, e := reader.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(io.LimitReader(reader, 20<<20))
		if e != nil || os.WriteFile(filepath.Join(d, filepath.Base(h.Name)), b, 0700) != nil {
			t.Fatal("stage")
		}
	}
	data, _ := hex.DecodeString("1122334455665566778899aa0800450000390000000040110000c0a8010208080808c000003500250000121201000001000000000000076578616d706c6503636f6d0000010001")
	k := key(netip.MustParseAddrPort("192.168.1.2:49152"), netip.MustParseAddrPort("8.8.8.8:53"), 17)
	r, err := classify(t.Context(), d, []sample{{1, k, data, len(data), time.Now()}})
	if err != nil || r[k].label != "DNS" {
		t.Fatal(r, err)
	}
	w := testWorker()
	replay(w, burst())
	batch := make([]sample, len(w.queue))
	for i := range batch {
		batch[i] = <-w.queue
	}
	got, err := classify(t.Context(), d, batch)
	if err != nil || len(got) != 128 {
		t.Fatalf("burst classified %d/128 DNS flows: %v", len(got), err)
	}
	for _, result := range got {
		if result.label != "DNS" {
			t.Fatal(result)
		}
	}
}

func TestCacheAcrossWindows(t *testing.T) {
	w := &Worker{pending: map[tuple]record{}, cache: map[tuple]record{}, attempts: map[tuple]int{}, queue: make(chan sample, 10), results: make(chan map[tuple]record, 1)}
	data, _ := hex.DecodeString("450000290001000040060000c0000201c6336402c00001bb0000000000000000500200000000000001")
	f := capture.Frame{Data: data, Link: 101, Original: len(data)}
	capture.Decode(&f, &capture.Stats{})
	if !f.HasPorts {
		t.Fatal(f)
	}
	at := time.Unix(1000, 0)
	w.Sample(f, at)
	s := <-w.queue
	data[33] = 16
	w.results <- map[tuple]record{s.k: {s.generation, "Video", at.Add(90 * time.Second)}}
	for _, sec := range []int{5, 55, 110, 170} {
		if w.Sample(f, at.Add(time.Duration(sec)*time.Second)) != "Video" {
			t.Fatal(sec)
		}
	}
	data[33] = 2
	if w.Sample(f, at.Add(171*time.Second)) != "" {
		t.Fatal("reused TCP tuple")
	}
	w.results <- map[tuple]record{s.k: {s.generation, "Video", at.Add(240 * time.Second)}}
	data[33] = 16
	if w.Sample(f, at.Add(172*time.Second)) != "" {
		t.Fatal("late result")
	}
}
