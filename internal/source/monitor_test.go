package source

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"strings"
	"wirehound/internal/capture"
	"wirehound/internal/signature"
	"wirehound/internal/testcapture"
)

func fixtureBlock(t *testing.T, count int) []byte {
	t.Helper()
	var block []byte
	_, err := capture.Read(t.Context(), bytes.NewReader(testcapture.Classic(count)), func(f capture.Frame) error {
		hdr := make([]byte, 26)
		size := min(96, len(f.Data))
		binary.LittleEndian.PutUint32(hdr[16:], uint32(size))
		binary.LittleEndian.PutUint32(hdr[20:], uint32(f.Original))
		binary.LittleEndian.PutUint16(hdr[24:], 26)
		block = append(block, hdr...)
		block = append(block, f.Data[:size]...)
		block = append(block, make([]byte, (-len(block))&7)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return block
}

type testDevice struct {
	stop  context.CancelFunc
	block []byte
}

func (d testDevice) Close() error                       { return nil }
func (d testDevice) ReadBlock() ([]byte, uint32, error) { d.stop(); return d.block, 7, nil }

type audit struct {
	FeedStats
	bytes, packets uint64
}

func (a *audit) Commit(_ context.Context, b Batch) (Stats, error) {
	for _, f := range b.Flows {
		a.bytes += f.Bytes
		a.packets += f.Packets
	}
	return Stats{}, nil
}
func (a *audit) FeedHealth(_ context.Context, _ string, stats FeedStats) error {
	a.FeedStats = stats
	return nil
}
func TestMonitor(t *testing.T) {
	block := fixtureBlock(t, 12)
	for _, limit := range []int{1, 8192} {
		ctx, cancel := context.WithCancel(t.Context())
		m := Monitor{Dataset: "test", Scope: "lan", Interface: "test0", Reader: testDevice{cancel, block}, Limit: limit}
		a := new(audit)
		err := m.run(ctx, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, a, func() time.Time { return time.Unix(1770000000, 0) })
		cancel()
		if err != nil || a.KernelDrops != 7 || a.Datagrams != 12 || a.packets+uint64(a.QueueDrops) != 12 {
			t.Fatal(err, a)
		}
		if limit == 8192 && (a.bytes != 1728 || a.packets != 12 || a.Records != 6) {
			t.Fatal(a)
		}
		if limit == 1 && (a.QueueDrops != 10 || a.packets != 2) {
			t.Fatal(a)
		}
	}
	for _, b := range [][]byte{block[:25], block[:30], make([]byte, 32)} {
		if walkBlock(b, func(capture.Frame) { t.Fatal("invalid record accepted") }) == nil {
			t.Fatal("bad block")
		}
	}
}

func TestNonIPIsOutsideCoverage(t *testing.T) {
	b := fixtureBlock(t, 1)
	binary.BigEndian.PutUint16(b[26+12:], 0x0806)
	if err := walkBlock(b, func(capture.Frame) { t.Fatal("ARP is not IP traffic") }); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorAlertLimit(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	rules, err := signature.Open(t.TempDir(), nets)
	if err != nil {
		t.Fatal(err)
	}
	if err = rules.Replace([]byte(`alert ip any any -> any any (msg:"Fixture"; sid:123;)`)); err != nil {
		t.Fatal(err)
	}
	w := window{index: map[directionKey]int{}}
	m := Monitor{Rules: rules, Limit: 8192}
	err = walkBlock(fixtureBlock(t, 600), func(f capture.Frame) { m.add(&w, f, time.Now()) })
	if err != nil || len(w.alerts) != 128 || w.stats.SignatureDrops != 72 || w.stats.SignatureMatches != 200 || w.stats.SignatureSkipped != 400 {
		t.Fatal(err, w.stats)
	}
	for _, a := range w.alerts {
		if !strings.HasPrefix(a.ID, "packet/") || a.Flow >= len(w.flows) {
			t.Fatal(a)
		}
	}
}

func TestGuestVLANSingleOwner(t *testing.T) {
	primary := []netip.Prefix{netip.MustParsePrefix("192.168.8.0/24")}
	guest := netip.MustParsePrefix("192.168.9.0/24")
	for _, p := range []struct {
		a, b   string
		second bool
	}{
		{"192.168.9.5", "198.51.100.3", true}, {"192.168.8.5", "192.168.9.5", false}, {"192.168.9.5", "192.168.9.1", true}, {"192.168.8.5", "198.51.100.3", false},
	} {
		f := capture.Frame{Src: netip.MustParseAddr(p.a), Dst: netip.MustParseAddr(p.b)}
		for range 2 {
			if ownsFrame(true, primary, guest, f) != p.second || ownsFrame(false, primary, guest, f) == p.second {
				t.Fatal(p)
			}
			f.Tagged = true
			if (guest.Contains(f.Src) || guest.Contains(f.Dst)) && ownsFrame(false, primary, guest, f) {
				t.Fatal("tagged copy")
			}
			f.Tagged = false
			f.Src, f.Dst = f.Dst, f.Src
		}
	}
}
