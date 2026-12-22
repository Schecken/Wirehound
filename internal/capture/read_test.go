package capture

import (
	"bytes"
	"encoding/binary"
	"testing"
	"wirehound/internal/testcapture"
)

func TestInterfaces(t *testing.T) {
	data := testcapture.Classic(1)[40:]
	raw := data[14:]
	frames := []Frame{
		{Link: 1, Original: len(data), Data: data[:40], NS: 1234567891},
		{Link: 101, Interface: 1, Data: raw, Original: len(raw), NS: 2234567891},
		{Link: 999, Interface: 2, Data: data, Original: len(data)},
	}
	encoded, e := Export(frames)
	if e != nil {
		t.Fatal(e)
	}
	i := 0
	stats, e := Read(t.Context(), bytes.NewReader(encoded), func(f Frame) error {
		if f.NS != frames[i].NS || f.Interface != i || f.IPBytes != 48 || !bytes.Equal(f.Data, encoded[f.Offset:f.Offset+int64(len(f.Data))]) {
			t.Fatal(f)
		}
		i++
		return nil
	})
	if e != nil || stats.Accepted != 2 || stats.Truncated != 1 || stats.Unsupported != 1 {
		t.Fatal(stats, e)
	}
	for _, b := range [][]byte{encoded[:len(encoded)-1], testcapture.Classic(1)[:50], {0, 1, 2, 3}} {
		if _, e := Read(t.Context(), bytes.NewReader(b), func(Frame) error { return nil }); e == nil {
			t.Fatal("bad input accepted")
		}
	}
}
func TestLinkTypes(t *testing.T) {
	for _, link := range []int{1, 113, 276, 101} {
		n := map[int]int{1: 18, 113: 16, 276: 20}[link]
		b := make([]byte, n+48)
		if link == 1 {
			binary.BigEndian.PutUint16(b[12:], 0x8100)
			b[15] = 42
		}
		if n > 0 {
			off := n - 2
			if link == 276 {
				off = 0
			}
			binary.BigEndian.PutUint16(b[off:], 0x86dd)
		}
		b[n] = 0x60
		b[n+5] = 8
		b[n+6] = 17
		b[n+23] = 1
		b[n+39] = 2
		f := Frame{Link: link, Data: b, Original: len(b)}
		Decode(&f, &Stats{})
		if !f.Src.Is6() || f.IPBytes != 48 || !f.HasPorts || link == 1 && f.VLAN != 42 {
			t.Fatal(f)
		}
	}
}

func TestRouterCaptureWidths(t *testing.T) {
	// Keep timestamps unsigned even on 32-bit router builds.
	raw := testcapture.Classic(1)
	binary.LittleEndian.PutUint32(raw, 0xa1b23c4d)
	binary.LittleEndian.PutUint32(raw[24:], 0x80000001)
	binary.LittleEndian.PutUint32(raw[28:], 123456789)
	var got int64
	_, err := Read(t.Context(), bytes.NewReader(raw), func(f Frame) error { got = f.NS; return nil })
	if err != nil || got != 2147483649123456789 {
		t.Fatal(got, err)
	}
	binary.LittleEndian.PutUint32(raw[32:], 0xffffffff)
	if _, err := Read(t.Context(), bytes.NewReader(raw), func(Frame) error { return nil }); err == nil {
		t.Fatal("invalid record length")
	}
}
