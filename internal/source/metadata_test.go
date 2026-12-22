package source

import (
	"encoding/binary"
	"golang.org/x/net/bpf"
	"testing"
)

func TestMetadataFilter(t *testing.T) {
	vm, err := bpf.NewVM(monitorFilter(96, false))
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 1600; n++ {
		p := make([]byte, n)
		if n >= 54 {
			p[12] = 8
			p[14] = 0x45
			p[23] = 6
			p[46] = 0xf0
			binary.BigEndian.PutUint16(p[36:], 443)
		}
		if v, e := vm.Run(p); e != nil || v != 96 {
			t.Fatal(n, v, e)
		}
	}
	for _, tc := range []struct{ proto, src, dst, first, want int }{{17, 53, 50000, 0, 2048}, {17, 68, 67, 0, 2048}, {17, 50000, 443, 0, 96}, {6, 50000, 443, 0x1603, 2048}, {6, 50000, 443, 0x1703, 96}, {6, 443, 50000, 0x1603, 96}, {6, 50000, 80, 0x4745, 2048}} {
		p := make([]byte, 1400)
		p[12] = 8
		p[14] = 0x45
		p[23] = byte(tc.proto)
		p[46] = 0x50
		binary.BigEndian.PutUint16(p[34:], uint16(tc.src))
		binary.BigEndian.PutUint16(p[36:], uint16(tc.dst))
		binary.BigEndian.PutUint16(p[54:], uint16(tc.first))
		if v, e := vm.Run(p); e != nil || v != tc.want {
			t.Fatal(tc, v, e)
		}
	}
}

func TestShortDNS(t *testing.T) {
	vm, e := bpf.NewVM(monitorFilter(96, false))
	if e != nil {
		t.Fatal(e)
	}
	for _, proto := range []byte{6, 17} {
		b := make([]byte, 105)
		b[12] = 8
		b[14] = 0x45
		b[23] = proto
		b[35] = 53
		if n, e := vm.Run(b); e != nil || n != 2048 {
			t.Fatal(proto, n, e)
		}
	}
}

func TestAppCapture(t *testing.T) {
	for _, tc := range []struct {
		snap  int
		apps  bool
		first byte
		want  int
	}{
		{96, true, 0xd7, 2048}, {96, true, 0xc3, 2048}, {96, true, 0x43, 96}, {96, false, 0xc3, 96}, {2048, false, 0x43, 2048}, {16384, false, 0x43, 16384},
	} {
		vm, err := bpf.NewVM(monitorFilter(tc.snap, tc.apps))
		if err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 1242)
		p[12], p[14], p[23], p[42] = 8, 0x45, 17, tc.first
		binary.BigEndian.PutUint16(p[36:], 443)
		if n, e := vm.Run(p); e != nil || n != tc.want {
			t.Fatal(tc, n, e)
		}
		if tc.apps {
			for i := 0; i < len(p); i++ {
				if n, e := vm.Run(p[:i]); e != nil || n != 96 {
					t.Fatal(i, n, e)
				}
			}
		}
	}
}

func TestSelectiveDPI(t *testing.T) {
	vm, err := bpf.NewVM(monitorFilter(2048, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ proto, port, size, marker, want int }{
		{6, 443, 1514, 0x1703, 96}, {6, 9443, 1514, 0x1603, 2048}, {6, 8000, 900, 0x5041, 2048}, {6, 22, 256, 0, 2048},
		{17, 51820, 190, 0, 2048}, {17, 443, 1514, 0x4300, 96}, {17, 443, 1242, 0xc300, 2048},
		{17, 53, 500, 0, 2048}, {17, 51820, 1450, 0, 96},
	} {
		b := make([]byte, tc.size)
		b[12], b[14], b[23], b[46] = 8, 0x45, byte(tc.proto), 0x50
		binary.BigEndian.PutUint16(b[36:], uint16(tc.port))
		off := 54
		if tc.proto == 17 {
			off = 42
		}
		binary.BigEndian.PutUint16(b[off:], uint16(tc.marker))
		if got, e := vm.Run(b); e != nil || got != tc.want {
			t.Fatal(tc, got, e)
		}
	}
	for n := 0; n < 1536; n++ {
		b := make([]byte, n)
		if n > 54 {
			b[12], b[14], b[23], b[46] = 8, 0x45, 6, 0xf0
		}
		if got, e := vm.Run(b); e != nil || got < 96 {
			t.Fatalf("frame discarded at length %d", n)
		}
	}
}
