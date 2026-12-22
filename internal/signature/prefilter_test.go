package signature

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

func TestPrefilterEquivalent(t *testing.T) {
	var rules strings.Builder
	for i := 0; i < 128; i++ {
		modifier := ""
		if i%2 == 0 {
			modifier = "nocase;"
		}
		fmt.Fprintf(&rules, "alert udp any any -> any any (msg:\"sample\"; content:\"|%02X %02X|\"; %s sid:%d;)\n", i, i+1, modifier, i+1)
	}
	rules.WriteString(`alert udp any any -> any any (msg:"single";content:"X";sid:180;)
alert udp any any -> any any (msg:"plain";sid:181;)
alert udp any any -> any any (msg:"multiple";content:"Ab";nocase;content:"x";sid:182;)`)
	fast, e := Compile([]byte(rules.String()), nil)
	if e != nil || !fast.prefilter {
		t.Fatal(e)
	}
	full := *fast
	full.prefilter = false
	rand := rand.New(rand.NewSource(13))
	for i := 0; i < 2048; i++ {
		b := make([]byte, 8+rand.Intn(512))
		rand.Read(b)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		if i%3 == 0 && len(b) > 12 {
			copy(b[8:], "aBxX")
		}
		p := Packet{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 17, 1000, 2000, true, b}
		matches := func(s *Set) (out [MaxRules]bool) { s.Match(p, func(h Hit) { out[h.SID] = true }); return }
		if matches(fast) != matches(&full) {
			t.Fatalf("different hits for packet %d", i)
		}
	}
}

func TestPacketLiteralAllocations(t *testing.T) {
	set, err := Compile([]byte(`alert udp any any -> any any (msg:"literal"; content:"abc"; offset:1; depth:3; nocase; sid:1;)`), nil)
	if err != nil {
		t.Fatal(err)
	}
	data := append(make([]byte, 8), "xABcy"...)
	binary.BigEndian.PutUint16(data[4:], uint16(len(data)))
	p := Packet{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 17, 1000, 2000, true, data}
	hits := 0
	emit := func(Hit) { hits++ }
	allocs := testing.AllocsPerRun(100, func() { set.Match(p, emit) })
	if hits != 101 || allocs != 0 {
		t.Fatalf("got %d hits and %v allocations per match", hits, allocs)
	}
}
