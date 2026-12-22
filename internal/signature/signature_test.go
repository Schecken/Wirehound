package signature

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var home = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}

const sample = `alert udp $HOME_NET 50:60 -> $EXTERNAL_NET 4000 (msg:"Local; test"; content:"a|42 43|"; nocase; offset:1; depth:3; sid:17; rev:2; priority:1;)`

func TestMatch(t *testing.T) {
	set, err := Compile([]byte(sample), home)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, to, payload string
		want              int
	}{
		{"192.0.2.4", "198.51.100.1", "xAbc", 1}, {"192.0.2.4", "192.0.2.5", "xABC", 0},
		{"2001:db8:1::2", "2001:db8:2::3", "xabC", 1}, {"192.0.2.4", "198.51.100.1", "xxABC", 0},
	} {
		b := append(make([]byte, 8), tc.payload...)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		p := Packet{netip.MustParseAddr(tc.from), netip.MustParseAddr(tc.to), 17, 50, 4000, true, b}
		got := 0
		set.Match(p, func(h Hit) {
			got++
			if h.SID != 17 || h.Priority != 1 || h.Rev != 2 || h.Message != "Local; test" {
				t.Fatal(h)
			}
		})
		if got != tc.want {
			t.Fatal(tc, got)
		}
		p.Transport = b[:len(b)-1]
		set.Match(p, func(Hit) { t.Fatal("truncated payload matched") })
	}
}
func TestStrict(t *testing.T) {
	for _, s := range []string{"", sample + "\n" + sample, strings.Replace(sample, "alert", "drop", 1), strings.Repeat("a", MaxBytes+1),
		strings.Replace(sample, "nocase;", "nocase; flow:unsupported;", 1), strings.Replace(sample, "sid:17", "sid:0", 1),
		strings.Replace(sample, "42 43", "ZZ", 1), strings.Replace(sample, "depth:3", "depth:2", 1), strings.Replace(sample, "offset:1", "startswith", 1),
		strings.Replace(sample, "nocase;", "content:!\"second\";", 1), strings.Replace(sample, "$HOME_NET", "$UNDEFINED", 1),
		strings.Replace(sample, "nocase;", "http.uri;", 1), strings.Replace(sample, "sid:17;", "sid:17", 1)} {
		if _, err := Compile([]byte(s), home); err == nil {
			t.Fatalf("unexpected acceptance %.100s", s)
		}
	}
}
func TestManagerAtomic(t *testing.T) {
	d := t.TempDir()
	m, err := Open(d, home)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Replace([]byte(sample)); err != nil {
		t.Fatal(err)
	}
	if err = m.Replace([]byte("invalid")); err == nil || m.Active().Count() != 1 {
		t.Fatal("bad update replaced rules")
	}
	raw, err := os.ReadFile(filepath.Join(d, "wirehound.rules"))
	if err != nil || string(raw) != sample {
		t.Fatal(err)
	}
	m, err = Open(d, home)
	if err != nil || m.Active().Count() != 1 {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 500 {
			m.Active().Match(Packet{}, func(Hit) {})
		}
	}()
	for range 3 {
		if err = m.Replace([]byte(sample)); err != nil {
			t.Fatal(err)
		}
	}
	if err = m.Disable(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	m, err = Open(d, home)
	if err != nil || m.Active() != nil {
		t.Fatal("disabled rules reloaded")
	}
}
func FuzzRules(f *testing.F) {
	f.Add(sample)
	f.Add("alert icmp any any -> any any (msg:\"echo\"; itype:8; sid:1;)")
	f.Fuzz(func(t *testing.T, line string) {
		set, _ := Compile([]byte(line), home)
		set.Match(Packet{Protocol: 17, Ports: true, Transport: []byte(line)}, func(Hit) {})
	})
}

func TestRouterNumericLimits(t *testing.T) {
	n, err := number("4294967295", 1<<32-1)
	if ^uint(0)>>32 == 0 {
		if err == nil {
			t.Fatal("overflow accepted")
		}
	} else if err != nil || uint64(n) != 4294967295 {
		t.Fatal(n, err)
	}
}
