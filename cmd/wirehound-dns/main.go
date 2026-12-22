// A read-only Pi-hole v6 log follower. No API credentials or DNS configuration required.
package main

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"wirehound/internal/resolver"
)

type query struct {
	ipv6   bool
	client netip.Addr
	name   string
	at     time.Time
}

func (q *query) parse(line string, t time.Time) (resolver.Answer, bool) {
	v := strings.Fields(line)
	if len(v) != 8 || !strings.HasPrefix(v[3], "dnsmasq[") {
		*q = query{}
		return resolver.Answer{}, false
	}
	name := strings.ToLower(strings.TrimSuffix(v[5], "."))
	if (v[4] == "query[A]" || v[4] == "query[AAAA]") && v[6] == "from" {
		ip, _ := netip.ParseAddr(v[7])
		*q = query{v[4] == "query[AAAA]", ip, name, t}
	} else if (v[4] == "reply" || v[4] == "cached") && v[6] == "is" && q.name == name && t.Sub(q.at) < 2*time.Second && (q.client.IsPrivate() || q.client.Is6() && q.client.IsGlobalUnicast()) {
		ip, err := netip.ParseAddr(v[7])
		if err == nil && ip.Is6() == q.ipv6 && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && len(name) <= 253 {
			return resolver.Answer{Client: q.client, Peer: ip, Name: name}, true
		}
	} else if v[4] != "forwarded" || name != q.name {
		*q = query{}
	}
	return resolver.Answer{}, false
}
func main() {
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	c, err := resolver.Load(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	conn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Local, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Remote, resolver.Port)))
	if err != nil {
		os.Exit(1)
	}
	defer conn.Close()
	for {
		f, e := os.Open(os.Args[2])
		if e != nil {
			time.Sleep(time.Second)
			continue
		}
		follow(f, os.Args[2], func(a resolver.Answer, t time.Time) { conn.Write(c.Seal(a, t)) })
		f.Close()
		time.Sleep(time.Second)
	}
}
func follow(f *os.File, path string, send func(resolver.Answer, time.Time)) {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	pos, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return
	}
	r := bufio.NewReaderSize(f, 2048)
	var q query
	var partial string
	var second int64
	sent := 0
	for {
		b, e := r.ReadSlice('\n')
		pos += int64(len(b))
		if len(partial)+len(b) > 2048 {
			return
		}
		partial += string(b)
		if e == io.EOF {
			time.Sleep(150 * time.Millisecond)
			info, err := os.Stat(path)
			if err != nil || !os.SameFile(st, info) || info.Size() < pos || info.Size()-pos > 128<<10 {
				return
			}
			continue
		}
		if e != nil {
			return
		}
		t := time.Now()
		if t.Unix() != second {
			second = t.Unix()
			sent = 0
		}
		if a, ok := q.parse(partial, t); ok && sent < 128 {
			send(a, t)
			sent++
		}
		partial = ""
	}
}
