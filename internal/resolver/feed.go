// Package resolver carries short-lived Pi-hole evidence over authenticated LAN datagrams.
package resolver

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const Port = 48787

type Answer struct {
	Client, Peer netip.Addr
	Name         string
}
type Config struct {
	Local, Remote netip.Addr
	cipher.AEAD
}

// The first line contains numeric local and remote LAN addresses. The rest is a raw 32-byte key.
func Load(path string) (Config, error) {
	var c Config
	bad := errors.New("invalid private DNS feed configuration")
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0037 != 0 {
		return c, bad
	}
	b, e := io.ReadAll(io.LimitReader(f, 128))
	if e != nil || len(b) < 36 || len(b) >= 128 || b[len(b)-33] != '\n' {
		return c, bad
	}
	fields := strings.Fields(string(b[:len(b)-33]))
	if len(fields) != 2 {
		return c, bad
	}
	c.Local, _ = netip.ParseAddr(fields[0])
	c.Remote, _ = netip.ParseAddr(fields[1])
	if !c.Local.Is4() || !c.Local.IsPrivate() || !c.Remote.Is4() || !c.Remote.IsPrivate() || c.Local == c.Remote {
		return c, bad
	}
	key, e := aes.NewCipher(b[len(b)-32:])
	if e != nil {
		return c, bad
	}
	c.AEAD, e = cipher.NewGCMWithRandomNonce(key)
	return c, e
}

func valid(n string) bool {
	if len(n) > 253 || !strings.Contains(n, ".") || strings.HasSuffix(n, ".local") || strings.HasSuffix(n, ".arpa") {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, x := range l {
			if !(x == '-' || x >= '0' && x <= '9' || x >= 'a' && x <= 'z') {
				return false
			}
		}
	}
	_, err := netip.ParseAddr(n)
	return err != nil
}
func (c Config) Seal(a Answer, t time.Time) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(t.Unix()))
	return c.AEAD.Seal(nil, nil, append(b, a.Client.String()+" "+a.Peer.String()+" "+a.Name...), nil)
}

type pair struct{ client, peer netip.Addr }
type binding struct {
	name, mac string
	expires   int64
}
type Feed struct {
	mu             sync.Mutex
	entries        map[pair]binding
	last, accepted int64
	socket         *net.UDPConn
	config         Config
}

func Listen(c Config, nets []netip.Prefix) (*Feed, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.Local, Port)))
	if err != nil {
		return nil, err
	}
	f := &Feed{socket: conn, config: c, entries: make(map[pair]binding)}
	go func() {
		var buf [385]byte
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if from.Addr() == c.Remote && n < len(buf) {
				f.accept(c, nets, buf[:n], time.Now())
			}
		}
	}()
	return f, nil
}

// LastAnswer returns a receipt timestamp, never client or query data.
func (f *Feed) LastAnswer() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.accepted
}
func (f *Feed) Close() { f.socket.Close() }
func (f *Feed) accept(c Config, nets []netip.Prefix, packet []byte, t time.Time) {
	if len(packet) < c.Overhead()+8 || len(packet) > 384 {
		return
	}
	b, err := c.AEAD.Open(nil, nil, packet, nil)
	if err != nil {
		return
	}
	now := t.Unix()
	stamp := int64(binary.BigEndian.Uint64(b))
	if stamp < now-10 || stamp > now+2 {
		return
	}
	v := strings.Fields(string(b[8:]))
	if len(v) != 3 || !valid(v[2]) {
		return
	}
	client, _ := netip.ParseAddr(v[0])
	peer, _ := netip.ParseAddr(v[1])
	if !client.IsGlobalUnicast() || client.Is4In6() || !peer.IsGlobalUnicast() || peer.IsPrivate() || peer.Is4In6() {
		return
	}
	for _, prefix := range nets {
		if prefix.Contains(client) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.last != now {
				for k, e := range f.entries {
					if e.expires <= now {
						delete(f.entries, k)
					}
				}
				f.last = now
			}
			k := pair{client, peer}
			old, ok := f.entries[k]
			if !ok && len(f.entries) >= 4096 {
				return
			}
			if old.expires > stamp+30 {
				return
			}
			name := v[2]
			if ok && old.name != name {
				name = ""
			}
			f.accepted = now
			f.entries[k] = binding{name, old.mac, stamp + 30}
			return
		}
	}
}
func (f *Feed) Lookup(client, peer netip.Addr, mac string, t time.Time) string {
	if mac == "" {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	k := pair{client, peer}
	v := f.entries[k]
	if v.expires <= t.Unix() || v.expires > t.Unix()+32 || v.mac != "" && v.mac != mac {
		return ""
	}
	if v.mac == "" {
		v.mac = mac
		f.entries[k] = v
	}
	return v.name
}

func (f *Feed) IsTransport(src, dst netip.Addr) bool {
	return src == f.config.Remote && dst == f.config.Local
}
