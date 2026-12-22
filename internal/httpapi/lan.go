package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/netutil"
)

// Only the appliance service opts in. The loopback listener retains its single-use code.
type lanAccess struct {
	password      *passwordGate
	viewer, plain bool
	used          map[string]int64
	host          string
	digest        []byte
	sessions      map[string]time.Time
	window        time.Time
	failures      int
}
type restrictedLAN struct {
	net.Listener
	network netip.Prefix
}

func (l restrictedLAN) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.network.Contains(c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()) {
			return c, nil
		}
		c.Close()
	}
}
func (h *server) lanListener(port int) (net.Listener, error) {
	spec := os.Getenv("WIREHOUND_HTTPS_LAN")
	if spec == "" {
		return nil, nil
	}
	prefix, err := netip.ParsePrefix(spec)
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 24 || prefix.Bits() > 30 {
		return nil, errors.New("expected private LAN address with /24 through /30 prefix")
	}
	mode := os.Getenv("WIREHOUND_LAN_MODE")
	if mode == "password" {
		return h.passwordLAN(prefix, port)
	}
	if mode != "" && mode != "https" && mode != "viewer" && mode != "http" {
		return nil, errors.New("invalid LAN mode")
	}
	if mode == "http" {
		host := fmt.Sprintf("%s:%d", prefix.Addr(), port)
		l, err := net.Listen("tcp4", host)
		if err != nil {
			return nil, err
		}
		h.lan = &lanAccess{host: host, viewer: true, plain: true}
		return netutil.LimitListener(restrictedLAN{l, prefix.Masked()}, 16), nil
	}
	dir := "/usr/local/etc/wirehound-https"
	keyFile := "code.sha256"
	if mode == "viewer" {
		keyFile = "grant.key"
	}
	f, err := os.Open(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil || len(raw) > 65 {
		return nil, errors.New("invalid access digest")
	}
	digest, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(digest) != 32 {
		return nil, errors.New("invalid access digest")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	if err = pair.Leaf.VerifyHostname(prefix.Addr().String()); err != nil {
		return nil, err
	}
	host := fmt.Sprintf("%s:%d", prefix.Addr(), port)
	l, err := net.Listen("tcp4", host)
	if err != nil {
		return nil, err
	}
	h.lan = &lanAccess{host: host, viewer: mode == "viewer", digest: digest, sessions: make(map[string]time.Time)}
	return tls.NewListener(netutil.LimitListener(restrictedLAN{l, prefix.Masked()}, 16), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}), nil
}

// Called under the server lock. Bound both failed attempts and concurrent sessions.
func (a *lanAccess) login(w http.ResponseWriter, r *http.Request, code string, now time.Time) {
	if !now.Before(a.window) {
		a.window = now.Add(time.Minute)
		a.failures = 0
	}
	if a.failures >= 12 {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "Try again in one minute.", 429)
		return
	}
	sum := sha256.Sum256([]byte(code))
	if len(code) != 32 || subtle.ConstantTimeCompare(sum[:], a.digest) != 1 {
		a.failures++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(403)
		page.Execute(w, map[string]any{"Login": true, "Persistent": true, "Rejected": true})
		return
	}
	a.issue(w, now)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
func (a *lanAccess) issue(w http.ResponseWriter, now time.Time) {
	oldest := ""
	for key, expiry := range a.sessions {
		if !now.Before(expiry) {
			delete(a.sessions, key)
			continue
		}
		if oldest == "" || expiry.Before(a.sessions[oldest]) {
			oldest = key
		}
	}
	if len(a.sessions) >= 16 {
		delete(a.sessions, oldest)
	}
	id := token(32)
	a.sessions[id] = now.Add(24 * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: "__Host-wirehound", Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})

}

// The authenticated OPNsense Services page issues a short-lived grant.
// Redeem only once under the session lock. A restart rotates the key.
func (a *lanAccess) redeem(w http.ResponseWriter, value string, now time.Time) bool {
	if len(value) != 108 || value[10] != '.' || value[43] != '.' || len(a.digest) != 32 {
		return false
	}
	at, err := strconv.ParseInt(value[:10], 10, 64)
	if err != nil || at > now.Unix() || now.Unix()-at >= 45 {
		return false
	}
	mac := hmac.New(sha256.New, a.digest)
	mac.Write([]byte(value[:43]))
	sig, err := hex.DecodeString(value[44:])
	if err != nil || !hmac.Equal(mac.Sum(nil), sig) {
		return false
	}
	if a.used == nil {
		a.used = map[string]int64{}
	}
	for k, t := range a.used {
		if t <= now.Unix() {
			delete(a.used, k)
		}
	}
	nonce := value[:43]
	if len(a.used) >= 64 || a.used[nonce] != 0 {
		return false
	}
	a.used[nonce] = at + 45
	http.SetCookie(w, &http.Cookie{Name: "__Host-wh-grant", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	a.issue(w, now)
	return true
}
