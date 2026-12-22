package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/netutil"
)

// The GL panel feeds the new password through stdin. Only the salted verifier
// goes into the service configuration. Never accept a password on argv.
func PasswordVerifier(in io.Reader, out io.Writer) error {
	b, err := io.ReadAll(io.LimitReader(in, 129))
	if err != nil || len(b) > 128 || !utf8.Valid(b) || utf8.RuneCount(b) < 12 {
		return errors.New("expected 12 or more characters, up to 128 bytes")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := derive(string(b), salt)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, hex.EncodeToString(append(salt, key...)))
	return err
}
func derive(password string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, 600000, 32)
}

type passwordGate struct {
	sync.Mutex
	verifier    []byte
	fingerprint string
	window      time.Time
	attempts    int
}

func (h *server) passwordLAN(prefix netip.Prefix, port int) (net.Listener, error) {
	raw := os.Getenv("WIREHOUND_VERIFIER")
	if path := os.Getenv("WIREHOUND_VERIFIER_FILE"); path != "" {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 97 {
			return nil, errors.New("dashboard verifier file must be private and regular")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		raw = strings.TrimSpace(string(b))
	}
	verifier, err := hex.DecodeString(raw)
	if err != nil || len(verifier) != 48 {
		return nil, errors.New("invalid dashboard verifier")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0), IPAddresses: []net.IP{prefix.Addr().AsSlice()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	host := netip.AddrPortFrom(prefix.Addr(), uint16(port)).String()
	listener, err := net.Listen("tcp4", host)
	if err != nil {
		return nil, err
	}
	h.lan = &lanAccess{viewer: true, host: host, sessions: make(map[string]time.Time), password: &passwordGate{verifier: verifier, fingerprint: hex.EncodeToString(sum[:])}}
	pair := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return tls.NewListener(netutil.LimitListener(restrictedLAN{listener, prefix.Masked()}, 16), &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}), nil
}

// Gate every LAN handler, including APIs that normally accept trusted LAN
// viewers. Keep the session distinct from the loopback operator and OPNsense.
func (h *server) passwordAccess(w http.ResponseWriter, r *http.Request, origin string) bool {
	a := h.lan
	g := a.password
	now := h.now()
	if r.URL.Path == "/session" {
		if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
			http.Error(w, "Use the sign-in form.", 403)
			return false
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if r.ParseForm() != nil {
			http.Error(w, "Invalid request.", 400)
			return false
		}
		if !g.TryLock() {
			http.Error(w, "Sign-in busy.", 429)
			return false
		}
		defer g.Unlock()
		if !now.Before(g.window) {
			g.attempts = 0
			g.window = now.Add(time.Minute)
		}
		if g.attempts >= 6 {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Try again in one minute.", 429)
			return false
		}
		g.attempts++
		key, err := derive(r.PostForm.Get("code"), g.verifier[:16])
		if err == nil && subtle.ConstantTimeCompare(key, g.verifier[16:]) == 1 {
			h.mu.Lock()
			a.issue(w, now)
			h.mu.Unlock()
			http.Redirect(w, r, "/", 303)
			return false
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(403)
		page.Execute(w, map[string]any{"Login": true, "Password": true, "Rejected": true})
		return false
	}
	if r.Method == "GET" && (r.URL.Path == "/style.css" || r.URL.Path == "/hound.svg") {
		return true
	}
	if c, err := r.Cookie("__Host-wirehound"); err == nil {
		h.mu.Lock()
		ok := now.Before(a.sessions[c.Value])
		h.mu.Unlock()
		if ok {
			return true
		}
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.Execute(w, map[string]any{"Login": true, "Password": true})
	} else {
		fail(w, 401, "session", "Sign in to Wirehound.")
	}
	return false
}
