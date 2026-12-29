package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const fixture = `model=Example
kind=stock
manager=opkg
release=24.10.2
arch=x86_64
match=yes
address=192.168.5.1
mask=24
bridge=yes
free=64000
tmp=91000
ram=120000
total=256000
boot=one
done=yes
`

func TestReview(t *testing.T) {
	for _, change := range []string{"", "manager=apk", "match=no", "address=192.168.5.2", "bridge=no", "mask=23", "mask=31", "tmp=10", "free=2000", "ram=20", "total=128000", "missing=rpcd", "existing=yes", "wirehound-gl=1", "luci-app-wirehound=2"} {
		p := router{}
		for _, s := range strings.Split(fixture+change, "\n") {
			k, v, _ := strings.Cut(s, "=")
			p[k] = v
		}
		if p.evaluate("192.168.5.1", 24<<20).Ready != (change == "") {
			t.Errorf("wrong readiness for %q", change)
		}
		if p.evaluate("192.168.5.1", 0).Ready {
			t.Error("missing bundle accepted")
		}
	}
}

func archive(t *testing.T, name string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	if err := w.WriteHeader(&tar.Header{Name: name, Size: 1, Mode: 0600}); err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("x"))
	w.Close()
	z.Close()
	return b.Bytes()
}
func TestBackup(t *testing.T) {
	data := archive(t, "etc/config/network")
	if !verify(data) || verify(data[:len(data)-2]) || verify(archive(t, "other")) || verify(nil) {
		t.Fatal("backup validation")
	}
}
func TestGuards(t *testing.T) {
	old := readPackage
	defer func() { readPackage = old }()
	readPackage = func(name string) ([]byte, error) { return []byte("1024"), nil }
	for _, mode := range []string{"expired", "new boot", "invalid backup", "lost connection", "wrong version", "success"} {
		calls := 0
		applied := false
		w := wizard{home: t.TempDir(), run: func(addr, cmd string, b []byte, n int64) ([]byte, error) {
			calls++
			if cmd == backupCommand {
				if mode == "invalid backup" {
					return []byte("bad"), nil
				}
				return archive(t, "etc/config/network"), nil
			}
			if len(b) > 0 {
				applied = true
				if mode == "lost connection" {
					return nil, nil
				}
				return []byte("WIZARD_OK\n"), nil
			}
			if applied {
				version := "1024"
				if mode == "wrong version" {
					version = "2"
				}
				return []byte(fixture + "wirehound=" + version + "\nluci-app-wirehound=" + version), nil
			}
			if calls > 1 && mode == "new boot" {
				return []byte(fixture + "boot=two"), nil
			}
			return []byte(fixture), nil
		}}
		q := request{Action: "check", Address: "192.168.5.1"}
		q.Ticket = w.handle(q).Ticket
		if q.Ticket == "" {
			t.Fatal("no review ticket")
		}
		if mode == "expired" {
			w.expires = time.Now().Add(-time.Minute)
		}
		q.Action = "install"
		result := w.handle(q)
		if (result.Error == "") != (mode == "success") || applied != (mode == "success" || mode == "lost connection" || mode == "wrong version") {
			t.Fatal(mode, result)
		}
		if w.handle(q).Error == "" {
			t.Fatal("replayed ticket")
		}
	}
}
func TestLocalOnly(t *testing.T) {
	w := wizard{host: "127.0.0.1:1234", secret: "test"}
	for _, addr := range []string{"localhost", "-V", "127.0.0.1", "203.0.113.1", "10.0.0.1;echo"} {
		if w.handle(request{Action: "check", Address: addr}).Error == "" {
			t.Fatal(addr)
		}
	}
	for _, bad := range []string{"Origin", "Host", "X-Wizard", "Content-Type"} {
		r := httptest.NewRequest("POST", "http://"+w.host+"/api", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://"+w.host)
		r.Header.Set("X-Wizard", "test")
		if bad == "Host" {
			r.Host = "foreign"
		} else {
			r.Header.Del(bad)
		}
		out := httptest.NewRecorder()
		w.ServeHTTP(out, r)
		if out.Code != 403 {
			t.Fatal(bad)
		}
	}
}

func TestRemovalBlocked(t *testing.T) {
	for _, extra := range []string{"managed=yes", "pending=yes", "config=bad", "manager=apk", "missing=flock", "tmp=0", "luci-app-wirehound=3", "wirehound-gl=2"} {
		w := wizard{run: func(addr, cmd string, b []byte, n int64) ([]byte, error) {
			if cmd != probe {
				t.Fatal("unexpected write")
			}
			return []byte(fixture + "wirehound=2\nluci-app-wirehound=2\nconfig=" + strings.Repeat("ab", 32) + "\n" + extra), nil
		}}
		result := w.handle(request{Action: "check", Address: "192.168.5.1"})
		if result.Removable || result.Ready || result.Ticket != "" {
			t.Fatal(extra)
		}
	}
}
