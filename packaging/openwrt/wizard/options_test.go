package main

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestEngineReview(t *testing.T) {
	old, read := loadPlugin, readPackage
	defer func() { loadPlugin = old; readPackage = read }()
	loadPlugin = func(name string) ([]byte, error) { return []byte(name), nil }
	readPackage = func(s string) ([]byte, error) { return []byte("1024"), nil }
	for _, mode := range []string{"default", "ndpi", "suricata", "both", "x86", "storage", "ram", "headroom", "tmp", "invalid", "different", "changed", "config"} {
		t.Run(mode, func(t *testing.T) {
			selected := selection{NDPI: mode != "suricata" && mode != "default", Suricata: mode == "suricata" || mode == "both"}
			info := fixture + "arch=aarch64_generic\nkernel=aarch64\nram=400000\ntmp=150000\n"
			switch mode {
			case "x86":
				info += "arch=x86_64\n"
			case "storage":
				info += "free=5120\n"
			case "tmp":
				info += "tmp=40960\n"
			case "headroom":
				selected = selection{Suricata: true}
				info += "ram=256000\n"
			case "ram":
				info += "ram=90000\n"
			case "config":
				info += "existing=yes\n"
			}
			calls := 0
			loadPlugin = func(name string) ([]byte, error) {
				if mode == "invalid" {
					return nil, errors.New("bad signature")
				}
				if mode == "changed" && calls > 1 {
					return []byte(name + "changed"), nil
				}
				return []byte(name), nil
			}
			applied := false
			w := wizard{home: t.TempDir(), run: func(addr, cmd string, raw []byte, n int64) ([]byte, error) {
				calls++
				if cmd == backupCommand {
					return archive(t, "etc/config/network"), nil
				}
				if len(raw) > 0 {
					applied = true
					body := tar.NewReader(bytes.NewReader(raw))
					got := map[string]bool{}
					for {
						h, err := body.Next()
						if err == io.EOF {
							break
						}
						if err != nil {
							t.Fatal(err)
						}
						if strings.HasSuffix(h.Name, ".whp") {
							got[h.Name] = true
						}
					}
					if got["ndpi.whp"] != selected.NDPI || got["suricata.whp"] != selected.Suricata {
						t.Fatal(got)
					}
					return []byte("WIZARD_OK\n"), nil
				}
				if applied {
					return []byte(info + "wirehound=1024\nluci-app-wirehound=1024"), nil
				}
				return []byte(info), nil
			}}
			q := request{Address: "192.168.5.1", Action: "check", selection: selected}
			r := w.handle(q)
			switch mode {
			case "x86", "storage", "ram", "headroom", "tmp", "invalid", "config":
				if r.Ready || r.Ticket != "" {
					t.Fatal("bad selection accepted", r)
				}
				return
			}
			if !r.Ready || !r.Options || r.Ticket == "" {
				t.Fatal(r)
			}
			q.Ticket = r.Ticket
			q.Action = "install"
			if mode == "different" {
				q.Suricata = true
			}
			result := w.handle(q)
			want := mode != "changed" && mode != "different"
			if applied != want || (result.Error == "") != want {
				t.Fatal(mode, result)
			}
		})
	}
	var q request
	if json.Unmarshal([]byte(`{"ndpi":true,"suricata":true}`), &q) != nil || !q.NDPI || !q.Suricata {
		t.Fatal("selection JSON")
	}
}
