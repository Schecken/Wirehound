// Standalone synthetic UI demonstration. No network capture or exporter.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/config"
	"wirehound/internal/httpapi"
	"wirehound/internal/intel"
	"wirehound/internal/plugins"
	"wirehound/internal/signature"
	"wirehound/internal/source"
	"wirehound/internal/store"
	"wirehound/internal/testcapture"
)

type fixture struct {
	block []byte
	ctx   context.Context
}

func (d fixture) Close() error { return nil }
func (d fixture) ReadBlock() ([]byte, uint32, error) {
	select {
	case <-d.ctx.Done():
		return nil, 0, nil
	case <-time.After(2 * time.Second):
		return d.block, 0, nil
	}
}

// Synthetic observations for the privacy UI test. The bytes are consumed
// by the in-memory reader only. No name resolution or socket is involved.
func privacyExamples(b *bytes.Buffer) {
	add := func(device, peer byte, port uint16, payload []byte) {
		frame := make([]byte, 54+len(payload))
		copy(frame[6:12], []byte{2, 0, 0, 0, 1, device})
		frame[12] = 8
		ip, tcp := frame[14:], frame[34:]
		ip[0], ip[8], ip[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
		copy(ip[12:], []byte{192, 168, 1, device, 198, 51, 100, peer})
		binary.BigEndian.PutUint16(tcp, 51000)
		binary.BigEndian.PutUint16(tcp[2:], port)
		tcp[12], tcp[13] = 0x50, 0x18
		copy(tcp[20:], payload)
		boardFrame(b, frame)
	}
	const fields = "lat=12.34567&lon=-8.76543&idfa=00000000-0000-4000-8000-000000000001&appbundle=test.invalid.sample&device_model=Sample12&os_version=14.1&screenwidth=360&screenheight=720&device_language=en"
	add(22, 41, 80, []byte("GET /example?"+fields+" HTTP/1.1\r\nHost: o.isx.unity3d.com\r\n\r\n"))
	const body = `{"ifv":"11111111-1111-4111-8111-111111111111","cip":"203.0.113.44","ct":2,"car":"Sample Carrier"}`
	add(22, 41, 80, []byte(fmt.Sprintf("POST /example HTTP/1.1\r\nHost: o.isx.unity3d.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)))
	add(22, 42, 80, []byte("GET / HTTP/1.1\r\nHost: impression.appsflyer.com\r\n\r\n"))
	const host = "configv2.unityads.unity3d.com"
	hello := make([]byte, 52)
	hello[0], hello[1], hello[5], hello[9], hello[45], hello[48] = 22, 3, 1, 3, 2, 1
	hello[51] = byte(len(host) + 9)
	hello = append(hello, 0, 0, 0, byte(len(host)+5), 0, byte(len(host)+3), 0, 0, byte(len(host)))
	hello = append(hello, host...)
	binary.BigEndian.PutUint16(hello[3:], uint16(len(hello)-5))
	binary.BigEndian.PutUint16(hello[7:], uint16(len(hello)-9))
	add(20, 43, 443, hello)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	sample := testcapture.Classic(12)
	if len(os.Args) == 2 && os.Args[1] == "--pcap" {
		_, err := os.Stdout.Write(sample)
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Hour)
	defer cancel()
	dir, err := os.MkdirTemp("", "wirehound-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	s, err := config.Load(config.Options{DataDir: dir, Profile: "heavy", Listen: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	s.MonitorInterface = "fixture0"
	s.ReceiverDataset = "synthetic-preview"
	guest := len(os.Args) == 2 && (os.Args[1] == "--guest" || os.Args[1] == "--showcase")
	if guest {
		s.GuestPrefix = netip.MustParsePrefix("192.168.9.0/24")
	}
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	s.LocalNetworks = nets
	// A disposable publisher is local to the synthetic preview. It cannot
	// authorize imports into any real monitor. Use a reserved domain for
	// testing the confirmation screen without ever contacting a publisher.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	trust := map[string]string{"PublicKey": fmt.Sprintf("%x", pub)}
	if len(os.Args) == 3 && os.Args[1] == "--test-directory" {
		trust["URL"] = "https://publisher.invalid/example"
	}
	trustJSON, err := json.Marshal(trust)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "updates.json"), trustJSON, 0600); err != nil {
		return err
	}
	s.Directory, err = intel.Open(dir)
	if err != nil {
		return err
	}
	for i, country := range []string{"AU", "CA", "DE"} {
		data, e := json.Marshal(intel.Definition{Version: uint64(i + 1), Published: time.Now().UTC(), Networks: map[string]intel.Network{
			"198.51.100.7/32": {Country: country, ASN: "Synthetic network"},
			"198.51.100.8/32": {Country: "CN", ASN: "Synthetic network"},
			"198.51.100.9/32": {Country: "HK", ASN: "Synthetic network"},
		}})
		if e != nil {
			return e
		}
		pack, e := intel.Sign(data, priv)
		if e != nil {
			return e
		}
		if i == 0 {
			if e = s.Directory.Install(pack, false); e != nil {
				return e
			}
		} else if len(os.Args) == 3 && os.Args[1] == "--test-directory" {
			path := filepath.Join(os.Args[2], fmt.Sprintf("sample%d.json", i+1))
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			_, e = f.Write(pack)
			if e = errors.Join(e, f.Close()); e != nil {
				return e
			}
		}
	}
	s.PacketRules, err = signature.Open(dir, nets)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile("contracts/packet-test.rules")
	if err != nil {
		return err
	}
	if err = s.PacketRules.Replace(raw); err != nil {
		return err
	}
	var b bytes.Buffer
	for i, name := range []string{"studio-laptop", "hall-camera", "work-phone"} {
		if !guest || i != 1 {
			leaseExample(&b, byte(20+i), name)
		}
	}
	if len(os.Args) == 2 && os.Args[1] == "--privacy" {
		privacyExamples(&b)
	}
	if len(os.Args) == 2 && os.Args[1] == "--showcase" {
		for i, name := range []string{"media-server", "photo-vault", "home-hub", "kitchen-tv", "lab-host", "build-vm", "backup-vm"} {
			leaseExample(&b, byte(23+i), name)
		}
	}
	_, err = capture.Read(ctx, bytes.NewReader(sample), func(f capture.Frame) error {
		frame := bytes.Clone(f.Data)
		ip := frame[14:]
		// Move both directions of one fixture host to the guest subnet.
		if guest {
			for _, address := range [][]byte{ip[12:16], ip[16:20]} {
				if address[0] == 192 && address[3] == 21 {
					address[2] = 9
				}
			}
		}
		if ip[12] == 192 {
			copy(frame[6:], []byte{2, 0, 0, 0, 1, ip[15]})
			if ip[15] == 22 && f.Number <= 6 {
				binary.BigEndian.PutUint16(ip[22:], 51820)
			}
		} else {
			copy(frame[:6], []byte{2, 0, 0, 0, 1, ip[19]})
			if ip[19] == 22 && f.Number <= 6 {
				binary.BigEndian.PutUint16(ip[20:], 51820)
			}
		}
		boardFrame(&b, frame)
		return nil
	})
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, s)
	if err != nil {
		return err
	}
	if len(os.Args) == 2 && os.Args[1] == "--profiles" {
		if err = previewMinute(ctx, st, s.ReceiverDataset, nets, time.Now()); err != nil {
			return errors.Join(err, st.Close())
		}
	}
	m := source.Monitor{Dataset: s.ReceiverDataset, Scope: "lan", Interface: s.MonitorInterface, Limit: s.Limits.Records, Reader: fixture{b.Bytes(), ctx}, Rules: s.PacketRules, Directory: previewLabels{s.Directory}}
	m.CheckAdFields = st.CheckAdFields
	if path := os.Getenv("WIREHOUND_PLUGIN_CATALOG"); path != "" {
		pm, e := plugins.Open(path, dir, nets, s.Directory, st.LiveAlerts(s.ReceiverDataset, "lan"))
		if e != nil {
			return errors.Join(e, st.Close())
		}
		s.PacketRules = nil
		m.Rules = nil
		s.Plugins = pm
		s.Heavy = pm
		m.Inspector = pm
		m.Directory = pm
	}
	done := make(chan error, 1)
	go func() { done <- m.Receive(ctx, "", nets, st); cancel() }()
	err = httpapi.Serve(ctx, s, st, os.Stdout)
	cancel()
	err = errors.Join(err, <-done)
	if s.Heavy != nil {
		s.Heavy.Close()
	}
	return errors.Join(err, st.Close())
}
