// Wirehound Setup runs on a workstation. Only the selected IPKs reach the router.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var page []byte

//go:embed probe.sh
var probe string

//go:embed install.sh
var install string

//go:embed uninstall.sh
var uninstall string

//go:embed files
var packages embed.FS
var readPackage = packages.ReadFile

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}
type report struct {
	Options     bool      `json:"options,omitempty"`
	Available   selection `json:"available"`
	Removable   bool      `json:"removable,omitempty"`
	Removed     bool      `json:"removed,omitempty"`
	RemovalNote string    `json:"removalNote,omitempty"`
	Error       string    `json:"error,omitempty"`
	Ticket      string    `json:"ticket,omitempty"`
	Model       string    `json:"model"`
	Firmware    string    `json:"firmware"`
	Edition     string    `json:"edition"`
	Arch        string    `json:"arch"`
	Free        int       `json:"free"`
	RAM         int       `json:"ram"`
	Required    int       `json:"required"`
	Checks      []check   `json:"checks"`
	Installed   string    `json:"installed,omitempty"`
	Ready       bool      `json:"ready"`
	Backup      string    `json:"backup,omitempty"`
	Dashboard   string    `json:"dashboard,omitempty"`
	Guide       string    `json:"guide,omitempty"`
}
type request struct {
	Action, Address, Ticket string
	selection
}
type router map[string]string

func number(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
func (p router) folder() string { return "files/" + p["arch"] + "/" + p["kind"] + "/" }
func (p router) evaluate(addr string, size int) report {
	gl := p["kind"] == "gl"
	r := report{Model: p["model"], Firmware: "OpenWrt " + p["release"], Edition: "Standard OpenWrt", Arch: p["arch"], Free: number(p["free"]) / 1024, RAM: number(p["ram"]) / 1024, Ready: true}
	r.Guide = "Open LuCI over HTTPS, select Services → Wirehound, and follow the setup steps. Choose Password · HTTPS for access from a phone."
	r.Installed = p["wirehound"]
	if gl {
		r.Edition = "GL.iNet"
		if p["gl"] != "" {
			r.Firmware = p["gl"] + " · " + r.Firmware
		}
		r.Installed = p["wirehound-gl"]
		r.Guide = "Open the GL.iNet Admin Panel over HTTPS. Under Applications → Wirehound, turn on monitoring, choose Password · HTTPS, and apply."
	}
	add := func(label string, ok bool, detail string) {
		r.Checks = append(r.Checks, check{label, ok, detail})
		r.Ready = r.Ready && ok
	}
	if r.Installed != "" {
		r.Ready = false
		if (gl && p["luci-app-wirehound"] != "") || (!gl && p["luci-app-wirehound"] != r.Installed) || p["wirehound"] != "" && p["wirehound-gl"] != "" {
			r.Error = "The installed packages do not match. Save your settings and check the existing installation before continuing."
		} else if port := number(p["https"]); port >= 1024 && port <= 65535 {
			r.Dashboard = fmt.Sprintf("https://%s:%d/", addr, port)
			r.Guide = "Monitoring is running. Check the local certificate fingerprint in the router panel before signing in."
		}
	} else {
		r.Guide = ""
		fresh := p["existing"] == "" && p["wirehound"] == "" && p["wirehound-gl"] == "" && p["luci-app-wirehound"] == ""
		if fresh {
			add("Fresh installation", true, "No previous Wirehound files found.")
		} else {
			add("Existing Wirehound files", false, "Keep your settings and history. Check the existing installation before continuing.")
		}
	}
	compatible := p["manager"] == "opkg" && p["match"] == "yes" && size > 0
	detail := "Matching IPK packages included."
	if !compatible {
		detail = "Ask for a setup bundle matching this router’s architecture and firmware."
	}
	if p["manager"] == "apk" {
		detail = "This firmware uses APK. Use the signed OpenWrt lab installer on a supported test system."
	}
	add("Package compatibility", compatible, detail)
	deps := "All required components are present."
	if p["missing"] != "" {
		deps = "Missing components · " + p["missing"]
	}
	add("Router software", p["missing"] == "", deps)
	lan := p["bridge"] == "yes" && p["address"] == addr && number(p["mask"]) >= 24 && number(p["mask"]) <= 30
	if lan {
		add("Main LAN", true, "The router can monitor this network.")
	} else {
		add("Main LAN", false, "Use the main LAN bridge address with a /24 to /30 subnet.")
	}
	if r.Installed != "" {
		add("Available resources", true, fmt.Sprintf("%d MiB storage and %d MiB RAM free. No new space required.", r.Free, r.RAM))
	} else {
		if size > 0 {
			r.Required = (size+(1<<20)-1)/(1<<20) + 4
		}
		if size > 0 && r.Free >= r.Required {
			add("Storage", true, "Enough space for the package and a 4 MiB reserve.")
		} else if size > 0 {
			add("Storage", false, fmt.Sprintf("Needs %d MiB more space. Keep your backups and history.", r.Required-r.Free))
		}
	}
	if number(p["total"]) >= 212992 && r.RAM >= 80 && number(p["tmp"]) >= 40960 {
		add("Memory", true, "Enough RAM and temporary space.")
	} else {
		add("Memory", false, "Needs a 256 MiB class device, 80 MiB available RAM, and 40 MiB temporary space.")
	}
	return r
}

func token() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

type remote func(string, string, []byte, int64) ([]byte, error)

func ssh(dir string) remote {
	return func(addr, command string, data []byte, limit int64) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-T", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=ask", "-o", "ControlMaster=auto", "-o", "ControlPersist=60", "-S", filepath.Join(dir, addr), "root@"+addr, command)
		c.Stdin = bytes.NewReader(data)
		c.Stderr = os.Stderr
		stdout, err := c.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err = c.Start(); err != nil {
			return nil, err
		}
		out, err := io.ReadAll(io.LimitReader(stdout, limit+1))
		if err != nil || int64(len(out)) > limit {
			cancel()
			c.Wait()
			return nil, errors.New("unexpected SSH output")
		}
		return out, c.Wait()
	}
}

const backupCommand = `set -eu
umask 077
dir=$(mktemp -d /tmp/wh-backup.XXXXXXXX)
trap 'rm -f "$dir/settings.tar.gz"; rmdir "$dir"' EXIT
ulimit -f 8192
sysupgrade -b "$dir/settings.tar.gz" >/dev/null
cat "$dir/settings.tar.gz"`

func verify(data []byte) bool {
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: 32 << 20}
	t := tar.NewReader(limited)
	network := false
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		if strings.TrimPrefix(h.Name, "./") == "etc/config/network" && h.Typeflag == tar.TypeReg && h.Size > 0 {
			network = true
		}
	}
	_, err = io.Copy(io.Discard, limited)
	return network && err == nil && limited.N > 0
}
func save(home string, data []byte) (string, error) {
	if !verify(data) {
		return "", errors.New("invalid backup")
	}
	dir, err := os.MkdirTemp(home, "Wirehound-backup-"+time.Now().Format("20060102")+"-")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "settings.tar.gz")
	if err = os.WriteFile(path, data, 0600); err != nil {
		return "", err
	}
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(saved, data) {
		return "", errors.New("backup mismatch")
	}
	return path, nil
}

func payload(p router, plugins pluginFiles) ([]byte, string, error) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	args := "set --"
	names := []string{"core.ipk"}
	if p["kind"] == "stock" {
		names = append(names, "ui.ipk")
	}
	for _, name := range engines {
		if plugins[name] != nil {
			names = append(names, name+".whp")
		}
	}
	for _, name := range names {
		var err error
		file := plugins[strings.TrimSuffix(name, ".whp")]
		if file == nil {
			file, err = readPackage(p.folder() + name)
		}
		if err != nil {
			return nil, "", err
		}
		args += fmt.Sprintf(" %x", sha256.Sum256(file))
		if err = w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(file))}); err != nil {
			return nil, "", err
		}
		if _, err = w.Write(file); err != nil {
			return nil, "", err
		}
	}
	err := w.Close()
	for _, name := range engines {
		args += "\n" + name + "=" + quote(p[name])
	}
	return buf.Bytes(), args, err
}

type wizard struct {
	run                                 remote
	home, host, secret                  string
	mu                                  sync.Mutex
	ticket, target, identity, operation string
	expires                             time.Time
}

func (w *wizard) inspect(addr string) (router, report) {
	raw, err := w.run(addr, probe, nil, 8192)
	p := router{}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			p[k] = strings.TrimSpace(v)
		}
	}
	if err != nil || p["free"] == "" || p["ram"] == "" || p["done"] != "yes" || p["boot"] == "" || (p["kind"] != "gl" && p["kind"] != "stock") || strings.ContainsAny(p["arch"], "/.") {
		return nil, report{Error: "Could not verify this OpenWrt router. Check the LAN address and SSH access in the launcher terminal."}
	}
	size, _ := readPackage(p.folder() + "bytes")
	r := p.evaluate(addr, number(string(size)))
	if r.Installed != "" && r.Error == "" {
		digest, err := hex.DecodeString(p["config"])
		switch {
		case p["managed"] != "":
			r.RemovalNote = "Use the managed installer's uninstall command to remove this installation and its feed registration."
		case p["manager"] != "opkg":
			r.RemovalNote = "Use the original package manager to uninstall this edition."
		case p["pending"] != "":
			r.RemovalNote = "Apply or discard pending router edits before uninstalling."
		case err != nil || len(digest) != 32 || p["missing"] != "" || number(p["tmp"]) < 8192:
			r.RemovalNote = "Uninstall unavailable. Check the configuration, required tools, and temporary space."
		default:
			r.Removable = true
		}
	}
	return p, r
}
func (p router) identity() string {
	return strings.Join([]string{p["boot"], p["release"], p["arch"], p["kind"]}, "/")
}
func (p router) reviewID(action string) string {
	if action == "uninstall" {
		return strings.Join([]string{p.identity(), p["config"], p["wirehound-gl"], p["wirehound"], p["luci-app-wirehound"]}, "|")
	}
	return strings.Join([]string{p.identity(), p["ndpi"], p["suricata"]}, "|")
}
func (r report) allows(action string) bool {
	return action == "install" && r.Ready || action == "uninstall" && r.Removable
}

func (w *wizard) handle(q request) report {
	if !w.mu.TryLock() {
		return report{Error: "Setup is busy. Wait for the current step to finish."}
	}
	defer w.mu.Unlock()
	ip, err := netip.ParseAddr(q.Address)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return report{Error: "Enter a private IPv4 address on your LAN."}
	}
	if q.Action == "check" {
		w.ticket = ""
		p, r := w.inspect(q.Address)
		p.options(q.selection, &r)
		if r.Ready || r.Removable {
			w.operation = "install"
			if r.Removable {
				w.operation = "uninstall"
			}
			w.ticket = token()
			w.expires = time.Now().Add(5 * time.Minute)
			w.target = q.Address
			w.identity = p.reviewID(w.operation)
			r.Ticket = w.ticket
		}
		return r
	}
	if q.Action != w.operation || q.Ticket == "" || q.Ticket != w.ticket || q.Address != w.target || time.Now().After(w.expires) {
		return report{Error: "Check this router again before continuing."}
	}
	w.ticket = ""
	p, r := w.inspect(q.Address)
	p.options(q.selection, &r)
	if !r.allows(q.Action) || p.reviewID(q.Action) != w.identity {
		return report{Error: "The router or its settings changed. Check again."}
	}
	backup, err := w.run(q.Address, backupCommand, nil, 8<<20)
	if err != nil {
		return report{Error: "Could not back up router settings. No packages were changed."}
	}
	path, err := save(w.home, backup)
	if err != nil {
		return report{Error: "Could not verify the settings backup on this computer. No packages were changed."}
	}
	fail := report{Backup: path, Error: "Setup could not confirm installation. Keep the backup and check the router again. Do not force a reinstall."}
	// Recheck after backup, then pin the boot and package selection in the upload session.
	current, check := w.inspect(q.Address)
	plugins := current.options(q.selection, &check)
	if !check.allows(q.Action) || current.reviewID(q.Action) != w.identity {
		return report{Backup: path, Error: "The router changed during backup. Check again."}
	}
	guard := fmt.Sprintf("\n[ \"$(cat /proc/sys/kernel/random/boot_id)\" = %s ] && [ \"$kind\" = %s ] || exit 1\n", quote(p["boot"]), quote(p["kind"]))
	if q.Action == "uninstall" {
		return w.remove(q.Address, p, r, path, guard)
	}
	body, args, err := payload(p, plugins)
	if err != nil {
		return report{Error: "This setup bundle is incomplete. Get a new copy."}
	}
	out, err := w.run(q.Address, probe+guard+args+"\n"+install, body, 64<<10)
	if err != nil || !strings.HasSuffix(string(out), "WIZARD_OK\n") {
		return fail
	}
	current, result := w.inspect(q.Address)
	version, _ := readPackage(p.folder() + "version")
	if current.identity() != p.identity() || result.Installed != string(version) || result.Installed == "" || result.Error != "" {
		return fail
	}
	if len(plugins) > 0 {
		result.Guide += " Selected plugins start disabled. Review them in Settings → Plugins before enabling. Inspection can increase router load."
	}
	result.Backup = path
	return result
}
func (w *wizard) remove(addr string, p router, r report, path, guard string) report {
	failure := report{Backup: path, Error: "Could not verify the Wirehound settings backup. No packages were removed."}
	config, err := w.run(addr, "cat /etc/config/wirehound", nil, 1<<20)
	if err != nil || len(config) == 0 || fmt.Sprintf("%x", sha256.Sum256(config)) != p["config"] {
		return failure
	}
	file := filepath.Join(filepath.Dir(path), "wirehound.uci")
	if err = os.WriteFile(file, config, 0600); err != nil {
		return failure
	}
	saved, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(config, saved) {
		return failure
	}
	failure.Error = "Removal could not be confirmed. Monitoring may have stopped. Keep your backup and check the router again."
	args := "set -- " + quote(r.Installed) + " " + quote(p["config"]) + "\n"
	out, err := w.run(addr, probe+guard+args+uninstall, nil, 64<<10)
	if err != nil || !strings.HasSuffix(string(out), "WIZARD_REMOVED\n") {
		return failure
	}
	current, after := w.inspect(addr)
	if current.identity() != p.identity() || after.Error != "" || current["wirehound-gl"]+current["wirehound"]+current["luci-app-wirehound"] != "" {
		return failure
	}
	return report{Removed: true, Backup: path, Edition: r.Edition, Model: r.Model, Guide: "Monitoring has stopped. Wirehound settings are disabled. Setup left the history folders alone. RAM history clears on reboot. Keep the private backup folder."}
}
func quote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func (w *wizard) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	out.Header().Set("Referrer-Policy", "no-referrer")
	out.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != w.host {
		http.Error(out, "Invalid host", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		out.Header().Set("Content-Type", "text/html; charset=utf-8")
		out.Write(page)
		return
	}
	if r.Method != "POST" || r.URL.Path != "/api" || r.Header.Get("Origin") != "http://"+w.host || r.Header.Get("X-Wizard") != w.secret || r.Header.Get("Content-Type") != "application/json" {
		http.Error(out, "Forbidden", 403)
		return
	}
	var q request
	if json.NewDecoder(http.MaxBytesReader(out, r.Body, 1024)).Decode(&q) != nil {
		http.Error(out, "Invalid request", 400)
		return
	}
	out.Header().Set("Content-Type", "application/json")
	json.NewEncoder(out).Encode(w.handle(q))
}
func main() {
	manual := flag.Bool("no-browser", false, "print the setup link without opening a browser")
	flag.Parse()
	if _, err := exec.LookPath("ssh"); err != nil {
		log.Fatal("Install OpenSSH on this computer first.")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		log.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "wh-ssh-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	w := &wizard{run: ssh(dir), home: home, host: l.Addr().String(), secret: token()}
	link := "http://" + w.host + "/#" + w.secret
	fmt.Println("Open this private link on this computer. Keep this terminal open for SSH prompts. Press Ctrl+C after setup finishes.\n" + link)
	if !*manual {
		cmd := "xdg-open"
		if runtime.GOOS == "darwin" {
			cmd = "open"
		}
		go exec.Command(cmd, link).Run()
	}
	s := http.Server{Handler: w, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() { <-ctx.Done(); s.Close() }()
	if err = s.Serve(l); err != nil && err != http.ErrServerClosed {
		log.Print(err)
	}
	w.mu.Lock()
	w.mu.Unlock()
}
