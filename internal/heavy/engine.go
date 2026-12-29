// Package heavy supervises a private, passive Suricata child. The child
// inherits only pipes, never the capture descriptor or database.
package heavy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"wirehound/internal/config"
	"wirehound/internal/evidence"
)

// Absorb short storage pauses without blocking the frame reader. This is
// about nine seconds at 420 alerts/s. Only bounded metadata is queued.
const alertCapacity = 4096
const Snap = 16384
const Limit = 8 << 20
const disabled = "# Wirehound inspection paused\n"

type Event struct {
	Alert evidence.Alert
	At    time.Time
}
type Sink func(context.Context, []Event) error
type Engine struct {
	pressure                           bool
	dir, file, home                    string
	sink                               Sink
	update                             sync.Mutex
	mu                                 sync.RWMutex
	active                             *worker
	closed, failed                     bool
	alerts, dropped, skipped, restarts atomic.Uint64
	done                               chan struct{}
	stopped                            chan struct{}
}
type worker struct {
	cancel context.CancelFunc
	cmd    *exec.Cmd
	queue  chan []byte
	free   chan []byte
	done   chan struct{}
	count  int
}

var loaded = regexp.MustCompile(` ([0-9]+) rules successfully loaded, 0 rules failed, 0 rules skipped`)
var unsafeOption = regexp.MustCompile(`(?i)(?:^|[;(])\s*(?:lua\w*|dataset|datarep|filestore|file-store|iprep|replace|bypass|threshold-file)\s*[:;]`)

func Open(dir, data string, nets []netip.Prefix, sink Sink) (*Engine, error) {
	if os.Geteuid() == 0 || !filepath.IsAbs(dir) || len(nets) == 0 || len(nets) > 64 || sink == nil {
		return nil, errors.New("private inspection requires a non-root account, absolute engine directory and local prefixes")
	}
	var home []string
	for _, n := range nets {
		if !n.IsValid() {
			return nil, errors.New("invalid home network")
		}
		home = append(home, n.Masked().String())
	}
	data, err := filepath.Abs(data)
	if err != nil {
		return nil, err
	}
	e := &Engine{dir: dir, file: filepath.Join(data, "suricata.rules"), home: "[" + strings.Join(home, ",") + "]", sink: sink, done: make(chan struct{}), stopped: make(chan struct{})}
	w, err := e.saved()
	if err != nil {
		return nil, err
	}
	e.active = w
	go e.watch()
	return e, nil
}

func (e *Engine) saved() (*worker, error) {
	f, err := os.OpenFile(e.file, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if os.IsNotExist(err) {
		return e.start(filepath.Join(e.dir, "default.rules"))
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > Limit {
		return nil, errors.New("invalid saved Heavy rules")
	}
	raw, err := io.ReadAll(io.LimitReader(f, Limit+1))
	if err != nil {
		return nil, err
	}
	if string(raw) == disabled {
		return nil, nil
	}
	if err = validate(raw); err != nil {
		return nil, err
	}
	return e.start(e.file)
}
func validate(raw []byte) error {
	if len(raw) == 0 || len(raw) > Limit || bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("expected up to 8 MiB of rules")
	}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	continued := false
	count := 0
	for scan.Scan() {
		s := strings.TrimSpace(scan.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if !continued {
			if !strings.HasPrefix(s, "alert ") && !strings.HasPrefix(s, "drop ") {
				return errors.New("only passive alert and drop signatures can be imported")
			}
			count++
		}
		continued = strings.HasSuffix(s, "\\")
	}
	if count == 0 || count > 20000 || continued || scan.Err() != nil || unsafeOption.Match(bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\\\r\n"), nil), []byte("\\\n"), nil)) {
		return errors.New("invalid or unsupported private ruleset")
	}
	return nil
}

func (e *Engine) start(rules string) (*worker, error) {
	if config.Router && !routerReady(rules) {
		return nil, errors.New("router needs 224 MiB available and rules up to 1 MiB")
	}
	// Suricata requires a writable -l directory even for pipe-only EVE.
	// Never give the service write access to executables or libraries.
	scratch, err := os.MkdirTemp("", "wirehound-engine-")
	if err != nil {
		return nil, err
	}
	launched := false
	defer func() {
		if !launched {
			os.RemoveAll(scratch)
		}
	}()
	path := func(f string) string { return filepath.Join(e.dir, f) }
	args := []string{"--init-errors-fatal", "--runmode", "single", "-c", path("suricata.yaml"), "-S", rules, "-r", "/dev/stdin", "-l", scratch}
	for _, v := range []string{"classification-file=" + path("classification.config"), "reference-config-file=" + path("reference.config"), "threshold-file=" + path("threshold.config"), "vars.address-groups.HOME_NET=" + e.home, "vars.address-groups.EXTERNAL_NET=!$HOME_NET", "app-layer.protocols.dnp3.enabled=yes", "app-layer.protocols.modbus.enabled=yes", "app-layer.protocols.enip.enabled=yes", "app-layer.protocols.pgsql.enabled=yes"} {
		args = append(args, "--set", v)
	}
	cmd := exec.Command(path("suricata"), args...)
	if config.Router {
		cmd = exec.Command(path("ld-linux-aarch64.so.1"), cmd.Args...)
	}
	cmd.Dir = scratch
	protectChild(cmd)
	cmd.Env = []string{"LD_LIBRARY_PATH=" + e.dir, "TZ=UTC", "LC_ALL=C"}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		out.Close()
		in.Close()
		return nil, errors.New("private Suricata executable could not start")
	}
	launched = true
	persistCtx, cancel := context.WithCancel(context.Background())
	capacity := 2048
	if config.Router {
		capacity = 128
	}
	w := &worker{cancel: cancel, cmd: cmd, queue: make(chan []byte, capacity), free: make(chan []byte, capacity), done: make(chan struct{})}
	ready := make(chan int, 1)
	go func() {
		defer close(w.done)
		defer cancel()
		defer os.RemoveAll(scratch)
		events := make(chan Event, alertCapacity)
		drained := make(chan struct{})
		go func() { defer close(drained); e.persist(persistCtx, events) }()
		defer func() { close(events); <-drained }()
		scan := bufio.NewScanner(out)
		scan.Buffer(nil, 256<<10)
		count := 0
		started := false
		for scan.Scan() {
			line := scan.Bytes()
			if !started {
				if m := loaded.FindSubmatch(line); m != nil {
					count, _ = strconv.Atoi(string(m[1]))
				}
				// The PCAP reader waits for its first frame before announcing engine startup.
				if count > 0 && (bytes.Contains(line, []byte(" signatures processed.")) || bytes.Contains(line, []byte("Engine started."))) {
					started = true
					ready <- count
				}
			}
			if len(line) > 0 && line[0] == '{' {
				a, t, err := evidence.ParseAlert(line)
				if err != nil {
					e.dropped.Add(1)
					continue
				}
				// The database uses At and the normalised endpoints. Do not
				// retain unbounded text fields from the original EVE record.
				a.Timestamp, a.Flow, a.Kind = "", "", ""
				select {
				case events <- Event{a, t}:
				default:
					e.dropped.Add(1)
				}
			}
		}
		if scan.Err() != nil {
			cmd.Process.Kill()
		}
		cmd.Wait()
	}()
	header := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 1, 0, 0, 0}
	if _, err = in.Write(header); err == nil {
		select {
		case w.count = <-ready:
			for range cap(w.free) {
				w.free <- nil
			}
			go e.write(w, in)
			return w, nil
		case <-w.done:
		case <-time.After(9 * time.Second):
		}
	}
	in.Close()
	cmd.Process.Kill()
	<-w.done
	return nil, errors.New("private engine could not validate and start the complete ruleset")
}

func (e *Engine) write(w *worker, in io.WriteCloser) {
	defer in.Close()
	// Combine queued frames into one pipe write. Never wait for the
	// next packet on a quiet LAN, and never retain a slice after recycling.
	buf := make([]byte, 0, 32<<10)
	var count uint64
	failed := false
	flush := func() {
		if n, err := in.Write(buf); err != nil || n != len(buf) {
			// The child cannot resume in the middle of a PCAP record.
			e.skipped.Add(count)
			w.cmd.Process.Kill()
			failed = true
		}
		buf = buf[:0]
		count = 0
	}
	for frame := range w.queue {
		// Pack by actual record size. Reserving Snap for the next record
		// left half the pipe buffer unused during small-packet bursts.
		if len(frame) > cap(buf)-len(buf) {
			flush()
		}
		if failed {
			e.skipped.Add(1)
		} else {
			buf = append(buf, frame...)
			count++
		}
		clear(frame)
		w.free <- frame[:0]
		if count != 0 && len(w.queue) == 0 {
			flush()
		}
	}
	clear(buf[:cap(buf)])
}

// Submit never waits for detection, storage or an engine restart.
func (e *Engine) Submit(at time.Time, wire int, data []byte) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	w := e.active
	if w == nil {
		if e.failed {
			e.skipped.Add(1)
		}
		return
	}
	if wire != len(data) || len(data) > Snap || len(data) < 14 {
		e.skipped.Add(1)
		return
	}
	select {
	case <-w.done:
		e.skipped.Add(1)
		return
	default:
	}
	select {
	case b := <-w.free:
		if cap(b) < 16+len(data) {
			b = make([]byte, 16+len(data))
		} else {
			b = b[:16+len(data)]
		}
		le := binary.LittleEndian
		le.PutUint32(b, uint32(at.Unix()))
		le.PutUint32(b[4:], uint32(at.Nanosecond()/1000))
		le.PutUint32(b[8:], uint32(len(data)))
		le.PutUint32(b[12:], uint32(wire))
		copy(b[16:], data)
		w.queue <- b
	default:
		e.skipped.Add(1)
	}
}
func (e *Engine) Stats() (int, int, int) {
	return int(e.alerts.Load()), int(e.skipped.Load()), int(e.dropped.Load())
}
func (e *Engine) Active() bool { e.mu.RLock(); defer e.mu.RUnlock(); return e.active != nil }
func (e *Engine) Status() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.pressure {
		return "Suricata paused for router resources · disable then re-enable when idle"
	}
	if e.failed {
		return "Suricata unavailable · accounting continues"
	}
	if e.active == nil {
		return "Suricata paused · no active rules"
	}
	select {
	case <-e.active.done:
		return "Suricata interrupted · accounting continues"
	default:
	}
	return fmt.Sprintf("Active rules: %d · private Suricata · passive only · %d restarts", e.active.count, e.restarts.Load())
}
func (w *worker) stop() {
	if w == nil {
		return
	}
	close(w.queue)
	select {
	case <-w.done:
	case <-time.After(4 * time.Second):
		w.cancel()
		w.cmd.Process.Kill()
		<-w.done
	}
}
func (e *Engine) swap(next *worker, failed bool) {
	e.mu.Lock()
	old := e.active
	e.active, e.failed, e.pressure = next, failed, false
	e.mu.Unlock()
	old.stop()
}
func (e *Engine) watch() {
	var guard loadGuard
	defer close(e.stopped)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-tick.C:
			e.update.Lock()
			if config.Router && !e.closed && e.active != nil && guard.pressured(e.active.cmd.Process.Pid) {
				e.mu.Lock()
				old := e.active
				e.active = nil
				e.pressure = true
				e.mu.Unlock()
				old.cmd.Process.Kill()
				old.stop()
			}
			if !e.closed && e.active != nil {
				select {
				case <-e.active.done:
					e.swap(nil, true)
				default:
				}
			}
			if !e.closed && e.failed && e.restarts.Load() < 3 {
				e.restarts.Add(1)
				if w, err := e.saved(); err == nil {
					e.swap(w, false)
				}
			}
			e.update.Unlock()
		}
	}
}
func (e *Engine) Replace(raw []byte) error {
	if err := validate(raw); err != nil {
		return err
	}
	return e.install(raw, false)
}
func (e *Engine) Disable() error { return e.install([]byte(disabled), true) }
func (e *Engine) install(raw []byte, pause bool) error {
	if !e.update.TryLock() {
		return errors.New("another engine change is in progress")
	}
	defer e.update.Unlock()
	if e.closed {
		return errors.New("engine stopped")
	}
	tmp, err := os.CreateTemp(filepath.Dir(e.file), ".heavy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	var next *worker
	if !pause {
		next, err = e.start(tmp.Name())
		if err != nil {
			return err
		}
	}
	if err = os.Rename(tmp.Name(), e.file); err != nil {
		next.stop()
		return err
	}
	e.swap(next, false)
	return nil
}
func (e *Engine) Close() {
	e.update.Lock()
	if !e.closed {
		e.closed = true
		close(e.done)
		e.swap(nil, false)
	}
	e.update.Unlock()
	<-e.stopped
}

// Amortise SQLite commits during a burst without holding the EVE reader up
// behind a disk flush. A full queue is visible as lost signature evidence.
func (e *Engine) persist(parent context.Context, events <-chan Event) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	batch := make([]Event, 0, 128)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(parent, 3*time.Second)
		err := ctx.Err()
		if err == nil {
			err = e.sink(ctx, batch)
		}
		cancel()
		if err == nil {
			e.alerts.Add(uint64(len(batch)))
		} else {
			e.dropped.Add(uint64(len(batch)))
		}
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case a, ok := <-events:
			if !ok {
				flush()
				return
			}
			batch = append(batch, a)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (e *Engine) CurrentRules() ([]byte, error) {
	e.update.Lock()
	defer e.update.Unlock()
	path := e.file
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		path = filepath.Join(e.dir, "default.rules")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > Limit {
		return nil, errors.New("invalid rules file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, Limit))
}
