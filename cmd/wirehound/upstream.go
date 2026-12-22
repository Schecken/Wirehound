package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"wirehound/internal/capture"
)

type replayReport struct {
	Engine           string
	Rules, Inspected int
	BySID            map[uint32]int
}

// Only the local CLI accepts executable/configuration paths. No daemon, shell,
// network interface, automatic fallback or modification of the active rule set.
func upstreamReplay(parent context.Context, engine, config string, synthetic bool, nets []netip.Prefix, rules, pcap string) error {
	if os.Geteuid() == 0 || !filepath.IsAbs(engine) || !filepath.IsAbs(config) {
		return errors.New("use a non-root account and absolute --suricata and --suricata-config paths")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "wirehound-replay-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// Snapshot bounded inputs to prevent path changes between validation and replay.
	for _, input := range []struct {
		src, name string
		limit     int64
	}{{rules, "input.rules", 32 << 20}, {pcap, "input.pcap", 64 << 20}} {
		info, e := os.Lstat(input.src)
		if e != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > input.limit {
			return errors.New("expected a bounded regular rules file and capture")
		}
		f, e := os.Open(input.src)
		if e != nil {
			return e
		}
		out, e := os.OpenFile(filepath.Join(dir, input.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			f.Close()
			return e
		}
		n, e := io.Copy(out, io.LimitReader(f, input.limit+1))
		if errors.Join(e, out.Close(), f.Close()) != nil || n != info.Size() {
			return errors.New("incomplete replay input")
		}
	}
	path := filepath.Join(dir, "input.pcap")
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	stats, err := capture.Read(ctx, f, func(capture.Frame) error { return nil })
	f.Close()
	if err != nil || stats.Frames == 0 {
		return errors.New("invalid or empty offline capture")
	}
	prefixes := make([]string, len(nets))
	for i, n := range nets {
		prefixes[i] = n.String()
	}
	args := []string{"--init-errors-fatal", "--runmode", "single", "-c", config, "-S", filepath.Join(dir, "input.rules"), "-r", path, "-l", dir}
	if synthetic {
		args = append(args, "-k", "none")
	}
	base := filepath.Dir(config)
	for _, v := range []string{"unix-command.enabled=no", "detect.sgh-mpm-caching=no", "vars.address-groups.HOME_NET=[" + strings.Join(prefixes, ",") + "]", "vars.address-groups.EXTERNAL_NET=!$HOME_NET",
		"classification-file=" + filepath.Join(base, "classification.config"), "reference-config-file=" + filepath.Join(base, "reference.config"), "threshold-file=" + filepath.Join(base, "threshold.config"),
		"outputs.1.eve-log.filename=/dev/stdout", "outputs.0.fast.enabled=no", "outputs.5.stats.enabled=no", "logging.default-log-level=error", "logging.outputs.1.file.enabled=no",
		"app-layer.protocols.dnp3.enabled=yes", "app-layer.protocols.enip.enabled=yes", "app-layer.protocols.modbus.enabled=yes", "app-layer.protocols.pgsql.enabled=yes"} {
		args = append(args, "--set", v)
	}
	cmd := exec.CommandContext(ctx, engine, args...)
	cmd.Dir = dir
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	report, err := readReplay(pipe, stats.Frames)
	if err != nil {
		cancel()
	}
	exit := cmd.Wait()
	if exit != nil {
		return errors.New("Suricata replay failed or exceeded limits, verify trusted engine, rules and configuration")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}

func readReplay(r io.Reader, frames int) (replayReport, error) {
	out := replayReport{Engine: "Suricata", BySID: map[uint32]int{}}
	limited := &io.LimitedReader{R: r, N: 64 << 20}
	scan := bufio.NewScanner(limited)
	scan.Buffer(nil, 1<<20)
	count, reported := 0, -1
	bad := errors.New("incomplete or invalid Suricata EVE replay")
	for scan.Scan() {
		var event struct {
			Type  string `json:"event_type"`
			Alert struct {
				SID uint32 `json:"signature_id"`
			}
			Stats struct {
				Decoder struct{ Pkts int }
				Detect  struct {
					Engines []struct {
						Loaded  int  `json:"rules_loaded"`
						Failed  *int `json:"rules_failed"`
						Skipped *int `json:"rules_skipped"`
					}
					Alert    *int
					Overflow *int `json:"alert_queue_overflow"`
				}
			}
		}
		if json.Unmarshal(scan.Bytes(), &event) != nil || event.Type == "" {
			return out, bad
		}
		switch event.Type {
		case "alert":
			if event.Alert.SID == 0 || count >= 100000 {
				return out, bad
			}
			count++
			out.BySID[event.Alert.SID]++
		case "stats":
			d := event.Stats.Detect
			if len(d.Engines) != 1 || d.Overflow == nil || *d.Overflow != 0 || d.Alert == nil {
				return out, bad
			}
			engine := d.Engines[0]
			if engine.Loaded <= 0 || engine.Failed == nil || *engine.Failed != 0 || engine.Skipped == nil || *engine.Skipped != 0 {
				return out, bad
			}
			out.Rules, out.Inspected, reported = engine.Loaded, event.Stats.Decoder.Pkts, *d.Alert
		}
	}
	if limited.N == 0 || scan.Err() != nil || count != reported || frames != out.Inspected {
		return out, bad
	}
	return out, nil
}
