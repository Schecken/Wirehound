package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"syscall"
	"time"

	"wirehound/internal/capture"
	"wirehound/internal/signature"
	"wirehound/internal/source"
)

// checkRules validates without modifying the active file or persisting traffic.
func checkRules(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("check-rules", flag.ContinueOnError)
	engine := flags.String("suricata", "", "absolute path to a trusted local Suricata 8 executable for offline replay")
	config := flags.String("suricata-config", "", "absolute path to trusted stock suricata.yaml")
	synthetic := flags.Bool("synthetic-checksums", false, "ignore missing checksums in synthetic Suricata replay only")
	var nets []netip.Prefix
	flags.Func("local-cidr", "HOME_NET prefix (repeatable)", func(v string) error {
		p, e := netip.ParsePrefix(v)
		if e != nil {
			return e
		}
		if len(nets) >= 64 {
			return errors.New("too many prefixes")
		}
		nets = append(nets, p.Masked())
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() < 1 || flags.NArg() > 2 || len(nets) == 0 {
		return errors.New("usage: check-rules --local-cidr PREFIX FILE.rules [FILE.pcap]")
	}
	if *engine != "" || *config != "" || *synthetic {
		if flags.NArg() != 2 {
			return errors.New("upstream replay requires both rules and a capture")
		}
		return upstreamReplay(ctx, *engine, *config, *synthetic, nets, flags.Arg(0), flags.Arg(1))
	}
	open := func(path string) (*os.File, error) {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
			f.Close()
			return nil, errors.New("expected regular input file")
		}
		return f, nil
	}
	f, err := open(flags.Arg(0))
	if err != nil {
		return err
	}
	raw, err := signature.Read(f)
	f.Close()
	if err != nil {
		return err
	}
	rules, err := signature.Compile(raw, nets)
	if err != nil {
		return err
	}
	result := struct {
		Rules              int
		Inspected, Skipped int
		BySID              map[int]int
	}{Rules: rules.Count(), BySID: map[int]int{}}
	if flags.NArg() == 2 {
		p, err := open(flags.Arg(1))
		if err != nil {
			return err
		}
		defer p.Close()
		var tracker signature.Tracker
		_, err = capture.Read(ctx, p, func(f capture.Frame) error {
			f.Data = f.Data[:min(signature.SnapLen, len(f.Data))]
			packet, ok := source.PacketFromFrame(f)
			if !ok {
				result.Skipped++
				return nil
			}
			result.Inspected++
			tracker.Inspect(rules, packet, f.VLAN, time.Unix(0, f.NS), func(h signature.Hit) { result.BySID[h.SID]++ })
			return nil
		})
		if err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
