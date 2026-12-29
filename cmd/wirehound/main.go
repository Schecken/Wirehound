package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/delivery"
	"wirehound/internal/heavy"
	"wirehound/internal/httpapi"
	"wirehound/internal/intel"
	"wirehound/internal/model"
	"wirehound/internal/passive"
	"wirehound/internal/plugins"
	"wirehound/internal/policy"
	"wirehound/internal/signature"
	"wirehound/internal/source"
	"wirehound/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wirehound:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	cmd := "serve"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "dashboard-verifier":
		return httpapi.PasswordVerifier(os.Stdin, os.Stdout)
	case "keygen", "sign", "sign-directory", "verify", "setup":
		return operator(cmd, args, os.Stdin, os.Stdout)
	case "check-rules":
		return checkRules(ctx, args)
	case "version":
		fmt.Println("Wirehound 1.0.0")
		return nil
	case "backup", "restore", "resume-delivery", "ring", "record", "pin", "unpin", "doctor", "serve", "config", "import", "open", "receive", "monitor", "eve", "evidence", "compact", "rules", "dispatch", "retry", "action":
	default:
		return errors.New("usage: wirehound [serve|doctor|config check|open|import|receive|monitor|check-rules|evidence|eve|compact|rules|action|dispatch|retry|record|ring|pin|unpin|backup|restore|resume-delivery|setup|keygen|sign|sign-directory|verify|version]")
	}
	if cmd == "config" {
		if len(args) == 0 || args[0] != "check" {
			return errors.New("expected config check")
		}
		args = args[1:]
	}
	var o config.Options
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Wirehound 1.0.0 · offline traffic accounting")
		fmt.Fprintln(flags.Output(), "Usage: wirehound [serve|doctor|config check|open|import|receive|monitor|check-rules|evidence|eve|compact|rules|action|dispatch|retry|record|ring|pin|unpin|backup|restore|resume-delivery|setup|keygen|sign|sign-directory|verify|version] [options]")
		fmt.Fprintln(flags.Output(), "Import: wirehound import --dataset ID --local-cidr CIDR file.ndjson")
		flags.PrintDefaults()
	}
	flags.StringVar(&o.Profile, "profile", "", "lite, medium or heavy")
	flags.StringVar(&o.File, "config", "", "TOML overrides")
	flags.StringVar(&o.Listen, "listen", "", "loopback IP:port")
	flags.BoolVar(&o.RequireEncryptedStorage, "require-encrypted-storage", false, "require unlocked LUKS or GELI for history and backups (Linux lab: 6% more time with AES acceleration, 29% without)")
	flags.StringVar(&o.DataDir, "data-dir", "", "dedicated storage directory")
	var gzipDatabaseBytes int64
	if cmd == "restore" {
		flags.Func("gzip-database-bytes", "read wirehound.db.gz and require this exact uncompressed byte count", func(value string) error {
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value || gzipDatabaseBytes != 0 {
				return errors.New("provide one positive decimal byte count")
			}
			gzipDatabaseBytes = n
			return nil
		})
	}
	role := flags.String("role", "admin", "local session role: view, inspect, export or admin")
	allowExport := flags.Bool("allow-ring-export", false, "permit authenticated exports of selected recording frames")
	var dataset string
	interval := flags.Duration("segment", time.Minute, "event-time rotation interval")
	files := flags.Int("files", 1024, "maximum closed segments")
	send := flags.Bool("deliver", false, "enable configured live delivery in receive mode")
	policyFile := flags.String("policy", "", "local policy and route JSON")
	item := flags.String("id", "", "finding or delivery ID")
	state := flags.String("state", "", "finding state")
	until := flags.Duration("for", time.Hour, "suppression duration")

	apply := flags.Bool("apply", false, "commit policy or retention changes, or enable explicit dispatch")
	scope := flags.String("scope", "lan", "observation scope")
	evePort := flags.Int("eve-syslog-port", 0, "local Suricata alert input on 127.0.0.1 UDP (off by default)")
	evePath := flags.String("eve-metadata", "", "optional absolute local EVE file for live HTTP/TLS names")
	appsDPI := flags.Bool("apps-ndpi", false, "limit plugins to Applications and sampled nDPI (2 KiB)")
	appsOnly := flags.Bool("apps-only", false, "limit plugin access to Applications and selective metadata copies")
	pluginDir := flags.String("plugin-dir", "", "offline Wirehound plugin catalog, Heavy direct monitor only")
	engineDir := flags.String("engine-dir", "", "private Heavy engine bundle, direct monitor only")
	packetRules := flags.Bool("packet-rules", false, "allow offline Suricata packet rules in monitor mode (2048-byte inspection limit)")
	iface := flags.String("interface", "", "single Ethernet LAN interface for direct monitoring")
	uid := flags.Int("uid", 0, "unprivileged monitor account UID")
	gid := flags.Int("gid", 0, "unprivileged monitor account GID")
	exporter := flags.String("exporter", "", "permitted NetFlow sender IP")
	udp := flags.String("udp", "127.0.0.1:2055", "NetFlow bind IP:port")
	sourceID := flags.Uint("source-id", 0, "NetFlow v9 source ID")
	guestDevice := flags.String("guest-interface", "", "additional FreeBSD LAN interface")
	guestNetwork := flags.String("guest-cidr", "", "additional private IPv4 network")
	var guest netip.Prefix
	var nets []netip.Prefix
	if cmd == "compact" || cmd == "rules" {
		flags.StringVar(&dataset, "dataset", "", "dataset ID")
	}
	if cmd == "import" || cmd == "open" || cmd == "receive" || cmd == "monitor" || cmd == "eve" || cmd == "evidence" {
		flags.StringVar(&dataset, "dataset", "", "matching dataset ID")
		flags.Func("local-cidr", "local network (repeatable)", func(v string) error {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return err
			}
			nets = append(nets, p.Masked())
			return nil
		})
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *evePort != 0 && ((cmd != "monitor" && cmd != "receive") || !model.ValidID(*scope) || !model.ValidID(dataset) || *evePort < 1024 || *evePort > 65535) {
		return errors.New("--eve-syslog-port needs monitor or receive, a valid dataset and scope, and port 1024 to 65535")
	}
	if *pluginDir == "bundled" {
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		*pluginDir = filepath.Join(filepath.Dir(exe), "plugins")
		if info, e := os.Lstat(*pluginDir); e != nil || !info.IsDir() {
			return errors.New("bundled plugins require the Heavy archive with its plugins directory")
		}
	}
	if *evePath != "" && (cmd != "monitor" || !filepath.IsAbs(*evePath)) {
		return errors.New("--eve-metadata requires monitor and an absolute local path")
	}
	if *appsDPI && (*appsOnly || *pluginDir == "" || *packetRules || *engineDir != "") {
		return errors.New("--apps-ndpi requires a dedicated plugin directory and no other inspection mode")
	}
	if *appsOnly && *pluginDir == "" {
		return errors.New("--apps-only requires --plugin-dir")
	}
	if *pluginDir != "" && (cmd != "monitor" || *packetRules || *engineDir != "" || !filepath.IsAbs(*pluginDir)) {
		return errors.New("--plugin-dir requires an absolute catalog path and a direct monitor without legacy packet flags")
	}
	if *engineDir != "" && (!*packetRules || cmd != "monitor" || !filepath.IsAbs(*engineDir)) {
		return errors.New("--engine-dir requires an absolute path, monitor and --packet-rules")
	}
	if *packetRules && cmd != "monitor" {
		return errors.New("--packet-rules requires direct monitor mode")
	}
	if cmd == "backup" || cmd == "restore" {
		if flags.NArg() != 1 || o.DataDir == "" {
			return errors.New("provide --data-dir and a backup directory")
		}
	} else if cmd == "record" {
		if flags.NArg() != 1 {
			return errors.New("provide a capture or - for stdin")
		}
	} else if cmd == "monitor" {
		if flags.NArg() != 0 || !model.ValidID(dataset) || !model.ValidID(*scope) || len(nets) < 1 || len(nets) > 64 || *iface == "" || *exporter != "" || *send {
			return errors.New("monitor requires interface, service UID/GID, dataset and local CIDR without exporter or delivery")
		}
	} else if cmd == "receive" {
		if flags.NArg() != 0 || dataset == "" || len(nets) < 1 || len(nets) > 64 || *sourceID > 1<<32-1 || *scope == "" {
			return errors.New("receive requires dataset, scope, exporter and local CIDR")
		}
	} else if cmd == "eve" || cmd == "evidence" {
		if flags.NArg() != 1 || dataset == "" {
			return errors.New("provide --dataset ID file.ndjson")
		}
	} else if cmd == "import" || cmd == "open" {
		if flags.NArg() != 1 || dataset == "" || len(nets) == 0 {
			return errors.New("usage: open|import --dataset ID --local-cidr CIDR file")
		}
	} else if flags.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	var reader source.HeaderReader
	if cmd == "monitor" {
		snap := 96
		if *pluginDir != "" && !*appsOnly && !config.Router {
			snap = heavy.Snap
			if *appsDPI {
				snap = 2048
			}
		}
		if *packetRules {
			snap = signature.SnapLen
			if *engineDir != "" {
				snap = heavy.Snap
			}
		}
		var device source.HeaderReader
		var err error
		if *guestDevice != "" || *guestNetwork != "" {
			guest, err = netip.ParsePrefix(*guestNetwork)
			if err != nil || !guest.Addr().Is4() || !guest.Addr().IsPrivate() || guest.Bits() < 16 || guest.Bits() > 30 || *guestDevice == *iface || !model.ValidID(*guestDevice) {
				return errors.New("expected distinct guest interface and private IPv4 prefix")
			}
			guest = guest.Masked()
			for _, n := range nets {
				if guest.Overlaps(n) {
					return errors.New("guest network overlaps primary")
				}
			}
			device, err = source.OpenPair(*iface, *guestDevice, *uid, *gid, snap, *appsOnly || *appsDPI || config.Router && *pluginDir != "")
		} else {
			device, err = source.OpenDevice(*iface, *uid, *gid, snap, *appsOnly || *appsDPI)
		}
		if err != nil {
			return err
		}
		defer device.Close()
		reader = device
	}
	s, err := config.Load(o)
	if err != nil {
		return err
	}
	s.Role = *role
	if !s.Inspect() && *role != "view" {
		return errors.New("invalid session role")
	}
	s.AllowRingExport = *allowExport && s.Export()
	if cmd == "doctor" || cmd == "config" {
		free, err := config.FreeBytes(s.DataDir)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"settings": s, "features": s.Features(), "sources": "offline by default, receiver opt-in",
			"clock": "system, quality unverified", "directory": "writable or creatable",
			"free_bytes": fmt.Sprint(free),
		})
	}
	switch cmd {
	case "record", "ring", "pin", "unpin":
		return recording(ctx, cmd, s, flags, *item, *interval, *files)
	}
	if cmd == "restore" {
		if gzipDatabaseBytes > 0 {
			return store.RestoreGzip(ctx, flags.Arg(0), s, gzipDatabaseBytes)
		}
		return store.Restore(ctx, flags.Arg(0), s)
	}
	var rules policy.Config
	if cmd == "dispatch" || cmd == "rules" || *policyFile != "" {
		rules, err = policy.Load(*policyFile)
		if err != nil {
			return err
		}
	}
	if cmd == "backup" {
		if _, e := os.Stat(filepath.Join(s.DataDir, "wirehound.db")); e != nil {
			return e
		}
	}
	if cmd == "monitor" {
		s.GuestPrefix = guest
		s.MonitorInterface = *iface
	}
	// Store.Open takes its own settings copy and restores the daily book.
	// The dashboard and the collector must agree on the dataset from startup.
	if cmd == "monitor" || cmd == "receive" {
		s.ReceiverDataset = dataset
	}
	s.EVEPort, s.EVEScope = *evePort, *scope
	st, err := store.Open(ctx, s)
	if err != nil {
		return err
	}
	if cmd == "monitor" {
		if *packetRules && *engineDir == "" {
			s.PacketRules, err = signature.Open(s.DataDir, nets)
			if err != nil {
				return errors.Join(err, st.Close())
			}
		}
		s.Directory, err = intel.Open(s.DataDir)
		if err != nil {
			return errors.Join(err, st.Close())
		}
		m := source.Monitor{GuestPrefix: guest, Directory: s.Directory, Rules: s.PacketRules, Reader: reader, Dataset: dataset, Interface: *iface, Scope: *scope, Limit: min(8192, s.Limits.Records, s.Limits.MiB*512)}
		m.CheckAdFields = st.CheckAdFields
		if *evePath != "" {
			info, e := os.Lstat(*evePath)
			if e != nil || !info.Mode().IsRegular() {
				return errors.Join(errors.New("EVE metadata file unavailable"), st.Close())
			}
			m.EVE = &passive.EVE{}
			worker, cancel := context.WithCancel(ctx)
			defer cancel()
			go m.EVE.Watch(worker, *evePath)
		}
		if !*packetRules && *pluginDir == "" {
			// Keep signed directory labels, without exposing the optional HTTP matcher.
			m.Directory = struct{ passive.Directory }{s.Directory}
		}
		if *pluginDir != "" {
			if !config.Router && s.Profile != "heavy" {
				return errors.Join(errors.New("plugins require the heavy profile"), st.Close())
			}
			var pm *plugins.Manager
			if config.Router {
				if *appsOnly || *appsDPI {
					return errors.Join(errors.New("choose plugins in router settings"), st.Close())
				}
				pm, err = plugins.OpenRouter(*pluginDir, s.DataDir, nets, s.Directory, st.LiveAlerts(dataset, *scope))
			} else {
				pm, err = plugins.OpenRestricted(*pluginDir, s.DataDir, nets, s.Directory, st.LiveAlerts(dataset, *scope), *appsOnly, *appsDPI)
			}
			if err != nil {
				return errors.Join(err, st.Close())
			}
			s.Plugins = pm
			m.Directory = pm
			if *appsOnly || *appsDPI {
				defer pm.Close()
			} else {
				s.Heavy = pm
				m.Inspector = pm
			}
		}
		if *engineDir != "" {
			if s.Profile != "heavy" {
				return errors.Join(errors.New("private engine requires the heavy profile"), st.Close())
			}
			private, err := heavy.Open(*engineDir, s.DataDir, nets, st.LiveAlerts(dataset, *scope))
			if err != nil {
				return errors.Join(err, st.Close())
			}
			s.Heavy = private
			m.Inspector = private
		}
		return receive(ctx, s, m, "", nets, st, rules, false)
	}
	if cmd == "receive" {
		if *send && st.DeliveryReady() != nil {
			return errors.Join(store.ErrPaused, st.Close())
		}
		n := source.NetFlow{Dataset: dataset, Scope: *scope, Exporter: *exporter, SourceID: uint32(*sourceID)}
		if *send && len(rules.Rules) == 0 {
			return errors.Join(errors.New("--deliver requires --policy with rules"), st.Close())
		}
		return receive(ctx, s, &n, *udp, nets, st, rules, *send)
	}
	if cmd == "eve" || cmd == "evidence" {
		count, e := st.Evidence(ctx, flags.Arg(0), dataset, *scope, cmd == "eve")
		if e == nil {
			fmt.Println("Processed", count)
		}
		return errors.Join(e, st.Close())
	}
	if cmd == "compact" {
		r, e := st.Compact(ctx, dataset, *apply)
		if e == nil {
			e = json.NewEncoder(os.Stdout).Encode(r)
		}
		return errors.Join(e, st.Close())
	}
	switch cmd {
	case "backup":
		var selected *policy.Config
		if *policyFile != "" {
			selected = &rules
		}
		return errors.Join(st.Backup(ctx, flags.Arg(0), selected), st.Close())
	case "resume-delivery":
		n, e := st.Review(ctx, *apply)
		if e == nil {
			fmt.Println("Pending or leased deliveries", n, "resumed", *apply)
		}
		return errors.Join(e, st.Close())
	case "rules":
		p, e := st.Evaluate(ctx, dataset, rules, *apply)
		if e == nil {
			e = json.NewEncoder(os.Stdout).Encode(p)
		}
		return errors.Join(e, st.Close())
	case "action":
		now := time.Now()
		return errors.Join(st.Action(ctx, *item, *state, now, now.Add(*until)), st.Close())
	case "retry":
		return errors.Join(st.Retry(ctx, *item, time.Now()), st.Close())
	case "dispatch":
		if !*apply {
			return errors.Join(errors.New("dispatch requires --apply to contact configured providers"), st.Close())
		}
		for i := 0; i < 64; i++ {
			ok, e := st.Dispatch(ctx, rules, time.Now(), delivery.HTTP{})
			if e != nil || !ok {
				return errors.Join(e, st.Close())
			}
		}
		return st.Close()
	}
	if cmd == "open" {
		result, e := st.OpenCapture(ctx, flags.Arg(0), dataset, nets)
		if e == nil {
			e = json.NewEncoder(os.Stdout).Encode(result)
		}
		return errors.Join(e, st.Close())
	}
	if cmd == "import" {
		importer := source.Importer{Sink: st, Settings: s, Now: time.Now}
		result, err := importer.Run(ctx, flags.Arg(0), dataset, nets)
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(result)
		}
		return errors.Join(err, st.Close())
	}
	return errors.Join(httpapi.Serve(ctx, s, st, os.Stdout), st.Close())
}
