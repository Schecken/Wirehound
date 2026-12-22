package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"golang.org/x/sys/unix"
	"os"
	"time"
	"wirehound/internal/capture"
	"wirehound/internal/config"
)

func recording(ctx context.Context, cmd string, s config.Settings, args *flag.FlagSet, id string, interval time.Duration, files int) error {
	ring := capture.NewRing(s)
	enc := json.NewEncoder(os.Stdout)
	switch cmd {
	case "ring":
		m, e := ring.List()
		if e != nil {
			return e
		}
		return enc.Encode(m)
	case "pin", "unpin":
		return ring.Pin(id, cmd == "pin")
	}
	ring.Interval = interval
	ring.Files = files
	var f *os.File
	if args.Arg(0) == "-" {
		f = os.Stdin
	} else {
		var err error
		f, err = os.OpenFile(args.Arg(0), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Size() > capture.MaxFile {
			return errors.New("expected a regular capture up to 1 GiB or - for stdin")
		}
	}
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	stats, e := ring.Record(ctx, f)
	return errors.Join(e, enc.Encode(stats))
}
