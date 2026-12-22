// Package source streams immutable, bounded snapshots of local NDJSON files.
package source

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"wirehound/internal/config"
	"wirehound/internal/model"
	"wirehound/internal/passive"
)

const MaxLine = 64 << 10

type Position struct{ Offset, Line int64 }
type Batch struct {
	Labels          []passive.Labels
	Alerts          []PacketAlert
	Live            bool
	Dataset, Digest string
	Networks        []netip.Prefix
	Start, Next     Position
	Flows           []model.Flow
}
type Stats struct{ Accepted, Duplicates, Provisional, Baselines, Quarantined int }
type Sink interface {
	Resume(context.Context, string, string, []netip.Prefix) (Position, error)
	Commit(context.Context, Batch) (Stats, error)
}
type Importer struct {
	Sink     Sink
	Settings config.Settings
	Now      func() time.Time
}

// Snapshot once so a concurrent edit cannot attach different rows to a digest.
func (i Importer) Run(ctx context.Context, path, dataset string, nets []netip.Prefix) (Stats, error) {
	var total Stats
	if !model.ValidID(dataset) || len(nets) == 0 || len(nets) > 64 {
		return total, errors.New("provide --dataset and 1–64 --local-cidr values")
	}
	for _, p := range nets {
		if !p.IsValid() || p != p.Masked() {
			return total, errors.New("use canonical local CIDRs")
		}
	}
	input, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return total, err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return total, err
	}
	limit := min(int64(i.Settings.History.Metadata)<<18, 64<<20)
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > limit {
		return total, fmt.Errorf("expected a regular NDJSON file of 1–%d bytes", limit)
	}
	if err = config.Reserve(i.Settings.DataDir, info.Size()); err != nil {
		return total, err
	}
	tmp, err := os.CreateTemp(i.Settings.DataDir, ".import-*")
	if err != nil {
		return total, err
	}
	defer tmp.Close()
	if err = os.Remove(tmp.Name()); err != nil {
		return total, err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(input, limit+1))
	if err != nil {
		return total, err
	}
	if n != info.Size() {
		return total, errors.New("input changed during snapshot")
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	pos, err := i.Sink.Resume(ctx, dataset, digest, nets)
	if err != nil {
		return total, err
	}
	if pos.Offset > n {
		return total, errors.New("checkpoint beyond end of file")
	}
	if _, err = tmp.Seek(pos.Offset, io.SeekStart); err != nil {
		return total, err
	}
	r := bufio.NewReaderSize(tmp, MaxLine+1)
	for pos.Offset < n {
		batch := Batch{Dataset: dataset, Digest: digest, Networks: nets, Start: pos}
		deadline := i.Now().Add(250 * time.Millisecond)
		for pos.Offset < n && len(batch.Flows) < min(i.Settings.Limits.Records, 128) {
			if err = ctx.Err(); err != nil {
				return total, err
			}
			raw, e := r.ReadSlice('\n')
			if len(raw) > MaxLine || e == bufio.ErrBufferFull {
				return total, fmt.Errorf("line %d exceeds 64 KiB", pos.Line)
			}
			if e != nil && e != io.EOF {
				return total, fmt.Errorf("line %d: %w", pos.Line, e)
			}
			f, e := model.Decode(raw, dataset)
			if e != nil {
				return total, fmt.Errorf("line %d: %w", pos.Line, e)
			}
			batch.Flows = append(batch.Flows, f)
			pos.Line++
			pos.Offset += int64(len(raw))
			if pos.Offset-batch.Start.Offset+MaxLine > int64(i.Settings.Limits.MiB)<<20 || !i.Now().Before(deadline) {
				break
			}
		}
		batch.Next = pos
		a, e := i.Sink.Commit(ctx, batch)
		if e != nil {
			return total, e
		}
		total.Accepted += a.Accepted
		total.Duplicates += a.Duplicates
		total.Provisional += a.Provisional
		total.Baselines += a.Baselines
		total.Quarantined += a.Quarantined
	}
	return total, nil
}
