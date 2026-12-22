package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"wirehound/internal/config"
	"wirehound/internal/delivery"
	"wirehound/internal/httpapi"
	"wirehound/internal/model"
	"wirehound/internal/policy"
	"wirehound/internal/source"
	"wirehound/internal/store"
)

// A buffered invalidation coalesces bursts. Committed observations remain
// available for replay even if shutdown interrupts a policy run.
type receiver struct {
	*store.Store
	changed chan struct{}
}

func (r receiver) FeedHealth(ctx context.Context, id string, stats source.FeedStats) error {
	if err := r.Store.FeedHealth(ctx, id, stats); err != nil {
		return err
	}
	select {
	case r.changed <- struct{}{}:
	default:
	}
	return nil
}
func (r receiver) work(ctx context.Context, id string, c policy.Config, send bool) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	dirty := true
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.changed:
			dirty = true
		case <-ticker.C:
			if dirty {
				_, e := r.Evaluate(ctx, id, c, true)
				if e != nil && !errors.Is(e, store.ErrNoEvents) && ctx.Err() == nil {
					return fmt.Errorf("policy evaluation: %w", e)
				}
				dirty = false
			}
			if send {
				if _, e := r.Dispatch(ctx, c, time.Now(), delivery.HTTP{}); e != nil && ctx.Err() == nil {
					return e
				}
			}
		}
	}
}

type liveSource interface {
	Receive(context.Context, string, []netip.Prefix, source.ReceiverSink) error
}

func receive(ctx context.Context, s config.Settings, n liveSource, udp string, nets []netip.Prefix, st *store.Store, c policy.Config, send bool) error {

	s.LocalNetworks = nets
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 6)
	var eve *source.LocalEVE
	if s.EVEPort != 0 {
		var err error
		eve, err = source.ListenEVE(s.EVEPort)
		if err != nil {
			if s.Heavy != nil {
				s.Heavy.Close()
			}
			return errors.Join(err, st.Close())
		}
		s.EVEStatus = eve.Status
	}
	r := receiver{st, make(chan struct{}, 1)}
	go func() { done <- n.Receive(child, udp, nets, r); cancel() }()
	workers := 1
	if endpoint := os.Getenv("WIREHOUND_WEBHOOK"); config.Router && endpoint != "" && s.MonitorInterface != "" {
		n := st.NewNotifier(endpoint)
		s.Notifier = n
		workers++
		go func() { n.Run(child, delivery.HTTP{}); done <- nil }()
	}
	if eve != nil {
		workers++
		go func() { done <- eve.Run(child, st.ExternalAlerts(s.ReceiverDataset, s.EVEScope)); cancel() }()
	}
	if s.MonitorInterface != "" {
		workers++
		go func() {
			defer func() { done <- nil }()
			st.HistoryWorker(child, s.ReceiverDataset)
		}()
		// Prime the existing bounded minute ring once, yielding between slices.
		// Interactive readers share progress with the warmup.
		workers++
		go func() {
			defer func() { done <- nil }()
			tick := time.NewTicker(750 * time.Millisecond)
			defer tick.Stop()
			q := model.LocalQuery{Filter: model.Filter{Dataset: s.ReceiverDataset}}
		prime:
			for i := 0; i < 100; i++ {
				select {
				case <-child.Done():
					return
				case now := <-tick.C:
					h, err := st.Inspector(child, q, "hour", now.UTC())
					if err != nil || !h.Pending {
						break prime
					}
				}
			}
			// Give the capture writer time to flush the last batch of a minute.
			for {
				tick.Reset(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + 4*time.Second)))
				select {
				case <-child.Done():
					return
				case now := <-tick.C:
					work, stop := context.WithTimeout(child, 400*time.Millisecond)
					_ = st.WarmMinute(work, s.ReceiverDataset, now)
					stop()
				}
			}
		}()
		var next time.Time
		workers++
		go func() {
			defer cancel()
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-child.Done():
					done <- nil
					return
				case now := <-tick.C:
					if now.Before(next) {
						continue
					}
					report, e := st.Maintain(child, s.ReceiverDataset, now)
					if e != nil {
						done <- e
						return
					}
					next = now.Add(15 * time.Second)
					if report.Budget <= 32<<20 {
						next = now.Add(4 * time.Second)
					}
					if report.Pressure && report.Budget > 32<<20 || report.Rows >= 256 || report.Alerts >= 2048 {
						next = now.Add(time.Second)
					}
				}
			}
		}()
	}
	if len(c.Rules) > 0 {
		workers++
		go func() { done <- r.work(child, s.ReceiverDataset, c, send); cancel() }()
	}
	err := httpapi.Serve(child, s, st, os.Stdout)
	cancel()
	for range workers {
		if e := <-done; !errors.Is(e, context.Canceled) {
			err = errors.Join(err, e)
		}
	}
	if s.Heavy != nil {
		s.Heavy.Close()
	}
	return errors.Join(err, st.Close())
}
