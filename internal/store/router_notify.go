package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"time"
	"wirehound/internal/delivery"
	"wirehound/internal/policy"
)

// RouterNotifier keeps a single retryable count, never a second alert log.
// An operator provisions the private destination outside the LAN dashboard.
type RouterNotifier struct {
	mu         sync.Mutex
	st         *Store
	route      policy.Route
	last       time.Time
	status     string
	generation uint64
}

func (st *Store) NewNotifier(endpoint string) *RouterNotifier {
	return &RouterNotifier{st: st, route: policy.Route{Channel: "webhook", URL: endpoint}}
}

func (n *RouterNotifier) Notification(change string, now time.Time) (bool, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if change == "off" {
		n.generation++
		n.last = time.Time{}
		n.status = ""
	}
	if (change == "on" || change == "ntfy") && n.last.IsZero() {
		n.route.Channel = "webhook"
		if change == "ntfy" {
			n.route.Channel = "ntfy"
		}
		n.generation++
		n.last = now
		n.status = "Waiting for new alerts"
	}
	if !n.last.IsZero() && n.route.Channel == "ntfy" {
		return true, "ntfy · " + n.status
	}
	return !n.last.IsZero(), n.status
}

func (n *RouterNotifier) Run(ctx context.Context, d Destination) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			n.send(ctx, d, now)
		}
	}
}
func (n *RouterNotifier) send(ctx context.Context, d Destination, now time.Time) {
	n.mu.Lock()
	start, g, route := n.last, n.generation, n.route
	n.mu.Unlock()
	end := now.Add(-10 * time.Second)
	if start.IsZero() || !end.After(start) {
		return
	}
	id := n.st.settings.ReceiverDataset
	var count, severity int
	err := n.st.DeliveryReady()
	if err == nil {
		err = n.st.reader.QueryRowContext(ctx, "SELECT count(*),coalesce(min(severity),0) FROM signature a"+quietJoin+" WHERE q.token IS NULL AND a.dataset=? AND at>? AND at<=?", id, start.UnixNano(), end.UnixNano()).Scan(&count, &severity)
	}
	n.mu.Lock()
	if g != n.generation {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	if err == nil && count > 0 {
		key := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(id, start.UnixNano()))))
		_, err = d.Send(ctx, route, delivery.Message{Key: key, Mode: "digest", Count: count, Severity: severity})
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if g != n.generation {
		return
	}
	if err != nil {
		n.status = "Delivery unavailable · retrying"
		return
	}
	n.last = end
	if count > 0 {
		n.status = fmt.Sprintf("Last sent %s UTC · %d alerts", now.UTC().Format("15:04"), count)
	}
}
