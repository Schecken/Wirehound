package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"wirehound/internal/model"
)

type addressWatch struct {
	current atomic.Pointer[watchedDevices]
}
type watchedDevices struct {
	names map[string]string
	// Only accessed while holding the sole SQLite writer connection.
	stable map[string]string
}

// WatchNames receives a fresh immutable snapshot on startup and after a saved edit.
func (st *Store) WatchNames(names map[string]string) {
	st.watch.current.Store(&watchedDevices{names: names})
}

// Compare at most one observation per address per accepted batch. A lone
// different frame, a broadcast or a delayed observation cannot raise an alert.
func (st *Store) checkAddresses(ctx context.Context, tx *sql.Tx, dataset string, hosts map[rosterID]model.LocalHost) error {
	watch := st.watch.current.Load()
	if watch == nil {
		return nil
	}
	if watch.stable == nil {
		// Discard baselines for deleted names on the next live batch. Only
		// keep keys that are still in the bounded shared workspace.
		keys := make([]string, 0, len(watch.names))
		for key := range watch.names {
			keys = append(keys, key)
		}
		raw, err := json.Marshal(keys)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM named_address WHERE dataset=? AND key NOT IN (SELECT value FROM json_each(?))", dataset, string(raw)); err != nil {
			return err
		}
		watch.stable = make(map[string]string)
	}
	if len(watch.names) == 0 {
		return nil
	}
	for _, h := range hosts {
		if h.MAC == "" {
			continue
		}
		key := model.AddressKey(dataset, h.Scope, h.Address)
		name := watch.names[key]
		if name == "" || watch.stable[key] == h.MAC {
			continue
		}
		mac, err := net.ParseMAC(h.MAC)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
			continue
		}
		seen := mac.String()
		delete(watch.stable, key)
		at := h.LastSeen.UnixNano()
		var base, pending string
		var stamp int64
		err = tx.QueryRowContext(ctx, "SELECT mac,candidate,stamp FROM named_address WHERE dataset=? AND key=?", dataset, key).Scan(&base, &pending, &stamp)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			base = seen
		case err != nil:
			return err
		case at <= stamp:
			continue
		case base == seen:
			if pending == "" {
				// Cache only baselines read back from a previous committed transaction.
				watch.stable[key] = seen
				continue
			}
			pending = ""
		case pending != seen || at-stamp > int64(5*time.Minute):
			pending = seen
		case at-stamp < int64(time.Second):
			continue
		default:
			// Group flapping within the hour and keep the latest transition visible.
			id := fmt.Sprintf("packet/mac/%s/%d", key, at/int64(time.Hour))
			title := fmt.Sprintf("MAC changed · %s · %s → %s", name, base, seen)
			_, err = tx.ExecContext(ctx, `INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,first_ns)
    VALUES(?,?,?,?,?,?,0,1,?,2,'observe','address change',?)
    ON CONFLICT(dataset,id) DO UPDATE SET title=excluded.title,at=excluded.at,hits=signature.hits+1`, dataset, id, at, h.Scope, h.Address, h.Address, title, at)
			if err != nil {
				return err
			}
			base, pending = seen, ""
		}
		if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO named_address(dataset,key,mac,candidate,stamp) VALUES(?,?,?,?,?)", dataset, key, base, pending, at); err != nil {
			return err
		}
	}
	return nil
}
