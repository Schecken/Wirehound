package store

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"wirehound/internal/model"
)

// Sample the time index, not the raw traffic ledger. Review state can change
// later, so count both open and reviewed watches by their last observation.
func (st *Store) savedWatches(ctx context.Context, start time.Time) ([]model.WatchTally, bool) {
	rows, err := st.reader.QueryContext(ctx, `SELECT id,title,hits,at,coalesce(first_ns,at),transport,service_port
 FROM signature INDEXED BY signature_time WHERE dataset=? AND at>=? AND at<?
 ORDER BY at DESC LIMIT ?`, st.settings.ReceiverDataset, start.UnixNano(), start.AddDate(0, 0, 1).UnixNano(), countrySample+1)
	if err != nil {
		return nil, true
	}
	defer rows.Close()
	tallies := map[string]*model.WatchTally{}
	limited := false
	for i := 0; rows.Next(); i++ {
		if i == countrySample {
			limited = true
			break
		}
		var name, title, protocol string
		var at, first, hits int64
		var port *int
		if err := rows.Scan(&name, &title, &hits, &at, &first, &protocol, &port); err != nil {
			return nil, true
		}
		if !strings.HasPrefix(name, "packet/country/") {
			continue
		}
		code, ok := strings.CutPrefix(title, "Country watch · ")
		if !ok || !watchCode.MatchString(code) || hits <= 0 || first > at || first < start.UnixNano() {
			limited = true
			continue
		}
		v := tallies[code]
		if v == nil {
			if len(tallies) >= 64 {
				limited = true
				continue
			}
			v = &model.WatchTally{Code: code, First: first / 1e9, Last: at / 1e9}
			tallies[code] = v
		}
		if hits > (1<<53-1)-v.Hits {
			return nil, true
		}
		v.Hits += hits
		v.First = min(v.First, first/1e9)
		if protocol == "UDP" && port != nil && *port == 123 {
			v.Clock += hits
		}
	}
	if rows.Err() != nil {
		return nil, true
	}
	var result []model.WatchTally
	for _, v := range tallies {
		result = append(result, *v)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		return a.Code < b.Code
	})
	return result, limited
}

func validWatches(rows []model.WatchTally, stamp int64) bool {
	if len(rows) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, w := range rows {
		if seen[w.Code] || !watchCode.MatchString(w.Code) || w.Hits < 1 || w.Hits > 1<<53-1 || w.Clock < 0 || w.Clock > w.Hits ||
			w.First < stamp || w.Last < w.First || w.Last >= stamp+86400 {
			return false
		}
		seen[w.Code] = true
	}
	return true
}

// Existing traffic and ranking detail always has priority. Keep the same
// report limit and do not rewrite earlier daily archives.
func encodeReport(day model.DailyArchive) ([]byte, error) {
	raw, err := json.Marshal(day)
	if err == nil && int64(len(raw)) > archiveDayBytes {
		day.Privacy = nil
		raw, err = json.Marshal(day)
	}
	if err == nil && int64(len(raw)) > archiveDayBytes {
		day.Watches = nil
		day.WatchLimited = false
		raw, err = json.Marshal(day)
	}
	return raw, err
}

// The unprivileged monitor reads one small root-published status record.
// It has no access to the snapshots or their locations. Absent after a
// reboot until a new inventory is published, which is an unknown state.
func backupInventory(dir string, uid uint32) *model.BackupInventory {
	trusted := func(s os.FileInfo) bool {
		st, ok := s.Sys().(*syscall.Stat_t)
		return ok && st.Uid == uid && s.Mode().Perm()&0022 == 0
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || !trusted(info) {
		return nil
	}
	path := filepath.Join(dir, "backups.json")
	info, err = os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512 || !trusted(info) {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || len(raw) > 512 {
		return nil
	}
	var inv model.BackupInventory
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&inv) != nil || decoder.Decode(new(any)) != io.EOF || inv.Version != 1 ||
		inv.Backups < 1 || inv.Backups > 64 || inv.Compressed < 0 || inv.Compressed > inv.Backups ||
		inv.AsOf <= 0 || inv.AsOf > 9223372036 || inv.Bytes <= 0 || inv.Bytes > 1<<53-1 ||
		inv.OriginalBytes != nil && (*inv.OriginalBytes < inv.Bytes || *inv.OriginalBytes > 1<<53-1) {
		return nil
	}
	return &inv
}
