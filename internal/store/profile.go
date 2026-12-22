package store

import (
	"context"
	"database/sql"
	"errors"
	"math/big"
	"strings"
	"time"
	"wirehound/internal/model"
)

// Limit labels and state independently of the number of services, devices or
// observations. Port hints never identify browsing or assign a service.
func profileType(category, service, domain string, port int) string {
	// Known service and media host hints apply only to uncategorized rows.
	if category == "" || category == "Unknown" {
		switch service {
		case "YouTube", "Netflix", "Twitch", "Prime Video", "Disney+":
			return "Streaming"
		}
		if strings.HasSuffix(domain, ".googlevideo.com") || strings.HasSuffix(domain, ".nflxvideo.net") {
			return "Streaming"
		}
	}
	switch category {
	case "Video", "Streaming":
		return "Streaming"
	case "Music", "Gaming", "Storage", "Messaging", "Social", "Updates", "Meetings", "Email", "Smart home", "Network", "AI", "Development", "Apps", "Media", "Browsing", "Web":
		return category
	}
	switch port {
	case 80, 443, 8080, 8443:
		return "Other web ports"
	}
	return "Other"
}

// Profile the selected Internet traffic before pagination. Use only complete
// one-second intervals with retained detail, never expand minute rollups.
func profile(ctx context.Context, tx *sql.Tx, table, where string, args []any, q model.LocalQuery) (*model.TrafficProfile, error) {
	end := q.ProfileEnd.Truncate(time.Second)
	start := end.Add(-time.Minute)
	if q.From != nil && start.Before(*q.From) {
		start = q.From.Truncate(time.Second)
		if start.Before(*q.From) {
			start = start.Add(time.Second)
		}
	}
	seconds := int(end.Sub(start) / time.Second)
	if seconds < 1 {
		return nil, nil
	}
	sqlText := "SELECT end_ns,category,service,domain,coalesce(port,-1),direction,bytes_decimal,packets_decimal,source='summary'," + protocolLayer + " FROM " + table + where + " AND direction IN ('download','upload') AND end_ns>=? AND end_ns<? LIMIT 50001"
	rows, err := tx.QueryContext(ctx, sqlText, append(args, start.UnixNano(), end.UnixNano())...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := &model.TrafficProfile{Start: start, Seconds: seconds, Tracks: map[string]*model.ProfileTrack{}}
	var n big.Int
	totals := map[string]*profileCounter{}
	for rows.Next() {
		var at int64
		var category, service, domain, dir, size, packets string
		var port int
		var summary bool
		var proto string
		if err = rows.Scan(&at, &category, &service, &domain, &port, &dir, &size, &packets, &summary, &proto); err != nil {
			return nil, err
		}
		if summary || result.Records == 50000 {
			return nil, nil
		}
		if err := addProfile(totals, seconds, int((at-start.UnixNano())/int64(time.Second)), profileType(category, service, domain, port), proto, dir, size, packets, &n); err != nil {
			return nil, err
		}
		result.Records++
	}
	result.Tracks = tracks(totals, false)
	result.Protocols = tracks(totals, true)
	return result, rows.Err()
}

type profileCounter struct {
	down, up []big.Int
	packets  big.Int
}

func tracks(totals map[string]*profileCounter, protocols bool) map[string]*model.ProfileTrack {
	out := map[string]*model.ProfileTrack{}
	decimal := func(values []big.Int) []string {
		bins := make([]string, len(values))
		for i, v := range values {
			if v.Sign() > 0 {
				bins[i] = v.String()
			}
		}
		return bins
	}
	for label, t := range totals {
		if strings.HasPrefix(label, "@") != protocols {
			continue
		}
		out[strings.TrimPrefix(label, "@")] = &model.ProfileTrack{Download: decimal(t.down), Upload: decimal(t.up), Packets: t.packets.String()}
	}
	return out
}

func addProfile(totals map[string]*profileCounter, seconds, i int, kind, proto, dir, size, packets string, n *big.Int) error {
	var count big.Int
	if _, ok := n.SetString(size, 10); !ok || n.Sign() < 0 {
		return errors.New("invalid profile bytes")
	}
	if _, ok := count.SetString(packets, 10); !ok || count.Sign() < 0 {
		return errors.New("invalid profile packets")
	}
	for _, label := range []string{kind, "@" + proto} {
		t := totals[label]
		if t == nil {
			if len(totals) >= 63 && strings.HasPrefix(label, "@") {
				label = "@Other"
				t = totals[label]
			}
			if t == nil {
				t = &profileCounter{down: make([]big.Int, seconds), up: make([]big.Int, seconds)}
				totals[label] = t
			}
		}
		series := t.down
		if dir == "upload" {
			series = t.up
		}
		series[i].Add(&series[i], n)
		t.packets.Add(&t.packets, &count)
	}
	return nil
}
