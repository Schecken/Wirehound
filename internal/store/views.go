package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/model"
)

func dimensions(f model.Filter, prefix string) (string, []any) {
	var sql string
	var args []any
	for _, field := range [][2]string{{"scope", f.Scope}, {"country", f.Country}, {"domain", f.Domain}, {"service", f.Service}, {"proto", f.Protocol}, {"direction", f.Direction}, {"category", f.Category}} {
		if field[0] == "domain" && (strings.Contains(f.Domain, "*") || strings.HasPrefix(f.Domain, ".")) {
			pattern := strings.ToLower(f.Domain)
			if strings.HasPrefix(pattern, ".") {
				pattern = "*" + pattern
			}
			pattern = strings.NewReplacer("[", "[[]", "?", "[?]").Replace(pattern)
			sql += " AND " + prefix + "domain!='Unknown' AND lower(" + prefix + "domain) GLOB ?"
			args = append(args, pattern)
			continue
		}
		if field[1] != "" {
			sql += " AND " + prefix + field[0] + "=?"
			args = append(args, field[1])
		}
	}
	// Guest monitoring accepts private IPv4 /16 through /30. Match the
	// accounting endpoint once, even for traffic between the two LANs.
	if f.Network != "" {
		p := f.GuestPrefix.Masked()
		if !p.Addr().Is4() || p.Bits() < 16 || p.Bits() > 30 || (f.Network != "main" && f.Network != "guest") {
			return " AND 0", nil
		}
		octets := p.Addr().As4()
		base := fmt.Sprintf("%d.%d.", octets[0], octets[1])
		part := 2
		if p.Bits() >= 24 {
			base += fmt.Sprintf("%d.", octets[2])
			part++
		}
		col := prefix + "local_addr"
		sql += " AND " + prefix + "direction!='unknown' AND "
		if f.Network == "main" {
			sql += "NOT "
		}
		sql += "(" + col + " GLOB ?"
		args = append(args, base+"*")
		// SQLite integer conversion stops at the next dot.
		if n := p.Bits() % 8; n != 0 {
			lo := int(octets[part])
			sql += " AND CAST(substr(" + col + ",?) AS INTEGER) BETWEEN ? AND ?"
			args = append(args, len(base)+1, lo, lo+(1<<(8-n))-1)
		}
		sql += ")"
	}
	if f.Client != "" {
		sql += " AND (" + prefix + "local_addr=? OR " + prefix + "identity=?)"
		args = append(args, f.Client, f.Client)
	}
	if ip, err := netip.ParseAddr(f.Search); err == nil && ip.Zone() == "" {
		sql += " AND (" + prefix + "local_addr=? OR " + prefix + "peer=?)"
		args = append(args, ip.String(), ip.String())
	} else if f.Search != "" {
		var parts []string
		for _, col := range []string{"local_addr", "peer", "identity", "domain", "service", "fingerprint", "category", "tag"} {
			parts = append(parts, "instr(lower("+prefix+col+"),lower(?))>0")
			args = append(args, f.Search)
		}
		sql += " AND (" + strings.Join(parts, " OR ") + ")"
	}
	return sql, args
}

// Match only a single observed hostname for the same endpoints, scope and
// minute in this filtered sample. Hints never enter accounting or detection.
type traceKey struct {
	scope, client, peer string
	minute              int64
}

func traceHints(activity []model.Line, keys []traceKey, observed map[traceKey]string) {
	for i, k := range keys {
		if i >= len(activity) {
			break
		}
		line := &activity[i]
		pos := strings.LastIndex(line.Detail, " · ")
		if pos < 0 || !strings.HasSuffix(line.Detail[:pos], " · Unknown") {
			continue
		}
		hint := ""
		service := line.Detail[pos+len(" · "):]
		if name := observed[k]; name != "" {
			hint = "Possible " + name
			if identified(service) {
				hint += " · " + service
			}
		} else if ip, e := netip.ParseAddr(k.peer); e == nil && !identified(service) {
			if owner := appdb.Provider(ip); owner != "" {
				hint = "Network " + owner
			}
		}
		if hint != "" {
			line.Detail = line.Detail[:pos] + " · " + hint
		}
	}
}

func panels(ctx context.Context, tx *sql.Tx, s *model.Summary, f model.Filter, table, where string, args []any, inbox bool) error {
	if err := tracePanels(ctx, tx, s, table, where, args, true); err != nil {
		return err
	}
	mode := "all"
	if inbox {
		mode = "open"
	}
	return alertPanels(ctx, tx, s, f, inbox, mode, 0)
}

func tracePanels(ctx context.Context, tx *sql.Tx, s *model.Summary, table, where string, args []any, inventory bool) error {
	seen := map[string]bool{}
	observed := map[traceKey]string{}
	var keys []traceKey
	for _, panel := range []struct {
		dst  *[]model.Line
		stmt string
	}{
		{&s.Inventory, `SELECT DISTINCT coalesce(nullif(identity,''),local_addr),scope||' · '||local_addr||' '||tag||' '||fingerprint,local_addr FROM ` + table + where + " ORDER BY 1,2 LIMIT 100"},
		{&s.Activity, `SELECT local_addr||' ↔ '||peer, strftime('%Y-%m-%d %H:%M:%S',end_ns/1000000000,'unixepoch')||' UTC · '||direction||' · '||bytes_decimal||' B · '||` + protocolLayer + `||' · '||domain||' · '||service,peer,domain,service,coalesce(fingerprint,''),local_addr,scope,end_ns FROM ` + table + where + " ORDER BY end_ns DESC,obs LIMIT 512"},
		{&s.Proof, `SELECT kind||' · '||label, method||' · confidence '||confidence||'% · '||scope||' '||client||' '||peer||' · '||datetime(start/1000000000,'unixepoch')||' – '||datetime(stop/1000000000,'unixepoch')||' UTC','' FROM evidence e WHERE EXISTS(SELECT 1 FROM ` + table + where + ` AND e.dataset=traffic.dataset AND e.scope=traffic.scope AND (e.client='' OR e.client=traffic.local_addr) AND (e.peer='' OR e.peer=traffic.peer) AND e.start<=traffic.end_ns AND e.stop>traffic.end_ns) ORDER BY start DESC LIMIT 50`},
	} {
		if !inventory && panel.dst == &s.Inventory {
			continue
		}
		if !inventory && panel.dst == &s.Proof && len(s.Activity) == 0 {
			continue
		}
		rows, e := tx.QueryContext(ctx, panel.stmt, args...)
		if e != nil {
			return e
		}
		for rows.Next() {
			var v model.Line
			var k traceKey
			var ns int64
			var domain, service, note, client string
			fields := []any{&v.Label, &v.Detail, &v.Link}
			if panel.dst == &s.Activity {
				fields = append(fields, &domain, &service, &note, &client, &k.scope, &ns)
			}
			if e = rows.Scan(fields...); e != nil {
				rows.Close()
				return e
			}
			if panel.dst == &s.Activity && len(s.Proof) < 50 {
				method, confidence := identification(note, service, domain)
				if method != "Unknown" {
					label := domain
					if label == "" || label == "Unknown" {
						label = service
					} else if identified(service) && service != domain {
						label += " · " + service
					}
					info := confidence + " · " + method + " · " + client + " ↔ " + v.Link
					if !seen[label+info] {
						seen[label+info] = true
						s.Proof = append(s.Proof, model.Line{Label: label, Detail: info})
					}
				}
			}
			if panel.dst == &s.Activity {
				k.client, k.peer = client, v.Link
				k.minute = ns / 60000000000
				if identified(domain) {
					if prior, ok := observed[k]; ok && prior != domain {
						observed[k] = ""
					} else {
						observed[k] = domain
					}
				}
				if len(keys) >= 100 {
					continue
				}
				keys = append(keys, k)
				s.Trace = append(s.Trace, model.EndpointSelection{Client: client, Peer: v.Link, Scope: k.scope, At: time.Unix(0, ns).UTC().Format(time.RFC3339Nano)})
			}
			*panel.dst = append(*panel.dst, v)
		}
		if e = rows.Err(); e != nil {
			return e
		}
		rows.Close()
	}
	traceHints(s.Activity, keys, observed)
	return nil
}

func alertPanels(ctx context.Context, tx *sql.Tx, s *model.Summary, f model.Filter, inbox bool, mode string, offset int) error {
	var recentChange int64
	if inbox {
		if f.From != nil {
			recentChange = f.From.Add(time.Minute - 24*time.Hour).UnixNano()
		}
		f = model.Filter{Dataset: f.Dataset}
	}
	findingWhere, reviewWhere := "", ""
	if mode == "open" {
		findingWhere = " AND state='open'"
		reviewWhere = " AND r.state IS NULL AND q.token IS NULL"
	}
	if mode == "history" {
		findingWhere = " AND state!='open'"
		reviewWhere = " AND (r.state IS NOT NULL OR q.token IS NOT NULL)"
		if offset == 0 {
			if err := hiddenRepeats(ctx, tx, s, f.Dataset); err != nil {
				return err
			}
		}
	}
	for _, report := range []struct {
		dst  *[]model.Line
		stmt string
	}{
		{&s.Findings, "SELECT reason||CASE WHEN state='open' THEN '' ELSE ' · '||state END,device||' → '||peer||CASE WHEN hits>1 THEN ' · '||hits||' events' ELSE '' END||' · '||datetime(last_ns/1000000000,'unixepoch')||' UTC',id FROM finding WHERE dataset=? AND last_ns>=? AND first_ns<?" + findingWhere + " ORDER BY last_ns DESC,id LIMIT 100 OFFSET " + fmt.Sprint(offset)},
		{&s.Deliveries, "SELECT route||' · '||state,mode||' · '||count||' events · attempts '||tries||' '||last_error,id FROM outbox WHERE dataset=? AND created>=? AND created<? ORDER BY created DESC LIMIT 100"},
	} {
		lo, hi := int64(-1<<63), int64(1<<63-1)
		if f.From != nil {
			lo = f.From.UnixNano()
		}
		if f.To != nil {
			hi = f.To.UnixNano()
		}
		if report.dst == &s.Deliveries && mode == "history" {
			continue
		}
		rows, e := tx.QueryContext(ctx, report.stmt, f.Dataset, lo, hi)
		if e != nil {
			return e
		}
		for rows.Next() {
			var v model.Line
			if e = rows.Scan(&v.Label, &v.Detail, &v.Link); e != nil {
				rows.Close()
				return e
			}
			*report.dst = append(*report.dst, v)
		}
		if e = rows.Err(); e != nil {
			return e
		}
		rows.Close()
	}
	alertWhere := " WHERE a.dataset=?" + reviewWhere
	vals := []any{f.Dataset}
	if f.From != nil {
		alertWhere += " AND a.at>=?"
		vals = append(vals, f.From.UnixNano())
	}
	if f.To != nil {
		alertWhere += " AND coalesce(first_ns,a.at)<?"
		vals = append(vals, f.To.UnixNano())
	}
	if f.Scope != "" {
		alertWhere += " AND scope=?"
		vals = append(vals, f.Scope)
	}
	if f.Client != "" {
		alertWhere += " AND (src=? OR dst=?)"
		vals = append(vals, f.Client, f.Client)
	}
	if f.Search != "" {
		alertWhere += " AND instr(lower(src||dst||title),lower(?))>0"
		vals = append(vals, f.Search)
	}
	if mode == "open" || mode == "history" {
		if offset == 0 {
			if err := countryCards(ctx, tx, s, f.Dataset, alertWhere, vals, mode); err != nil {
				return err
			}
		}
		alertWhere += " AND a.id NOT GLOB 'packet/country/*'"
	}
	rows, e := tx.QueryContext(ctx, "SELECT CASE WHEN a.id LIKE 'packet/behavior/%' THEN title WHEN a.id LIKE 'packet/external/%' THEN 'External IDS · '||title WHEN a.id LIKE 'packet/suricata/%' THEN 'Suricata · '||title WHEN a.id LIKE 'packet/%' THEN 'Wirehound · '||title ELSE title END,src,dst,rule,revision,severity,action,verdict,a.at,a.hits,coalesce(first_ns,a.at),transport,service_port,a.id LIKE 'packet/mac/%',a.id,"+alertState+",coalesce(a.scope,''),("+quietKey+") IS NOT NULL"+watchJoin+quietJoin+alertWhere+" ORDER BY a.at DESC,a.id LIMIT 100 OFFSET ?", append(vals, offset)...)
	if e != nil {
		return e
	}
	defer rows.Close()
	type candidate struct {
		index int
		event model.CountryEvent
	}
	var candidates []candidate
	var signals []incidentSignal
	for rows.Next() {
		var title, src, dst, action, verdict string
		var rule, rev, sev, at, hits, first int64
		var transport string
		var port sql.NullInt64
		var changed, canHide bool
		var alertID, state, scope string
		if e = rows.Scan(&title, &src, &dst, &rule, &rev, &sev, &action, &verdict, &at, &hits, &first, &transport, &port, &changed, &alertID, &state, &scope, &canHide); e != nil {
			return e
		}
		review := model.AlertReview{CanHide: canHide && state != "hidden", ID: alertID, State: state, Version: fmt.Sprintf("%d/%d", at, hits)}
		if changed {
			alertID = ""
		}
		s.AlertKeys = append(s.AlertKeys, alertID)
		if verdict == "" {
			verdict = "unknown"
		}
		stamp := func(ns int64) string { return time.Unix(0, ns).UTC().Format(time.RFC3339Nano) }
		label := stamp(at)
		if hits > 1 {
			label = fmt.Sprintf("%d matches · first %s · last %s", hits, stamp(first), stamp(at))
			if f.From != nil && first < f.From.UnixNano() || f.To != nil && at >= f.To.UnixNano() {
				label += " · full group across time boundary"
			}
		}
		if transport != "" {
			label += " · " + transport
		}
		if port.Valid {
			label += fmt.Sprintf(" · destination port %d", port.Int64)
		}
		review.Brief = label + " · " + src
		if !changed {
			if strings.HasPrefix(alertID, "packet/behavior/") {
				review.Brief += " ↔ " + dst
			} else {
				review.Brief += " → " + dst
			}
		}
		review.Priority = "Review"
		switch {
		case sev == 1:
			review.Priority = "High priority"
		case strings.HasPrefix(alertID, "packet/behavior/") || changed:
			review.Priority = "Information"
		}
		review.Hint = alertExplanation(review.ID, rule, rev, action, verdict)
		describeNotice(&review, rule, rev, src, dst, scope)
		display := title
		if review.Headline != "" {
			display = review.Headline
		}
		if !changed && rule > 0 && src != "" {
			if dst != "" && scope != "" && !strings.HasPrefix(alertID, "packet/upload/") && rule != returning && rule != spike && rule != 9900044 {
				signals = append(signals, incidentSignal{len(s.Reviews), scope, state, src, dst, display, at, rule})
			}
			groupLabel := title
			// These rules measure the sender across peers. Amounts and
			// example destinations can change with every observation.
			if scope != "" && (strings.HasPrefix(alertID, "packet/upload/") ||
				(rule == spike && strings.HasPrefix(alertID, "packet/behavior/"))) {
				groupLabel = fmt.Sprintf("%s/%d", strings.SplitN(alertID, "/", 3)[1], rev)
			}
			// The measured interval in a keepalive title can drift between
			// days. Fold only the same local address and the same peer.
			if rule == 9900043 && strings.HasPrefix(alertID, "packet/behavior/") && dst != "" && scope != "" {
				groupLabel = "cadence/" + dst
			}
			review.Related = fmt.Sprintf("%s/%s/%d/%s/%s/%s", scope, src, rule, state, review.Priority, groupLabel)
		}
		if inbox && len(candidates) < 5 && !changed && scope != "" {
			client, _ := netip.ParseAddr(src)
			peer, _ := netip.ParseAddr(dst)
			if client.IsPrivate() && peer.IsGlobalUnicast() && !peer.IsPrivate() {
				candidates = append(candidates, candidate{len(s.Reviews), model.CountryEvent{Scope: scope, Src: src, Dst: dst, Peer: dst, Last: stamp(at)}})
			}
		}
		s.Reviews = append(s.Reviews, review)
		if changed {
			if inbox && state == "open" && at >= recentChange && s.AddressNotice == "" {
				s.AddressNotice = "MAC changed at " + src + " · Saved name kept"
			}
			s.Alerts = append(s.Alerts, model.Line{Label: title, Link: src, Detail: label + " · " + src + " · Check DHCP leases or private Wi-Fi addresses. Name kept."})
			continue
		}
		s.Alerts = append(s.Alerts, model.Line{Label: title, Link: src, Detail: fmt.Sprintf("%s · %s → %s · SID %d rev %d · severity %d · action %s · verdict %s", label, src, dst, rule, rev, sev, action, verdict)})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	linkIncidents(s.Reviews, signals)
	var lookup appLookup
	for _, c := range candidates {
		s.Reviews[c.index].Peer = c.event.Peer
		s.Reviews[c.index].Estimate = lookup.estimate(ctx, tx, f.Dataset, c.event)
	}
	return nil
}

// Signals arrive newest first. Anchor the window at the newest match so
// recurring events cannot chain unrelated episodes together across the day.
type incidentSignal struct {
	index                         int
	scope, state, src, dst, title string
	at, rule                      int64
}

func linkIncidents(reviews []model.AlertReview, signals []incidentSignal) {
	type pair struct{ scope, state, a, b string }
	type cluster struct {
		first incidentSignal
		rules map[int64]bool
	}
	groups := map[pair]*cluster{}
	for _, v := range signals {
		k := pair{v.scope, v.state, min(v.src, v.dst), max(v.src, v.dst)}
		g := groups[k]
		if g == nil || g.first.at-v.at > int64(10*time.Minute) {
			groups[k] = &cluster{v, map[int64]bool{v.rule: true}}
			continue
		}
		if g.rules[v.rule] {
			continue
		}
		g.rules[v.rule] = true
		r := &reviews[g.first.index]
		r.RelatedRules = append(r.RelatedRules, v.title)
	}
}

func alertExplanation(id string, rule, revision int64, action, verdict string) string {
	switch {
	case strings.HasPrefix(id, "packet/mac/"):
		return "The MAC address changed. Check the DHCP lease before renaming this device."
	case strings.HasPrefix(id, "packet/behavior/"):
		switch rule {
		case 9900041:
			if revision >= 2 {
				return "At least 4 KB sent to one internet address on port 22 since midnight UTC or the last restart, whichever was later. This port was quiet yesterday."
			}
			return "At least 4 KB exchanged on port 22, which was quiet yesterday."
		case 9900042:
			return "At least 1 MB with a country absent yesterday. Check the app and hosting provider."
		case 9900043:
			return "The timing repeats. It does not tell us what was sent or why."
		case 9900044:
			return "The configured traffic budget was reached. No traffic was blocked."
		case destination:
			if revision >= 2 {
				return "Unseen by this device in 24 h. Sent at least 50 MB and 3× its usual upload, more than it received."
			}
			return "At least 10 MB in 5 minutes with a destination unseen on this device in the previous 24 hours."
		case newApp:
			if revision >= 2 {
				return "This service was absent in the previous 24 hours. A website can use it without installing an app."
			}
			return "The device exchanged at least 2 MB. A website or background service can trigger this without an app install."
		case returning:
			if revision >= 2 {
				return "Unusually large upload after six hours without observed activity. The address is one example."
			}
			return "At least 20 MB in 5 minutes after 6 quiet hours. The address shown is one example."
		case spike:
			return "At least 50 MB uploaded in 5 minutes, five times the usual volume or more. The address shown is one example."
		}
	case strings.HasPrefix(id, "packet/upload/"):
		return "At least 50 MB sent to public addresses on TCP port 22 in 60 seconds. SSH is possible."
	case strings.HasPrefix(id, "packet/country/"):
		return "The peer’s estimated location matches your country watch."
	}
	outcome := verdict
	if outcome == "" || outcome == "unknown" || outcome == "observed" {
		outcome = action
	}
	if outcome == "" || outcome == "alert" {
		return fmt.Sprintf("Rule %d matched. No block reported.", rule)
	}
	return fmt.Sprintf("Rule %d · %s", rule, outcome)
}

// Investigation reads only the requested transfer and evidence rows. It never
// computes network totals, device rankings or alert counts.
func (st *Store) Investigation(ctx context.Context, f model.Filter) (s model.Summary, err error) {
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	s.Dataset = f.Dataset
	var expired int64
	err = tx.QueryRowContext(ctx, "SELECT coalesce(r.expired_until,0) FROM dataset d LEFT JOIN retention r ON d.id=r.dataset WHERE d.id=?", f.Dataset).Scan(&expired)
	if err == sql.ErrNoRows {
		return s, model.ErrDataset
	}
	if err != nil {
		return s, err
	}
	if f.To != nil && f.To.UnixNano() <= expired {
		return s, model.ErrExpired
	}
	table, err := trafficSource(ctx, tx, f)
	if err != nil {
		return s, err
	}
	where := " WHERE dataset=?"
	args := []any{f.Dataset}
	if f.From != nil {
		where += " AND end_ns>=?"
		args = append(args, f.From.UnixNano())
	}
	if f.To != nil {
		where += " AND end_ns<?"
		args = append(args, f.To.UnixNano())
	}
	extra, more := dimensions(f, "")
	if f.From != nil {
		// Two reverse index seeks skip gaps without discarding sparse matches.
		err = tx.QueryRowContext(ctx, `SELECT max(t) FROM (
 SELECT max(end_ns) AS t FROM contribution WHERE dataset=?1 AND end_ns<?2
 UNION ALL SELECT max(end_ns) FROM rollup WHERE dataset=?1 AND end_ns<?2)`, f.Dataset, f.From.UnixNano()).Scan(&s.PreviousNS)
		if err != nil {
			return s, err
		}
	}
	if spans, ok := st.addresses.windows(f); ok {
		if len(spans) == 0 {
			return s, nil
		}
		table = addressSource(table, spans)
		where = " WHERE dataset=?1"
		args = args[:1]
	}
	err = tracePanels(ctx, tx, &s, table, where+extra, append(args, more...), false)
	return s, err
}

// Keep the recorded signature intact. Only local rules get a plain-language
// interpretation. Imported rules can share a number with a built-in rule.
func describeNotice(r *model.AlertReview, rule, revision int64, src, dst, scope string) {
	if strings.HasPrefix(r.ID, "packet/upload/") {
		r.Client, r.Scope = src, scope
		r.Headline = "Large upload on port 22 · possible remote file transfer"
		r.NextStep = "Check for a backup or file transfer at this time. If none was planned, review remote access on this device."
		return
	}
	if !strings.HasPrefix(r.ID, "packet/behavior/") {
		return
	}
	r.Client, r.Scope = src, scope
	switch rule {
	case 9900043:
		r.Routine = true
		r.Headline = "Periodic messages to " + dst
		if a, err := netip.ParseAddr(dst); err == nil && a.Unmap().IsMulticast() {
			r.Headline = "Multicast messages to " + dst
			r.Hint = "This address reaches a group of devices. It does not identify an internet service."
			switch dst {
			case "224.0.0.22":
				r.Headline = "Local network check-in · likely IGMP"
				r.Hint = "Devices use this address to tell the router which local traffic they want to receive. This is not evidence of an internet upload."
			case "224.0.0.251", "224.0.0.252", "ff02::fb", "ff02::1:3":
				r.Headline = "Likely local device discovery"
				r.Hint = "Devices use this local address to look up names or services nearby."
			}
			r.NextStep = "No action needed for this pattern alone."
		}
	case 9900042:
		r.Routine = true
		r.Hint = "A service used a country not seen yesterday. Hosting locations can change."
	case 9900041:
		r.NextStep = "Check whether someone started a remote session or backup on this device."
	case spike, returning, destination, newApp:
		if rule != spike && revision < 2 {
			r.Routine = true
			r.Hint += " The total includes downloads."
		} else {
			r.NextStep = "Check for a backup, sync, or file you shared at this time. If none fits, review the device’s recent apps."
		}
	case 9900044:
		r.NextStep = "Check which devices used the most data before adjusting your budget."
	}
	if r.Priority == "High priority" {
		r.Routine = false
	}
}
