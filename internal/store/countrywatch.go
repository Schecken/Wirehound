package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"wirehound/internal/intel"
	"wirehound/internal/model"
)

const countrySchema = `CREATE TABLE IF NOT EXISTS country_watch(dataset TEXT PRIMARY KEY REFERENCES dataset(id) ON DELETE CASCADE, codes TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS country_mute(dataset TEXT REFERENCES dataset(id) ON DELETE CASCADE,code TEXT,target TEXT,PRIMARY KEY(dataset,code,target)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS country_detail(dataset TEXT,id TEXT,peer TEXT,domain TEXT,PRIMARY KEY(dataset,id),FOREIGN KEY(dataset,id) REFERENCES signature(dataset,id) ON DELETE CASCADE) WITHOUT ROWID;`

func (st *Store) Countries(ctx context.Context, id string) (string, error) {
	var codes string
	err := st.reader.QueryRowContext(ctx, "SELECT coalesce((SELECT codes FROM country_watch WHERE dataset=?),'')", id).Scan(&codes)
	return codes, err
}
func (st *Store) SetCountries(ctx context.Context, id string, codes []string) error {
	if !model.ValidID(id) || len(codes) > 250 {
		return errors.New("invalid watch")
	}
	sort.Strings(codes)
	for i, c := range codes {
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' || i > 0 && codes[i-1] == c {
			return errors.New("invalid country")
		}
	}
	_, e := st.db.ExecContext(ctx, "INSERT OR REPLACE INTO country_watch VALUES(?,?)", id, strings.Join(codes, ","))
	return e
}

type countryEvent struct {
	first, last, hits                          int64
	code, scope, src, dst, proto, peer, domain string
	port                                       *uint16
}

func (w *flowWriter) watchPeer(f model.Flow, peer, dir, proto string, port *uint16) {
	if (len(w.countries) == 0 && w.endpoint.rules == nil) || dir != "upload" && dir != "download" {
		return
	}
	country, domain := "", ""
	labels := w.watchLabels
	if labels == nil {
		labels = w.labels
	}
	if labels != nil {
		country = labels.Country
		domain = labels.Domain
		if proto == "UDP" && labels.Service == "WireGuard" && labels.PeerWatch != "" && !labels.MixedHTTP {
			domain = labels.PeerWatch
		}
	}
	if w.endpoint.rules != nil {
		w.watchEndpoint(f, peer, dir, proto, watchDomain(domain), port)
	}
	if len(w.countries) == 0 {
		return
	}
	if country == "" || country == "Unlocated" {
		ip, _ := netip.ParseAddr(peer)
		country = intel.PeerCountry(ip)
	}
	if !w.countries[country] {
		return
	}
	domain = watchDomain(domain)
	if w.mutes[model.CountryMute{Code: country, Target: peer}] || domain != "" && w.mutes[model.CountryMute{Code: country, Target: domain}] {
		return
	}
	service := -1
	if port != nil {
		service = int(*port)
	}
	at := f.End.UnixNano()
	id := "packet/country/" + key(f.Scope, country, f.Src.String(), f.Dst.String(), proto, service, f.End.Unix()/300, domain)
	a := w.matches[id]
	if a == nil {
		a = &countryEvent{peer: peer, domain: domain, first: at, last: at, code: country, scope: f.Scope, src: f.Src.String(), dst: f.Dst.String(), proto: proto, port: port}
		w.matches[id] = a
	}
	a.first = min(a.first, at)
	a.last = max(a.last, at)
	a.hits++
}
func (w *flowWriter) saveWatch(ctx context.Context, dataset string) error {
	for id, a := range w.matches {
		_, err := w.tx.ExecContext(ctx, `INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 VALUES(?,?,?,?,?,?,9900023,1,?,3,'alert','observed',?,?,?,?)
 ON CONFLICT(dataset,id) DO UPDATE SET hits=signature.hits+excluded.hits,first_ns=min(signature.first_ns,excluded.first_ns),at=max(signature.at,excluded.at)`, dataset, id, a.last, a.scope, a.src, a.dst, "Country watch · "+a.code, a.hits, a.first, a.proto, a.port)
		if err != nil {
			return err
		}
		if _, err = w.tx.ExecContext(ctx, "INSERT OR IGNORE INTO country_detail VALUES(?,?,?,?)", dataset, id, a.peer, a.domain); err != nil {
			return err
		}
	}
	return nil
}
func (w *flowWriter) loadWatch(ctx context.Context, tx *sql.Tx, id string) error {
	var raw string
	err := tx.QueryRowContext(ctx, "SELECT coalesce((SELECT codes FROM country_watch WHERE dataset=?),'')", id).Scan(&raw)
	if err != nil || raw == "" {
		return err
	}
	w.countries = map[string]bool{}
	for _, c := range strings.Split(raw, ",") {
		w.countries[c] = true
	}
	w.matches = map[string]*countryEvent{}
	mutes, err := readMutes(ctx, tx, id)
	if err != nil {
		return err
	}
	w.mutes = make(map[model.CountryMute]bool, len(mutes))
	for _, m := range mutes {
		w.mutes[m] = true
	}
	return nil
}
