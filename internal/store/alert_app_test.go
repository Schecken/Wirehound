package store

import (
	"compress/zlib"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"wirehound/internal/model"
)

func TestAlertAppEvidence(t *testing.T) {
	const peer = "198.51.100.1"
	api := appClue{"198.51.100.2", "api.moomoo.com", "HTTPS"}
	prices := appClue{"198.51.100.3", "cdnquote.moomoo.com", "HTTPS"}
	quote := appClue{peer, "cdnquote.futunn.com", "HTTPS"}
	mail := appClue{peer, "mail.example.org", "Example Mail"}
	for _, tt := range []struct {
		domain      string
		clues       []appClue
		app, rating string
	}{
		{"query2.finance.yahoo.com", nil, "Yahoo Finance", "High"},
		{"cdnquote.futunn.com", nil, "Futu market data", "High"},
		{"cdnquote.futunn.com", []appClue{api, prices}, "moomoo", "Medium"},
		{"", []appClue{quote, prices, api}, "moomoo", "Medium"},
		{"", []appClue{prices, api}, "moomoo", "Low"},
		{"", []appClue{mail}, "Example Mail", "Medium"},
		{"", []appClue{api, api, api}, "", ""},
		{"", []appClue{quote, mail, prices, api}, "", ""},
		{"", []appClue{mail, {peer, "mail.example.org", "Other service"}}, "", ""},
		{"moomoo.com.example.org", []appClue{prices, api}, "", ""},
		{"", []appClue{{peer, "example.org", "HTTPS"}}, "", ""},
		{"", []appClue{prices, api, {"198.51.100.4", "www.plex.tv", "Plex"}}, "", ""},
	} {
		got := inferApp(peer, tt.domain, tt.clues)
		if tt.app == "" && got == nil {
			continue
		}
		if got == nil || got.Name != tt.app || got.Confidence != tt.rating || got.Reason == "" {
			t.Errorf("%s %v: %+v, want %s %s", tt.domain, tt.clues, got, tt.app, tt.rating)
		}
	}
}

func TestAutomaticCountryApp(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO dataset(id,local_cidrs_json,authority,basis) VALUES('lab','[]','interface/test0','ip')")
	exec(`INSERT INTO signature(dataset,id,at,scope,src,dst,rule,revision,title,severity,action,verdict,hits,first_ns,transport,service_port)
 VALUES('lab','packet/country/one',130000000000,'lan','198.51.100.1','192.0.2.1',9900023,1,'Country watch · CN',3,'alert','observed',1,130000000000,'TCP',443)`)
	exec("INSERT INTO country_detail VALUES('lab','packet/country/one','198.51.100.1','')")
	d := detailBuild{}
	for _, k := range []detailKey{
		{"lan", "192.0.2.1", "cdnquote.futunn.com", "HTTPS", "198.51.100.1"},
		{"lan", "192.0.2.1", "api.moomoo.com", "HTTPS", "198.51.100.2"},
		{"lan", "192.0.2.1", "cdnquote.moomoo.com", "HTTPS", "198.51.100.3"},
		{"guest", "192.0.2.1", "other.example.org", "Other", "198.51.100.1"},
		{"lan", "192.0.2.2", "other.example.org", "Other", "198.51.100.1"},
	} {
		d.add(120, k, "download", big.NewInt(1))
	}
	exec("INSERT INTO dashboard_minute VALUES('lab',120,'0','5')")
	exec("INSERT INTO breakdown VALUES('lab',120,?)", d[120].pack(zlib.NewWriter(io.Discard)))
	ctx := t.Context()
	card, e := st.AlertInbox(ctx, model.Filter{Dataset: "lab"}, false, false, 0)
	if e != nil || len(card.Reviews) != 1 || card.Reviews[0].Estimate == nil {
		t.Fatal(e, card.Reviews)
	}
	got := *card.Reviews[0].Estimate
	if got.Name != "moomoo" || got.Confidence != "Medium" || !strings.Contains(got.Reason, "api.moomoo.com") {
		t.Fatal(got)
	}
	p, e := st.CountryEvents(ctx, "lab", "CN", "")
	if e != nil || len(p.Events) != 1 || p.Events[0].Domain != "" || len(p.Mutes) > 0 || p.Events[0].Estimate == nil || *p.Events[0].Estimate != got {
		t.Fatal(e, p)
	}
	exec("UPDATE signature SET at=? WHERE dataset='lab'", time.Unix(180, 0).UnixNano())
	p, e = st.CountryEvents(ctx, "lab", "CN", "")
	if e != nil || len(p.Events) != 1 || p.Events[0].Estimate != nil {
		t.Fatal(e, p)
	}
}
