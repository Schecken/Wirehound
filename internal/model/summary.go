package model

import (
	"errors"
	"net/netip"
	"time"
)

var ErrDataset = errors.New("unknown dataset")

type Filter struct {
	Network                                                                        string
	GuestPrefix                                                                    netip.Prefix
	Scope, Client, Country, Domain, Service, Protocol, Direction, Search, Category string
	Dataset                                                                        string
	From, To                                                                       *time.Time
}

// Overview matches the closed object in contracts/openapi.json.
type Overview struct {
	Dataset   string `json:"dataset"`
	Basis     string `json:"basis"`
	Coverage  string `json:"coverage"`
	Upload    string `json:"upload_bytes"`
	Download  string `json:"download_bytes"`
	Total     string `json:"total_bytes"`
	Unknown   string `json:"unknown_domain_bytes"`
	Unlocated string `json:"unlocated_bytes"`
}

type AlertReview struct {
	CanHide                                                     bool
	Headline, NextStep, Client, Scope                           string
	Routine                                                     bool
	Peer                                                        string
	RelatedRules                                                []string
	ID, State, Version, Brief, Hint, Country, Priority, Related string
	Estimate                                                    *AppEstimate
}
type Summary struct {
	HiddenRepeats                                []Line              `json:"-"`
	AdCheck                                      AdCheck             `json:"-"`
	PreviousNS                                   *int64              `json:"-"`
	Trace                                        []EndpointSelection `json:"-"`
	Reviews                                      []AlertReview       `json:"-"`
	AlertKeys                                    []string            `json:"-"`
	AddressNotice                                string              `json:"-"`
	UnlocatedPeers                               []Line              `json:"-"`
	MapTotals                                    map[string]string   `json:"-"`
	PeerLabels                                   map[string]string   `json:"-"`
	Rates                                        [12]string          `json:"-"`
	Findings, Deliveries                         []Line
	Diagnostics, Retention                       string
	Activity, Inventory, Alerts, Timeline, Proof []Line
	Rankings                                     []Ranking
	Overview
	Internal, Unresolved, UpPackets, DownPackets                                   string
	Devices, Receipts, Settled, Provisional, Baselines, Quarantined, ClockWarnings int
	Device, Peer, First, Last                                                      string
}

type Rank struct {
	Name, Upload, Download, Total string
}
type Ranking struct {
	Title string
	Rows  []Rank
}

type Line struct{ Label, Detail, Link string }

var ErrExpired = errors.New("requested history expired")

// InboxAlertCount excludes country summaries added outside the paginated query.
func (s *Summary) InboxAlertCount() int {
	n := len(s.Alerts)
	for _, r := range s.Reviews {
		if r.Country != "" {
			n--
		}
	}
	return n
}
