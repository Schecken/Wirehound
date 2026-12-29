package model

type CountryMute struct{ Code, Target string }
type AppEstimate struct{ Name, Confidence, Reason string }
type CountryEvent struct {
	Estimate                                                        *AppEstimate `json:",omitempty"`
	Related                                                         []string     `json:",omitempty"`
	Operator                                                        string       `json:",omitempty"`
	ID, First, Last, Scope, Src, Dst, Peer, Domain, Protocol, State string
	Port                                                            *uint16
	Hits                                                            int64
}
type CountryPage struct {
	Events []CountryEvent
	Mutes  []CountryMute
	Next   string
}

// CountryGroups describes one review state within a bounded country sample.
// A match is an observation. The counts below are neither sessions nor bytes.
type CountryGroups struct {
	First, Last                      string
	Records, Clients, Peers          int
	Hits, RepeatHits, UnresolvedHits int64
	Limited                          bool
	Groups                           []CountryGroup
}

type CountryGroup struct {
	Scope, Client, Peer, Domain, Protocol string
	CurrentName                           string `json:",omitempty"`
	Port                                  *uint16
	Service, Provider, Category           string
	Windows                               int
	SentHits, ReceivedHits, RepeatHits    int64
	PreviouslyReviewed                    bool
	Baseline                              *CountryBaseline `json:",omitempty"`
	Pattern                               *CountryPattern  `json:",omitempty"`
	Records                               []CountryMatch
}

// CountryPattern lets a browser remember an Inbox choice without storing
// addresses or device labels. Proof covers only the displayed sample unless
// a single device can be corroborated throughout it. These are comparison
// keys, never permissions to mute, review or trust a destination.
type CountryPattern struct {
	Address, Route, Proof string
	Site                  string `json:",omitempty"`
	Comparable            bool
	Previous              string `json:",omitempty"`
}

// CountryBaseline compares the country, not the route, with the daily history
// of one device. Day is the UTC midnight (Unix seconds) of the newest match.
type CountryBaseline struct {
	Day        int64
	Days, Seen int
}

type CountryMatch struct {
	ID, First, Last, State string
	Received               bool
	Hits                   int64
}
