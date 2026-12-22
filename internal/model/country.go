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
