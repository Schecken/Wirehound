package model

import "time"

// EndpointQuery identifies one selected observation. History is contextual
// and never contributes bytes to the original flow or the alert.
type EndpointQuery struct {
	Dataset, Scope, Client, Peer string
	At                           time.Time
}
type EndpointClue struct {
	Domain, Service, Method string
	Count                   int
}
type EndpointReport struct {
	Peer, Operator, Reputation, LookupKey string
	Nearby                                []EndpointClue
	History                               []EndpointClue
	Devices                               []string
	First, Last                           *time.Time
	Upload, Download                      string
	Samples, Named, Intervals             int
	Limited                               bool
	Seen                                  bool
}

type EndpointSelection struct {
	Peer   string `json:"peer"`
	Client string `json:"client"`
	Scope  string `json:"scope"`
	At     string `json:"at"`
}
