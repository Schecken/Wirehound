package model

// ProviderChange is a current-day review suggestion. It has no bearing
// on inbox counts, alert delivery or historical review state.
type ProviderChange struct {
	Key, IP, Scope       string
	Day                  int64
	Count, Typical, Days int
}

// ProviderDay summarises one device's existing listed traffic. It never
// contributes to accounting. An absent day is a gap, not a measured zero.
type ProviderDay struct {
	Day                 int64
	Total, Named        uint64
	Comparable, Limited bool
	Providers           []ProviderTotal
}

type ProviderTotal struct {
	Name        string
	Total       uint64
	Sent        *uint64  `json:",omitempty"`
	First, Last int64    `json:",omitempty"`
	Fields      []string `json:",omitempty"`
}

// SavedPrivacy is the optional compact part of a closed daily report.
// Key links only a corroborated device on this address in this dataset.
// The long-term copy never contains Fields, hosts or request values.
type SavedPrivacy struct {
	Key       string `json:",omitempty"`
	Scope, IP string
	ProviderDay
}

type WatchTally struct {
	Code                     string
	Hits, Clock, First, Last int64
}
