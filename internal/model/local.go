package model

import "time"

// LocalQuery keeps the selected scoped endpoint separate from accounting filters.
// The receiving endpoint of an internal transfer can be selected too.
type LocalQuery struct {
	DiagramAt, ProfileEnd time.Time
	Filter
	Layout                             string
	Focus, Zone, Peer                  string
	HostOffset, PeerOffset, FlowOffset int
	RemoteOnly, Inspect                bool
}

const HostPage = 64
const FlowPage = 50

type ProfileTrack struct {
	Download, Upload []string
	Packets          string
}
type TrafficProfile struct {
	Summarized       bool                     `json:",omitempty"`
	Protocols        map[string]*ProfileTrack `json:",omitempty"`
	BinSeconds       int                      `json:",omitempty"`
	Start            time.Time
	Seconds, Records int
	Tracks           map[string]*ProfileTrack
}

// A transient observed endpoint, never a verified device or profile ID.
type Tunnel struct {
	Role                  string `json:",omitempty"`
	Scope, Local, Address string
	Port                  uint16
	LastSeen, Until       time.Time
}
type LocalSnapshot struct {
	InternetSummary                 bool            `json:",omitempty"`
	WireGuard                       []Tunnel        `json:",omitempty"`
	MoreTunnels                     bool            `json:",omitempty"`
	Profile                         *TrafficProfile `json:",omitempty"`
	AsOf                            time.Time
	Usage                           *LocalUsage `json:",omitempty"`
	Live                            bool
	Hosts                           []LocalHost
	Flows                           []LocalFlow
	Peers                           []LocalPeer
	MoreHosts, MorePeers, MoreFlows bool
}
type LocalHost struct {
	Subnet                               string `json:",omitempty"`
	Alias                                string `json:",omitempty"`
	Manufacturer                         string `json:",omitempty"`
	Address, Scope, Name, Icon, Evidence string
	RecentApps                           []string `json:",omitempty"`
	LegacyKey                            string   `json:",omitempty"`
	AddressKey                           string   `json:",omitempty"`
	IconKey                              string
	Manual, Hardware                     bool
	MAC                                  string      `json:"-"`
	MixedHardware                        bool        `json:"-"`
	Usage                                *LocalUsage `json:",omitempty"`
	LastSeen                             time.Time
	Active                               bool
}
type LocalFlow struct {
	Method, Confidence                        string `json:",omitempty"`
	FromName                                  string `json:",omitempty"`
	ToName                                    string `json:",omitempty"`
	ProfileType                               string `json:",omitempty"`
	Country                                   string
	ApplicationProtocol                       string
	Provider                                  string      `json:",omitempty"`
	Evidence                                  string      `json:",omitempty"`
	Activity                                  string      `json:",omitempty"`
	Frame                                     *LocalFrame `json:",omitempty"`
	From, To, Scope, Direction, Protocol      string
	Port                                      *uint16
	Bytes, Packets, Domain, Service, Category string
	End                                       time.Time
	Summary                                   bool
}

type LocalFrame struct {
	Number               int
	Device, Conversation string
}

// Out and In are last observations for the same scoped address pair.
// They are deliberately not a claim about session state or initiation.
type LocalPeer struct {
	ObservedName          string `json:",omitempty"`
	Shared                bool   `json:",omitempty"`
	Scope, Local, Address string
	Internal              bool
	LastSeen              time.Time
	Out, In               *time.Time
	Hint                  string
}

// Totals include the complete interval. Sites contains the largest groups
// and an explicit remainder when the displayed list has reached its limit.
type Gap struct {
	Destination, Bytes string
	Provider           string `json:",omitempty"`
}
type LocalUsage struct {
	Identified              string `json:",omitempty"`
	UnmatchedDomain         string `json:",omitempty"`
	ProtocolOnly            string `json:",omitempty"`
	NoLabel                 string `json:",omitempty"`
	Gaps                    []Gap  `json:",omitempty"`
	Partial                 bool   `json:",omitempty"`
	Upload, Download, Total string
	Sites                   []LocalSite
}
type LocalSite struct {
	Evidence                                 string `json:",omitempty"`
	Icon                                     string `json:",omitempty"`
	Domain, Service, Upload, Download, Total string
	Other                                    bool
}

// AdContacts is a subset of device traffic to listed names, never extra bytes.
type AdContacts struct {
	Domains, ProviderCount  int
	Upload, Download, Total string
	Top                     []AdContact
	Providers               []AdProvider
}
type AdContact struct {
	Domain, Category, Provider string
	Purpose                    string `json:",omitempty"`
	Upload, Download, Total    string
}
type AdProvider struct {
	Provider                string
	Destinations            []AdContact `json:",omitempty"`
	Domains                 int
	Categories, TopDomains  []string
	Upload, Download, Total string
}

// AdCheck covers the same retained Internet observations as the usage total.
// Decimal byte counts are absent on paths without the corresponding detail.
type AdCheck struct {
	AdContacts     *AdContacts `json:",omitempty"`
	AdCheckedBytes string      `json:",omitempty"`
	HostnameBytes  string      `json:",omitempty"`
	WireGuardBytes string      `json:",omitempty"`
	WireGuardNamed string      `json:",omitempty"`
}

// InspectorHistory is a point-in-time Internet breakdown. Empty bins have no
// observations and are not measurements of zero throughput.
type InspectorHistory struct {
	AdCheck
	ProbableProviders *ProviderEstimates `json:",omitempty"`
	Report            *Summary           `json:"-"`
	Compact           bool               `json:",omitempty"`
	ResolutionMinutes int                `json:",omitempty"`
	Rounded           bool               `json:",omitempty"`
	MissingDetail     bool               `json:",omitempty"`

	Profile                        *TrafficProfile `json:",omitempty"`
	Connections                    []LocalFlow     `json:",omitempty"`
	Start, End                     time.Time
	ScannedMinutes                 int `json:",omitempty"`
	Pending, Limited               bool
	ObservedMinutes, WindowMinutes int
	Usage                          *LocalUsage
	Bins, Peers                    []Rank
}

type NearbyAlert struct {
	At        time.Time
	Title, ID string
}
type AlertEvidence struct {
	Nearby   []NearbyAlert `json:",omitempty"`
	Baseline *DailyDevice  `json:",omitempty"`

	Event   *AlertAnchor       `json:",omitempty"`
	Context *EndpointSelection `json:",omitempty"`
	Match   string
	Flows   []LocalFlow
	More    bool
}

// HistoryStats describes derived records, never a promise of future retention.
type HistoryStats struct {
	BehaviorMinutes, BehaviorReady               int `json:",omitempty"`
	ExternalIDS                                  string
	Budget, Used, Limit, Charged                 int64
	Oldest, Latest, Minutes, QuarterHours, Hours int64
}

type AlertAnchor struct {
	RecordedName, Kind         string
	At                         time.Time
	Rule, Revision             int
	Scope, Source, Destination string
}
