package model

import "encoding/json"

// Daily is derived from committed internet observations. No payloads or keys.
type Daily struct {
	Day         int64
	First, Last int64
	Partial     bool
	Devices     map[string]*DailyDevice
}
type Association struct {
	Domain, Method, Confidence string
	Last, Count                int64
	Shared                     bool
}

// NameCoverage partitions the observed bytes for one device and UTC day.
// The last five counters describe transport only, never inferred hostnames.
type NameCoverage struct {
	Observed, DNS, Recorded                     uint64
	TCP443, UDP443, OtherTCP, OtherUDP, OtherIP uint64
}

// AdDestination is a bounded subset of the same bytes as Ads. Fields
// contains only recognised field types, never values or a request target.
type AdDestination struct {
	Provider, Category, Domain, Method string
	Purpose                            string   `json:",omitempty"`
	Service                            string   `json:",omitempty"`
	Custom                             bool     `json:",omitempty"`
	Fields                             []string `json:",omitempty"`
	First, Last                        int64
	Up, Down                           uint64
}

// Visibility describes a measured subset of a device's Internet bytes.
// Each pair concerns a separate, possibly overlapping view of that sample.
// A name on a tunnel belongs to the outer connection.
type Visibility struct {
	Bytes, Named              uint64
	WireGuard, WireGuardNamed uint64
	Port443, Port443Named     uint64
	Upload, UploadNamed       uint64
	ContinuedDNS              uint64
}

// Incomplete stored intersections are unavailable, never measured zeroes.
// A bad optional sample must not prevent reading the rest of a saved day.
func (v *Visibility) UnmarshalJSON(data []byte) error {
	var fields struct {
		Bytes, Named, WireGuard, WireGuardNamed, Port443, Port443Named,
		Upload, UploadNamed, ContinuedDNS *uint64
	}
	*v = Visibility{}
	if json.Unmarshal(data, &fields) != nil || fields.Bytes == nil || fields.Named == nil ||
		fields.WireGuard == nil || fields.WireGuardNamed == nil || fields.Port443 == nil ||
		fields.Port443Named == nil || fields.Upload == nil || fields.UploadNamed == nil || fields.ContinuedDNS == nil {
		return nil
	}
	*v = Visibility{Bytes: *fields.Bytes, Named: *fields.Named, WireGuard: *fields.WireGuard,
		WireGuardNamed: *fields.WireGuardNamed, Port443: *fields.Port443, Port443Named: *fields.Port443Named,
		Upload: *fields.Upload, UploadNamed: *fields.UploadNamed, ContinuedDNS: *fields.ContinuedDNS}
	return nil
}

// SiteTraffic is an independent sample starting with role-aware collection.
// Bytes includes WireGuard. Named, Upload and the port pairs exclude it.
// No sender behind a gateway is inferred from a service or address.
type SiteTraffic struct {
	Bytes, WireGuard, WireGuardUpload uint64
	Named, Upload, UploadNamed        uint64
	TCP443, TCP443Named               uint64
	UDP443, UDP443Named               uint64
}

// A missing dimension in a saved sample is unknown. Drop only that sample
// and let the rest of the recorded day survive an incomplete optional field.
func (s *SiteTraffic) UnmarshalJSON(data []byte) error {
	*s = SiteTraffic{}
	var v struct {
		Bytes, WireGuard, WireGuardUpload, Named, Upload, UploadNamed,
		TCP443, TCP443Named, UDP443, UDP443Named *uint64
	}
	if json.Unmarshal(data, &v) == nil && v.Bytes != nil && v.WireGuard != nil &&
		v.WireGuardUpload != nil && v.Named != nil && v.Upload != nil && v.UploadNamed != nil &&
		v.TCP443 != nil && v.TCP443Named != nil && v.UDP443 != nil && v.UDP443Named != nil {
		*s = SiteTraffic{*v.Bytes, *v.WireGuard, *v.WireGuardUpload, *v.Named,
			*v.Upload, *v.UploadNamed, *v.TCP443, *v.TCP443Named, *v.UDP443, *v.UDP443Named}
	}
	return nil
}

// ProviderEstimates explains part of the unnamed web sample. These bytes
// remain unnamed. Neither endpoint names nor request data belong here.
type ProviderEstimates struct {
	Unnamed uint64
	Limited bool
	Rows    []ProviderEstimate
}

type ProviderEstimate struct {
	Provider, Confidence string
	Upload, Download     uint64
}

// Ignore incomplete optional estimates without losing the rest of a day.
// A missing direction is different from observing zero bytes.
func (p *ProviderEstimates) UnmarshalJSON(data []byte) error {
	*p = ProviderEstimates{}
	if len(data) > 16<<10 {
		return nil
	}
	var raw struct {
		Unnamed uint64
		Limited *bool
		Rows    []struct {
			Provider, Confidence string
			Upload, Download     *uint64
		}
	}
	if json.Unmarshal(data, &raw) != nil || raw.Limited == nil || raw.Rows == nil || len(raw.Rows) > MaxProviderRows {
		return nil
	}
	rows := make([]ProviderEstimate, len(raw.Rows))
	for i, r := range raw.Rows {
		if r.Upload == nil || r.Download == nil {
			return nil
		}
		rows[i] = ProviderEstimate{r.Provider, r.Confidence, *r.Upload, *r.Download}
	}
	*p = ProviderEstimates{raw.Unnamed, *raw.Limited, rows}
	return nil
}

const MaxProviderRows = 16

type DailyDevice struct {
	Breakdown                                       *HourlyBreakdown   `json:",omitempty"`
	ProbableProviders                               *ProviderEstimates `json:",omitempty"`
	WireGuardRole                                   string             `json:",omitempty"`
	SiteTraffic                                     *SiteTraffic       `json:",omitempty"`
	Visibility                                      *Visibility        `json:",omitempty"`
	AdDestinations                                  []AdDestination    `json:",omitempty"`
	NameCoverage                                    *NameCoverage      `json:",omitempty"`
	ProviderHistory                                 []int              `json:",omitempty"`
	AdPeriods                                       map[string]int     `json:",omitempty"`
	AdProviderPeriods                               map[string]int     `json:",omitempty"`
	Associations                                    map[string]*Association
	Scope, IP, Name, Previous, Identity, AddressKey string
	First, Last                                     int64
	Up, Down, Named, Resolved                       uint64
	Hours                                           [24]uint64
	AdWindows                                       map[string][5]uint64 `json:",omitempty"`
	AdUploads                                       map[string]uint64    `json:",omitempty"`
	Evidence                                        map[string]uint64    `json:",omitempty"`
	Hints                                           map[string]uint64    `json:",omitempty"`
	Apps, Ads, Countries, Ports                     map[string]uint64
	Domains                                         map[string]string
	VPN                                             map[string]*VPNActivity
	Limited                                         bool
}
type VPNActivity struct {
	Role        string `json:",omitempty"`
	First, Last int64
	Up, Down    uint64
	Windows     int
}
type MonitorProbe struct {
	Process                            int
	CPUSeconds                         float64
	ReadMS                             float64
	Frames, CaptureMissed, QueueMissed int
	Available                          bool
}
type Pulse struct {
	AdFieldCheck                *bool  `json:",omitempty"`
	Upgrade                     string `json:",omitempty"`
	TrackerDays                 map[int64]uint64
	TrackerNamed                map[int64]uint64
	Month                       map[string]uint64
	CPUSeconds                  float64
	Process                     int
	Today, Yesterday            *Daily
	Minutes, PreviousMinutes    int
	History                     []DayTotal
	Used, Budget, Cache, Memory int64
	Buckets                     int
}
type DayTotal struct {
	Day      int64
	Minutes  int
	Up, Down string
}
