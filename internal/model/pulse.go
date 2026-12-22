package model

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
type DailyDevice struct {
	ProviderHistory                                 []int          `json:",omitempty"`
	AdPeriods                                       map[string]int `json:",omitempty"`
	Associations                                    map[string]*Association
	Scope, IP, Name, Previous, Identity, AddressKey string
	First, Last                                     int64
	Up, Down, Named, Resolved                       uint64
	Hours                                           [24]uint64
	AdWindows                                       map[string][5]uint64 `json:",omitempty"`
	Evidence                                        map[string]uint64    `json:",omitempty"`
	Hints                                           map[string]uint64    `json:",omitempty"`
	Apps, Ads, Countries, Ports                     map[string]uint64
	Domains                                         map[string]string
	VPN                                             map[string]*VPNActivity
	Limited                                         bool
}
type VPNActivity struct {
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
	Upgrade                     string `json:",omitempty"`
	TrackerDays                 map[int64]uint64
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
