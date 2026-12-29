package model

import "encoding/json"

// HourlyBreakdown partitions the same UTC hourly totals as DailyDevice.Hours.
// Missing fields or a legacy day mean unavailable, not measured zeros.
type HourlyBreakdown struct {
	Video, Social, Up [24]uint64
	invalid           bool
}

func (b *HourlyBreakdown) UnmarshalJSON(data []byte) error {
	var raw struct{ Video, Social, Up []*uint64 }
	*b = HourlyBreakdown{invalid: true}
	// The compact encoding needs at most 72 twenty-digit counters plus delimiters.
	if len(data) > 2048 || json.Unmarshal(data, &raw) != nil || len(raw.Video) != 24 || len(raw.Social) != 24 || len(raw.Up) != 24 {
		return nil
	}
	var out HourlyBreakdown
	for i := range out.Up {
		if raw.Video[i] == nil || raw.Social[i] == nil || raw.Up[i] == nil {
			return nil
		}
		out.Video[i] = *raw.Video[i]
		out.Social[i] = *raw.Social[i]
		out.Up[i] = *raw.Up[i]
	}
	*b = out
	return nil
}

type ChartDay struct {
	Day      int64
	Partial  bool
	Devices  map[string]ChartDevice
	HourUp   *[24]uint64 `json:",omitempty"`
	HourDown *[24]uint64 `json:",omitempty"`
}

type ChartDevice struct {
	Identity, AddressKey    string
	Hours                   [24]uint64
	Up, Down, Video, Social uint64
	Categories, Limited     bool
	Breakdown               *HourlyBreakdown `json:",omitempty"`
}

func (b *HourlyBreakdown) Available() bool { return b != nil && !b.invalid }
