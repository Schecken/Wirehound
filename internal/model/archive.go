package model

// DailyArchive is a display snapshot. It is never added to traffic counters.
type DailyArchive struct {
	Date     string
	Minutes  int
	Total    Rank
	Hours    []Rank
	Rankings []Ranking
	Partial  bool
}

type ArchiveInfo struct {
	Days, Capacity int
	BytesPerDay    int64
	Dates          []string
	Warning        string
	Day            *DailyArchive `json:",omitempty"`
}
