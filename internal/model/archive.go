package model

// DailyArchive is a display snapshot. It is never added to traffic counters.
type DailyArchive struct {
	Date         string
	Minutes      int
	Total        Rank
	Hours        []Rank
	Rankings     []Ranking
	Partial      bool
	Privacy      []SavedPrivacy `json:",omitempty"`
	Watches      []WatchTally   `json:",omitempty"`
	WatchLimited bool           `json:",omitempty"`
}

// BackupInventory describes database snapshots at a point in time, never paths.
type BackupInventory struct {
	Version, Backups, Compressed int
	AsOf, Bytes                  int64
	OriginalBytes                *int64 `json:",omitempty"`
}

type ArchiveInfo struct {
	Days, Capacity int
	BytesPerDay    int64
	Dates          []string
	Warning        string
	FreeBytes      *int64 `json:",omitempty"`
	ReserveBytes   int64
	Backups        *BackupInventory `json:",omitempty"`
	Day            *DailyArchive    `json:",omitempty"`
}
