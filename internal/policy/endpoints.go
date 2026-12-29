package policy

// EndpointRules are local display preferences and explicit passive watches.
// A display label is never passed to a classifier or a mute rule.
type EndpointRules struct {
	Budgets   []TrafficBudget   `json:",omitempty"`
	Services  map[string]string `json:",omitempty"`
	Labels    map[string]string
	Watch     map[string]bool
	AdMinutes int
	AdFields  bool `json:",omitempty"`
}

// Members are workspace address keys captured when the limit was set.
type TrafficBudget struct {
	Name    string
	Members []string
	Monthly bool
	MB      uint64
}
