package model

// ServiceDay is an address-level observation. Detail history retains neither
// request content nor the evidence method used to associate a hostname.
type ServiceDay struct {
	Scope, IP, Category, Provider string
	Day, First, End               int64
	Sent, Received                uint64
	Hosts                         []string
	Capped                        bool
}

type PrivacyIncidents struct {
	Through  int64
	Minutes  int
	Limited  bool
	Services []*ServiceDay
}
