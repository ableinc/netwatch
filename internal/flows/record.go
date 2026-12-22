package flows

import (
	"net/netip"
	"strings"
)

// Directions relative to the monitored network.
const (
	DirOut       = "outbound" // local client, remote server
	DirIn        = "inbound"  // remote client, local server
	DirInternal  = "internal"
	DirMulticast = "multicast"
	DirTransit   = "transit" // neither end is local
)

// Record is a flow with everything netwatch learned about it.
type Record struct {
	Flow
	Transport    string     `json:"transport"`
	Direction    string     `json:"direction"`
	ClientDevice string     `json:"client_device,omitzero"`
	ServerDevice string     `json:"server_device,omitzero"`
	NATClient    netip.Addr `json:"nat_client,omitzero"` // client address before translation
	Country      string     `json:"country,omitzero"`
	ASN          uint32     `json:"asn,omitzero"`
	ASOrg        string     `json:"as_org,omitzero"`
	PID          int        `json:"pid,omitzero"`
	Process      string     `json:"process,omitzero"`
	User         string     `json:"user,omitzero"`
	Active       bool       `json:"active"`
}

// Remote returns the non-local end of the flow, if there is exactly one.
func (r *Record) Remote() (netip.Addr, bool) {
	switch r.Direction {
	case DirOut:
		return r.Server, true
	case DirIn:
		return r.Client, true
	}
	return netip.Addr{}, false
}

// Filter selects records. Zero fields match everything.
type Filter struct {
	Device    string
	App       string
	Transport string
	Encrypted string // yes, no or unknown
	Text      string // substring of an address, domain, process or app
}

// Match reports whether r satisfies the filter.
func (f *Filter) Match(r *Record) bool {
	if f.Device != "" && r.ClientDevice != f.Device && r.ServerDevice != f.Device {
		return false
	}
	if (f.App != "" && r.App != f.App) || (f.Transport != "" && r.Transport != f.Transport) || (f.Encrypted != "" && r.Encrypted.String() != f.Encrypted) {
		return false
	}
	if f.Text == "" {
		return true
	}
	t := strings.ToLower(f.Text)
	for _, s := range []string{r.Domain, r.App, strings.ToLower(r.Process), r.Client.String(), r.Server.String(), strings.ToLower(r.ASOrg), strings.ToLower(r.Country)} {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}
