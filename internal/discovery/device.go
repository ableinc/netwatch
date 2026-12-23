// Package discovery maintains the inventory of devices on the local network.
package discovery

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Addr is an IP address a device has used.
type Addr struct {
	IP    netip.Addr `json:"ip"`
	First time.Time  `json:"first_seen"`
	Last  time.Time  `json:"last_seen"`
	Own   bool       `json:"own,omitzero"` // proven to be used by the MAC's owner itself; see relay.go
}

// Name is a hostname a device announced and where it came from.
type Name struct {
	Name   string    `json:"name"`
	Source string    `json:"source"`
	Last   time.Time `json:"last_seen"`
}

// Hints are announcements used to guess the device type.
type Hints struct {
	VendorClass string   `json:"vendor_class,omitzero"`
	DHCPParams  string   `json:"dhcp_params,omitzero"`
	Services    []string `json:"services,omitempty"`
	Model       string   `json:"model,omitzero"`
	Server      string   `json:"server,omitzero"`
	Router      bool     `json:"router,omitzero"`
}

// Device is one entry of the inventory.
type Device struct {
	ID        string    `json:"id"` // MAC address, "<relay MAC>@<IPv4>" behind a relay, or "ip:<addr>"
	MAC       string    `json:"mac,omitzero"`
	Vendor    string    `json:"vendor,omitzero"`
	RandomMAC bool      `json:"random_mac,omitzero"`
	Self      bool      `json:"self,omitzero"` // the host netwatch runs on
	Hostname  string    `json:"hostname,omitzero"`
	Type      string    `json:"type,omitzero"`
	Addrs     []Addr    `json:"addresses"`
	Names     []Name    `json:"names"`
	Hints     Hints     `json:"hints"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Online    bool      `json:"online"`
	Label     string    `json:"label,omitzero"`
	Notes     string    `json:"notes,omitzero"`
	Known     bool      `json:"known"` // acknowledged by the user

	KeepContent bool `json:"keep_content,omitzero"` // the user wants plaintext of this device kept

	Via        string    `json:"via,omitzero"`         // the relay this device is behind
	RelaySince time.Time `json:"relay_since,omitzero"` // when this MAC was found to be shared by several devices
	Former     []string  `json:"former_ids,omitempty"` // ids of entries merged into this one
}

// DisplayName is the best human-readable name available.
func (d *Device) DisplayName() string {
	switch {
	case d.Label != "":
		return d.Label
	case d.Hostname != "":
		return d.Hostname
	case d.Vendor != "":
		return d.Vendor + " (" + d.ID + ")"
	}
	return d.ID
}

func (d *Device) clone() Device {
	c := *d
	c.Addrs, c.Names, c.Hints.Services, c.Former = slices.Clone(d.Addrs), slices.Clone(d.Names), slices.Clone(d.Hints.Services), slices.Clone(d.Former)
	return c
}

const (
	maxAddrs    = 32
	maxNames    = 8
	maxServices = 32
	maxAliases  = 16
	maxFormer   = 8
)

var nameRank = map[string]int{"dhcp": 4, "mdns": 3, "netbios": 2, "llmnr": 1}

// Browsers announce throwaway UUID names over mDNS to hide addresses in WebRTC.
var throwawayName = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// refresh drops announcements that say nothing about the device and recomputes
// the derived fields.
func (d *Device) refresh() {
	d.Names = slices.DeleteFunc(d.Names, func(n Name) bool { return throwawayName.MatchString(n.Name) })
	d.Hints.Services = slices.DeleteFunc(d.Hints.Services, func(s string) bool { return s == "_services._dns-sd._udp" })
	d.Hostname = ""
	best := -1
	for _, n := range d.Names {
		if r := nameRank[n.Source]; r > best {
			best, d.Hostname = r, n.Name
		}
	}
	d.Type = guessType(d)
	if !d.RelaySince.IsZero() {
		d.RandomMAC = false // made up, but not to hide who it is
		if d.Type == "" {
			d.Type = "network bridge"
		}
	}
}

type typeRule struct {
	typ   string
	score int
	words []string
}

// Rules match lower-case substrings of what the device says about itself. The
// highest total score wins; earlier types win ties.
var typeRules = map[string][]typeRule{
	"service": {
		{"printer", 5, []string{"_ipp.", "_ipps.", "_printer.", "_pdl-datastream.", "device:printer"}},
		{"tv", 5, []string{"_androidtvremote", "device:tvdevice", "_viziocast", "_amzn-wplay"}},
		{"media player", 3, []string{"_googlecast.", "_airplay.", "_raop.", "_spotify-connect.", "device:mediarenderer", "device:zoneplayer", "_sonos.", "dial-multiscreen"}},
		{"camera", 5, []string{"_rtsp.", "_axis-video", "_onvif", "networkvideotransmitter"}},
		{"smart home", 4, []string{"_hap.", "_matter.", "_matterc.", "_hue.", "_esphomelib.", "_shelly.", "_homekit", "device:basic:1"}},
		{"nas", 4, []string{"_adisk.", "_nfs.", "_afpovertcp.", "device:mediaserver"}},
		{"router", 5, []string{"internetgatewaydevice"}},
		{"phone", 4, []string{"_apple-mobdev2."}},
		{extenderType, 8, extenderServices},
		{"computer", 2, []string{"_workstation.", "_smb.", "_ssh.", "_sftp-ssh.", "_rfb."}},
	},
	"text": { // hostname, model, SSDP server, DHCP vendor class
		{"phone", 4, []string{"iphone", "android-dhcp", "pixel", "galaxy", "oneplus"}},
		{"tablet", 5, []string{"ipad", "tablet", "kindle"}},
		{"computer", 4, []string{"msft 5.0", "macbook", "imac", "desktop-", "laptop", "thinkpad", "macmini", "mac mini", "shairportsync"}},
		{"tv", 5, []string{"appletv", "apple tv", "roku", "bravia", "webos", "smarttv", "smart-tv", "chromecast", "firetv", "samsung tv", "[tv]"}},
		{"game console", 6, []string{"xbox", "playstation", "ps4", "ps5", "nintendo"}},
		{"printer", 5, []string{"printer", "laserjet", "officejet", "deskjet", "epson", "brother "}},
		{"camera", 5, []string{"camera", "ipcam", "doorbell", "hikvision", "dahua"}},
		{"smart home", 4, []string{"esp-", "esp_", "esp32", "esp8266", "tasmota", "shelly", "philips-hue", "hue bridge", "thermostat", "homepod", "echo-", "smartplug"}},
		{"media player", 4, []string{"sonos"}},
		{"nas", 5, []string{"synology", "diskstation", "qnap", "truenas"}},
		{"router", 4, []string{"openwrt", "router", "gateway", "unifi", "mikrotik"}},
		{"single-board computer", 4, []string{"raspberry"}},
	},
	"vendor": {
		{"game console", 4, []string{"nintendo", "sony interactive"}},
		{"smart home", 3, []string{"espressif", "tuya", "signify", "philips lighting", "nest labs", "shelly", "ecobee"}},
		{"camera", 3, []string{"hikvision", "dahua", "axis communications", "reolink", "wyze", "ring llc"}},
		{"media player", 3, []string{"sonos", "roku"}},
		{"nas", 3, []string{"synology", "qnap"}},
		{"single-board computer", 3, []string{"raspberry pi"}},
		{"printer", 3, []string{"seiko epson", "brother industries", "lexmark", "kyocera"}},
		{"network equipment", 2, []string{"ubiquiti", "tp-link", "netgear", "cisco", "mikrotik", "routerboard", "aruba", "juniper", "eero"}},
		{"virtual machine", 3, []string{"vmware", "pcs systemtechnik", "xensource"}},
	},
}

func guessType(d *Device) string {
	text := d.Hints.VendorClass + "\n" + d.Hints.Model + "\n" + d.Hints.Server
	for _, n := range d.Names {
		text += "\n" + n.Name
	}
	inputs := map[string]string{
		"service": strings.ToLower(strings.Join(d.Hints.Services, "\n")),
		"text":    strings.ToLower(text),
		"vendor":  strings.ToLower(d.Vendor),
	}
	scores := map[string]int{}
	if d.Hints.Router {
		scores["router"] = 6
	}
	for in, rules := range typeRules {
		for _, r := range rules {
			if slices.ContainsFunc(r.words, func(w string) bool { return strings.Contains(inputs[in], w) }) {
				scores[r.typ] += r.score
			}
		}
	}
	best := ""
	for typ, s := range scores {
		if s > scores[best] || (s == scores[best] && typ < best) {
			best = typ
		}
	}
	return best
}
