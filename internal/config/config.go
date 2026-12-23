// Package config loads netwatch settings. Precedence, lowest to highest:
// defaults, config file, NETWATCH_* environment variables, command-line flags.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Run modes.
const (
	ModeEndpoint = "endpoint"
	ModeGateway  = "gateway"
	ModeMirror   = "mirror"
)

type Config struct {
	Interface string   `yaml:"interface"`
	Mode      string   `yaml:"mode"`
	LocalNets []string `yaml:"local_nets"` // empty: derived from the interface
	StateDir  string   `yaml:"state_dir"`
	User      string   `yaml:"user"` // switch to this user after opening sockets (when root)

	Log       Log       `yaml:"log"`
	Capture   Capture   `yaml:"capture"`
	Flows     Flows     `yaml:"flows"`
	Discovery Discovery `yaml:"discovery"`
	Enrich    Enrich    `yaml:"enrich"`
	Alerts    Alerts    `yaml:"alerts"`
	Storage   Storage   `yaml:"storage"`
	Web       Web       `yaml:"web"`
	Pcap      Pcap      `yaml:"pcap"`
	Plaintext Plaintext `yaml:"plaintext"`
	Conntrack Conntrack `yaml:"conntrack"`
	Process   Process   `yaml:"process"`
}

type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"` // text or json
}

type Capture struct {
	Filter    string `yaml:"filter"`
	Snaplen   int    `yaml:"snaplen"`
	BlockSize int    `yaml:"block_size"`
	Blocks    int    `yaml:"blocks"`
	Workers   int    `yaml:"workers"` // 0: one per CPU, at most 4
	Queue     int    `yaml:"queue"`   // batches per worker
}

type Flows struct {
	Max           int           `yaml:"max"`
	IdleTimeout   time.Duration `yaml:"idle_timeout"`
	TCPIdle       time.Duration `yaml:"tcp_idle_timeout"`
	ActiveTimeout time.Duration `yaml:"active_timeout"`
}

type Discovery struct {
	OfflineAfter time.Duration `yaml:"offline_after"`
	MaxDevices   int           `yaml:"max_devices"`
	Active       Active        `yaml:"active"`
}

type Active struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	Rate     int           `yaml:"rate"`      // probes per second
	MaxHosts int           `yaml:"max_hosts"` // refuse larger subnets
	Ping     bool          `yaml:"ping"`
	TCPPorts []int         `yaml:"tcp_ports"`
}

type Enrich struct {
	DNSCache     int    `yaml:"dns_cache"`
	DNSLookups   bool   `yaml:"dns_lookups"`   // store which names devices look up
	GeoIP        bool   `yaml:"geoip"`         // countries and network operators
	GeoIPCountry string `yaml:"geoip_country"` // file replacing the built-in countries
	GeoIPASN     string `yaml:"geoip_asn"`     // file replacing the built-in operators
}

type Alerts struct {
	Learning  time.Duration `yaml:"learning_period"`
	Cooldown  time.Duration `yaml:"cooldown"`
	Disabled  []string      `yaml:"disabled"`
	Upload    Upload        `yaml:"upload_spike"`
	Resolvers []string      `yaml:"resolvers"`
	Blocklist []string      `yaml:"blocklist_files"`
}

type Upload struct {
	MinBytes int64   `yaml:"min_bytes_per_minute"`
	Factor   float64 `yaml:"factor"`
}

type Storage struct {
	FlowDays   int `yaml:"flow_days"`
	LookupDays int `yaml:"lookup_days"`
	MinuteDays int `yaml:"minute_days"`
	HourDays   int `yaml:"hour_days"`
	DayDays    int `yaml:"day_days"`
	AlertDays  int `yaml:"alert_days"`
}

type Web struct {
	Enabled      bool     `yaml:"enabled"`
	Listen       string   `yaml:"listen"`
	Token        string   `yaml:"token"` // empty: generated and kept in state_dir
	AllowedHosts []string `yaml:"allowed_hosts"`
	Metrics      bool     `yaml:"metrics"`
	MetricsOpen  bool     `yaml:"metrics_no_auth"`
}

type Pcap struct {
	Enabled     bool          `yaml:"enabled"`
	MaxDuration time.Duration `yaml:"max_duration"`
	MaxBytes    int64         `yaml:"max_bytes"`
	KeepDays    int           `yaml:"keep_days"` // payload files are deleted after this
}

// Plaintext limits what is kept of unencrypted flows. Nothing is, unless it is
// turned on for a device while netwatch runs.
type Plaintext struct {
	Enabled   bool          `yaml:"enabled"`    // false: cannot be turned on for any device
	FlowBytes int           `yaml:"flow_bytes"` // of each flow
	MaxBytes  int64         `yaml:"max_bytes"`  // of all flows; the oldest are deleted first
	Keep      time.Duration `yaml:"keep"`
}

type Conntrack struct {
	Enabled  bool          `yaml:"enabled"` // only used in gateway mode
	Interval time.Duration `yaml:"interval"`
}

type Process struct {
	Enabled bool `yaml:"enabled"` // only used in endpoint mode
}

// AlertKinds lists every alert rule name.
var AlertKinds = []string{"new_device", "ip_change", "new_country", "new_asn", "upload_spike",
	"sensitive_plaintext", "unusual_resolver", "blocklist", "payload_capture"}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		Mode:     ModeEndpoint,
		StateDir: defaultStateDir(),
		Log:      Log{Level: "info", Format: "text"},
		Capture:  Capture{Snaplen: 4096, BlockSize: 1 << 20, Blocks: 32, Queue: 64},
		Flows:    Flows{Max: 65536, IdleTimeout: time.Minute, TCPIdle: 5 * time.Minute, ActiveTimeout: 30 * time.Second},
		Discovery: Discovery{OfflineAfter: 5 * time.Minute, MaxDevices: 4096,
			Active: Active{Interval: 10 * time.Minute, Rate: 20, MaxHosts: 1024}},
		Enrich:    Enrich{DNSCache: 20000, DNSLookups: true, GeoIP: true},
		Alerts:    Alerts{Learning: time.Hour, Cooldown: time.Hour, Disabled: []string{"new_asn"}, Upload: Upload{MinBytes: 50e6, Factor: 5}},
		Storage:   Storage{FlowDays: 7, LookupDays: 7, MinuteDays: 7, HourDays: 90, DayDays: 730, AlertDays: 90},
		Web:       Web{Enabled: true, Listen: "127.0.0.1:8080"},
		Pcap:      Pcap{Enabled: true, MaxDuration: 10 * time.Minute, MaxBytes: 100e6, KeepDays: 7},
		Plaintext: Plaintext{Enabled: true, FlowBytes: 64 << 10, MaxBytes: 200e6, Keep: 24 * time.Hour},
		Conntrack: Conntrack{Enabled: true, Interval: 5 * time.Second},
		Process:   Process{Enabled: true},
	}
}

func defaultStateDir() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" { // set by systemd
		return d
	}
	if os.Geteuid() != 0 {
		if d := os.Getenv("XDG_STATE_HOME"); d != "" {
			return filepath.Join(d, "netwatch")
		}
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, ".local", "state", "netwatch")
		}
	}
	return "/var/lib/netwatch"
}

// DefaultPath is read when no --config is given and the file exists.
const DefaultPath = "/etc/netwatch/netwatch.yaml"

// Load merges defaults, the file at path and the environment. An empty path
// means DefaultPath, which may be absent. Call Set for flags, then Validate.
func Load(path string, environ []string) (*Config, error) {
	c := Default()
	explicit := path != ""
	if !explicit {
		path = DefaultPath
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	case explicit || !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("reading config: %w", err)
	}
	vars := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "NETWATCH_") {
			vars[strings.TrimPrefix(k, "NETWATCH_")] = v
		}
	}
	for _, key := range Keys() {
		if v, ok := vars[EnvName(key)]; ok {
			if err := c.Set(key, v); err != nil {
				return nil, fmt.Errorf("NETWATCH_%s: %w", EnvName(key), err)
			}
		}
	}
	return &c, nil
}

// EnvName maps a dotted key such as web.listen to WEB_LISTEN.
func EnvName(key string) string { return strings.ToUpper(strings.ReplaceAll(key, ".", "_")) }

// Keys returns every settable dotted key.
func Keys() []string {
	var out []string
	var walk func(t reflect.Type, prefix string)
	walk = func(t reflect.Type, prefix string) {
		for f := range t.Fields() {
			name := prefix + f.Tag.Get("yaml")
			if f.Type.Kind() == reflect.Struct {
				walk(f.Type, name+".")
			} else {
				out = append(out, name)
			}
		}
	}
	walk(reflect.TypeFor[Config](), "")
	return out
}

// Set assigns a value by dotted key. Lists are comma separated.
func (c *Config) Set(key, value string) error {
	v := reflect.ValueOf(c).Elem()
next:
	for part := range strings.SplitSeq(key, ".") {
		if v.Kind() == reflect.Struct {
			for f, fv := range v.Fields() {
				if f.Tag.Get("yaml") == part {
					v = fv
					continue next
				}
			}
		}
		return fmt.Errorf("unknown setting %q", key)
	}
	return setValue(v, value)
}

func setValue(v reflect.Value, s string) error {
	switch v.Interface().(type) {
	case time.Duration:
		d, err := time.ParseDuration(s)
		v.SetInt(int64(d))
		return err
	case []string, []int:
		out := reflect.MakeSlice(v.Type(), 0, 4)
		for item := range strings.SplitSeq(s, ",") {
			if item = strings.TrimSpace(item); item == "" {
				continue
			}
			e := reflect.New(v.Type().Elem()).Elem()
			if err := setValue(e, item); err != nil {
				return err
			}
			out = reflect.Append(out, e)
		}
		v.Set(out)
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		b, err := strconv.ParseBool(s)
		v.SetBool(b)
		return err
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(s, 10, 64)
		v.SetInt(n)
		return err
	case reflect.Float64:
		f, err := strconv.ParseFloat(s, 64)
		v.SetFloat(f)
		return err
	default:
		return errors.New("not a settable value")
	}
	return nil
}

// Validate checks ranges and cross-field rules, reporting every problem.
func (c *Config) Validate() error {
	var errs []error
	bad := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	bad(c.Mode == ModeEndpoint || c.Mode == ModeGateway || c.Mode == ModeMirror, "mode: %q is not endpoint, gateway or mirror", c.Mode)
	for _, n := range c.LocalNets {
		_, err := netip.ParsePrefix(n)
		bad(err == nil, "local_nets: invalid network %q", n)
	}
	for _, r := range c.Alerts.Resolvers {
		_, err := netip.ParseAddr(r)
		bad(err == nil, "alerts.resolvers: invalid address %q", r)
	}
	for _, d := range c.Alerts.Disabled {
		bad(ValidAlertKind(d), "alerts.disabled: unknown rule %q", d)
	}
	bad(c.StateDir != "", "state_dir: must be set")
	bad(c.Log.Level == "debug" || c.Log.Level == "info" || c.Log.Level == "warn" || c.Log.Level == "error", "log.level: unknown level %q", c.Log.Level)
	bad(c.Log.Format == "text" || c.Log.Format == "json", "log.format: %q is not text or json", c.Log.Format)
	bs := c.Capture.BlockSize
	bad(bs >= 1<<16 && bs <= 1<<24 && bs&(bs-1) == 0, "capture.block_size: must be a power of two between 64KiB and 16MiB")
	bad(c.Capture.Blocks >= 2 && c.Capture.Blocks <= 1024, "capture.blocks: must be 2-1024")
	bad(c.Capture.Snaplen >= 256 && c.Capture.Snaplen <= 262144, "capture.snaplen: must be 256-262144")
	bad(c.Capture.Workers >= 0 && c.Capture.Workers <= 64, "capture.workers: must be 0-64")
	bad(c.Capture.Queue >= 1 && c.Capture.Queue <= 4096, "capture.queue: must be 1-4096")
	bad(c.Flows.Max >= 64, "flows.max: must be at least 64")
	bad(c.Discovery.MaxDevices >= 1, "discovery.max_devices: must be positive")
	bad(c.Enrich.DNSCache >= 1, "enrich.dns_cache: must be positive")
	for _, d := range []struct {
		name string
		v    time.Duration
	}{{"flows.idle_timeout", c.Flows.IdleTimeout}, {"flows.tcp_idle_timeout", c.Flows.TCPIdle}, {"flows.active_timeout", c.Flows.ActiveTimeout},
		{"discovery.offline_after", c.Discovery.OfflineAfter}, {"conntrack.interval", c.Conntrack.Interval}, {"pcap.max_duration", c.Pcap.MaxDuration}, {"plaintext.keep", c.Plaintext.Keep}} {
		bad(d.v >= time.Second, "%s: must be at least 1s", d.name)
	}
	bad(c.Alerts.Learning >= 0 && c.Alerts.Cooldown >= 0, "alerts: durations must not be negative")
	bad(c.Alerts.Upload.Factor >= 1 && c.Alerts.Upload.MinBytes > 0, "alerts.upload_spike: factor must be >= 1 and min_bytes_per_minute > 0")
	bad(c.Pcap.MaxBytes >= 1<<10, "pcap.max_bytes: must be at least 1024")
	bad(c.Plaintext.FlowBytes >= 1<<10 && c.Plaintext.FlowBytes <= 1<<20, "plaintext.flow_bytes: must be 1024-1048576")
	bad(c.Plaintext.MaxBytes >= 1<<20, "plaintext.max_bytes: must be at least 1048576")
	for name, d := range map[string]int{"flow_days": c.Storage.FlowDays, "lookup_days": c.Storage.LookupDays, "minute_days": c.Storage.MinuteDays, "hour_days": c.Storage.HourDays, "day_days": c.Storage.DayDays, "alert_days": c.Storage.AlertDays, "pcap keep_days": c.Pcap.KeepDays} {
		bad(d >= 1, "retention: %s must be at least 1", name)
	}
	if c.Web.Enabled {
		_, _, err := net.SplitHostPort(c.Web.Listen)
		bad(err == nil, "web.listen: want host:port, got %q", c.Web.Listen)
		bad(c.Web.Token == "" || len(c.Web.Token) >= 16, "web.token: must be at least 16 characters")
	}
	if a := c.Discovery.Active; a.Enabled {
		bad(a.Rate >= 1 && a.Rate <= 200, "discovery.active.rate: must be 1-200 probes per second")
		bad(a.Interval >= time.Minute, "discovery.active.interval: must be at least 1m")
		bad(a.MaxHosts >= 1 && a.MaxHosts <= 4096, "discovery.active.max_hosts: must be 1-4096")
		bad(len(a.TCPPorts) <= 20, "discovery.active.tcp_ports: at most 20 ports")
		for _, p := range a.TCPPorts {
			bad(p > 0 && p < 65536, "discovery.active.tcp_ports: invalid port %d", p)
		}
	}
	return errors.Join(errs...)
}

// ValidAlertKind reports whether k names a rule.
func ValidAlertKind(k string) bool {
	for _, a := range AlertKinds {
		if a == k {
			return true
		}
	}
	return false
}

// YAML renders the configuration with the web token masked.
func (c Config) YAML() ([]byte, error) {
	if c.Web.Token != "" {
		c.Web.Token = "(set)"
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	err := enc.Encode(c)
	return b.Bytes(), err
}

// Map renders the masked configuration as generic values, for JSON output.
func (c Config) Map() (map[string]any, error) {
	b, err := c.YAML()
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	return m, yaml.Unmarshal(b, &m)
}
