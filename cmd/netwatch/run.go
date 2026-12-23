package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/ableinc/netwatch/internal/alerts"
	"github.com/ableinc/netwatch/internal/api"
	"github.com/ableinc/netwatch/internal/capture"
	"github.com/ableinc/netwatch/internal/config"
	"github.com/ableinc/netwatch/internal/conntrack"
	"github.com/ableinc/netwatch/internal/decode"
	"github.com/ableinc/netwatch/internal/discovery"
	"github.com/ableinc/netwatch/internal/engine"
	"github.com/ableinc/netwatch/internal/enrich"
	"github.com/ableinc/netwatch/internal/privs"
	"github.com/ableinc/netwatch/internal/procattr"
	"github.com/ableinc/netwatch/internal/store"
)

const notice = `
netwatch records who your devices talk to, which names they look up and how much
they send. Only use it on
networks you own or are authorized to monitor, and tell the people who use them.
It stores metadata only, unless you explicitly record a device's traffic or turn
on keeping its plaintext.
`

func newLogger(c config.Log) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(c.Level)) // validated
	o := &slog.HandlerOptions{Level: level}
	if c.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, o))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, o))
}

func cmdRun(ctx context.Context, args []string, out io.Writer) error {
	f := newFlags("run")
	f.setting("iface", "interface", "network `interface` to monitor (see netwatch list-interfaces)")
	f.setting("mode", "mode", "endpoint, gateway or mirror")
	f.setting("listen", "web.listen", "web UI `address` (default 127.0.0.1:8080)")
	f.setting("filter", "capture.filter", "only process traffic matching this `expression`, e.g. \"not port 22\"")
	f.setting("local-nets", "local_nets", "comma-separated `networks` to treat as local")
	f.setting("user", "user", "`user` to switch to after opening sockets, when started as root")
	f.toggle("metrics", "web.metrics", "serve Prometheus metrics at /metrics")
	f.toggle("active", "discovery.active.enabled", "probe the local subnet with ARP requests")
	replay := f.String("read", "", "analyse a pcap `file` instead of a live interface; results are discarded unless --state-dir is given")
	once := f.Bool("once", false, "with --read: exit when the file has been processed")
	c, err := f.load(args)
	if err != nil {
		return err
	}
	if c.Interface == "" && *replay == "" {
		return fmt.Errorf("choose an interface with --iface; available: %s (details: netwatch list-interfaces)", strings.Join(interfaces(), ", "))
	}
	log := newLogger(c.Log)
	if *replay != "" && !slices.ContainsFunc(f.sets, func(s [2]string) bool { return s[0] == "state_dir" }) {
		// Keep old captures out of the live database.
		if c.StateDir, err = os.MkdirTemp("", "netwatch-replay-"); err != nil {
			return err
		}
		defer os.RemoveAll(c.StateDir)
	}
	unix.Umask(0o077) // everything we write is private
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return fmt.Errorf("creating the state directory: %w", err)
	}
	if _, err := os.Stat(dbPath(c)); errors.Is(err, os.ErrNotExist) {
		fmt.Fprint(os.Stderr, notice, "\n")
	}

	// Background helpers get their own context: they must outlive the capture
	// so that flows drained at shutdown are still enriched.
	helpers, stopHelpers := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stopHelpers()

	// First everything that needs privileges, then drop them, then touch data.
	p, err := prepare(helpers, c, *replay, &wg, log)
	if err != nil {
		return err
	}
	defer p.close()
	var ln net.Listener
	if c.Web.Enabled && !(*once && *replay != "") {
		if ln, err = net.Listen("tcp", c.Web.Listen); err != nil {
			return fmt.Errorf("web UI: %w", err)
		}
		defer ln.Close()
	}
	if err := privs.Own(c.StateDir, c.User); err != nil {
		return fmt.Errorf("handing over the state directory: %w", err)
	}
	if err := privs.Drop(c.User, p.keep); err != nil {
		return err
	}
	if left, err := privs.Effective(); err == nil {
		log.Debug("privileges dropped", "uid", os.Geteuid(), "capabilities", fmt.Sprintf("%#x", left))
	}

	st, err := store.Open(ctx, dbPath(c))
	if err != nil {
		return err
	}
	defer st.Close()
	p.opts.Store = st
	e, err := engine.New(ctx, p.opts)
	if err != nil {
		return err
	}

	serveErr := make(chan error, 1)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var servers sync.WaitGroup
	defer servers.Wait() // before the store closes
	if ln != nil {
		token, err := api.LoadToken(c.Web.Token, c.StateDir)
		if err != nil {
			return fmt.Errorf("access token: %w", err)
		}
		if a, ok := ln.Addr().(*net.TCPAddr); ok && !a.IP.IsLoopback() {
			log.Warn("the web UI is reachable from the network over unencrypted HTTP; put a TLS proxy in front of it", "listen", ln.Addr().String())
		}
		if c.Web.Token == "" {
			fmt.Fprintf(os.Stderr, "Web UI: http://%s/#token=%s\n", ln.Addr(), url.QueryEscape(token))
		} else {
			fmt.Fprintf(os.Stderr, "Web UI: http://%s/ (sign in with the configured token)\n", ln.Addr())
		}
		srv := api.New(e, token, versionString(), log)
		servers.Go(func() {
			if err := srv.Serve(ctx, ln); err != nil {
				serveErr <- fmt.Errorf("web UI: %w", err)
				cancel()
			}
		})
	}
	if p.prober != nil {
		p.prober.Registry, p.prober.Observe = e.Registry(), e.Observe
		servers.Go(func() { p.prober.Run(ctx) })
	}
	log.Info("monitoring", "interface", c.Interface, "mode", c.Mode, "read", *replay, "local_nets", fmt.Sprint(p.opts.Nets.Local()))

	err = e.Run(ctx)
	if err == nil && *replay != "" {
		s := e.Status()
		if f.json {
			err = printJSON(out, s)
		} else {
			fmt.Fprintf(out, "%s: %d packets, %d devices\n", *replay, s.Packets, s.Devices)
		}
		if ln != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "Done. The web UI stays up until you press Ctrl-C.")
			<-ctx.Done()
		}
	}
	cancel()
	select {
	case serr := <-serveErr:
		err = errors.Join(err, serr)
	default:
	}
	return err
}

func interfaces() []string {
	ifs, _ := net.Interfaces()
	var out []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 {
			out = append(out, i.Name)
		}
	}
	return out
}

// prepared holds what was opened with privileges.
type prepared struct {
	opts    engine.Options
	prober  *discovery.Prober
	keep    []int // capabilities still needed at run time
	closers []func()
}

func (p *prepared) close() {
	for _, c := range p.closers {
		c()
	}
}

func prepare(ctx context.Context, c *config.Config, replay string, wg *sync.WaitGroup, log *slog.Logger) (_ *prepared, err error) {
	p := &prepared{opts: engine.Options{Config: c, Log: log, Replay: replay != "", ReplayFile: replay}}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if p.opts.Blocklist, err = alerts.LoadBlocklist(c.Alerts.Blocklist); err != nil {
		return nil, err
	}
	if c.Enrich.GeoIP {
		if p.opts.GeoIP, err = enrich.OpenGeoIP(c.Enrich.GeoIPCountry, c.Enrich.GeoIPASN); err != nil {
			return nil, err
		}
		p.closers = append(p.closers, p.opts.GeoIP.Close)
	}
	var configured []netip.Prefix
	for _, n := range c.LocalNets {
		configured = append(configured, netip.MustParsePrefix(n).Masked()) // validated
	}
	if replay != "" {
		src, err := capture.OpenPcap(replay, c.Capture.Filter)
		if err != nil {
			return nil, err
		}
		p.opts.Source, p.opts.Nets = src, discovery.NewNets(configured, nil)
		p.closers = append(p.closers, func() { src.Close() })
		return p, nil
	}

	src, err := capture.OpenLive(capture.Options{Interface: c.Interface, Filter: c.Capture.Filter, Snaplen: c.Capture.Snaplen,
		Promiscuous: c.Mode != config.ModeEndpoint, BlockSize: c.Capture.BlockSize, Blocks: c.Capture.Blocks}, log)
	if err != nil {
		return nil, err
	}
	p.opts.Source = src
	p.closers = append(p.closers, func() { src.Close() })
	ifi, err := net.InterfaceByName(c.Interface)
	if err != nil {
		return nil, err
	}
	if len(ifi.HardwareAddr) == 6 {
		p.opts.Self = []decode.MAC{decode.MAC(ifi.HardwareAddr)}
	}
	host := ifacePrefixes(ifi) // with host bits, e.g. 192.168.1.5/24
	var subnets []netip.Prefix
	for _, h := range host {
		subnets = append(subnets, h.Masked())
	}
	p.opts.Nets = discovery.NewNets(configured, subnets)
	p.opts.Resolvers = systemResolvers()

	if c.Discovery.Active.Enabled {
		socks, err := discovery.OpenProbeSockets(ifi, host, c.Discovery.Active.Ping)
		if err != nil {
			return nil, err
		}
		p.closers = append(p.closers, socks.Close)
		p.prober = &discovery.Prober{Config: c.Discovery.Active, Subnets: host, Log: log, ARP: socks.ARP, Ping: socks.Ping, Connect: discovery.TCPConnect}
	}
	if c.Mode == config.ModeGateway && c.Conntrack.Enabled {
		if t, err := conntrack.Open(); err != nil {
			log.Warn("NAT translation unavailable (needs CAP_NET_ADMIN and nf_conntrack_netlink)", "err", err)
		} else {
			p.opts.NAT = t
			p.keep = append(p.keep, unix.CAP_NET_ADMIN)
			wg.Go(func() { t.Run(ctx, c.Conntrack.Interval, log) })
		}
	}
	if c.Mode == config.ModeEndpoint && c.Process.Enabled {
		if a, err := procattr.Open(log); err != nil {
			log.Warn("process attribution unavailable", "err", err)
		} else {
			a.StartEBPF(ctx, log)
			p.opts.Proc = a
			p.keep = append(p.keep, unix.CAP_SYS_PTRACE, unix.CAP_DAC_READ_SEARCH)
			wg.Go(func() { a.Run(ctx) })
		}
	}
	return p, nil
}

func ifacePrefixes(ifi *net.Interface) []netip.Prefix {
	addrs, _ := ifi.Addrs()
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// systemResolvers reads this host's DNS servers. The second file holds the real
// ones when systemd-resolved puts its local stub in the first.
func systemResolvers() []netip.Addr {
	var out []netip.Addr
	for _, path := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		b, _ := os.ReadFile(path)
		for line := range strings.Lines(string(b)) {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "nameserver" {
				continue
			}
			if a, err := netip.ParseAddr(f[1]); err == nil && !a.IsLoopback() {
				out = append(out, a.WithZone(""))
			}
		}
	}
	return out
}
