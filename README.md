# netwatch

See which devices are on your network, who they talk to, and how much and what
kind of data they send. One static Linux binary with a web UI, a CLI and an
embedded database. No libpcap, no agents, no cloud.

> Only use netwatch on networks you own or are authorized to monitor. It stores
> metadata, not content, unless you explicitly record a device. See
> [SECURITY.md](SECURITY.md).

![Device list with online status, addresses and types, above a chart of internet traffic](screenshots/devices.png)

<details>
<summary>More screenshots</summary>

**Device details**: bandwidth, top domains and destinations
![Device page with details, bandwidth chart and rankings](screenshots/device.png)

**Flows**
![Flow table with client, server, protocol, protection and bytes](screenshots/flows.png)

**Content of a recorded flow**
![Flow page with the HTTP request and response of a plaintext connection](screenshots/flow.png)

**Alerts**
![Alert list showing a new device and an unencrypted password](screenshots/alerts.png)

**Settings**
![Alert rules and the effective configuration](screenshots/settings.png)

**Dark mode**
![Device page in dark mode](screenshots/dark.png)

**Mobile**

<img src="screenshots/mobile.png" alt="Device list on a phone-sized screen" width="300">

</details>

The screenshots show synthetic data from `make demo`.

## Install

Needs Go 1.27.5 to build and Linux to run.

```sh
make build      # creates build/netwatch
make install    # copies it to /usr/local/bin, using sudo
```

Try it first without privileges or real traffic: `make demo`. `make help` lists every
target, including `make release` for amd64 and arm64 binaries.

## Quick start

Find the interface to monitor. This needs no privileges:

```console
$ netwatch list-interfaces
NAME   STATE  TYPE      SPEED     ADDRESS               DESCRIPTION
eth0   up     Ethernet  2.5 Gb/s  192.168.1.5/24 (+2)   Realtek RTL8125 2.5GbE Controller, default route
wlan0  down   Wi-Fi     -         -                     MEDIATEK MT7922 802.11ax Wireless Network Adapter
lo     up     loopback  -         127.0.0.1/8 (+1)
```

The one marked "default route" is usually right for monitoring this machine. Names differ
between machines (`enp3s0`, `wlp2s0`); replace `eth0` in the examples below with yours.

```sh
sudo netwatch run --iface eth0
```

Open the printed URL; it signs you in. As a service:

```sh
sudo install -Dm644 deploy/netwatch.yaml /etc/netwatch/netwatch.yaml     # set "interface"
sudo install -m644 deploy/netwatch.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netwatch
sudo journalctl -u netwatch | grep 'Web UI'                              # sign-in link
```

The UI listens on 127.0.0.1:8080. From another machine, use
`ssh -L 8080:127.0.0.1:8080 HOST`.

## Modes: what you can and cannot see

A switch only sends a machine its own traffic. **An ordinary PC sees itself plus
broadcasts, no matter what software it runs.** To see other devices' traffic,
netwatch must sit where that traffic passes.

|                   | endpoint                             | gateway                              | mirror                              |
| ----------------- | ------------------------------------ | ------------------------------------ | ----------------------------------- |
| Runs on           | any Linux machine                    | your Linux router or bridge          | a machine on a switch's mirror port |
| Device list       | devices that broadcast or talk to it | all that use the gateway             | all on the mirrored ports           |
| Flows             | this machine's                       | all LAN ↔ internet                   | everything mirrored                 |
| LAN ↔ LAN traffic | own only                             | only if bridged or routed through it | yes, if those ports are mirrored    |
| Process names     | yes, see below                       | no                                   | no                                  |

### endpoint

`sudo netwatch run --iface eth0`. Processes of other users are only named with extra
privileges: run as root, or add
[`deploy/endpoint-processes.conf`](deploy/endpoint-processes.conf) to the unit after
reading its warning. Processes are found by polling, so sockets that live for a few
milliseconds can be missed. `make build-ebpf` adds a kernel tracepoint that catches
short TCP connections (experimental; needs root or `CAP_BPF` and `CAP_PERFMON`).

### gateway

`sudo netwatch run --iface br-lan --mode gateway`. **Pick the LAN-side interface**: there,
devices still have their own addresses. On the WAN side they share one; netwatch
then uses conntrack to recover the LAN address, but not the MAC, and not for
inbound port forwards.

- **OpenWrt** (arm64 or x86-64): copy the matching release binary over and run it on
  `br-lan` with `--state-dir` on USB storage; the database wears out internal flash.
  Hardware or software flow offloading bypasses capture, so turn it off or expect
  low byte counts. MIPS and 32-bit ARM builds are not provided.
- **pfSense/OPNsense** are FreeBSD and cannot run netwatch. Use a mirror port, or
  their bridge SPAN port feature, with a separate Linux machine.

### mirror

1. On a managed switch, mirror the port leading to your router (both directions) to
   a spare port. Vendors call this port mirroring, SPAN or monitoring.
2. Connect a dedicated interface of the netwatch machine to that port, without an
   IP address: `sudo ip link set eth1 up`.
3. `sudo netwatch run --iface eth1 --mode mirror`

Private address ranges count as local. Set `local_nets` if yours differ, and always
for public IPv6 (or let netwatch learn the prefix from router advertisements). If the
mirror carries more than one routed subnet, devices behind the router show as `ip:…`
only when `local_nets` and the interface's own address tell them apart.
A mirror port drops packets when the mirrored links exceed its speed, and
netwatch cannot see that loss.

## CLI

```sh
netwatch list-interfaces
netwatch run --iface NAME [--mode endpoint|gateway|mirror]
netwatch devices [--online]
netwatch flows --device NAME|IP|MAC [--since 1h] [--encrypted no] [--search TEXT]
netwatch export --format csv [--what devices] [-o FILE]
netwatch pcap --device X --duration 60s [-o FILE]    # full packets; asks the running netwatch
netwatch run --read FILE.pcap [--once] [--state-dir DIR]
netwatch config print
netwatch version
```

`netwatch --help` lists the commands and `netwatch COMMAND --help` their flags. All accept
`--json`. `devices`, `flows` and `export` read the database directly and
work while netwatch is stopped; new flows appear there within about 30 seconds.
Use `sudo` when netwatch runs as a service.

## Configuration

Defaults < `/etc/netwatch/netwatch.yaml` (or `--config`) < `NETWATCH_*` variables <
flags. `web.listen` is `NETWATCH_WEB_LISTEN`, or `--set web.listen=…`. See
[`deploy/netwatch.yaml`](deploy/netwatch.yaml) and `netwatch config print`.

- **Filter** (`--filter`): `arp ip ip6 tcp udp icmp icmp6`, `[src|dst] host|net|port`,
  `ether host`, combined with `and or not ( )`. A subset of tcpdump's language.
- **Active discovery** (`--active`): ARP requests to the interface's own subnet, at most
  20 per second, every 10 minutes. Ping and TCP connects are separate opt-ins and only
  go to devices already seen.
- **GeoIP**: countries and network operators (ASN) are built in and looked up locally. The
  data is as old as your netwatch release; Settings and `netwatch version` show its date.
  netwatch never downloads anything itself.
  - To use your own or newer data, point `enrich.geoip_country` and `enrich.geoip_asn` at
    MaxMind-format files. Each replaces its half of the built-in data. GeoLite2 files work,
    and so does [Merged-IP](https://github.com/NetworkCats/Merged-IP-Data): give both
    settings the same file. Check the licence of the data you choose.
  - `enrich.geoip: false` turns lookups off and saves about 17 MB of memory.
- **Alerts**: "contacts a new country" is on; each device gets an hour (`alerts.learning_period`)
  to establish what is normal, again when the source of country data changes. "Contacts a new
  network operator" is off by default because ordinary browsing triggers it constantly. Turn it
  on in Settings, or with `alerts.disabled: []`.
- **Metrics**: `--metrics` serves `/metrics`, with the token as bearer
  token unless `web.metrics_no_auth` is set.
- Alert rules saved in the UI override the file and the defaults, also after an upgrade.

## Seeing the content of a flow

Click a flow on the Flows page (or on a device's page) for its details and, **if it was recorded**,
its content. HTTP/1 requests and responses are shown with headers and bodies, chunked and gzip or
deflate bodies decoded; "Show as sent" and other protocols show each side's data as text, or
as bytes if it is not text.

By default netwatch throws packet contents away, so nothing can be shown for traffic from before a
recording:

1. Open a flow of the device, tick the authorization box and start a recording (up to 10 minutes).
2. Repeat what caused the flow. It shows up as a new flow; click it. Its content appears while the
   recording is still running and stays available as long as the recording is kept (7 days).

Encrypted flows, which is most traffic today, stay unreadable: netwatch does not break
encryption. With `--read`, content comes from the file being read.

## Limitations

- Flow content is limited to 1 MB per flow; the recording has the rest. HTTP/2 and brotli or zstd
  bodies are shown undecoded.

- Encrypted traffic shows endpoints, sizes and usually a server name. Encrypted
  Client Hello hides the real name; DNS over HTTPS hides lookups.
- Names marked "from DNS" are inferred and can be wrong on shared addresses.
- Countries are estimates. Large networks serve one address from many countries, and VPNs show
  the exit, not the destination.
- Protocols are recognised by port plus a look at the first packets.
- The sensitive-data check sees only the first 12 data packets of a connection, does
  not reassemble them, and can raise false alarms (one in ten random 16-digit
  numbers starting with 2, 4, 5 or 6 passes the card check).
- Phones rotate randomized MACs and then appear as new devices.
- Wi-Fi extenders often send their clients' traffic under their own MAC. netwatch lists those
  clients separately, "behind" the extender, once something gives it away: the client's DHCP
  request, a NETGEAR extender's announcement, or two mDNS names in use at once. Until then they
  look like one device. A client whose DHCP request was not seen is known by its address, so it gets
  a new entry when the address changes. IPv6 traffic that cannot be tied to a client is
  credited to the extender. Totals from before a client was told apart stay with the extender.
- Retransmit counts include reordering. Offloading merges packets, so
  packet counts are below what was on the wire.
- An address on the blocklist or a new country is reported about 5 seconds after contact.
- Days in charts and rollups are UTC. Fragmented datagrams beyond the first fragment are
  counted as separate flows without ports.
- Wi-Fi monitor mode, pcapng files and non-Linux systems are not supported.

## Verification status

Development had no root, so live testing is limited to what is listed here:

**Checked live**: one run in endpoint mode on a home LAN over Ethernet. It captured through
the kernel ring and discovered 17 devices in under two minutes, with no errors logged.
The web UI showed its flows with server names, countries, operators and process names.
Telling apart devices behind a Wi-Fi extender was added later and tested on synthetic packets only.

**Checked on fixtures and synthetic packets**: all parsers (with fuzzing), flow
tracking, discovery, alerts, storage, the full pipeline on a generated capture that
tcpdump also reads without complaint, the TPACKET_V3 block parser on synthetic
blocks with offsets checked against kernel headers, conntrack parsing, probe pacing.

**Checked with real data**: GeoIP lookups in the built-in table and in a Merged-IP file.
GeoLite2 files were only imitated by a test database with the same layout.

**Checked against a real system**: process attribution of the test's own sockets,
showing flow content from recordings of synthetic live traffic,
unprivileged capability dropping on all threads, web API and UI in headless Chrome
(replayed data), systemd unit syntax, `list-interfaces` on one desktop with Ethernet and Wi-Fi.

**Not verified**: flow content from a recording on a real interface, gateway and mirror mode, promiscuous mode, the ring under load, long
runs, live conntrack, sending ARP/ICMP probes, switching
from root to another user, the systemd unit running, the eBPF program loading, the
arm64 binary on hardware.

`make build && sudo scripts/livetest.sh` tests live capture, process
attribution, recording and privilege dropping between two temporary network
namespaces, without touching your network.

## Troubleshooting

| Symptom                                 | Cause                                                                                           |
| --------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `needs CAP_NET_RAW`                     | Run with sudo or through the unit, or `sudo setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/netwatch` |
| `choose an interface` or `no such network interface` | Run `netwatch list-interfaces` and pass one of the names with `--iface` |
| Only this machine's flows               | You are in endpoint mode or on a normal switch port; see the modes table                        |
| "packets dropped" in the header         | `kernel_drops`: raise `capture.blocks`. `queue_drops`: raise `capture.workers`, or use a filter |
| "ring unavailable" in the log           | The kernel lacks TPACKET_V3 or memory; capture works but is slower                              |
| Flows show as inbound or have no device | `local_nets` does not match your addressing                                                     |
| "host name not allowed"                 | Add the name to `web.allowed_hosts`                                                             |
| Lost the token                          | It is in the `token` file of the state directory                                                |
| No process names                        | See the endpoint section                                                                        |

## Development

```sh
make help                            # all targets
make test lint staticcheck vulcheck
make fuzz FUZZTIME=1m
make bench
go test ./internal/engine -update    # regenerate the golden capture
```

[DESIGN.md](DESIGN.md) explains the architecture.

### Bundled data

| Data                         | Source                                                                                                 | Licence                                                                    | Refresh      |
| ---------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- | ------------ |
| MAC vendors                  | IEEE registration authority                                                                            | public registry                                                            | `make oui`   |
| Countries, network operators | `user-country` and `origin-asn` from [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/) (public domain) | `make geoip` |

**Before each release**, run `make geoip`, then the tests, and commit the new table. It
verifies the published checksums and adds about 3.5 MB to the repository each time.
