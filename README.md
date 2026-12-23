# netwatch

See which devices are on your network, who they talk to, and how much and what
kind of data they send. One static Linux binary with a web UI, a CLI and an
embedded database. No libpcap, no agents, no cloud.

> Only use netwatch on networks you own or are authorized to monitor. It stores
> metadata, not content, unless you explicitly record a device or keep its plaintext. See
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

The only setting you must choose is the interface to monitor. Everything else has a default.

### How to set options

There are four places. Each one overrides those above it:

1. **Built-in defaults**, listed in the [reference](#general) below.
2. **The config file**: `/etc/netwatch/netwatch.yaml` if it exists, or the file given with `--config FILE`.
3. **Environment variables** starting with `NETWATCH_`.
4. **Command-line flags**.

Options are written as `section.name` here. This sets `web.listen` in each place:

| Where | How |
| --- | --- |
| Config file | `web:` and below it, indented, `listen: 127.0.0.1:9000` |
| Environment | `NETWATCH_WEB_LISTEN=127.0.0.1:9000` (upper case, dots become underscores) |
| Any option as a flag | `--set web.listen=127.0.0.1:9000` (can be repeated) |
| Its own flag | `--listen 127.0.0.1:9000` |

A config file only needs the options you change:

```yaml
interface: eth0
mode: endpoint

web:
  listen: 127.0.0.1:9000

storage:
  flow_days: 14

alerts:
  cooldown: 30m
  resolvers: [192.168.1.1, 9.9.9.9]
```

[`deploy/netwatch.yaml`](deploy/netwatch.yaml) is a commented file to start from.

**Values**

- *Durations* have a unit: `90s`, `10m`, `24h`, `1h30m`. There is no unit for days, except in options
  ending in `_days`, which are whole numbers.
- *Sizes* are plain numbers of bytes: `100000000` is 100 MB.
- *Switches* are `true` or `false`.
- *Lists* are `[a, b]` in the file and `a,b` in variables and flags. A list **replaces** the
  default rather than adding to it; `[]` empties it.

**Flags with their own name**, all for `netwatch run`:

| Flag | Option |
| --- | --- |
| `--iface NAME` | `interface` |
| `--mode MODE` | `mode` |
| `--listen ADDRESS` | `web.listen` |
| `--filter EXPRESSION` | `capture.filter` |
| `--local-nets NETWORKS` | `local_nets` |
| `--user USER` | `user` |
| `--active` | `discovery.active.enabled: true` |
| `--metrics` | `web.metrics: true` |
| `--state-dir DIR` | `state_dir`; works with every command that reads the configuration |

`--config` and `--set` also work with every such command. `netwatch pcap` finds the running netwatch through
`web.listen` and `state_dir`, so give it the same values.

### Checking and applying changes

```sh
netwatch config print                                  # every option with the value in effect
netwatch config print --config ./test.yaml             # check a file before using it
netwatch config print --set storage.flow_days=14       # try a change
sudo systemctl restart netwatch                        # apply changes to the service
```

netwatch reads its configuration only when it starts. It refuses to start on a misspelled option or
a value out of range, and says which. The Settings page shows the configuration of the running netwatch.

- `sudo` normally drops environment variables. Use flags or the file, or `sudo NETWATCH_MODE=gateway netwatch run …`.
- For the systemd service, edit `/etc/netwatch/netwatch.yaml`, or add variables with
  `sudo systemctl edit netwatch`:

  ```ini
  [Service]
  Environment=NETWATCH_WEB_LISTEN=127.0.0.1:9000
  ```

- **Alert rules can also be changed on the Settings page.** Once saved there, they are stored in the database and
  override `alerts.disabled`, `alerts.cooldown` and `alerts.upload_spike` from all other places, also after an
  upgrade. Change them on the Settings page from then on.

### General

| Option | Default | Meaning |
| --- | --- | --- |
| `interface` | none | Network interface to monitor. Required, except with `--read`. `netwatch list-interfaces` shows the names. |
| `mode` | `endpoint` | `endpoint`, `gateway` or `mirror`. See [Modes](#modes-what-you-can-and-cannot-see). |
| `local_nets` | `[]` | Networks whose addresses count as your devices, e.g. `[192.168.1.0/24, "2001:db8:1::/64"]`. The interface's own subnets always count. If empty, IPv6 prefixes your router announces count too, and on an interface without an address, all private ranges. |
| `state_dir` | see right | Directory for the database, access token and recordings. `/var/lib/netwatch` as root or as the service, `~/.local/state/netwatch` otherwise. |
| `user` | none | When started as root, switch to this user after opening the capture socket. Not needed with the systemd service. |
| `log.level` | `info` | `debug`, `info`, `warn` or `error`. |
| `log.format` | `text` | `text` or `json`. |

### Web UI

| Option | Default | Meaning |
| --- | --- | --- |
| `web.enabled` | `true` | Serve the web UI and API. `netwatch pcap` needs it. |
| `web.listen` | `127.0.0.1:8080` | Address and port. The default is reachable only from this machine. Traffic is plain HTTP, so read [SECURITY.md](SECURITY.md) before using another address. |
| `web.token` | generated | Access token, at least 16 characters. If empty, one is generated and kept in the `token` file of `state_dir`. Anyone who can read the config file can read a token set there. |
| `web.allowed_hosts` | `[]` | Host names the UI may be opened under, e.g. `[netwatch.lan]` behind a proxy. IP addresses and `localhost` always work. |
| `web.metrics` | `false` | Serve Prometheus metrics at `/metrics`, with the access token as bearer token. |
| `web.metrics_no_auth` | `false` | Serve them without a token. |

### Storage

How long data is kept in the database. All are in days, at least 1.

| Option | Default | Meaning |
| --- | --- | --- |
| `storage.flow_days` | `7` | Individual flows. This takes most of the space. |
| `storage.lookup_days` | `7` | Names a device looked up, counted from the last time. See [DNS lookups](#dns-lookups). |
| `storage.minute_days` | `7` | Traffic per minute, for the short charts. |
| `storage.hour_days` | `90` | Traffic per hour, rankings (top domains, countries, …) and lists of destinations. |
| `storage.day_days` | `730` | Traffic per day. |
| `storage.alert_days` | `90` | Alerts. |

Devices are kept until you [clear all data](#clearing-data).

### Alerts

| Option | Default | Meaning |
| --- | --- | --- |
| `alerts.disabled` | `[new_asn]` | Rules that are off; see below. |
| `alerts.learning_period` | `1h` | How long a new device can contact new countries and operators without an alert. It starts again when the source of country data changes. |
| `alerts.cooldown` | `1h` | Time before the same alert is repeated. |
| `alerts.upload_spike.min_bytes_per_minute` | `50000000` | An upload spike is at least this much in a minute (50 MB) … |
| `alerts.upload_spike.factor` | `5` | … and at least this many times the device's usual rate. |
| `alerts.resolvers` | `[]` | DNS servers your devices should use. If empty, those of this machine and those your DHCP server announces. |
| `alerts.blocklist_files` | `[]` | Files with one IP address or network (CIDR) per line. Lines starting with `#` or `;` are ignored. |

The rules:

| Rule | Alerts when |
| --- | --- |
| `new_device` | a device joins the network for the first time |
| `ip_change` | a device changes address, or an address moves to another device |
| `new_country` | a device contacts a new country |
| `new_asn` | a device contacts a new network operator. Off by default because ordinary browsing triggers it constantly; `alerts.disabled: []` turns it on |
| `upload_spike` | a device uploads far more than usual |
| `sensitive_plaintext` | a password, token or card number is sent unencrypted |
| `unusual_resolver` | a device uses a DNS server that is not expected |
| `blocklist` | a device exchanges traffic with an address in `alerts.blocklist_files` |
| `payload_capture` | a recording is started, or *Keep plaintext* is turned on |

### Recordings and plaintext

These limit features you start in the UI or with `netwatch pcap`. The defaults record nothing by themselves. See
[Recording a device](#recording-a-device) and [Keeping plaintext](#keeping-plaintext-without-recording).

| Option | Default | Meaning |
| --- | --- | --- |
| `pcap.enabled` | `true` | `false` prevents recordings. |
| `pcap.max_duration` | `10m` | Longest recording that can be started. |
| `pcap.max_bytes` | `100000000` | A recording ends early at this size (100 MB). |
| `pcap.keep_days` | `7` | Recordings are deleted after this many days. |
| `plaintext.enabled` | `true` | `false` prevents *Keep plaintext* from being used on any device. |
| `plaintext.flow_bytes` | `65536` | Kept of each flow, 1024 to 1048576. |
| `plaintext.max_bytes` | `200000000` | Kept of all flows together (200 MB), at least 1048576. The oldest are deleted first. |
| `plaintext.keep` | `24h` | Kept for this long. |

### Discovery

netwatch finds devices by listening. Active discovery also sends packets, and finds quiet devices sooner.

| Option | Default | Meaning |
| --- | --- | --- |
| `discovery.offline_after` | `5m` | A device counts as offline after this long without traffic. |
| `discovery.max_devices` | `4096` | Most devices to keep track of. |
| `discovery.active.enabled` | `false` | Send ARP requests to every address of the interface's own IPv4 subnets. |
| `discovery.active.interval` | `10m` | Time between rounds, at least `1m`. |
| `discovery.active.rate` | `20` | Most probes per second, 1 to 200. |
| `discovery.active.max_hosts` | `1024` | Skip subnets with more addresses than this, up to 4096. |
| `discovery.active.ping` | `false` | Also ping devices that are online. |
| `discovery.active.tcp_ports` | `[]` | Also try to connect to these ports of devices that are online, e.g. `[22, 80, 443]`. At most 20. |

`ping` and `tcp_ports` need `discovery.active.enabled`.

### Names, locations and processes

| Option | Default | Meaning |
| --- | --- | --- |
| `enrich.geoip` | `true` | Look up countries and network operators, on this machine. See [GeoIP](#geoip-countries-and-network-operators). |
| `enrich.geoip_country` | built-in | `.mmdb` file that replaces the built-in countries. |
| `enrich.geoip_asn` | built-in | `.mmdb` file that replaces the built-in network operators. |
| `enrich.dns_lookups` | `true` | Store which names each device looks up. See [DNS lookups](#dns-lookups). |
| `enrich.dns_cache` | `20000` | DNS answers remembered to name addresses. |
| `process.enabled` | `true` | Endpoint mode: show which process a flow belongs to. See [endpoint](#endpoint) for the privileges this needs. |
| `conntrack.enabled` | `true` | Gateway mode: recover the LAN address behind address translation. |
| `conntrack.interval` | `5s` | How often to read it, at least `1s`. |

### Capture and performance

The defaults suit most networks. Change these if the status line at the top of the UI reports dropped packets,
or to save memory.

| Option | Default | Meaning |
| --- | --- | --- |
| `capture.filter` | none | Only process matching traffic; see below. |
| `capture.blocks` | `32` | Number of capture buffers, 2 to 1024. Raise it if packets are dropped in bursts. |
| `capture.block_size` | `1048576` | Size of each buffer: a power of two from 65536 to 16777216. Together the defaults take 32 MB. |
| `capture.workers` | `0` | Threads that process packets, up to 64. `0` means one per CPU, at most 4. |
| `capture.queue` | `64` | Batches of packets waiting per worker, 1 to 4096. |
| `capture.snaplen` | `4096` | Bytes looked at per packet, 256 to 262144. Packets are captured in full while a recording runs or *Keep plaintext* is on. |
| `flows.max` | `65536` | Most connections tracked at once, at least 64. Beyond that the least recently active are written out early. |
| `flows.idle_timeout` | `1m` | A flow other than TCP ends after this long without packets. |
| `flows.tcp_idle_timeout` | `5m` | The same for TCP connections that were not closed. |
| `flows.active_timeout` | `30s` | How often long-running flows are written to the database. |

**Filter expressions** are a subset of tcpdump's: `arp ip ip6 tcp udp icmp icmp6`,
`[src|dst] host|net|port`, `ether host`, combined with `and or not ( )`. Traffic that does not match is ignored
altogether, so it does not count towards totals either. For example, to leave out your own SSH sessions and a backup server:

```sh
sudo netwatch run --iface eth0 --filter "not port 22 and not host 192.168.1.20"
```

## GeoIP: countries and network operators

netwatch shows the country and network operator (ASN) of internet addresses. All lookups happen on
your machine, and netwatch never downloads data itself.

You find it in the *Location* column of the Flows page and in the details of a flow. A device's page has
*Top countries* and shows the location of its top and newest destinations. The search box on the Flows page
takes country codes (`US`) and operators (`Cloudflare`), and CSV exports have columns for both. Local
addresses have no location. There are two sources for the data.

### Built-in data (default)

Nothing to set up. The data is part of the binary and as old as your netwatch release;
`netwatch version` and the Settings page show its date. Upgrade netwatch to refresh it.

If it was turned off, set `enrich.geoip: true` in the config file. `false` turns lookups off and
saves about 17 MB of memory.

### Your own database files

Use this for newer data or another source. netwatch reads MaxMind-format (`.mmdb`) files:

| Source | Files | How to get them |
| --- | --- | --- |
| [GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) | `GeoLite2-Country.mmdb`, `GeoLite2-ASN.mmdb` | Free MaxMind account; download them or use MaxMind's `geoipupdate` |
| [Merged-IP](https://github.com/NetworkCats/Merged-IP-Data) | `Merged-IP.mmdb` (about 100 MB), has both | Direct download, no account |

Check the licence of the data you choose. GeoLite's requires you to keep it up to date.

1. Put the files where netwatch can read them. The systemd service cannot see `/home`, so use
   `/etc/netwatch`. For example:

   ```sh
   curl -fLO https://github.com/NetworkCats/Merged-IP-Data/releases/latest/download/Merged-IP.mmdb
   sudo install -Dm644 Merged-IP.mmdb /etc/netwatch/Merged-IP.mmdb
   ```

2. Name them in `/etc/netwatch/netwatch.yaml`:

   ```yaml
   enrich:
     geoip: true
     geoip_country: /etc/netwatch/GeoLite2-Country.mmdb
     geoip_asn: /etc/netwatch/GeoLite2-ASN.mmdb
   ```

   For Merged-IP, give both settings the same file. Each setting replaces its half of the built-in
   data; leave one out to keep the built-in half. To try a file without editing the config, add
   `--set enrich.geoip_country=FILE --set enrich.geoip_asn=FILE` to `netwatch run`.

3. Restart netwatch (`sudo systemctl restart netwatch`). Settings → Location data shows the
   source and date in use. If a file is missing or unreadable, netwatch does not start and says why.

Restart again after updating the files. Flows already stored keep the location they were saved with.

## Recording a device

Normally netwatch keeps only metadata: who talked to whom, when and how much. A **recording**
saves the complete packets of **one device for a limited time** to a pcap file. Use it to see what
a device really sends, or to examine a problem in Wireshark.

- It contains everything netwatch can see of that device, **including unencrypted passwords and
  messages**. Only record devices you are authorized to, and treat the file as sensitive.
- It holds only traffic from while it runs, and only what passes the monitored interface
  (see [Modes](#modes-what-you-can-and-cannot-see)) and your `--filter`, if set.
- Encrypted traffic is saved encrypted.
- While it runs, every page shows a red banner with a Stop button. An alert is logged as well.

Start one in either way:

- **Web UI**: open the device (or one of its flows), tick the authorization box, choose a duration and
  press *Start recording*. When it has finished, *Download* appears in the list below the button.
- **Command line**, with netwatch running. Ctrl-C stops early and keeps what was recorded:

  ```sh
  sudo netwatch pcap --device 192.168.1.30 --duration 60s -o camera.pcap
  sudo chown "$USER" camera.pcap      # the file is private to root otherwise
  ```

Files are kept in the `pcap` folder of the state directory (`/var/lib/netwatch/pcap`) and deleted
after 7 days; copies you downloaded are yours to delete. The limits can be changed:

```yaml
pcap:
  enabled: true          # false disables recording entirely
  max_duration: 10m
  max_bytes: 100000000   # a recording ends early at this size
  keep_days: 7
```

### Opening recordings in Wireshark or tshark

The files are ordinary pcap files, which Wireshark, tshark and tcpdump open directly. You can
analyse them on any computer, and do not need root for it.

**Wireshark**: `wireshark camera.pcap`, or File → Open. Useful places to start:

- Type a display filter in the bar at the top: `dns`, `http`, `tls.handshake.type == 1`,
  `ip.addr == 203.0.113.9`.
- To find a flow you saw in netwatch, filter by the client port on its page: `tcp.port == 52001`.
- Right-click a packet → Follow → TCP Stream shows the conversation as text.
- Statistics → Conversations lists who exchanged how much.
- File → Export Objects → HTTP saves files sent over unencrypted HTTP. Treat them as untrusted.

**tshark**, Wireshark's command line version:

```sh
# Which protocols are in there, and who talked to whom?
tshark -r camera.pcap -q -z io,phs
tshark -r camera.pcap -q -z conv,tcp

# Names looked up
tshark -r camera.pcap -Y 'dns.flags.response == 0' -T fields -e ip.src -e dns.qry.name

# Servers contacted over TLS (HTTPS)
tshark -r camera.pcap -Y tls.handshake.extensions_server_name \
  -T fields -e ip.dst -e tls.handshake.extensions_server_name

# Unencrypted web requests
tshark -r camera.pcap -Y http.request \
  -T fields -e tcp.stream -e ip.dst -e http.request.method -e http.host -e http.request.uri

# One conversation as text; 0 is the tcp.stream number from the previous command
tshark -r camera.pcap -q -z follow,tcp,ascii,0
```

**"You don't have permission to read the file"**, although it is yours: Ubuntu's AppArmor profile
for tshark blocks files in your home directory, even with `sudo`. Let the shell open the file instead;
this works with all the commands above:

```sh
tshark -r - < camera.pcap
```

Or allow tshark to read your own `.pcap` and `.pcapng` files in your home directory permanently:

```sh
echo 'owner @{HOME}/**.pcap{,ng} r,' | sudo tee -a /etc/apparmor.d/local/tshark
sudo apparmor_parser -r /etc/apparmor.d/tshark
```

netwatch can read recordings back too: `netwatch run --read camera.pcap` shows the file in the web
UI (add `--listen 127.0.0.1:8081` if netwatch is already running). A file does not say which public IPv6
addresses are yours, so name your prefix to get locations and devices for them:
`--local-nets 192.168.1.0/24,2001:db8:1::/64`. Files saved by Wireshark
are usually pcapng; convert them first with `editcap -F pcap in.pcapng out.pcap`.

## Seeing the content of a flow

Click a flow on the Flows page (or on a device's page) for its details and, **if it was recorded
or kept**, its content. HTTP/1 requests and responses are shown with headers and bodies, chunked and gzip or
deflate bodies decoded; "Show as sent" and other protocols show each side's data as text, or
as bytes if it is not text.

Plaintext means that content could be read, not that netwatch has it. Without a
[recording](#recording-a-device) there is none to show. A recording covers what is sent while it
runs, so past traffic cannot be recovered:

1. Open a flow of the device, tick the authorization box and start a recording.
2. Repeat what caused the flow. It shows up as a new flow; click it. Its content appears while the
   recording is still running and stays available as long as the recording is kept (7 days).

Encrypted flows, which is most traffic today, stay unreadable: netwatch does not break
encryption. With `--read`, content comes from the file being read.

### Keeping plaintext without recording

To see the content of unencrypted flows you did not expect, turn on **Keep plaintext** on the page of a device
(or of one of its flows). It is off by default and set per device. From then on netwatch keeps the
first 64 KB of each of its flows that is known to be plaintext, for 24 hours. Encrypted flows and flows whose
protection is unknown are not kept.

- A notice on every page names the devices it is on for. Turning it on logs an alert.
- Passwords, tokens, cookies and card numbers are replaced with asterisks **where netwatch
  recognizes them**. It cannot find all of them, so only use this on devices you are authorized to
  monitor. See [SECURITY.md](SECURITY.md).
- Packets are captured in full while it is on, which takes more CPU on busy networks. If the
  status line reports dropped packets, turn it off or raise `capture.blocks`.

```yaml
plaintext:
  enabled: true          # false: cannot be turned on for any device
  flow_bytes: 65536      # of each flow
  max_bytes: 200000000   # of all flows together; the oldest are deleted first
  keep: 24h
```

## DNS lookups

The page of a device lists the names it asked a DNS server for: the result, how often, and when
last. That includes names it never connected to and lookups that did not work, which the flows do not show.

| Result | Meaning |
| --- | --- |
| an address | The latest answer. Addresses of the same name are listed together. |
| blocked | The answer was `0.0.0.0` or `::`, as Pi-hole and similar DNS servers send. Blockers that answer in another way show as "doesn't exist" or as an address. |
| doesn't exist | There is no such name. Many of these can point to a misconfigured device, or to malware. |
| server error or refused | The DNS server could not or would not answer. |
| No address or other data | The name exists, but not with what was asked for, such as an IPv6 address. |

- **Encrypted DNS cannot be seen.** Many browsers and phones use DNS over HTTPS or TLS.
- You see lookups that pass the monitored interface. In endpoint mode those are mainly this machine's own.
- A DNS server on your network, such as Pi-hole, also lists what it looks up for others.
- A lookup that asks for IPv4 and IPv6 at once counts as one. Those that got no answer at all are not listed.
- One line per name is kept for 7 days after it was last asked for, for up to 10,000 names and types per device.

This is close to a browsing history. `enrich.dns_lookups: false` turns it off, and `storage.lookup_days`
sets how long it is kept.

## Clearing data

*Clear data* on the Devices and Flows pages deletes everything netwatch has stored about your network, after
asking for confirmation: all devices with their labels and notes, flows, DNS lookups, totals, kept content and
alerts. netwatch then starts over as on a new network, so devices reappear without "new device"
alerts and get a new learning period. Alert rules and recordings (`pcap/`) stay. This cannot be undone.

*Clear* on the Alerts page deletes only the alerts, also after confirmation. What netwatch learned stays,
so clearing does not bring back alerts about things it has already reported as new.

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

`make build && sudo scripts/livetest.sh` tests live capture, process
attribution, recording and privilege dropping between two temporary network
namespaces, without touching your network.

[DESIGN.md](DESIGN.md) explains the architecture.

### Bundled data

| Data                         | Source                                                                                                 | Licence                                                                    | Refresh      |
| ---------------------------- | ------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- | ------------ |
| MAC vendors                  | IEEE registration authority                                                                            | public registry                                                            | `make oui`   |
| Countries, network operators | `user-country` and `origin-asn` from [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/) (public domain) | `make geoip` |

**Before each release**, run `make geoip`, then the tests, and commit the new table. It
verifies the published checksums and adds about 3.5 MB to the repository each time.
