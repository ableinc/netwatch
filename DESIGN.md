# netwatch design

netwatch is one static Linux binary that answers three questions about a network
you own: which devices are present, who they talk to, and how much and what kind
of data they exchange. It is passive by default and stores metadata, not payload, unless
the user asks for the content of a device.

## Architecture

```
 AF_PACKET ring ─┐                    ┌─ worker 0: decode → flow shard → inspect ─┐
 (or pcap file)  ├─ reader ─ batches ─┼─ worker 1 ...                             ├─ events ─ brain ─ writes ─ SQLite
                 ┘  (hash by flow)    └─ worker N                                 ┘             │
                                                                                                └─ hub ─ SSE / API / metrics
```

* **Reader** (one goroutine): walks the TPACKET_V3 ring and copies frames into
  pooled batches. A cheap symmetric hash of addresses and ports picks the worker,
  so both directions of a flow always reach the same worker, in order.
* **Workers**: decode, update their own flow-table shard, run protocol parsers on
  the first few payload packets of each flow. One lock per shard, taken per batch.
* **Brain** (one goroutine): the only writer of the device registry, alert state
  and rollup aggregates. Single ownership removes most locking and ordering bugs.
* **Writer** (one goroutine): applies write batches to SQLite in transactions.

### Backpressure

Every queue is bounded. Reader → worker is non-blocking: a full queue drops the
batch and counts it (`queue_drops`), since blocking would only move the loss into
the kernel ring. Everything after the workers blocks, so a slow disk
surfaces as visible packet drops, never as unbounded memory. Kernel ring drops
are reported separately. pcap replay blocks instead of dropping.

### Clock

Flow timeouts, device liveness and alerts run on *packet time*, advanced by the
wall clock during live capture. Replaying a capture therefore gives the same result
every time, which is what the golden tests rely on.

### Shutdown

Cancel context → reader returns → worker queues close → workers flush open
flows → event queue closes → brain flushes rollups and devices → writer drains →
database closes. Each stage ends because its input closed.

## Package layout

| Package | Responsibility |
|---|---|
| `cmd/netwatch` | CLI |
| `internal/config` | YAML + env + flag config, validation |
| `internal/capture` | AF_PACKET source, pcap read/write, filter compiler |
| `internal/decode` | Link/IP/TCP/UDP decoding; DNS, DHCP, TLS, QUIC, SSDP, NBNS parsers |
| `internal/flows` | Flow table: state, timeouts, LRU eviction |
| `internal/content` | Reassembles recorded flows and decodes HTTP/1 for display |
| `internal/enrich` | DNS correlation, protocol classification, SNI, GeoIP, plaintext checks |
| `internal/geoip` | Embedded country and operator table: format, reader, writer |
| `internal/discovery` | Device registry, passive extraction, OUI table, optional active probes |
| `internal/alerts` | Rules, cooldowns, upload baseline |
| `internal/procattr` | sock_diag + /proc attribution, optional eBPF (`-tags ebpf`) |
| `internal/conntrack` | ctnetlink table dump for NAT translation |
| `internal/store` | SQLite schema, migrations, queries, retention |
| `internal/engine` | Wires the stages together |
| `internal/api`, `internal/web` | HTTP API, SSE, metrics, embedded UI |
| `internal/privs` | Capability and user dropping |
| `internal/nl` | Minimal netlink client |
| `internal/testpkt` | Synthetic packet builder used by tests |
| `tools/` | OUI and GeoIP table generators, demo capture generator |

## Data model

* **Device**: keyed by MAC. Traffic with a local IP whose MAC cannot be known
  (tunnels, routed segments) uses the key `ip:<address>`. Randomized MACs are
  flagged, not treated as an error; a phone that rotates its MAC is a new device.
  Devices behind a relay are a special case, see below.
* **Flow**: 5-tuple oriented client → server. Orientation comes from the SYN, or
  from port numbers when capture starts mid-stream. Long flows are exported every
  `flows.active_timeout`: the stored row carries running totals and is replaced by
  id, while rollups receive only the delta.
* **Rollups**: bytes, packets and flows per device per minute, hour and day, plus
  hourly totals per device per domain, destination, protocol.
* **Destination**: first and last time a device contacted a domain or IP.
* **Alert**: kind, severity, device, dedup key, time, acknowledgement.

### Devices behind a relay

Wi-Fi extenders, and computers that bridge a virtual machine onto Wi-Fi, send other
devices' frames under their own MAC. Keyed by MAC, all of them would be one entry with
mixed names, a wrong type and everyone's traffic. `internal/discovery/relay.go` separates
them, using evidence only:

| Evidence | Effect |
|---|---|
| DHCP request whose frame was not sent by the client it names, nor by a DHCP relay agent | The client is behind the sender. Its real MAC is its id, so it keeps its entry when its address changes |
| The MAC announces an extender's setup service (NETGEAR's `_mywifiext`) | The MAC is shared; that address is the extender's own |
| Two IPv4 addresses in use at the same time under different mDNS names | The MAC is shared; which address is its own is unknown |

Once a MAC is known to be shared, each IPv4 address that is not the relay's own becomes
a device `<MAC>@<address>`, linked to the relay by `via`. If DHCP later shows its MAC, the
entry is merged into that one, with its history, label and notes. A server may refuse a DHCP
request, so it counts after an acknowledgement, or once two seconds pass without a refusal. An
address that was idle for over 30 minutes may have a new user, so then the old entry is
only merged if the mDNS name matches too.

What cannot be tied to a device is not guessed. IPv6 addresses are credited to a device
behind a relay if it lists them in mDNS, uses the same mDNS name, or the address contains its
MAC; others stay with the relay, without the names and services heard from them.
Taking over an address that another device holds still raises an alert, as a relay looks
like ARP spoofing. The host netwatch runs on is never split.

A split happens after the fact. Stored flows have addresses, so they move to the new entry.
Totals do not, so those from before the split stay with the relay; its page says so.
What alerts consider normal is copied, so a split does not raise a burst of them.

SQLite runs in WAL mode. Migrations are numbered SQL steps applied in a
transaction and recorded in `schema_migrations`.

## Keeping plaintext

Off unless the user turns it on for a device. Workers then copy the start of its flows
(`internal/engine/keep.go`). Whether a flow is plaintext is often known only after a few packets, so
until then the copies wait in memory, within a limit; those of encrypted flows are dropped, and so are those of
flows that are still unknown when inspection ends. Known secrets are overwritten in place before anything
leaves the worker. That keeps lengths, so TCP reassembly and HTTP parsing work on the result.

Packets go to the `content` table rather than to files: they expire with one `DELETE`,
and are written in the same batches as everything else. Packets are captured in full while the
setting is on for any device, which costs some CPU and ring space.

## Clearing data

Most of what is stored is also in memory and would be written again. So the brain first resets the flow tables,
registry and alert state, then queues the deletion behind the batches the writer still has. Workers may
have sent results from before the reset; every message carries an epoch, and the brain drops those of an old one.

## Choices and trade-offs

* **Own decoder on `x/sys/unix` rather than a gopacket fork.** `google/gopacket`
  last released in 2020. `gopacket/gopacket` is actively maintained and would be the
  choice if we needed breadth, but we need about ten protocols, no allocation per
  packet, and parsers we can fuzz directly. Cost: we own the parsing code.
* **Own small filter compiler.** tcpdump expressions normally need libpcap. We
  compile a documented subset to classic BPF through `x/net/bpf`.
* **Hand-written netlink and Prometheus text.** Two message types and a dozen
  metrics do not justify the dependencies.
* **`modernc.org/sqlite`**: slower than C SQLite and adds several MB, but keeps
  `CGO_ENABLED=0`. Writes are batched, so throughput is not the limit.
* **IP → domain mapping is a heuristic.** CDNs share addresses. SNI and Host win
  over DNS correlation, and the source of each name is kept. ECH hides the real
  SNI, and encrypted DNS removes the DNS signal.
* **Own GeoIP table built from public-domain data.** GeoLite2 and databases merged from
  it carry terms, such as destroying old copies within 30 days, that do not fit data
  embedded in released binaries. We embed only country and operator as sorted ranges:
  3.5 MB compressed, about 17 MB in memory, against 98 MB for the merged database we
  evaluated. IPv6 is resolved per /64. Users can still supply MMDB files.
* **Country alerts relearn when the data source changes.** Otherwise every country a
  long-known device already uses would raise an alert after an upgrade.
* **Only the first packets of a flow are inspected.** Cheaper and more private;
  the price is that patterns later in a connection are missed.
* **Large frames.** With GRO/GSO the kernel hands us merged segments, so packet
  counts are lower than on the wire. Byte counts are accurate to within header overhead.

## Threat model (summary; see SECURITY.md)

Anyone on the network controls the bytes we parse, including names shown in the
UI. Parsers are bounds-checked and fuzzed; decode panics are contained per packet
as a last resort; names are stripped of control characters on ingest;
the UI only inserts text nodes; CSP forbids inline script. The web UI binds to
loopback, requires a token, checks `Host` (DNS rebinding) and rejects cross-origin
writes. Memory held for remote-controlled state (flows, devices, DNS cache,
reassembly) is capped everywhere.

## Out of scope

ARP spoofing, MITM, TLS interception, credential capture, exploits, brute force.
Active probing is off by default and limited to ARP, ping and TCP connect inside
the local subnet.
