# Security

## Reporting

Please report vulnerabilities privately through the repository's security advisory
page rather than a public issue.

## What netwatch stores

| Data | Where | Kept |
|---|---|---|
| Device MAC, IPs, hostnames, vendor, announced services, your labels | `netwatch.db` | until deleted |
| Flows: addresses, ports, byte and packet counts, timings, protocol | `netwatch.db` | 7 days |
| Names contacted: DNS answers, TLS/QUIC server name, HTTP `Host` | `netwatch.db` | 7 days in flows, 90 days in rankings |
| Names each device looked up in DNS, with the result, a count and times | `netwatch.db` | 7 days; `enrich.dns_lookups: false` turns it off |
| Country and network operator of remote addresses | `netwatch.db` | 7 days in flows, 90 days in rankings; per-device lists used by alerts until deleted |
| Bandwidth totals | `netwatch.db` | 7 days (minutes) to 2 years (days) |
| Process and user names (endpoint mode) | `netwatch.db` | 7 days |
| Access token | `token` | until deleted |
| Full packets, **only when you start a recording** | `pcap/*.pcap` | 7 days |
| Start of unencrypted flows, **only of devices you turn it on for** | `netwatch.db` | 24 hours, at most 200 MB |

This is a detailed record of people's behaviour even without payload. Tell the
people on your network, and check what the law requires where you are.

Files are created with mode 0600 in a 0700 directory. They are **not encrypted**;
use disk encryption if that matters. Deleted rows are overwritten in the database, but copies
can remain for a while in its `-wal` file, and on the disk itself. *Clear data* in the UI deletes
everything in the table above that is in `netwatch.db`, and shrinks the file; recordings stay.

Packets are inspected in memory. The plaintext check looks for passwords, tokens
and card numbers in the first packets of unencrypted connections and records only
the category ("password"), never the match. A test asserts that a password in the
fixture traffic does not reach the database files.

**Keep plaintext** is off for every device until you turn it on, and `plaintext.enabled: false`
prevents that. It raises an alert, and a notice shows in the UI for as long as it is on. It then stores what
the device sends and receives unencrypted, which can be private. Before storing, netwatch overwrites
passwords, tokens, cookies and card numbers it recognizes in HTTP, form, JSON, XML, FTP, mail, MQTT and
telnet traffic. **This is not complete**: it misses secrets in compressed or binary data, under
unusual names, or whose name is split over two packets. Treat the database as sensitive
while this is on. Recordings are never masked.

A recording starts only on an authenticated request naming one device (for a Wi-Fi
extender, not the devices behind it), is limited
in time (10 minutes) and size (100 MB), raises an alert and shows a banner in the UI.

The page of a flow shows its content if it was recorded or kept. A recording can include passwords sent
unencrypted. Content is read on request, needs the same token, and is not stored
anywhere else. netwatch does not search it for credentials or decrypt anything.

netwatch makes no outbound connections, apart from active discovery if you enable it.
Countries and network operators are looked up in data built into the binary, so no address
leaves the machine.

## Threat model

**Someone on the network sends hostile packets.** They control everything we
parse. Parsers check bounds, bound recursion, counts and buffers, and are fuzzed.
Recorded content is decoded with limits on size, count and decompression, and
shown as text with invisible and direction-changing characters made visible.
A parser panic is contained to its packet, counted and logged. Names lose control
and formatting characters on ingest (terminal escapes, bidi tricks); the UI inserts
them as text only, with a CSP that forbids inline script; CSV export defuses formulas.
Flows, devices, addresses, DNS mappings, reassembly buffers and queues are capped, so
floods cost accuracy, not memory. Labelled devices are never evicted.

Known gaps: discovery protocols are unauthenticated, so names, types and
addresses can be spoofed. A forged DNS answer can mislabel a flow (its
name is marked as coming from DNS). A rogue DHCP server's resolvers are trusted
unless `alerts.resolvers` is set. A flood of fake devices can fill the
inventory and hide a new one; watch `devices_denied`. A device can pose as a Wi-Fi
extender and make up devices behind itself. It cannot take over another device's address
that way without the usual alert.

**A web page tries to reach the UI.** It listens on loopback, needs a token,
rejects cross-origin writes, uses a `SameSite=Strict`, `HttpOnly` cookie, and only
answers to IP addresses, `localhost` and `web.allowed_hosts` (DNS rebinding).

**Someone on the LAN, if you bind to another address.** Traffic is plain HTTP, so
the token can be sniffed. Put a TLS reverse proxy in front, or use an SSH tunnel.

**netwatch itself is compromised.** Capture needs `CAP_NET_RAW` and, for
promiscuous mode, `CAP_NET_ADMIN`. After opening its sockets netwatch drops
capabilities on every thread and sets `no_new_privs`. The open capture socket still
lets it read traffic. What is kept:

| Mode | Kept |
|---|---|
| mirror | nothing |
| gateway | `CAP_NET_ADMIN`, for conntrack; set `conntrack.enabled: false` to drop it |
| endpoint | `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, only if granted. **Started as plain root, they are granted**; set `process.enabled: false` to drop them, or use the systemd unit, which does not grant them |

The systemd unit runs as an unprivileged dynamic user in a sandbox. Prefer it to
running as root. When started as root without `--user`, the process stays uid 0.

**Local users.** Anyone who can read the state directory can read everything.

## Not implemented, on purpose

ARP spoofing, MITM, TLS interception, credential capture, exploits, brute force.
QUIC Initial packets are decrypted to read the server name. Their keys derive
from a value sent in the clear, by design of the protocol; no secret is involved
and nothing after the handshake's first message can be read.
