# pkt

Packet explorer written in **Rust**, with **simultaneous TUI and local web views**.
Its own Linux capture engine uses `AF_PACKET`: it does not run `tcpdump`, link
against `libpcap`, or depend on Wireshark.

## Build and run on Linux

Static Linux binaries for amd64 and arm64 are available in
[Releases](https://github.com/asancheza/pkt/releases/tag/v0.4.0).
The installer downloads over HTTPS, verifies SHA256SUMS, and installs into
`~/.local/bin`, without sudo or capture permissions:

```sh
curl -fL --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/asancheza/pkt/v0.4.0/install.sh -o install-pkt.sh
# Review the script before running it.
sh install-pkt.sh
pkt --trace google.com --web
```

Checksums detect corrupted downloads; they are not an independent signature.
You can also build from source:

Requires stable Rust with edition 2024 support and a network interface.

```sh
cargo build --release
./target/release/pkt --interfaces
```

The recommended option is to grant only `CAP_NET_RAW` to the compiled binary.
`setcap` is usually provided by `libcap2-bin` (Debian/Ubuntu) or `libcap` (Fedora).
Grant this capability only to a trusted binary and restrict who can execute
it: any user with execute permission will be able to capture traffic.

```sh
sudo setcap cap_net_raw=ep ./target/release/pkt
./target/release/pkt --interface eth0 --tui --web
```

Replace `eth0` with an interface listed by `--interfaces`, such as `wlan0` or `lo`.
Reapply `setcap` after rebuilding. To remove the permission:

```sh
sudo setcap -r ./target/release/pkt
```

You can also open the socket using `sudo` from a regular user account:

```sh
sudo ./target/release/pkt --interface eth0 --tui --web
```

In both cases, after opening the socket and before starting threads, the program
drops its capabilities. With `sudo`, it also clears supplementary groups
and switches to the original user's UID/GID. The TUI, decoder, and server
do not run as root. Running directly as root without an original
`sudo` user is rejected.

The exact URL appears at startup and in the TUI footer:
`http://127.0.0.1:8790/<random-token>/`. The token changes on every run;
do not use just the server root. Open that URL in your browser.

```sh
# Terminal only; the default mode in an interactive terminal
./target/release/pkt -i eth0

# Web only; automatically select an available port
./target/release/pkt -i eth0 --web --port 0

# Both views, with an initial display filter
./target/release/pkt -i eth0 --tui --web --filter "tcp 443"

# Up to 1024 bytes per packet instead of the default 256
./target/release/pkt -i eth0 --snaplen 1024 --web
```

## Interface

- TUI: `q` quit, `Space` pause the view, `/` edit the filter, `Enter` finish
  editing, `Esc` clear the filter when not editing, arrow keys or `j/k` select,
  `g` select the first retained packet, `G` follow the latest.
- Web: protocol filters, search, packet selection, decoded layers,
  hex/ASCII bytes, activity, and JSON export. Packets / Connections /
  Investigate domain navigation, a resizable inspector, and a
  Ctrl-K / Cmd-K command palette.
- `Ctrl-C` stops capture and closes both views.

**Pausing the view does not stop capture.** Filters are local, not
BPF filters: every term must appear in the protocol, source, destination, or
information fields. They do not reduce traffic received by the engine. The web
view shows up to 400 matching rows and searches its last 2000 received packets;
the TUI searches the last 2000 packets retained by the engine. A warning appears
if the browser falls behind that window.

## Investigate an HTTPS request

```sh
# DNS -> TCP -> verified TLS -> HEAD /; JSON report on stdout
pkt --trace google.com

# Dashboard without capture or CAP_NET_RAW; preloads the name, probes only on request
pkt --trace google.com --web

# Capture and active diagnostics from the Investigate domain tab
pkt -i eth0 --web

# Preserve path/query, explicitly follow up to two validated redirects
pkt --trace 'https://example.com/path?query=value' --redirects 2

# Bounded GET, not a browser page load
pkt --trace https://example.com/ --method GET --body-limit 65536

# Explicit startup-only private-network permission (use only networks you own)
pkt --web --allow-private 10.20.0.0/16
```

The timeline shows DNS, TCP connection, TLS with certificate and hostname
verification, first byte, and HTTP response. Route tracing uses IPv4/IPv6 UDP probes
with increasing TTL/hop limits and the Linux ICMP error queue: up to 24 hops, one probe
per hop, and a 500 ms timeout. It does not need to run traceroute. Unanswered
hops do not prove a failure. It uses the system route rather than forcing the
capture interface. IPv6 uses Linux hop-limit probes and the IPv6 error queue.

By default, only public destinations can be investigated. Optional `--allow-private`
CIDRs are fixed at startup; neither the web API nor a redirect can broaden them.
Each resolved destination is revalidated and pinned before connecting, including
every redirect and fallback address.
Each request triggers DNS, HTTPS, and network probes; this is not passive capture.
HEAD is the default; bounded GET and up to five redirects are explicit options.
The tool does not load resources or decrypt captured traffic. HTTP timing includes
time to first byte. History keeps eight reports in browser memory. With an explicit
startup `--archive-dir`, reports can also be saved, reopened and compared locally;
otherwise no report archive is written.

Each investigation phase has an **expandable inspector**: resolved addresses
and DNS policy, TCP endpoint/port, SNI, TLS version and cipher suite,
ALPN, and certificate details (subject, issuer, validity, SAN, and serial number).
HTTP includes the outgoing request, final headers, bytes, and informational responses.
Cookies, authorization values, CSP nonces, and headers containing token/api-key/secret
are redacted before being sent to the browser or exported; review the other fields
before sharing. DNS TTL/CNAME observations are separately sourced and bounded;
the system resolver itself does not expose them. A supplemental DNS observation is
not proof that the system lookup used that same answer. On Linux, each hop lets you inspect the received ICMP type
and code, without replacing missing responses with fictitious data.

Connections maintains an independently bounded session table, including typed TCP
sequence/ACK/flag evidence and cumulative counters after individual packets leave
the **2000-packet retained window**. Session eviction, missing packet IDs, partial
handshakes and bounded sequence history are disclosed. Possible retransmission or
out-of-order evidence is not proof of network loss. Stream reconstruction is not claimed.
Request correlation matches only the actual HTTPS connection attempts' bidirectional
socket pairs and capture-time intervals, never all traffic to resolved CDN addresses.
It discloses missing evidence, kernel drops and capture/probe route differences.
System DNS is not attributed to an exact captured wire transaction.

## Open an existing capture

The PCAP reader is also implemented from scratch. It accepts classic PCAP 2.4,
both byte orders, and microsecond/nanosecond timestamps, with Ethernet, raw IP,
or Linux cooked v1/v2. Bounded PCAPNG input preserves interface/link metadata and
timestamp resolution. Timestamp-less simple blocks remain explicitly timestamp-less.
The workspace importer rejects records larger than 65,535 captured bytes rather
than silently truncating them. Supplemental Name Resolution and Interface
Statistics blocks are bounded-validated but not rendered; other unsupported
PCAPNG block types fail explicitly.

```sh
./target/release/pkt --read captura.pcap --tui --web
```

No capture permissions are required. On macOS, you can build and use this
offline mode, but **live capture is Linux-only**. The file is ingested
without replaying its original timing and remains available until you quit.
The interface labels it as an offline file, not live traffic.

The web **PCAP** button exports exact server-retained bytes, not reconstructed
browser hex. Its scope is the whole retained engine window, independent of browser
filters; mixed link types or missing timestamps cannot be represented by the
classic writer and produce an explicit error. Capture timestamps retain their
source and exact epoch nanoseconds, separate from ingestion/activity timestamps.
Original sub-nanosecond ticks remain available as metadata; floating display
seconds are approximate, and classic export refuses rounding. PCAP export is
bounded to 128 MiB and also rejects differing snaplens or unlimited snaplen zero.

Recording is opt-in and bounded:

```sh
pkt -i eth0 --web --record-dir ./captures --record-bytes 16777216 --record-files 4
pkt --web --archive-dir ./reports
```

Rotation deletes only files created by its own recording session, never unrelated
captures or files from earlier sessions/crashes; limits are **per session**, not
a global disk quota. Archive paths and recording limits are startup-only. Saved reports are
schema/size/ID validated, redacted and owner-only; review all exported data before
sharing. Imported JSON is validated rather than trusted as live capture evidence.
Archives default to 100 reports, 2 MiB per report and 64 MiB total; full archives
and duplicate IDs fail explicitly rather than overwriting evidence. Configured
directories must be owner-only; parents must already exist and path components
must not be symbolic links. CLI and browser report JSON exports use the same
in-memory sanitizer even when disk persistence is disabled.
Repeated phase names from redirects and address fallback are preserved in order.
Comparisons identify each occurrence by name, one-based occurrence and zero-based
report stage index. Phase deltas are emitted only for matching ordered phase,
redirect URL/method and connection-attempt layouts; changed or ambiguous layouts
are flagged and displayed as separate before/after evidence without phase deltas.
Source ports and observation clocks do not define layout equivalence.

## Scope and privacy

Decodes Ethernet, VLAN, ARP, IPv4/IPv6, common IPv6 extensions, TCP, UDP,
DNS headers over UDP, and ICMP/ICMPv6. It does not perform reverse DNS lookups,
TCP/IP stream reassembly, checksum validation, or TLS/QUIC decryption. It does
not identify HTTP/HTTPS solely by port number. Non-initial fragments are not
interpreted as transport headers.

Passive capture does not enable promiscuous mode or inject packets. Active
investigations do send HTTPS requests and UDP probes. `AF_PACKET` observes only
the selected network namespace and interface. Loopback may produce incoming
and outgoing copies of the same packet; they are not deduplicated. On links
that are neither Ethernet nor raw IP, bytes are displayed without claiming
they have been decoded.
During live capture, flows to/from the web dashboard's own loopback port are
excluded from the viewer so its requests do not generate recursive traffic
in the interface. An offline PCAP file is not modified.

Traffic volume counters use the packet length reported by the socket, not just
the retained bytes. Protocol statistics are cumulative. Activity measures
ingestion over the last 60 seconds; drops are those reported by
`PACKET_STATISTICS`, separate from packets leaving the UI window.

At most 2000 packets are retained, with 256 bytes per packet by default
(`--snaplen 64..65535`). **Bytes may contain sensitive data or unencrypted
traffic.** Captures are not saved automatically, and data is not sent to
external services. JSON export includes the retained bytes of all matching
packets in the browser window, not just the 400 displayed rows.

The web server listens only on IPv4 loopback, requires a random path, and does
not enable CORS. Do not expose the port or share its URL; the token does not
protect against other processes running as the same user. Capture only
networks and devices you are authorized to monitor.

## Development

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
# Linux automation without a hosted workflow
sh scripts/validate-linux.sh
# Reproducible, bounded synthetic decode + store measurements
cargo run --release --example benchmark -- 100000
```

Tests use synthetic packets and temporary files; they do not require root
or read real traffic by default. The deterministic malformed corpus exercises
decoder truncation and bounded capture readers. The release benchmark emits JSON
with packet throughput, user/system CPU and peak RSS. It measures synthetic
decode/store work, **not kernel capture speed or live drop rates**.

In an isolated Linux network namespace/container, `PKT_TEST_LIVE=1 sh
scripts/validate-linux.sh` additionally runs ignored capture checks and a bounded
1000-datagram loopback load. Root test launch needs `NET_RAW`, `SETUID`, `SETGID`
and `KILL`; no external/public load is generated. Results distinguish application
delivery, duplicate loopback copies, kernel drops and retained-window eviction.
Do not compare architectures/build profiles as if they were equivalent.

The optional `node tests/workspace.cjs` browser check requires an existing
Playwright installation and browser (`PKT_CHROME` selects a Chrome executable).
Build the debug binary first, or set `PKT_BINARY`. It uses a temporary offline
capture, real local export/archive APIs and an explicitly mocked investigation;
it sends no public probes and does not manufacture screenshot evidence.

## Project website / GitHub Pages

The landing page and static documentation live in `docs/`, separate from
the capture dashboard in `web/`. They require no dependencies or build step:

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory docs
```

Open `http://127.0.0.1:8080/`. Images show the real application using a
PCAP generated with documentation addresses, not private traffic. The
diagnostics screenshot shows a real active request to google.com.
The theme switcher changes only the project website, not the installed application.

Published website: [pkt](https://alejandrosanchezacosta.com/pkt/).
The [asancheza/pkt](https://github.com/asancheza/pkt) repository contains
the Rust engine, TUI, local dashboard, installer, and project website.

GitHub Pages serves the `/docs` directory from the `main` branch, with HTTPS
enabled, `.nojekyll`, and relative paths. The local capture dashboard is
independent of this static website.
