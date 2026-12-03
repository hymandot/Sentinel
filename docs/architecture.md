# Architecture and detection

## Pipeline

`sentinel-engine` owns capture decoding, packet parsing, bidirectional flow state, and detectors. `sentinel-storage` handles migrations, SQLite transactions, incident correlation, keyset queries, and exports. `sentinel` owns Clap, background ingestion, the optional libpcap integration, and the Axum API and dashboard.

A blocking reader feeds the engine on one worker to preserve capture order and keep CPU-intensive work off the Tokio runtime. PCAP frames and PCAPNG blocks reuse one scratch buffer. The packet parser borrows headers and payload slices. The engine stores endpoints and counters in bounded tables and passes completed alert evidence through a Tokio channel with eight slots. Each slot carries up to 64 alerts and an optional metrics snapshot. The writer combines available batches in a transaction and applies backpressure if storage falls behind. The live capture loop may drop kernel-buffer packets during backpressure, and reports the libpcap count when available.

SQLite uses a four-connection pool, write-ahead logging, a busy timeout, foreign keys, and a schema version. Each alert and its incident update commit together. Dashboard change notifications come from a shared revision watch that checks SQLite every 750 ms. This also works when the analyzer and dashboard run in different processes with the same local database.

## Capture support

| Layer | Support |
| --- | --- |
| Capture files | PCAP 2.4 in both byte orders with microsecond or nanosecond timestamps. PCAPNG version 1 sections, interface descriptions, enhanced, simple, and legacy packet blocks. |
| Link | Ethernet with up to eight VLAN tags, raw IPv4 and IPv6, Linux cooked v1 and v2. |
| Network | IPv4, IPv6, and common IPv6 extension chains. Atomic IPv6 fragments are accepted. |
| Transport | TCP header and flags, UDP, ICMP and ICMPv6 type and code, and echo identifiers. |
| DNS | Header and first question metadata on UDP port 53 or a complete, length-prefixed message starting in a TCP segment. Compression traversal and expanded-name length are bounded. |

The file reader caps a block at 16 MiB, a recorded frame at 1 MiB, and a PCAPNG section at 1,024 interfaces. It stops on structural file errors. The run remains queryable with status `failed` and any committed partial evidence. An analyzer terminated without running its shutdown handler can leave a run marked `running`.

Sentinel counts and skips malformed packets, unsupported encapsulations, and fragments requiring reassembly. It inspects individual packets and reads DNS metadata from complete plaintext messages. It accepts capture-side checksum offload. VLAN parsing is supported offline. The live kernel filter uses standard libpcap network expressions, so the interface and libpcap must expose matching IP traffic for the filter to see it. Monitor a VLAN subinterface when the capture device presents tagged Ethernet frames.

## Flow state and clocks

The flow key consists of the canonical pair of IP-and-port endpoints and transport protocol. ICMP echo flows use the echo identifier in place of ports. Forward traffic follows the first observed direction except for observable replies such as TCP SYN-ACK, DNS responses, or ICMP echo replies. Each flow tracks directional packet and IP byte counts, first and last observation, TCP SYN and reset counts, and DNS query and response counts.

Flows expire after 60 seconds of inactivity or 900 seconds of age by default. Both limits are configurable. Offline analysis uses capture time and flushes remaining flows at EOF. Live analysis uses capture time with a wall-clock tick while the input is idle. Late frames use the current monotonic watermark and increment `late`. Timestamp-less PCAPNG frames increment `untimed` and use the current watermark, which is initially zero. Anomaly alerts are dated at flow finalization.

The defaults are 50,000 active flows and 12,000 tracked rule sources per run. At capacity the engine counts pressure in `evicted_flows` or `evicted_sources`. It evicts the flow with the earliest deadline or the oldest inserted source in the current window. Capacity-evicted flows are excluded from training and scoring.

## Rules and anomaly models

The rules use fixed 30-second windows aligned to the Unix epoch. Evidence includes the triggering count, threshold, and window width. One alert per source and signal is emitted in a window while the source remains in the tracking table.

| Detection | Evidence at the trigger | Base score |
| --- | --- | ---: |
| TCP SYN fan-out | At least 24 distinct destination IP and port pairs from an initiator, measured on SYN packets without ACK. | 72 |
| TCP SYN burst | At least 150 initiator SYN packets without ACK from a source. Retransmissions contribute to the count. | 54 |
| Encoded DNS labels | Six standard DNS queries from a client, each with an alphanumeric label of at least 40 bytes and Shannon entropy of at least 3.6 bits per character. | 68 |
| DNS NXDOMAIN burst | Twenty standard NXDOMAIN replies delivered to a client. | 45 |

Each supported transport has a separate online model. Each completed flow contributes log packet count, log mean IP bytes per packet, log IP byte rate, and reverse packet fraction. A running mean and variance produce a maximum absolute standardized deviation with a per-feature variance floor. A three-centroid online k-means model measures distance to the nearest learned cluster, scaled by its running average radius and a minimum distance floor. The first 32 completed flows per transport seed the run's baseline. Subsequent flows are flagged for a standardized deviation of at least 6 or a cluster distance ratio of at least 1. Flagged samples are excluded from baseline updates. Statistical, cluster, and joint matches score 58, 55, and 78, respectively.

Alerts contain numeric observations and configuration-independent signal types. They flag behavior for review and do not establish intent. The passive sensor can only evaluate traffic visible in the capture. Incomplete flows, shared IPs, busy resolvers, or nonstationary traffic can change detector behavior. A capture with unusual warm-up traffic can produce an unrepresentative baseline. Use `--rules-only` to disable anomaly scoring.

## Incidents and data retention

Within a run, alerts for the same source join an incident whose current time range is within five minutes. The score is the maximum alert score plus eight points for each distinct additional signal and two points for each alert beyond the first, with the repeat contribution capped at eight and the total capped at 100. Scores 0–39 are low, 40–64 medium, 65–84 high, and 85–100 critical.

SQLite holds per-run counters, alert addresses and timestamps, numeric evidence, and derived incidents. Raw frames, payloads, DNS names, MAC addresses, capture paths, interface names, configured CIDRs, and per-flow histories stay transient. A newly created database has mode 0600 on Unix. The database, sidecars, backups, and exports can contain sensitive IP metadata. Run `purge --older-than-days DAYS` as part of the intended retention schedule. Purging cascades to related records and uses SQLite secure deletion for database pages. Protect and age existing WAL files, exports, and backups under the same policy.
