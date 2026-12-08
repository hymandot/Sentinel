# Sentinel

Sentinel is a passive network intrusion detection system written in stable Rust. It streams PCAP and PCAPNG captures, tracks bidirectional flows, scores rule matches and anomalous flows, and groups related alerts into incidents. The same SQLite database serves the command-line exports, read-only REST API, and interactive dashboard.

## Quick start

Install stable Rust and a C toolchain for bundled SQLite. The default build works with offline captures and requires no packet-capture privileges or libpcap.

```sh
cargo build --locked --release -p sentinel
target/release/sentinel --db sentinel.sqlite3 analyze capture.pcapng --authorized --scope 192.0.2.0/24
target/release/sentinel --db sentinel.sqlite3 serve
```

Open [the local dashboard](http://127.0.0.1:8080). Start `serve` before analyzing a capture to watch counters and evidence update as the analysis writes to the database. You can select a run, filter alerts or incidents by severity, inspect individual records, drill into related alerts, and download alert evidence.

Use `--authorized` only for traffic you have permission to analyze. Repeat `--scope` to supply multiple authorized CIDRs. If you omit scope from offline analysis, your attestation covers the entire input file. A packet is in scope when either endpoint matches. The other endpoint can appear in evidence for an in-scope conversation.

To try Sentinel with generated documentation-address traffic, create a fixture and analyze it with the rules enabled:

```sh
cargo run --locked -p sentinel-engine --example fixture -- /tmp/sentinel-demo.pcap
target/release/sentinel --db sentinel.sqlite3 analyze /tmp/sentinel-demo.pcap --authorized --rules-only
```

## Commands

| Command | Purpose |
| --- | --- |
| `analyze CAPTURE --authorized` | Stream a local PCAP or PCAPNG file and print a JSON run summary. |
| `serve --bind 127.0.0.1:8080` | Serve the dashboard, read-only API, and update stream. |
| `export --format json` or `--format csv` | Stream alert evidence to standard output. Use `--run-id` and `--min-score` to narrow the export. |
| `purge --older-than-days DAYS` | Remove old finalized runs and their linked incidents and alerts. |
| `live --interface NAME --authorized --scope CIDR` | Capture traffic passively. Requires the `live` build feature and explicit authorized CIDRs. |

The global `--db` option defaults to `sentinel.sqlite3`. Use `sentinel COMMAND --help` for run limits and options.

```sh
target/release/sentinel --db sentinel.sqlite3 export --run-id 1 --format csv > alerts.csv
target/release/sentinel --db sentinel.sqlite3 purge --older-than-days 30
```

## Authorized live monitoring

On Linux, install the libpcap development package and give the Sentinel process only the capture permissions required for the chosen interface. Build with the `live` feature, then substitute your authorized interface and CIDRs:

```sh
cargo build --locked --release -p sentinel --features live
target/release/sentinel --db sentinel.sqlite3 live --interface eth0 \
  --scope 192.0.2.0/24 --scope 2001:db8:100::/48 --authorized
```

Sentinel opens a single named interface with promiscuous mode disabled, installs a scoped libpcap filter, and checks scope again before decoding transport data. The capture process reports kernel buffer drops when libpcap provides that counter. Press Ctrl+C to finalize the remaining flows and mark the run interrupted.

## Docker

```sh
docker build -t sentinel .
docker volume create sentinel-data
docker run --rm \
  --mount type=volume,src=sentinel-data,dst=/data \
  --mount type=bind,src="$(pwd)/capture.pcapng",dst=/captures/input.pcapng,readonly \
  sentinel analyze /captures/input.pcapng --authorized
docker run --rm -p 127.0.0.1:8080:8080 \
  --mount type=volume,src=sentinel-data,dst=/data sentinel
```

The image runs as UID 10001, so the mounted capture must be readable by that user. The container binds internally to all interfaces and the example publishes its port only on the host loopback interface. The application serves plain HTTP and has no built-in authentication. Keep access local or put it behind a controlled TLS and authentication proxy before sharing it.

## Architecture

[`crates/engine/`](crates/engine) decodes captures, tracks bidirectional flows, and scores evidence. [`crates/storage/`](crates/storage) persists run, alert, and incident records in SQLite. [`crates/sentinel/`](crates/sentinel) exposes the command line, REST API, and dashboard. Offline and live capture feed the same detection pipeline.

## Documentation

- [Architecture, detection, limits, and data retention](docs/architecture.md)
- [REST API and live updates](docs/api.md)
- [Verification, fuzzing, and benchmarks](docs/verification.md)

Sentinel is available under the [MIT license](LICENSE).
