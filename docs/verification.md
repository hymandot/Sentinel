# Verification and benchmarks

## Build and test

Run these commands from the workspace root. The all-features commands require the libpcap development package. Two Cargo build jobs are suitable for modest development machines.

```sh
export CARGO_BUILD_JOBS=2
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --all-features
```

The suite covers capture byte order and clock options, malformed capture and packet handling, zero-copy UDP parsing, IPv4 and IPv6 fragments, TCP and UDP DNS metadata, expiry, rule and model outcomes, SQLite durability and rollback, pagination, correlation, retention, CLI integration, API filters, event streaming, and both export formats.

## Fuzzing

Install nightly Rust and `cargo-fuzz` for development fuzzing. The executable and normal test suite use stable Rust. Refresh the seed corpora in a clean checkout for a reproducible smoke run:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --version 0.13.2 --locked
cargo run --locked -p sentinel-engine --example fuzz_seed -- fuzz/corpus
cargo +nightly fuzz run packet -- -seed=20261128 -runs=20000 -max_len=4096
cargo +nightly fuzz run capture -- -seed=20261128 -runs=20000 -max_len=8192
```

The packet target exercises every supported link type. The capture target passes accepted frames through the full detector with small state limits. The seeder includes classic PCAP, PCAPNG, Ethernet DNS and TCP, and raw IPv6 ICMP. Fuzz seeds and crash artifacts stay local.

## Detection evaluation

```sh
cargo run --locked -p sentinel-engine --example evaluate
```

The evaluator generates captures with labeled threshold-boundary cases for all four rules and a held-out normal flow and anomalous flow after model warm-up. A case is a source, detection signal, and timestamp. It reports true positives, false positives, true negatives, and false negatives. Unmatched or duplicate alerts contribute false positives. This checks deterministic detector behavior on synthetic traffic. The results describe only those fixtures.

## Performance

```sh
cargo bench --locked -p sentinel-engine --bench analysis
```

The two Criterion measurements cover capture reading and packet parsing, then capture reading, parsing, flow tracking, and detection together. Both use the same generated PCAP in memory. Criterion reports packet throughput and latency distributions. For a smoke measurement, add `-- --quick`. For comparisons, use the same Rust toolchain, flags, hardware, and power settings and record them with the result. The benchmark excludes live-capture buffering, disk I/O, SQLite, and HTTP.

To measure offline analysis with SQLite writes and a fresh database, use the streaming fixture generator with 3,000 test windows and GNU time on Linux.

```sh
work=$(mktemp -d)
cargo build --locked --release -p sentinel
cargo run --locked --release -p sentinel-engine --example fixture -- "$work/scale.pcap" 3000
/usr/bin/time -v target/release/sentinel --db "$work/scale.sqlite3" \
  analyze "$work/scale.pcap" --authorized
```

The generated file contains 1,047,000 frames. Preserve the run summary and the elapsed time and maximum resident set size from GNU time. Record when testing with a warm file cache or with different capture storage.

## Recorded smoke results

On 28 November 2026, Sentinel ran on Debian 13 x86-64 with an Intel Core i5-2410M and Rust 1.100.1. Criterion's quick-run middle estimates were 5.80 million frames/s for reading and parsing, and 1.44 million frames/s with flow tracking and detection. The 1,047,000-frame CLI run used a freshly generated PCAP in a warm temporary filesystem and a new SQLite database. It took 1.183 seconds, used 7,840 KiB peak RSS, and recorded 12,199 alerts with the anomaly model enabled.

| Evaluation | Frames | True positives | False positives | True negatives | False negatives |
| --- | ---: | ---: | ---: | ---: | ---: |
| Four rules | 2,792 | 32 | 0 | 32 | 0 |
| Held-out flow anomaly | 177 | 1 | 0 | 1 | 0 |

These small fixtures exercise known thresholds and a deliberately separated anomaly. Use labeled traffic representative of your own network to assess operational detection quality.
