#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;

use std::hint::black_box;
use std::io::Cursor;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use sentinel_engine::{Config, Engine, capture::Capture, packet};

fn benchmarks(criterion: &mut Criterion) {
    let (samples, _) = support::rule_cases(64);
    let mut bytes = Vec::new();
    support::pcap(&mut bytes, &samples).unwrap();
    let mut group = criterion.benchmark_group("capture");
    group.throughput(Throughput::Elements(samples.len() as u64));
    group.bench_function("read_and_parse", |bench| {
        bench.iter(|| {
            let mut reader = Capture::new(Cursor::new(black_box(&bytes))).unwrap();
            while let Some(frame) = reader.next_frame().unwrap() {
                black_box(packet::parse(frame.link_type, frame.data).unwrap());
            }
        })
    });
    group.bench_function("read_parse_and_detect", |bench| {
        bench.iter(|| {
            let mut engine = Engine::new(Config::default()).unwrap();
            let mut reader = Capture::new(Cursor::new(black_box(&bytes))).unwrap();
            let mut emitted = 0_u64;
            while let Some(frame) = reader.next_frame().unwrap() {
                engine.ingest(frame, |_| emitted += 1);
            }
            engine.finish(|_| emitted += 1);
            black_box((engine.metrics(), emitted));
        })
    });
    group.finish();
}

criterion_group!(engine, benchmarks);
criterion_main!(engine);
