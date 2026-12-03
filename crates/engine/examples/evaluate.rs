#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;

use std::{collections::HashSet, io::Cursor, net::IpAddr};

use sentinel_engine::{Config, Engine, capture::Capture};

fn evaluate(samples: Vec<support::Sample>, labels: Vec<support::Label>, anomaly: bool) {
    let mut contents = Vec::new();
    support::pcap(&mut contents, &samples).unwrap();
    let mut capture = Capture::new(Cursor::new(contents)).unwrap();
    let mut engine = Engine::new(Config {
        anomaly,
        ..Config::default()
    })
    .unwrap();
    let mut alerts = Vec::new();
    while let Some(frame) = capture.next_frame().unwrap() {
        engine.ingest(frame, |alert| alerts.push(alert));
    }
    engine.finish(|alert| alerts.push(alert));
    let mut matched = HashSet::new();
    let (mut tp, mut fp, mut tn, mut fn_count) = (0, 0, 0, 0);
    for label in labels {
        let detected = alerts
            .iter()
            .position(|alert| {
                alert.source == IpAddr::from(label.source)
                    && alert.signal == label.signal
                    && alert.time_ns / 1_000_000_000 == u64::from(label.second)
            })
            .is_some_and(|index| matched.insert(index));
        match (detected, label.expected) {
            (true, true) => tp += 1,
            (true, false) => fp += 1,
            (false, false) => tn += 1,
            (false, true) => fn_count += 1,
        }
    }
    fp += alerts.len() - matched.len();
    println!(
        "{}: frames={} TP={tp} FP={fp} TN={tn} FN={fn_count}",
        if anomaly { "flow anomaly" } else { "rules" },
        engine.metrics().frames
    );
    assert_eq!(fp + fn_count, 0);
}

fn main() {
    let (samples, labels) = support::rule_cases(8);
    evaluate(samples, labels, false);
    let (samples, labels) = support::anomaly_cases();
    evaluate(samples, labels, true);
}
