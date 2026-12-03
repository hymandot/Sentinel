#[allow(dead_code)]
mod support;

use std::net::IpAddr;

use sentinel_engine::{Config, Engine, Evidence, Signal, capture::Frame};
use support::{CLIENT, SERVER, START};

const SECOND: u64 = 1_000_000_000;

#[test]
fn labeled_rules_classify_window_boundaries_without_duplicate_alerts() {
    let (samples, labels) = support::rule_cases(8);
    let mut engine = Engine::new(Config {
        anomaly: false,
        ..Config::default()
    })
    .unwrap();
    let mut alerts = Vec::new();
    for sample in &samples {
        engine.ingest(
            Frame {
                time_ns: Some(sample.time_ns()),
                link_type: 1,
                data: &sample.data,
            },
            |alert| alerts.push(alert),
        );
    }
    engine.finish(|alert| alerts.push(alert));
    assert_eq!(alerts.len(), 32);
    for label in labels {
        let observed = alerts
            .iter()
            .filter(|alert| {
                alert.source == IpAddr::from(label.source)
                    && alert.signal == label.signal
                    && alert.time_ns / SECOND == u64::from(label.second)
            })
            .count();
        assert_eq!(observed, usize::from(label.expected), "{:?}", label.signal);
    }
    assert_eq!(engine.metrics().packets, samples.len() as u64);
}

#[test]
fn completed_flow_models_score_held_out_outlier_and_keep_numeric_evidence() {
    let (samples, _) = support::anomaly_cases();
    let mut engine = Engine::new(Config::default()).unwrap();
    let mut alerts = Vec::new();
    for sample in &samples {
        engine.ingest(
            Frame {
                time_ns: Some(sample.time_ns()),
                link_type: 1,
                data: &sample.data,
            },
            |alert| alerts.push(alert),
        );
    }
    engine.finish(|alert| alerts.push(alert));
    assert_eq!(engine.metrics().completed_flows, 50);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].signal, Signal::FlowAnomaly);
    assert_eq!(alerts[0].source, IpAddr::from(CLIENT));
    assert!(matches!(
        alerts[0].evidence,
        Evidence::Outlier {
            forward_packets: 128,
            reverse_packets: 0,
            ..
        }
    ));
}

#[test]
fn bidirectional_tuple_expires_and_scope_and_capacity_are_enforced() {
    let mut engine = Engine::new(Config {
        scope: vec!["192.0.2.0/24".parse().unwrap()],
        max_flows: 1,
        max_sources: 1,
        idle_seconds: 2,
        max_flow_seconds: 4,
        ..Config::default()
    })
    .unwrap();
    let mut send = |delta, data: &[u8]| {
        engine.ingest(
            Frame {
                time_ns: Some(u64::from(START) * SECOND + delta),
                link_type: 1,
                data,
            },
            |_| unreachable!(),
        );
        engine.metrics()
    };
    assert_eq!(
        send(0, &support::tcp(CLIENT, SERVER, 52000, 443, 2)).active_flows,
        1
    );
    let reverse = send(SECOND, &support::tcp(SERVER, CLIENT, 443, 52000, 0x12));
    assert_eq!(reverse.active_flows, 1);
    assert_eq!(reverse.completed_flows, 0);
    let unrelated = send(
        2 * SECOND,
        &support::tcp(SERVER, [203, 0, 113, 1], 52010, 443, 2),
    );
    assert_eq!(unrelated.out_of_scope, 1);
    let late = send(SECOND, &support::tcp(CLIENT, SERVER, 52000, 443, 0x10));
    assert_eq!(late.late, 1);
    let second = send(
        3 * SECOND,
        &support::tcp([192, 0, 2, 41], SERVER, 52001, 443, 2),
    );
    assert_eq!(second.evicted_flows, 1);
    assert_eq!(second.evicted_sources, 1);
    engine.advance(u64::from(START + 5) * SECOND, |_| unreachable!());
    assert_eq!(engine.metrics().completed_flows, 1);
    assert_eq!(engine.metrics().active_flows, 0);
}

#[test]
fn max_age_expires_flow_even_when_packets_keep_it_active() {
    let mut engine = Engine::new(Config {
        idle_seconds: 2,
        max_flow_seconds: 3,
        ..Config::default()
    })
    .unwrap();
    let data = support::udp(CLIENT, SERVER, 40000, 443, &[0]);
    for second in 0..4 {
        engine.ingest(
            Frame {
                time_ns: Some(second * SECOND),
                link_type: 1,
                data: &data,
            },
            |_| unreachable!(),
        );
    }
    assert_eq!(engine.metrics().active_flows, 1);
    assert_eq!(engine.metrics().completed_flows, 1);
}
