use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anomaly::Anomaly;
use crate::capture::Frame;
use crate::flow::{Flow, Flows};
use crate::packet::{self, Endpoint, Packet, PacketError, Protocol};

const SECOND: u64 = 1_000_000_000;
const WINDOW_NS: u64 = 30 * SECOND;
const FANOUT: usize = 24;
const SYN_BURST: u32 = 150;
const DNS_LABELS: u32 = 6;
const NXDOMAINS: u32 = 20;

#[derive(Clone, Debug)]
pub struct Config {
    pub scope: Vec<IpNet>,
    pub max_flows: usize,
    pub max_sources: usize,
    pub idle_seconds: u64,
    pub max_flow_seconds: u64,
    pub anomaly: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            scope: Vec::new(),
            max_flows: 50_000,
            max_sources: 12_000,
            idle_seconds: 60,
            max_flow_seconds: 900,
            anomaly: true,
        }
    }
}

#[derive(Debug, Error)]
#[error(
    "expected at most 32 CIDRs, 1–250000 flows, 1–50000 sources, and 1 <= idle seconds <= maximum age <= 86400"
)]
pub struct ConfigError;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    pub frames: u64,
    pub captured_bytes: u64,
    pub packets: u64,
    pub ip_bytes: u64,
    pub malformed: u64,
    pub unsupported: u64,
    pub fragmented: u64,
    pub out_of_scope: u64,
    pub untimed: u64,
    pub late: u64,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub dns: u64,
    pub active_flows: u64,
    pub completed_flows: u64,
    pub evicted_flows: u64,
    pub evicted_sources: u64,
    pub kernel_dropped: Option<u64>,
    pub alerts: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=39 => Self::Low,
            40..=64 => Self::Medium,
            65..=84 => Self::High,
            _ => Self::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    SynFanout,
    SynBurst,
    DnsEncodedLabels,
    DnsNxdomain,
    FlowAnomaly,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SynFanout => "syn_fanout",
            Self::SynBurst => "syn_burst",
            Self::DnsEncodedLabels => "dns_encoded_labels",
            Self::DnsNxdomain => "dns_nxdomain",
            Self::FlowAnomaly => "flow_anomaly",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Evidence {
    Threshold {
        observed: u32,
        threshold: u32,
        window_seconds: u32,
    },
    Outlier {
        z_x100: u32,
        cluster_ratio_x100: u32,
        forward_packets: u64,
        reverse_packets: u64,
        network_bytes: u64,
        duration_ms: u64,
        syn_packets: u64,
        reset_packets: u64,
        dns_queries: u64,
        dns_responses: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub time_ns: u64,
    pub source: IpAddr,
    pub peer: Option<IpAddr>,
    pub protocol: Protocol,
    pub signal: Signal,
    pub score: u8,
    pub severity: Severity,
    pub evidence: Evidence,
}

#[derive(Default)]
struct Source {
    destinations: Vec<Endpoint>,
    syns: u32,
    encoded: u32,
    nxdomain: u32,
    emitted: u8,
}

impl Source {
    fn emit(&mut self, bit: u8) -> bool {
        let fresh = self.emitted & bit == 0;
        self.emitted |= bit;
        fresh
    }
}

#[derive(Default)]
struct Sources {
    entries: HashMap<IpAddr, Source>,
    order: VecDeque<IpAddr>,
    window: u64,
}

impl Sources {
    fn advance(&mut self, time_ns: u64) {
        let window = time_ns / WINDOW_NS;
        if window != self.window {
            self.entries.clear();
            self.order.clear();
            self.window = window;
        }
    }

    fn entry(&mut self, source: IpAddr, capacity: usize, evictions: &mut u64) -> &mut Source {
        if !self.entries.contains_key(&source) {
            if self.entries.len() == capacity
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
                *evictions = evictions.saturating_add(1);
            }
            self.order.push_back(source);
        }
        self.entries.entry(source).or_default()
    }
}

pub struct Engine {
    config: Config,
    flows: Flows,
    anomaly: Anomaly,
    sources: Sources,
    metrics: Metrics,
    clock_ns: u64,
}

impl Engine {
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        if config.scope.len() > 32
            || !(1..=250_000).contains(&config.max_flows)
            || !(1..=50_000).contains(&config.max_sources)
            || config.idle_seconds == 0
            || config.idle_seconds > config.max_flow_seconds
            || config.max_flow_seconds > 86_400
        {
            return Err(ConfigError);
        }
        Ok(Self {
            flows: Flows::new(
                config.max_flows,
                config.idle_seconds * SECOND,
                config.max_flow_seconds * SECOND,
            ),
            config,
            anomaly: Anomaly::default(),
            sources: Sources::default(),
            metrics: Metrics::default(),
            clock_ns: 0,
        })
    }

    pub fn metrics(&self) -> Metrics {
        Metrics {
            active_flows: self.flows.len() as u64,
            ..self.metrics
        }
    }

    #[inline]
    pub fn frames(&self) -> u64 {
        self.metrics.frames
    }

    pub fn capture_drops(&mut self, count: u64) {
        self.metrics.kernel_dropped = Some(count);
    }

    fn scoped_packet<'a>(&self, frame: Frame<'a>) -> Result<Option<Packet<'a>>, PacketError> {
        let network = packet::parse_network(frame.link_type, frame.data)?;
        if !self.config.scope.is_empty()
            && !self
                .config
                .scope
                .iter()
                .any(|net| net.contains(&network.source) || net.contains(&network.target))
        {
            return Ok(None);
        }
        network.transport().map(Some)
    }

    pub fn ingest(&mut self, frame: Frame<'_>, mut emit: impl FnMut(Alert)) {
        self.metrics.frames += 1;
        self.metrics.captured_bytes += frame.data.len() as u64;
        if let Some(time_ns) = frame.time_ns {
            if time_ns < self.clock_ns {
                self.metrics.late += 1;
            }
            self.advance(time_ns, &mut emit);
        } else {
            self.metrics.untimed += 1;
        }
        let packet = match self.scoped_packet(frame) {
            Ok(Some(packet)) => packet,
            Ok(None) => {
                self.metrics.out_of_scope += 1;
                return;
            }
            Err(PacketError::Malformed) => {
                self.metrics.malformed += 1;
                return;
            }
            Err(PacketError::Unsupported) => {
                self.metrics.unsupported += 1;
                return;
            }
            Err(PacketError::Fragmented) => {
                self.metrics.fragmented += 1;
                return;
            }
        };
        self.metrics.packets += 1;
        self.metrics.ip_bytes += u64::from(packet.network_bytes);
        match packet.protocol {
            Protocol::Tcp => self.metrics.tcp += 1,
            Protocol::Udp => self.metrics.udp += 1,
            Protocol::Icmp | Protocol::IcmpV6 => self.metrics.icmp += 1,
        }
        self.metrics.dns += u64::from(packet.dns.is_some());
        self.rules(&packet, &mut emit);
        if self.flows.insert(&packet, self.clock_ns).is_some() {
            self.metrics.evicted_flows += 1;
        }
    }

    pub fn advance(&mut self, time_ns: u64, mut emit: impl FnMut(Alert)) {
        let now = self.clock_ns.max(time_ns.min(i64::MAX as u64));
        if now != self.clock_ns {
            self.clock_ns = now;
            self.sources.advance(now);
            while let Some(flow) = self.flows.pop(now) {
                self.complete(flow, &mut emit);
            }
        }
    }

    pub fn finish(&mut self, mut emit: impl FnMut(Alert)) {
        while let Some(flow) = self.flows.pop(u64::MAX) {
            self.complete(flow, &mut emit);
        }
    }

    fn rules(&mut self, packet: &Packet<'_>, emit: &mut impl FnMut(Alert)) {
        let mut signals = [None, None];
        let mut source = packet.source.ip;
        if packet.protocol == Protocol::Tcp && packet.tcp_flags & 0x12 == 0x02 {
            let state = self.sources.entry(
                source,
                self.config.max_sources,
                &mut self.metrics.evicted_sources,
            );
            state.syns = state.syns.saturating_add(1);
            if state.destinations.len() < FANOUT && !state.destinations.contains(&packet.target) {
                state.destinations.push(packet.target);
                if state.destinations.len() == FANOUT && state.emit(1) {
                    signals[0] = Some((Signal::SynFanout, FANOUT as u32, FANOUT as u32, 72));
                }
            }
            if state.syns >= SYN_BURST && state.emit(2) {
                signals[1] = Some((Signal::SynBurst, state.syns, SYN_BURST, 54));
            }
        } else if let Some(dns) = packet
            .dns
            .filter(|dns| dns.opcode == 0 && dns.query_type.is_some())
        {
            if !dns.response && dns.suspected_encoded_label && packet.target.port == 53 {
                let state = self.sources.entry(
                    source,
                    self.config.max_sources,
                    &mut self.metrics.evicted_sources,
                );
                state.encoded = state.encoded.saturating_add(1);
                if state.encoded >= DNS_LABELS && state.emit(4) {
                    signals[0] = Some((Signal::DnsEncodedLabels, state.encoded, DNS_LABELS, 68));
                }
            } else if dns.response && dns.rcode == 3 && packet.source.port == 53 {
                source = packet.target.ip;
                let state = self.sources.entry(
                    source,
                    self.config.max_sources,
                    &mut self.metrics.evicted_sources,
                );
                state.nxdomain = state.nxdomain.saturating_add(1);
                if state.nxdomain >= NXDOMAINS && state.emit(8) {
                    signals[0] = Some((Signal::DnsNxdomain, state.nxdomain, NXDOMAINS, 45));
                }
            }
        }
        for (signal, observed, threshold, score) in signals.into_iter().flatten() {
            self.emit(
                Alert {
                    time_ns: self.clock_ns,
                    source,
                    peer: None,
                    protocol: packet.protocol,
                    signal,
                    score,
                    severity: Severity::from_score(score),
                    evidence: Evidence::Threshold {
                        observed,
                        threshold,
                        window_seconds: (WINDOW_NS / SECOND) as u32,
                    },
                },
                emit,
            );
        }
    }

    fn complete(&mut self, flow: Flow, emit: &mut impl FnMut(Alert)) {
        self.metrics.completed_flows += 1;
        if !self.config.anomaly {
            return;
        }
        let outlier = self.anomaly.observe(flow.protocol, flow.features());
        if outlier.anomalous() {
            let score = match (outlier.z >= 6.0, outlier.cluster_ratio >= 1.0) {
                (true, true) => 78,
                (true, false) => 58,
                _ => 55,
            };
            self.emit(
                Alert {
                    time_ns: self.clock_ns,
                    source: flow.initiator.ip,
                    peer: Some(flow.peer.ip),
                    protocol: flow.protocol,
                    signal: Signal::FlowAnomaly,
                    score,
                    severity: Severity::from_score(score),
                    evidence: Evidence::Outlier {
                        z_x100: (outlier.z * 100.0).round() as u32,
                        cluster_ratio_x100: (outlier.cluster_ratio * 100.0).round() as u32,
                        forward_packets: flow.packets[0],
                        reverse_packets: flow.packets[1],
                        network_bytes: flow.bytes[0].saturating_add(flow.bytes[1]),
                        duration_ms: (flow.last_ns - flow.first_ns) / 1_000_000,
                        syn_packets: flow.syn,
                        reset_packets: flow.resets,
                        dns_queries: flow.dns_queries,
                        dns_responses: flow.dns_responses,
                    },
                },
                emit,
            );
        }
    }

    fn emit(&mut self, alert: Alert, emit: &mut impl FnMut(Alert)) {
        self.metrics.alerts += 1;
        emit(alert);
    }
}
