use std::io::{self, Write};

use sentinel_engine::Signal;

pub const START: u32 = 1_700_000_010;
pub const CLIENT: [u8; 4] = [192, 0, 2, 40];
pub const SERVER: [u8; 4] = [198, 51, 100, 10];

pub struct Sample {
    pub second: u32,
    pub micros: u32,
    pub data: Vec<u8>,
}

impl Sample {
    pub fn new(second: u32, micros: u32, data: Vec<u8>) -> Self {
        Self {
            second,
            micros,
            data,
        }
    }

    pub fn time_ns(&self) -> u64 {
        u64::from(self.second) * 1_000_000_000 + u64::from(self.micros) * 1000
    }
}

pub fn tcp(source: [u8; 4], target: [u8; 4], sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut segment = [0; 20];
    segment[..2].copy_from_slice(&sport.to_be_bytes());
    segment[2..4].copy_from_slice(&dport.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&4096_u16.to_be_bytes());
    let sum = transport_checksum(source, target, 6, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4(source, target, 6, &segment)
}

pub fn udp(source: [u8; 4], target: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(sport.to_be_bytes());
    segment.extend(dport.to_be_bytes());
    segment.extend(((8 + payload.len()) as u16).to_be_bytes());
    segment.extend([0, 0]);
    segment.extend(payload);
    let sum = transport_checksum(source, target, 17, &segment);
    let sum = if sum == 0 { u16::MAX } else { sum };
    segment[6..8].copy_from_slice(&sum.to_be_bytes());
    ipv4(source, target, 17, &segment)
}

pub fn ipv4(source: [u8; 4], target: [u8; 4], protocol: u8, segment: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 34];
    frame[..12].copy_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
    frame[22] = 64;
    frame[23] = protocol;
    frame[26..30].copy_from_slice(&source);
    frame[30..34].copy_from_slice(&target);
    let sum = checksum(words(&frame[14..34]));
    frame[24..26].copy_from_slice(&sum.to_be_bytes());
    frame.extend(segment);
    frame
}

fn transport_checksum(source: [u8; 4], target: [u8; 4], protocol: u8, segment: &[u8]) -> u16 {
    checksum(
        words(&source)
            .chain(words(&target))
            .chain([u16::from(protocol), segment.len() as u16])
            .chain(words(segment)),
    )
}

fn words(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks(2)
        .map(|part| u16::from_be_bytes([part[0], *part.get(1).unwrap_or(&0)]))
}

fn checksum(words: impl Iterator<Item = u16>) -> u16 {
    let mut sum: u32 = words.map(u32::from).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn dns(label: &[u8], response: bool, code: u8) -> Vec<u8> {
    let mut message = vec![0; 12];
    message[0..2].copy_from_slice(&812_u16.to_be_bytes());
    message[2] = if response { 0x81 } else { 1 };
    message[3] = code;
    message[5] = 1;
    message.push(label.len() as u8);
    message.extend(label);
    message.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
    message
}

pub fn pcap(mut output: impl Write, samples: &[Sample]) -> io::Result<()> {
    pcap_header(&mut output)?;
    pcap_packets(output, samples)
}

pub fn pcap_header(mut output: impl Write) -> io::Result<()> {
    output.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0])?;
    output.write_all(&[0; 8])?;
    output.write_all(&65_535_u32.to_le_bytes())?;
    output.write_all(&1_u32.to_le_bytes())
}

pub fn pcap_packets(mut output: impl Write, samples: &[Sample]) -> io::Result<()> {
    for sample in samples {
        output.write_all(&sample.second.to_le_bytes())?;
        output.write_all(&sample.micros.to_le_bytes())?;
        let len = (sample.data.len() as u32).to_le_bytes();
        output.write_all(&len)?;
        output.write_all(&len)?;
        output.write_all(&sample.data)?;
    }
    Ok(())
}

pub struct Label {
    pub source: [u8; 4],
    pub second: u32,
    pub signal: Signal,
    pub expected: bool,
}

pub fn rule_cases(windows: u32) -> (Vec<Sample>, Vec<Label>) {
    rule_cases_at(START, windows)
}

pub fn rule_cases_at(first_second: u32, windows: u32) -> (Vec<Sample>, Vec<Label>) {
    let mut samples = Vec::new();
    let mut labels = Vec::new();
    let encoded = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopq";
    for window in 0..windows {
        let second = first_second + window * 30;
        let mut micros = 0;
        for expected in [false, true] {
            let side = u8::from(expected);
            let tcp_client = [192, 0, 2, 10 + side];
            let dns_client = [192, 0, 2, 20 + side];
            for slot in 0..(149 + u16::from(side)) {
                let target = 8000 + slot.min(22 + u16::from(side));
                samples.push(Sample::new(
                    second,
                    micros,
                    tcp(tcp_client, SERVER, 42000, target, 2),
                ));
                micros += 500;
            }
            for _ in 0..(5 + side) {
                samples.push(Sample::new(
                    second,
                    micros,
                    udp(dns_client, SERVER, 54321, 53, &dns(encoded, false, 0)),
                ));
                micros += 500;
            }
            for _ in 0..(19 + side) {
                samples.push(Sample::new(
                    second,
                    micros,
                    udp(SERVER, dns_client, 53, 54321, &dns(b"missing", true, 3)),
                ));
                micros += 500;
            }
            for (source, signal) in [
                (tcp_client, Signal::SynBurst),
                (tcp_client, Signal::SynFanout),
                (dns_client, Signal::DnsEncodedLabels),
                (dns_client, Signal::DnsNxdomain),
            ] {
                labels.push(Label {
                    source,
                    second,
                    signal,
                    expected,
                });
            }
        }
    }
    (samples, labels)
}

pub fn anomaly_cases() -> (Vec<Sample>, Vec<Label>) {
    let mut samples = Vec::new();
    for port in 10_000..10_048 {
        samples.push(Sample::new(
            START,
            0,
            udp(CLIENT, SERVER, port, 443, &[0; 24]),
        ));
    }
    for slot in 0..128 {
        samples.push(Sample::new(
            START + 65,
            slot * 2500,
            udp(CLIENT, SERVER, 10_101, 443, &[0; 256]),
        ));
    }
    let normal = [192, 0, 2, 41];
    samples.push(Sample::new(
        START + 65,
        500_000,
        udp(normal, SERVER, 10_102, 443, &[0; 24]),
    ));
    let labels = vec![
        Label {
            source: CLIENT,
            second: START + 65,
            signal: Signal::FlowAnomaly,
            expected: true,
        },
        Label {
            source: normal,
            second: START + 65,
            signal: Signal::FlowAnomaly,
            expected: false,
        },
    ];
    (samples, labels)
}
