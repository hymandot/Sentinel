use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Dns {
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub query_type: Option<u16>,
    pub longest_label: u8,
    pub suspected_encoded_label: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub source: Endpoint,
    pub target: Endpoint,
    pub protocol: Protocol,
    pub network_bytes: u32,
    pub tcp_flags: u8,
    pub icmp: Option<(u8, u8)>,
    pub dns: Option<Dns>,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PacketError {
    #[error("malformed or truncated packet")]
    Malformed,
    #[error("unsupported protocol, link type or encapsulation")]
    Unsupported,
    #[error("IP fragment requires reassembly")]
    Fragmented,
}

fn u16be(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn ethernet(mut data: &[u8]) -> Result<(u16, &[u8]), PacketError> {
    let mut kind = u16be(data.get(12..14).ok_or(PacketError::Malformed)?);
    data = &data[14..];
    for _ in 0..8 {
        if !matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
            return Ok((kind, data));
        }
        kind = u16be(data.get(2..4).ok_or(PacketError::Malformed)?);
        data = &data[4..];
    }
    if matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
        return Err(PacketError::Unsupported);
    }
    Ok((kind, data))
}

pub fn parse(link_type: u16, frame: &[u8]) -> Result<Packet<'_>, PacketError> {
    parse_network(link_type, frame)?.transport()
}

pub(crate) fn parse_network(link_type: u16, frame: &[u8]) -> Result<Segment<'_>, PacketError> {
    let (kind, data) = match link_type {
        1 => ethernet(frame)?,
        101 => match frame.first().ok_or(PacketError::Malformed)? >> 4 {
            4 => (0x0800, frame),
            6 => (0x86dd, frame),
            _ => return Err(PacketError::Unsupported),
        },
        113 if frame.len() >= 16 => (u16be(&frame[14..]), &frame[16..]),
        276 if frame.len() >= 20 => (u16be(frame), &frame[20..]),
        113 | 276 => return Err(PacketError::Malformed),
        228 => (0x0800, frame),
        229 => (0x86dd, frame),
        _ => return Err(PacketError::Unsupported),
    };
    match kind {
        0x0800 => ipv4(data),
        0x86dd => ipv6(data),
        _ => Err(PacketError::Unsupported),
    }
}

pub(crate) struct Segment<'a> {
    pub source: IpAddr,
    pub target: IpAddr,
    number: u8,
    bytes: u32,
    data: &'a [u8],
}

fn ipv4(data: &[u8]) -> Result<Segment<'_>, PacketError> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return Err(PacketError::Malformed);
    }
    let length = u16be(&data[2..]);
    let header = usize::from(data[0] & 15) * 4;
    if header < 20 {
        return Err(PacketError::Malformed);
    }
    let payload = data
        .get(header..usize::from(length))
        .ok_or(PacketError::Malformed)?;
    if u16be(&data[6..]) & 0x3fff != 0 {
        return Err(PacketError::Fragmented);
    }
    Ok(Segment {
        source: Ipv4Addr::new(data[12], data[13], data[14], data[15]).into(),
        target: Ipv4Addr::new(data[16], data[17], data[18], data[19]).into(),
        number: data[9],
        bytes: u32::from(length),
        data: payload,
    })
}

fn ipv6(data: &[u8]) -> Result<Segment<'_>, PacketError> {
    if data.len() < 40 || data[0] >> 4 != 6 {
        return Err(PacketError::Malformed);
    }
    let length = u16be(&data[4..]);
    let mut number = data[6];
    let source = <[u8; 16]>::try_from(&data[8..24]).map_err(|_| PacketError::Malformed)?;
    let target = <[u8; 16]>::try_from(&data[24..40]).map_err(|_| PacketError::Malformed)?;
    let mut payload = data
        .get(40..40 + usize::from(length))
        .ok_or(PacketError::Malformed)?;
    for _ in 0..12 {
        let size = match number {
            0 | 43 | 60 => (usize::from(*payload.get(1).ok_or(PacketError::Malformed)?) + 1) * 8,
            51 => (usize::from(*payload.get(1).ok_or(PacketError::Malformed)?) + 2) * 4,
            44 if payload.len() < 8 => return Err(PacketError::Malformed),
            44 if u16be(&payload[2..]) & 0xfff9 != 0 => return Err(PacketError::Fragmented),
            44 => 8,
            _ => {
                return Ok(Segment {
                    source: Ipv6Addr::from(source).into(),
                    target: Ipv6Addr::from(target).into(),
                    number,
                    bytes: u32::from(length) + 40,
                    data: payload,
                });
            }
        };
        number = payload[0];
        payload = payload.get(size..).ok_or(PacketError::Malformed)?;
    }
    Err(PacketError::Unsupported)
}

impl<'a> Segment<'a> {
    pub fn transport(self) -> Result<Packet<'a>, PacketError> {
        let data = self.data;
        let mut packet = Packet {
            source: Endpoint {
                ip: self.source,
                port: 0,
            },
            target: Endpoint {
                ip: self.target,
                port: 0,
            },
            protocol: Protocol::Tcp,
            network_bytes: self.bytes,
            tcp_flags: 0,
            icmp: None,
            dns: None,
            payload: &[],
        };
        match self.number {
            6 if data.len() >= 20 => {
                let size = usize::from(data[12] >> 4) * 4;
                if size < 20 {
                    return Err(PacketError::Malformed);
                }
                packet.source.port = u16be(data);
                packet.target.port = u16be(&data[2..]);
                packet.tcp_flags = data[13];
                packet.payload = data.get(size..).ok_or(PacketError::Malformed)?;
            }
            17 if data.len() >= 8 => {
                packet.protocol = Protocol::Udp;
                packet.source.port = u16be(data);
                packet.target.port = u16be(&data[2..]);
                let size = usize::from(u16be(&data[4..]));
                packet.payload = data.get(8..size).ok_or(PacketError::Malformed)?;
            }
            1 | 58 if data.len() >= 4 && self.source.is_ipv4() == (self.number == 1) => {
                packet.protocol = if self.number == 1 {
                    Protocol::Icmp
                } else {
                    Protocol::IcmpV6
                };
                packet.icmp = Some((data[0], data[1]));
                let echo = matches!(
                    (packet.protocol, data[0]),
                    (Protocol::Icmp, 0 | 8) | (Protocol::IcmpV6, 128 | 129)
                );
                if echo {
                    if data.len() < 8 {
                        return Err(PacketError::Malformed);
                    }
                    packet.source.port = u16be(&data[4..]);
                    packet.target.port = packet.source.port;
                    packet.payload = &data[8..];
                } else {
                    packet.payload = &data[4..];
                }
            }
            1 | 6 | 17 | 58 => return Err(PacketError::Malformed),
            _ => return Err(PacketError::Unsupported),
        }
        if packet.source.port == 53 || packet.target.port == 53 {
            packet.dns = match packet.protocol {
                Protocol::Udp => parse_dns(packet.payload),
                Protocol::Tcp if packet.payload.len() >= 2 => {
                    let len = usize::from(u16be(packet.payload));
                    packet.payload.get(2..2 + len).and_then(parse_dns)
                }
                _ => None,
            };
        }
        Ok(packet)
    }
}

fn parse_dns(data: &[u8]) -> Option<Dns> {
    let header = data.get(..12)?;
    let mut dns = Dns {
        response: header[2] & 0x80 != 0,
        opcode: (header[2] >> 3) & 15,
        rcode: header[3] & 15,
        query_type: None,
        longest_label: 0,
        suspected_encoded_label: false,
    };
    if u16be(&header[4..]) > 0 {
        let question = dns_name(data, 12, &mut dns)?;
        let query = data.get(question..question.checked_add(4)?)?;
        dns.query_type = Some(u16be(query));
    }
    Some(dns)
}

fn dns_name(data: &[u8], mut at: usize, dns: &mut Dns) -> Option<usize> {
    let mut expanded = 1;
    let mut after_pointer = None;
    let mut jumps = 0;
    loop {
        let size = *data.get(at)?;
        match size {
            0 => return Some(after_pointer.unwrap_or(at + 1)),
            1..=63 => {
                let size = usize::from(size);
                expanded += size + 1;
                if expanded > 255 {
                    return None;
                }
                let label = data.get(at + 1..at + 1 + size)?;
                dns.longest_label = dns.longest_label.max(size as u8);
                if size >= 40 {
                    dns.suspected_encoded_label |= looks_encoded(label);
                }
                at += size + 1;
            }
            192..=255 => {
                let offset = usize::from(u16::from(size & 63) << 8 | u16::from(*data.get(at + 1)?));
                if jumps == 16 || offset < 12 || offset >= at {
                    return None;
                }
                after_pointer.get_or_insert(at + 2);
                jumps += 1;
                at = offset;
            }
            _ => return None,
        }
    }
}

fn looks_encoded(label: &[u8]) -> bool {
    let mut counts = [0_u8; 36];
    for byte in label {
        let at = match byte.to_ascii_lowercase() {
            b'a'..=b'z' => byte.to_ascii_lowercase() - b'a',
            b'0'..=b'9' => byte - b'0' + 26,
            _ => return false,
        };
        counts[usize::from(at)] += 1;
    }
    let length = label.len() as f64;
    let entropy: f64 = counts
        .into_iter()
        .filter(|&count| count > 0)
        .map(|count| {
            let probability = f64::from(count) / length;
            -probability * probability.log2()
        })
        .sum();
    entropy >= 3.6
}
