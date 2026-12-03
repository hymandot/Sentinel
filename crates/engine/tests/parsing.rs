#[allow(dead_code)]
mod support;

use std::io::Cursor;
use std::net::{IpAddr, Ipv6Addr};

use proptest::prelude::*;
use sentinel_engine::{
    capture::Capture,
    packet::{self, PacketError, Protocol},
};
use support::{CLIENT, SERVER, START, Sample};

#[derive(Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn u32(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn i64(self, value: i64) -> [u8; 8] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }

    fn block(self, file: &mut Vec<u8>, kind: u32, data: &[u8]) {
        let padding = (4 - data.len() % 4) % 4;
        let length = self.u32((12 + data.len() + padding) as u32);
        file.extend(self.u32(kind));
        file.extend(length);
        file.extend(data);
        file.resize(file.len() + padding, 0);
        file.extend(length);
    }

    fn section(self, file: &mut Vec<u8>, offset: i64) {
        let mut header = Vec::new();
        header.extend(self.u32(0x1a2b3c4d));
        header.extend(self.u16(1));
        header.extend(self.u16(0));
        header.extend([0xff; 8]);
        self.block(file, 0x0a0d0d0a, &header);
        let mut interface = Vec::new();
        interface.extend(self.u16(1));
        interface.extend([0; 2]);
        interface.extend(self.u32(65_535));
        interface.extend(self.u16(9));
        interface.extend(self.u16(1));
        interface.extend([0x8a, 0, 0, 0]);
        interface.extend(self.u16(14));
        interface.extend(self.u16(8));
        interface.extend(self.i64(offset));
        interface.extend([0; 4]);
        self.block(file, 1, &interface);
    }

    fn enhanced_packet(self, file: &mut Vec<u8>, frame: &[u8]) {
        let mut data = Vec::new();
        for field in [0, 0, 1536, frame.len() as u32, frame.len() as u32] {
            data.extend(self.u32(field));
        }
        data.extend(frame);
        self.block(file, 6, &data);
    }
}

#[test]
fn classic_pcap_decodes_all_clock_formats_and_network_flags() {
    for (order, nano, expected) in [
        (ByteOrder::Little, false, 2_345_678_000),
        (ByteOrder::Big, false, 2_345_678_000),
        (ByteOrder::Little, true, 2_000_345_678),
        (ByteOrder::Big, true, 2_000_345_678),
    ] {
        let mut contents = Vec::new();
        let magic = if nano { 0xa1b23c4d } else { 0xa1b2c3d4 };
        contents.extend(order.u32(magic));
        contents.extend(order.u16(2));
        contents.extend(order.u16(4));
        for field in [0, 0, 65_535, 0x24000001, 2, 345_678, 4, 4] {
            contents.extend(order.u32(field));
        }
        contents.extend([1, 2, 3, 4]);
        let mut capture = Capture::new(Cursor::new(contents)).unwrap();
        let frame = capture.next_frame().unwrap().unwrap();
        assert_eq!(frame.link_type, 1);
        assert_eq!(frame.time_ns, Some(expected));
        assert_eq!(frame.data, [1, 2, 3, 4]);
        assert!(capture.next_frame().unwrap().is_none());
    }
}

#[test]
fn pcapng_switches_section_byte_order_and_applies_resolution_and_offsets() {
    let frame = support::tcp(CLIENT, SERVER, 50000, 443, 2);
    let mut bytes = Vec::new();
    ByteOrder::Little.section(&mut bytes, 2);
    ByteOrder::Little.enhanced_packet(&mut bytes, &frame);
    ByteOrder::Little.block(&mut bytes, 0x12345678, b"unused");
    ByteOrder::Big.section(&mut bytes, -1);
    ByteOrder::Big.enhanced_packet(&mut bytes, &frame);
    let mut simple = ByteOrder::Big.u32(frame.len() as u32).to_vec();
    simple.extend(&frame);
    ByteOrder::Big.block(&mut bytes, 3, &simple);

    let mut capture = Capture::new(Cursor::new(bytes)).unwrap();
    for expected in [Some(3_500_000_000), Some(500_000_000), None] {
        let packet = capture.next_frame().unwrap().unwrap();
        assert_eq!(packet.time_ns, expected);
        assert_eq!(packet.link_type, 1);
        assert_eq!(packet.data, &frame);
    }
    assert!(capture.next_frame().unwrap().is_none());
}

#[test]
fn rejects_invalid_file_sizes_and_partial_headers() {
    let mut pcap = Vec::new();
    support::pcap(&mut pcap, &[]).unwrap();
    pcap.extend([0; 7]);
    assert!(
        Capture::new(Cursor::new(pcap))
            .unwrap()
            .next_frame()
            .is_err()
    );
    let mut pcap = Vec::new();
    support::pcap(&mut pcap, &[Sample::new(START, 0, vec![0; 4])]).unwrap();
    pcap[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        Capture::new(Cursor::new(pcap))
            .unwrap()
            .next_frame()
            .is_err()
    );

    let mut pcapng = Vec::new();
    ByteOrder::Little.section(&mut pcapng, 0);
    ByteOrder::Little.enhanced_packet(&mut pcapng, &[0; 20]);
    *pcapng.last_mut().unwrap() = 1;
    assert!(
        Capture::new(Cursor::new(pcapng))
            .unwrap()
            .next_frame()
            .is_err()
    );
}

#[test]
fn two_vlan_tags_and_dns_metadata_parse_without_retaining_the_name() {
    let query = support::dns(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopq",
        false,
        0,
    );
    let mut frame = support::udp(CLIENT, SERVER, 54_321, 53, &query);
    frame.splice(12..12, [0x88, 0xa8, 0, 8, 0x81, 0, 0, 5]);
    let parsed = packet::parse(1, &frame).unwrap();
    assert_eq!(parsed.source.ip, IpAddr::from(CLIENT));
    assert_eq!(parsed.protocol, Protocol::Udp);
    assert_eq!(parsed.payload, query);
    let dns = parsed.dns.unwrap();
    assert_eq!(dns.query_type, Some(1));
    assert_eq!(dns.longest_label, 53);
    assert!(dns.suspected_encoded_label);
    assert!(!dns.response);

    let mut invalid_query = support::dns(b"short", false, 0);
    invalid_query[12..14].copy_from_slice(&[0xc0, 12]);
    let malformed = support::udp(CLIENT, SERVER, 54_321, 53, &invalid_query);
    assert!(packet::parse(1, &malformed).unwrap().dns.is_none());

    let mut tcp = support::tcp(CLIENT, SERVER, 54_321, 53, 0x10);
    let length = (40 + 2 + query.len()) as u16;
    tcp[16..18].copy_from_slice(&length.to_be_bytes());
    tcp.extend((query.len() as u16).to_be_bytes());
    tcp.extend(query);
    assert!(packet::parse(1, &tcp).unwrap().dns.is_some());
}

#[test]
fn validates_ip_fragments_ipv6_extensions_and_icmp_echo_fields() {
    let mut v6 = vec![0; 40];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&16_u16.to_be_bytes());
    v6[6] = 60;
    v6[7] = 64;
    let address: Ipv6Addr = "2001:db8::2".parse().unwrap();
    v6[8..24].copy_from_slice(&address.octets());
    v6[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    v6.extend([58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0x12, 0x34, 0, 1]);
    let packet = packet::parse(101, &v6).unwrap();
    assert_eq!(packet.source.ip, IpAddr::from(address));
    assert_eq!(packet.network_bytes, 56);
    assert_eq!(packet.protocol, Protocol::IcmpV6);
    assert_eq!(packet.icmp, Some((128, 0)));
    assert_eq!(packet.target.port, 0x1234);
    v6[6] = 44;
    v6[43] = 1;
    assert_eq!(
        packet::parse(101, &v6).unwrap_err(),
        PacketError::Fragmented
    );

    let mut v4 = support::ipv4(CLIENT, SERVER, 1, &[8, 0, 0, 0, 0, 7, 0, 1]);
    let packet = packet::parse(1, &v4).unwrap();
    assert_eq!(packet.protocol, Protocol::Icmp);
    assert_eq!(packet.source.port, 7);
    v4[20] |= 0x20;
    assert_eq!(packet::parse(1, &v4).unwrap_err(), PacketError::Fragmented);
}

proptest! {
    #[test]
    fn valid_udp_payload_is_borrowed_and_every_short_prefix_is_rejected(
        data in proptest::collection::vec(any::<u8>(), 0..180),
        sport in any::<u16>(),
        dport in any::<u16>(),
    ) {
        let frame = support::udp(CLIENT, SERVER, sport, dport, &data);
        let packet = packet::parse(1, &frame).unwrap();
        prop_assert_eq!(packet.payload, data.as_slice());
        prop_assert_eq!(packet.payload.as_ptr(), frame[42..].as_ptr());
        for length in 0..frame.len() {
            prop_assert!(packet::parse(1, &frame[..length]).is_err());
        }
    }

    #[test]
    fn arbitrary_capture_records_make_progress(
        suffix in proptest::collection::vec(any::<u8>(), 0..2048),
        use_pcapng in any::<bool>(),
    ) {
        let mut bytes = Vec::new();
        if use_pcapng {
            ByteOrder::Little.section(&mut bytes, 0);
        } else {
            support::pcap(&mut bytes, &[]).unwrap();
        }
        bytes.extend(&suffix);
        let mut capture = Capture::new(Cursor::new(bytes)).unwrap();
        let mut count = 0;
        while let Ok(Some(frame)) = capture.next_frame() {
            count += 1;
            prop_assert!(count <= suffix.len() / 12);
            let _ = packet::parse(frame.link_type, frame.data);
        }
    }
}
