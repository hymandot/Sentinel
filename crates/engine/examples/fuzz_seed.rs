#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;

use std::{env, fs, path::PathBuf};

use support::{CLIENT, SERVER, START, Sample};

fn block(file: &mut Vec<u8>, kind: u32, data: &[u8]) {
    let padded = (data.len() + 3) & !3;
    let length = (12 + padded) as u32;
    file.extend(kind.to_le_bytes());
    file.extend(length.to_le_bytes());
    file.extend(data);
    file.resize(file.len() + padded - data.len(), 0);
    file.extend(length.to_le_bytes());
}

fn pcapng(frame: &[u8]) -> Vec<u8> {
    let mut contents = Vec::new();
    let section = [
        0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
    ];
    block(&mut contents, 0x0a0d0d0a, &section);
    block(&mut contents, 1, &[1, 0, 0, 0, 255, 255, 0, 0]);
    let mut enhanced = vec![0; 12];
    enhanced.extend((frame.len() as u32).to_le_bytes().repeat(2));
    enhanced.extend(frame);
    block(&mut contents, 6, &enhanced);
    contents
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: fuzz_seed CORPUS_DIRECTORY")?;
    let packet = root.join("packet");
    let capture = root.join("capture");
    fs::create_dir_all(&packet)?;
    fs::create_dir_all(&capture)?;
    let query = support::dns(b"abcdefghijklmnopqrstuvwxyz0123456789abcdefgh", false, 0);
    let udp = support::udp(CLIENT, SERVER, 47350, 53, &query);
    let tcp = support::tcp(CLIENT, SERVER, 31544, 443, 2);
    let mut ipv6 = vec![0; 40];
    ipv6[0] = 0x60;
    ipv6[5] = 16;
    ipv6[6] = 60;
    ipv6[39] = 1;
    ipv6.extend([58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0, 0, 0x12, 0x34, 0, 1]);
    fs::write(packet.join("ethernet-dns"), &udp)?;
    fs::write(packet.join("ethernet-tcp"), &tcp)?;
    fs::write(packet.join("raw-ipv6-icmp"), ipv6)?;
    let ng = pcapng(&udp);
    fs::write(capture.join("pcapng"), ng)?;
    let mut bytes = Vec::new();
    support::pcap(
        &mut bytes,
        &[Sample::new(START, 0, udp), Sample::new(START, 100, tcp)],
    )?;
    fs::write(capture.join("classic-pcap"), bytes)?;
    Ok(())
}
