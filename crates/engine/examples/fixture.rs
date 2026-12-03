#[allow(dead_code)]
#[path = "../tests/support/mod.rs"]
mod support;

use std::{
    env,
    fs::OpenOptions,
    io::{BufWriter, Write},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let usage = "usage: fixture OUTPUT.pcap [WINDOWS], with 1–100000 windows (default 8)";
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or(usage)?;
    let windows: u32 = match args.next() {
        Some(count) => count.to_str().ok_or(usage)?.parse().map_err(|_| usage)?,
        None => 8,
    };
    if !(1..=100_000).contains(&windows) || args.next().is_some() {
        return Err(usage.into());
    }
    let file = OpenOptions::new().create_new(true).write(true).open(path)?;
    let mut output = BufWriter::new(file);
    support::pcap_header(&mut output)?;
    for window in 0..windows {
        let (samples, _) = support::rule_cases_at(support::START + window * 30, 1);
        support::pcap_packets(&mut output, &samples)?;
    }
    output.flush()?;
    Ok(())
}
