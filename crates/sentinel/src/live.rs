use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use pcap::{Active, Capture, Error};
use sentinel_engine::{Config, Metrics, capture::Frame};
use sentinel_storage::{Mode, Store};

pub async fn capture(store: Store, config: Config, interface: String) -> Result<(i64, Metrics)> {
    ensure!(
        !config.scope.is_empty() && config.scope.iter().all(|net| net.prefix_len() > 0),
        "live capture requires explicit, non-default CIDRs"
    );
    ensure!(
        !interface.is_empty() && interface != "any",
        "select one named interface"
    );
    let filter = config
        .scope
        .iter()
        .map(|net| {
            let family = if net.addr().is_ipv4() { "ip" } else { "ip6" };
            format!("({family} and net {})", net.trunc())
        })
        .collect::<Vec<_>>()
        .join(" or ");
    crate::ingest::run(store, config, Mode::Live, move |session| {
        let mut capture = Capture::from_device(interface.as_str())?
            .promisc(false)
            .snaplen(65_535)
            .buffer_size(2 * 1024 * 1024)
            .timeout(250)
            .open()?
            .setnonblock()?;
        let link_type = u16::try_from(capture.get_datalink().0)?;
        ensure!(
            matches!(link_type, 1 | 12 | 101 | 113 | 228 | 229 | 276),
            "unsupported live link type {link_type}"
        );
        let link_type = if link_type == 12 { 101 } else { link_type };
        capture
            .filter(&filter, true)
            .context("install scoped capture filter")?;
        let mut recorded = 0_u64;
        let mut previous = 0_u32;
        let mut sample_drops =
            |capture: &mut Capture<Active>, session: &mut crate::ingest::Session| {
                if let Ok(stats) = capture.stats() {
                    recorded =
                        recorded.saturating_add(u64::from(stats.dropped.wrapping_sub(previous)));
                    previous = stats.dropped;
                    session.capture_drops(recorded);
                }
            };
        let mut last_sample = Instant::now();
        let mut packets = 0_u8;
        while !session.stopped() {
            let idle = match capture.next_packet() {
                Ok(packet) => {
                    #[allow(clippy::useless_conversion)]
                    let seconds = u64::try_from(packet.header.ts.tv_sec).ok();
                    #[allow(clippy::useless_conversion)]
                    let micros = u64::try_from(packet.header.ts.tv_usec).ok();
                    let time_ns = seconds
                        .zip(micros)
                        .filter(|(_, micros)| *micros < 1_000_000)
                        .map(|(seconds, micros)| {
                            seconds
                                .saturating_mul(1_000_000_000)
                                .saturating_add(micros * 1000)
                        });
                    session.packet(Frame {
                        time_ns,
                        link_type,
                        data: packet.data,
                    });
                    packets = packets.wrapping_add(1);
                    false
                }
                Err(Error::TimeoutExpired | Error::NoMorePackets) => true,
                Err(error) => return Err(error).context("read live packet"),
            };
            if (idle || packets == 0) && last_sample.elapsed() >= Duration::from_secs(1) {
                sample_drops(&mut capture, session);
                if idle {
                    session.advance(crate::unix_ns());
                }
                last_sample = Instant::now();
            }
            if idle {
                thread::sleep(Duration::from_millis(15));
            }
        }
        sample_drops(&mut capture, session);
        Ok(())
    })
    .await
}
