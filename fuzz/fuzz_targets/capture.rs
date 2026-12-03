#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use sentinel_engine::{Config, Engine, capture::Capture};

fuzz_target!(|data: &[u8]| {
    if let Ok(mut capture) = Capture::new(Cursor::new(data)) {
        let mut engine = Engine::new(Config {
            max_flows: 64,
            max_sources: 24,
            ..Config::default()
        })
        .unwrap();
        while let Ok(Some(frame)) = capture.next_frame() {
            engine.ingest(frame, |_| {});
        }
        engine.finish(|_| {});
    }
});
