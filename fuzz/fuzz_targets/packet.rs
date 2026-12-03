#![no_main]

use libfuzzer_sys::fuzz_target;
use sentinel_engine::packet::parse;

fuzz_target!(|data: &[u8]| {
    for link in [1, 101, 113, 228, 229, 276] {
        let _ = parse(link, data);
    }
});
