#![no_main]
use libfuzzer_sys::fuzz_target;
use luna_boot::{verify_pcr_policy, PcrEvent};
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    if data.len() < 33 || data.len() > 32 * 1024 {
        return;
    }
    let mut events = Vec::new();
    for chunk in data.chunks_exact(33) {
        let digest: [u8; 32] = chunk[1..33].try_into().expect("32-byte digest");
        events.push(PcrEvent {
            pcr_index: chunk[0],
            digest,
        });
    }
    let policy = BTreeMap::new();
    let _ = verify_pcr_policy(&events, &policy);
});
