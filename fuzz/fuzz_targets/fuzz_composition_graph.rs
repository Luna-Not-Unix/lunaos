#![no_main]
use libfuzzer_sys::fuzz_target;
use luna_comp::verify_composition_json;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    if let Ok(report) = verify_composition_json(data) {
        assert!(report.task_count >= 1);
        assert!(report.task_count <= luna_comp::MAX_TASKS);
        assert!(report.capability_count <= luna_comp::MAX_CAPABILITIES);
    }
});
