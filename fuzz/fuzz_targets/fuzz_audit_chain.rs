#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use luna_audit::{AuditKind, AuditLog, AuditSeverity};

#[derive(Arbitrary, Debug)]
struct FuzzEvent {
    timestamp_ns: u64,
    component: String,
    key: String,
    value: String,
    kind_idx: u8,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let mut u = arbitrary::Unstructured::new(data);
    let Ok(events) = Vec::<FuzzEvent>::arbitrary(&mut u) else {
        return;
    };
    let mut log = AuditLog::new(8).expect("valid capacity");
    for ev in events.into_iter().take(24) {
        let kind = match ev.kind_idx % 4 {
            0 => AuditKind::CapabilityGranted,
            1 => AuditKind::CapabilityDenied,
            2 => AuditKind::EgressDenied,
            _ => AuditKind::TaskFaulted,
        };
        let fields = [(ev.key, ev.value)];
        if let Ok(entry) = log.append(
            ev.timestamp_ns,
            &ev.component,
            kind,
            AuditSeverity::Info,
            &fields,
        ) {
            for f in &entry.fields {
                assert!(!f.value.bytes().any(|b| b.is_ascii_control()));
            }
        }
        assert_eq!(log.verify().expect("chain always valid"), *log.head_hash());
    }
});
