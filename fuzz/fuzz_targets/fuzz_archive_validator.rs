#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use luna_pkg::{validate_archive, ArchiveEntry, ArchivePolicy, EntryKind};

#[derive(Arbitrary, Debug)]
struct FuzzEntry {
    path: String,
    kind_idx: u8,
    mode: u32,
    size: u64,
    compressed_size: Option<u64>,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let mut u = arbitrary::Unstructured::new(data);
    let Ok(raw_entries) = Vec::<FuzzEntry>::arbitrary(&mut u) else {
        return;
    };
    let entries: Vec<ArchiveEntry> = raw_entries
        .into_iter()
        .take(32)
        .map(|e| ArchiveEntry {
            path: e.path,
            kind: match e.kind_idx % 8 {
                0 => EntryKind::RegularFile,
                1 => EntryKind::Directory,
                2 => EntryKind::SymLink,
                3 => EntryKind::HardLink,
                4 => EntryKind::CharDevice,
                5 => EntryKind::BlockDevice,
                6 => EntryKind::Fifo,
                _ => EntryKind::Socket,
            },
            mode: e.mode,
            size: e.size,
            compressed_size: e.compressed_size,
        })
        .collect();
    let policy = ArchivePolicy::default();
    if let Ok(summary) = validate_archive(&entries, &policy) {
        assert!(summary.total_bytes <= policy.max_total_bytes);
        assert_eq!(summary.entry_count, entries.len());
    }
});
