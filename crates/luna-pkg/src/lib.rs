#![forbid(unsafe_code)]
#![deny(warnings)]

//! Hardened package archive validator and transactional activation state machine.
//!
//! Defends against path traversal, link escapes, special device nodes, setuid/
//! setgid/world-writable bits, case-colliding entries, file/directory conflicts,
//! decompression bombs, and unverified commits.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::ConstantTimeEq;

pub const MAX_ARCHIVE_PATH_LEN: usize = 4096;
pub const MAX_SEGMENT_LEN: usize = 255;

const MODE_SETUID: u32 = 0o4000;
const MODE_SETGID: u32 = 0o2000;
const MODE_STICKY: u32 = 0o1000;
const MODE_WORLD_WRITE: u32 = 0o0002;
const MODE_EXEC_ANY: u32 = 0o0111;
const MODE_SPECIAL_FORBIDDEN: u32 = MODE_SETUID | MODE_SETGID | MODE_STICKY | MODE_WORLD_WRITE;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PkgError {
    EmptyArchive,
    TooManyEntries,
    InvalidPath,
    PathTooDeep,
    ForbiddenEntryKind,
    UnsafePermissions,
    ExecutableOutsideAllowedDir,
    DuplicatePath,
    CaseCollision,
    PathTypeConflict,
    FileTooLarge,
    ArchiveTooLarge,
    ExpansionRatioExceeded,
    ArithmeticOverflow,
    InvalidTransition,
    DigestMismatch,
    LengthMismatch,
}

impl fmt::Display for PkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PkgError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    RegularFile,
    Directory,
    SymLink,
    HardLink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveEntry {
    pub path: String,
    pub kind: EntryKind,
    pub mode: u32,
    pub size: u64,
    pub compressed_size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchivePolicy {
    pub max_entries: usize,
    pub max_single_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
    pub max_expansion_ratio: u64,
    pub executable_prefixes: Vec<String>,
}

impl Default for ArchivePolicy {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_single_file_bytes: 256 * 1024 * 1024,
            max_total_bytes: 1024 * 1024 * 1024,
            max_depth: 16,
            max_expansion_ratio: 100,
            executable_prefixes: vec!["bin/".to_owned(), "lib/".to_owned(), "libexec/".to_owned()],
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveSummary {
    pub entry_count: usize,
    pub file_count: usize,
    pub directory_count: usize,
    pub total_bytes: u64,
}

pub fn validate_entry_path(
    path: &str,
    kind: EntryKind,
    max_depth: usize,
) -> Result<String, PkgError> {
    if path.is_empty() || path.len() > MAX_ARCHIVE_PATH_LEN || path.starts_with('/') {
        return Err(PkgError::InvalidPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(PkgError::InvalidPath);
    }
    let normalized = if kind == EntryKind::Directory {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        if path.ends_with('/') {
            return Err(PkgError::InvalidPath);
        }
        path
    };
    if normalized.is_empty() {
        return Err(PkgError::InvalidPath);
    }
    let mut depth = 0_usize;
    for segment in normalized.split('/') {
        if segment.is_empty()
            || segment.len() > MAX_SEGMENT_LEN
            || segment == "."
            || segment == ".."
        {
            return Err(PkgError::InvalidPath);
        }
        depth += 1;
        if depth > max_depth {
            return Err(PkgError::PathTooDeep);
        }
    }
    Ok(normalized.to_owned())
}

pub const fn permissions_safe(mode: u32) -> bool {
    mode & MODE_SPECIAL_FORBIDDEN == 0
}

pub fn check_expansion_ratio(
    size: u64,
    compressed_size: Option<u64>,
    max_ratio: u64,
) -> Result<(), PkgError> {
    let Some(comp) = compressed_size else {
        return Ok(());
    };
    if comp == 0 {
        return if size == 0 {
            Ok(())
        } else {
            Err(PkgError::ExpansionRatioExceeded)
        };
    }
    let max_allowed = comp
        .checked_mul(max_ratio)
        .ok_or(PkgError::ArithmeticOverflow)?;
    if size > max_allowed {
        return Err(PkgError::ExpansionRatioExceeded);
    }
    Ok(())
}

pub fn validate_archive(
    entries: &[ArchiveEntry],
    policy: &ArchivePolicy,
) -> Result<ArchiveSummary, PkgError> {
    if entries.is_empty() {
        return Err(PkgError::EmptyArchive);
    }
    if entries.len() > policy.max_entries {
        return Err(PkgError::TooManyEntries);
    }

    let mut seen_kinds: BTreeMap<String, EntryKind> = BTreeMap::new();
    let mut seen_lower: BTreeSet<String> = BTreeSet::new();
    let mut file_count = 0_usize;
    let mut directory_count = 0_usize;
    let mut total_bytes = 0_u64;

    for entry in entries {
        // Default-deny all links and special filesystem objects.
        if !matches!(entry.kind, EntryKind::RegularFile | EntryKind::Directory) {
            return Err(PkgError::ForbiddenEntryKind);
        }
        if !permissions_safe(entry.mode) {
            return Err(PkgError::UnsafePermissions);
        }
        let path = validate_entry_path(&entry.path, entry.kind, policy.max_depth)?;
        if seen_kinds.contains_key(&path) {
            return Err(PkgError::DuplicatePath);
        }
        let lowered = path.to_ascii_lowercase();
        if !seen_lower.insert(lowered) {
            return Err(PkgError::CaseCollision);
        }

        // Prevent a file at `a/b` colliding with any descendant `a/b/c`.
        let mut cursor = 0_usize;
        while let Some(offset) = path[cursor..].find('/') {
            let ancestor = &path[..cursor + offset];
            if matches!(seen_kinds.get(ancestor), Some(EntryKind::RegularFile)) {
                return Err(PkgError::PathTypeConflict);
            }
            cursor = cursor + offset + 1;
        }
        if entry.kind == EntryKind::RegularFile {
            let prefix = format!("{path}/");
            if seen_kinds
                .keys()
                .any(|existing| existing.starts_with(&prefix))
            {
                return Err(PkgError::PathTypeConflict);
            }
        }

        match entry.kind {
            EntryKind::RegularFile => {
                if entry.size > policy.max_single_file_bytes {
                    return Err(PkgError::FileTooLarge);
                }
                check_expansion_ratio(
                    entry.size,
                    entry.compressed_size,
                    policy.max_expansion_ratio,
                )?;
                if entry.mode & MODE_EXEC_ANY != 0 {
                    let allowed = policy
                        .executable_prefixes
                        .iter()
                        .any(|prefix| path.starts_with(prefix));
                    if !allowed {
                        return Err(PkgError::ExecutableOutsideAllowedDir);
                    }
                }
                total_bytes = total_bytes
                    .checked_add(entry.size)
                    .ok_or(PkgError::ArithmeticOverflow)?;
                if total_bytes > policy.max_total_bytes {
                    return Err(PkgError::ArchiveTooLarge);
                }
                file_count += 1;
            }
            EntryKind::Directory => {
                if entry.size != 0 {
                    return Err(PkgError::InvalidPath);
                }
                directory_count += 1;
            }
            _ => return Err(PkgError::ForbiddenEntryKind),
        }

        seen_kinds.insert(path, entry.kind);
    }

    Ok(ArchiveSummary {
        entry_count: entries.len(),
        file_count,
        directory_count,
        total_bytes,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxnState {
    Idle,
    Staged,
    Verified,
    Committed,
    Aborted,
    RolledBack,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageTransaction {
    package_id: String,
    expected_length: u64,
    expected_sha256: [u8; 32],
    state: TxnState,
    verified_summary: Option<ArchiveSummary>,
}

impl PackageTransaction {
    pub fn begin(package_id: &str, expected_length: u64, expected_sha256: [u8; 32]) -> Self {
        Self {
            package_id: package_id.to_owned(),
            expected_length,
            expected_sha256,
            state: TxnState::Idle,
            verified_summary: None,
        }
    }

    pub fn package_id(&self) -> &str {
        &self.package_id
    }

    pub fn state(&self) -> TxnState {
        self.state
    }

    pub fn stage(&mut self) -> Result<(), PkgError> {
        if self.state != TxnState::Idle {
            return Err(PkgError::InvalidTransition);
        }
        self.state = TxnState::Staged;
        Ok(())
    }

    pub fn verify(
        &mut self,
        payload_bytes: &[u8],
        entries: &[ArchiveEntry],
        policy: &ArchivePolicy,
    ) -> Result<ArchiveSummary, PkgError> {
        if self.state != TxnState::Staged {
            return Err(PkgError::InvalidTransition);
        }
        if payload_bytes.len() as u64 != self.expected_length {
            self.state = TxnState::Aborted;
            return Err(PkgError::LengthMismatch);
        }
        let actual: [u8; 32] = Sha256::digest(payload_bytes).into();
        if !bool::from(actual.ct_eq(&self.expected_sha256)) {
            self.state = TxnState::Aborted;
            return Err(PkgError::DigestMismatch);
        }
        match validate_archive(entries, policy) {
            Ok(summary) => {
                self.verified_summary = Some(summary.clone());
                self.state = TxnState::Verified;
                Ok(summary)
            }
            Err(error) => {
                self.state = TxnState::Aborted;
                Err(error)
            }
        }
    }

    pub fn commit(&mut self) -> Result<(), PkgError> {
        if self.state != TxnState::Verified || self.verified_summary.is_none() {
            return Err(PkgError::InvalidTransition);
        }
        self.state = TxnState::Committed;
        Ok(())
    }

    pub fn abort(&mut self) -> Result<(), PkgError> {
        if !matches!(
            self.state,
            TxnState::Idle | TxnState::Staged | TxnState::Verified
        ) {
            return Err(PkgError::InvalidTransition);
        }
        self.state = TxnState::Aborted;
        self.verified_summary = None;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<(), PkgError> {
        if self.state != TxnState::Committed {
            return Err(PkgError::InvalidTransition);
        }
        self.state = TxnState::RolledBack;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, mode: u32, size: u64) -> ArchiveEntry {
        ArchiveEntry {
            path: path.to_owned(),
            kind: EntryKind::RegularFile,
            mode,
            size,
            compressed_size: None,
        }
    }

    #[test]
    fn accepts_clean_archive_and_blocks_dangerous_entries() {
        let policy = ArchivePolicy::default();
        let good = vec![
            ArchiveEntry {
                path: "bin/".to_owned(),
                kind: EntryKind::Directory,
                mode: 0o755,
                size: 0,
                compressed_size: None,
            },
            file("bin/app", 0o755, 1024),
            file("share/readme.txt", 0o644, 128),
        ];
        let summary = validate_archive(&good, &policy).unwrap();
        assert_eq!(summary.file_count, 2);
        assert_eq!(summary.directory_count, 1);

        assert_eq!(
            validate_archive(&[file("../escape", 0o644, 1)], &policy),
            Err(PkgError::InvalidPath)
        );
        assert_eq!(
            validate_archive(
                &[ArchiveEntry {
                    path: "bin/link".to_owned(),
                    kind: EntryKind::SymLink,
                    mode: 0o777,
                    size: 0,
                    compressed_size: None,
                }],
                &policy
            ),
            Err(PkgError::ForbiddenEntryKind)
        );
        assert_eq!(
            validate_archive(&[file("bin/suid", 0o4755, 10)], &policy),
            Err(PkgError::UnsafePermissions)
        );
        assert_eq!(
            validate_archive(&[file("bin/ww", 0o666, 10)], &policy),
            Err(PkgError::UnsafePermissions)
        );
        assert_eq!(
            validate_archive(&[file("share/dropper", 0o755, 10)], &policy),
            Err(PkgError::ExecutableOutsideAllowedDir)
        );
        assert_eq!(
            validate_archive(
                &[file("bin/App", 0o755, 1), file("bin/app", 0o755, 1)],
                &policy
            ),
            Err(PkgError::CaseCollision)
        );
        assert_eq!(
            validate_archive(&[file("bin", 0o644, 1), file("bin/app", 0o755, 1)], &policy),
            Err(PkgError::PathTypeConflict)
        );
        assert_eq!(
            validate_archive(
                &[ArchiveEntry {
                    path: "data/bomb".to_owned(),
                    kind: EntryKind::RegularFile,
                    mode: 0o644,
                    size: 100_000,
                    compressed_size: Some(10),
                }],
                &policy
            ),
            Err(PkgError::ExpansionRatioExceeded)
        );
    }

    #[test]
    fn transaction_cannot_commit_without_verification() {
        let payload = b"verified-pkg-bytes";
        let digest: [u8; 32] = Sha256::digest(payload).into();
        let policy = ArchivePolicy::default();
        let entries = vec![file("bin/app", 0o755, payload.len() as u64)];

        let mut txn = PackageTransaction::begin("org.lunaos.demo", payload.len() as u64, digest);
        assert_eq!(txn.commit(), Err(PkgError::InvalidTransition));
        txn.stage().unwrap();
        assert_eq!(txn.commit(), Err(PkgError::InvalidTransition));
        txn.verify(payload, &entries, &policy).unwrap();
        txn.commit().unwrap();
        assert_eq!(txn.state(), TxnState::Committed);
        txn.rollback().unwrap();
        assert_eq!(txn.state(), TxnState::RolledBack);
        assert_eq!(txn.commit(), Err(PkgError::InvalidTransition));

        let mut bad = PackageTransaction::begin("org.lunaos.bad", payload.len() as u64, digest);
        bad.stage().unwrap();
        assert_eq!(
            bad.verify(b"tampered-pkg-bytes", &entries, &policy),
            Err(PkgError::DigestMismatch)
        );
        assert_eq!(bad.state(), TxnState::Aborted);
        assert_eq!(bad.commit(), Err(PkgError::InvalidTransition));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_transaction_and_permission_invariants() {
        let mode: u32 = kani::any();
        if mode & (0o4000 | 0o2000 | 0o1000 | 0o0002) != 0 {
            assert!(!permissions_safe(mode));
        } else {
            assert!(permissions_safe(mode));
        }

        let size: u64 = kani::any();
        let comp: u64 = kani::any();
        if comp == 0 && size > 0 {
            assert_eq!(
                check_expansion_ratio(size, Some(comp), 100),
                Err(PkgError::ExpansionRatioExceeded)
            );
        }

        let mut txn = PackageTransaction::begin("pkg", 1, [1; 32]);
        assert!(txn.commit().is_err());
        txn.stage().unwrap();
        assert!(txn.commit().is_err());
        txn.abort().unwrap();
        assert_eq!(txn.state(), TxnState::Aborted);
        assert!(txn.commit().is_err());
    }
}
