#![forbid(unsafe_code)]
#![deny(warnings)]

//! Tamper-evident, bounded, append-only hash-chained audit log.
//!
//! Uses domain-separated, length-prefixed SHA-256 chaining so insertion,
//! deletion, reordering, modification, sequence gaps, and timestamp regressions
//! are deterministically detected. Sensitive field names are redacted before
//! hashing and serialization so secrets never enter audit storage.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;

pub const MAX_COMPONENT_LEN: usize = 64;
pub const MAX_FIELD_KEY_LEN: usize = 64;
pub const MAX_FIELD_VALUE_LEN: usize = 256;
pub const MAX_FIELDS_PER_ENTRY: usize = 16;

const AUDIT_DOMAIN: &[u8] = b"LUNAOS-AUDIT-V1\0";
const REDACTED_VALUE: &str = "[REDACTED]";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuditError {
    InvalidComponent,
    InvalidField,
    TooManyFields,
    SequenceOverflow,
    SequenceMismatch,
    TimestampRegression,
    PrevHashMismatch,
    EntryHashMismatch,
    InvalidCapacity,
    SerializationError,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AuditError {}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    BootMeasured,
    CapabilityGranted,
    CapabilityDenied,
    CapabilityRevoked,
    TaskLaunched,
    TaskFaulted,
    TaskReaped,
    EgressAllowed,
    EgressDenied,
    PackageVerified,
    PackageRejected,
    PackageActivated,
    UpdateRolledBack,
    RootRotated,
    PolicyReloaded,
    ServiceRestarted,
    AuthFailure,
}

impl AuditKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BootMeasured => "boot_measured",
            Self::CapabilityGranted => "capability_granted",
            Self::CapabilityDenied => "capability_denied",
            Self::CapabilityRevoked => "capability_revoked",
            Self::TaskLaunched => "task_launched",
            Self::TaskFaulted => "task_faulted",
            Self::TaskReaped => "task_reaped",
            Self::EgressAllowed => "egress_allowed",
            Self::EgressDenied => "egress_denied",
            Self::PackageVerified => "package_verified",
            Self::PackageRejected => "package_rejected",
            Self::PackageActivated => "package_activated",
            Self::UpdateRolledBack => "update_rolled_back",
            Self::RootRotated => "root_rotated",
            Self::PolicyReloaded => "policy_reloaded",
            Self::ServiceRestarted => "service_restarted",
            Self::AuthFailure => "auth_failure",
        }
    }
}

impl AuditSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuditField {
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub component: String,
    pub kind: AuditKind,
    pub severity: AuditSeverity,
    pub fields: Vec<AuditField>,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

fn has_control_chars(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_control())
}

fn is_valid_identifier(text: &str, max_len: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_len
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "secret"
            | "token"
            | "private_key"
            | "key"
            | "api_key"
            | "authorization"
            | "cookie"
            | "credential"
            | "bearer"
    ) || lower.ends_with("_secret")
        || lower.ends_with("_token")
        || lower.ends_with("_password")
        || lower.ends_with("_key")
}

fn update_len_prefixed(hasher: &mut Sha256, data: &[u8]) {
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
}

pub fn compute_entry_hash(
    seq: u64,
    timestamp_ns: u64,
    component: &str,
    kind: AuditKind,
    severity: AuditSeverity,
    fields: &[AuditField],
    prev_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_DOMAIN);
    hasher.update(seq.to_be_bytes());
    hasher.update(timestamp_ns.to_be_bytes());
    hasher.update(prev_hash);
    update_len_prefixed(&mut hasher, component.as_bytes());
    update_len_prefixed(&mut hasher, kind.as_str().as_bytes());
    update_len_prefixed(&mut hasher, severity.as_str().as_bytes());
    hasher.update((fields.len() as u64).to_be_bytes());
    for field in fields {
        update_len_prefixed(&mut hasher, field.key.as_bytes());
        update_len_prefixed(&mut hasher, field.value.as_bytes());
    }
    hasher.finalize().into()
}

fn sanitize_fields(fields: &[(String, String)]) -> Result<Vec<AuditField>, AuditError> {
    if fields.len() > MAX_FIELDS_PER_ENTRY {
        return Err(AuditError::TooManyFields);
    }
    let mut out = Vec::with_capacity(fields.len());
    for (key, value) in fields {
        if !is_valid_identifier(key, MAX_FIELD_KEY_LEN) {
            return Err(AuditError::InvalidField);
        }
        if value.len() > MAX_FIELD_VALUE_LEN || has_control_chars(value) {
            return Err(AuditError::InvalidField);
        }
        let redacted = if is_sensitive_key(key) {
            REDACTED_VALUE.to_owned()
        } else {
            value.clone()
        };
        out.push(AuditField {
            key: key.clone(),
            value: redacted,
        });
    }
    Ok(out)
}

pub const fn check_append_monotonic(
    next_seq: u64,
    last_timestamp_ns: u64,
    timestamp_ns: u64,
) -> bool {
    next_seq < u64::MAX && timestamp_ns >= last_timestamp_ns
}

/// Verify an ordered slice of audit entries starting from an external anchor hash
/// and expected first sequence number. Returns the final head hash on success.
pub fn verify_chain(
    entries: &[AuditEntry],
    anchor_prev_hash: &[u8; 32],
    expected_start_seq: u64,
) -> Result<[u8; 32], AuditError> {
    let mut expected_prev = *anchor_prev_hash;
    let mut expected_seq = expected_start_seq;
    let mut last_ts = 0_u64;

    for entry in entries {
        if entry.seq != expected_seq {
            return Err(AuditError::SequenceMismatch);
        }
        if entry.timestamp_ns < last_ts {
            return Err(AuditError::TimestampRegression);
        }
        if !is_valid_identifier(&entry.component, MAX_COMPONENT_LEN) {
            return Err(AuditError::InvalidComponent);
        }
        if entry.fields.len() > MAX_FIELDS_PER_ENTRY {
            return Err(AuditError::TooManyFields);
        }
        for field in &entry.fields {
            if !is_valid_identifier(&field.key, MAX_FIELD_KEY_LEN)
                || field.value.len() > MAX_FIELD_VALUE_LEN
                || has_control_chars(&field.value)
            {
                return Err(AuditError::InvalidField);
            }
        }
        if !bool::from(entry.prev_hash.ct_eq(&expected_prev)) {
            return Err(AuditError::PrevHashMismatch);
        }
        let recomputed = compute_entry_hash(
            entry.seq,
            entry.timestamp_ns,
            &entry.component,
            entry.kind,
            entry.severity,
            &entry.fields,
            &entry.prev_hash,
        );
        if !bool::from(entry.entry_hash.ct_eq(&recomputed)) {
            return Err(AuditError::EntryHashMismatch);
        }
        expected_prev = entry.entry_hash;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or(AuditError::SequenceOverflow)?;
        last_ts = entry.timestamp_ns;
    }

    Ok(expected_prev)
}

#[derive(Clone, Debug)]
pub struct AuditLog {
    max_entries: usize,
    anchor_prev_hash: [u8; 32],
    start_seq: u64,
    next_seq: u64,
    last_timestamp_ns: u64,
    head_hash: [u8; 32],
    dropped_count: u64,
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Result<Self, AuditError> {
        if max_entries == 0 || max_entries > 100_000 {
            return Err(AuditError::InvalidCapacity);
        }
        Ok(Self {
            max_entries,
            anchor_prev_hash: [0_u8; 32],
            start_seq: 1,
            next_seq: 1,
            last_timestamp_ns: 0,
            head_hash: [0_u8; 32],
            dropped_count: 0,
            entries: Vec::new(),
        })
    }

    pub fn append(
        &mut self,
        timestamp_ns: u64,
        component: &str,
        kind: AuditKind,
        severity: AuditSeverity,
        raw_fields: &[(String, String)],
    ) -> Result<&AuditEntry, AuditError> {
        if !is_valid_identifier(component, MAX_COMPONENT_LEN) {
            return Err(AuditError::InvalidComponent);
        }
        if timestamp_ns < self.last_timestamp_ns {
            return Err(AuditError::TimestampRegression);
        }
        let next_after = self
            .next_seq
            .checked_add(1)
            .ok_or(AuditError::SequenceOverflow)?;
        let fields = sanitize_fields(raw_fields)?;
        let seq = self.next_seq;
        let prev_hash = self.head_hash;
        let entry_hash = compute_entry_hash(
            seq,
            timestamp_ns,
            component,
            kind,
            severity,
            &fields,
            &prev_hash,
        );

        if self.entries.len() == self.max_entries {
            let evicted = self.entries.remove(0);
            // Preserve the evicted entry hash as the explicit chain anchor so
            // verification still proves continuity of all retained records.
            self.anchor_prev_hash = evicted.entry_hash;
            self.start_seq = evicted
                .seq
                .checked_add(1)
                .ok_or(AuditError::SequenceOverflow)?;
            self.dropped_count = self
                .dropped_count
                .checked_add(1)
                .ok_or(AuditError::SequenceOverflow)?;
        }

        self.entries.push(AuditEntry {
            seq,
            timestamp_ns,
            component: component.to_owned(),
            kind,
            severity,
            fields,
            prev_hash,
            entry_hash,
        });
        self.next_seq = next_after;
        self.last_timestamp_ns = timestamp_ns;
        self.head_hash = entry_hash;
        Ok(self.entries.last().expect("entry just pushed"))
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn anchor_prev_hash(&self) -> &[u8; 32] {
        &self.anchor_prev_hash
    }

    pub fn start_seq(&self) -> u64 {
        self.start_seq
    }

    pub fn head_hash(&self) -> &[u8; 32] {
        &self.head_hash
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    pub fn verify(&self) -> Result<[u8; 32], AuditError> {
        verify_chain(&self.entries, &self.anchor_prev_hash, self.start_seq)
    }

    pub fn export_jsonl(&self) -> Result<String, AuditError> {
        let mut out = String::new();
        for entry in &self.entries {
            let line = serde_json::to_string(entry).map_err(|_| AuditError::SerializationError)?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_detects_tampering_and_redacts_secrets() {
        let mut log = AuditLog::new(8).unwrap();
        let e1 = log
            .append(
                100,
                "luna-portald",
                AuditKind::CapabilityGranted,
                AuditSeverity::Info,
                &[
                    ("app_id".to_owned(), "org.lunaos.editor".to_owned()),
                    ("token".to_owned(), "super-secret-value".to_owned()),
                    ("api_key".to_owned(), "raw-key-123".to_owned()),
                ],
            )
            .unwrap()
            .clone();
        assert_eq!(e1.fields[1].value, REDACTED_VALUE);
        assert_eq!(e1.fields[2].value, REDACTED_VALUE);

        log.append(
            200,
            "luna-egressd",
            AuditKind::EgressDenied,
            AuditSeverity::Warning,
            &[("host".to_owned(), "127.0.0.1".to_owned())],
        )
        .unwrap();
        assert_eq!(log.verify().unwrap(), *log.head_hash());

        let mut tampered = log.entries().to_vec();
        tampered[0].fields[0].value = "org.evil.app".to_owned();
        assert_eq!(
            verify_chain(&tampered, log.anchor_prev_hash(), log.start_seq()),
            Err(AuditError::EntryHashMismatch)
        );

        let reordered = vec![log.entries()[1].clone(), log.entries()[0].clone()];
        assert_eq!(
            verify_chain(&reordered, log.anchor_prev_hash(), log.start_seq()),
            Err(AuditError::SequenceMismatch)
        );
    }

    #[test]
    fn retention_eviction_preserves_explicit_anchor() {
        let mut log = AuditLog::new(2).unwrap();
        for i in 1..=4_u64 {
            log.append(
                i * 10,
                "luna-launchd",
                AuditKind::TaskLaunched,
                AuditSeverity::Info,
                &[],
            )
            .unwrap();
        }
        assert_eq!(log.dropped_count(), 2);
        assert_eq!(log.start_seq(), 3);
        assert_eq!(log.entries().len(), 2);
        assert_eq!(log.verify().unwrap(), *log.head_hash());
    }

    #[test]
    fn length_prefixed_hash_prevents_boundary_collision() {
        let h1 = compute_entry_hash(
            1,
            10,
            "svc",
            AuditKind::BootMeasured,
            AuditSeverity::Info,
            &[AuditField {
                key: "ab".to_owned(),
                value: "c".to_owned(),
            }],
            &[0; 32],
        );
        let h2 = compute_entry_hash(
            1,
            10,
            "svc",
            AuditKind::BootMeasured,
            AuditSeverity::Info,
            &[AuditField {
                key: "a".to_owned(),
                value: "bc".to_owned(),
            }],
            &[0; 32],
        );
        assert_ne!(h1, h2);
    }

    #[test]
    fn rejects_timestamp_regression_and_control_chars() {
        let mut log = AuditLog::new(4).unwrap();
        log.append(
            50,
            "luna-sys",
            AuditKind::ServiceRestarted,
            AuditSeverity::Info,
            &[],
        )
        .unwrap();
        assert_eq!(
            log.append(
                49,
                "luna-sys",
                AuditKind::ServiceRestarted,
                AuditSeverity::Info,
                &[]
            ),
            Err(AuditError::TimestampRegression)
        );
        assert_eq!(
            log.append(
                60,
                "luna-sys",
                AuditKind::AuthFailure,
                AuditSeverity::Warning,
                &[("reason".to_owned(), "bad\nline".to_owned())]
            ),
            Err(AuditError::InvalidField)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_audit_monotonicity_invariants() {
        let next_seq: u64 = kani::any();
        let last_ts: u64 = kani::any();
        let ts: u64 = kani::any();
        let ok = check_append_monotonic(next_seq, last_ts, ts);
        if next_seq == u64::MAX || ts < last_ts {
            assert!(!ok);
        } else {
            assert!(ok);
        }
    }
}
