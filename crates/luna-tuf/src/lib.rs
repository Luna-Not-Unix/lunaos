#![forbid(unsafe_code)]
#![deny(warnings)]

//! Pure, fail-closed TUF (The Update Framework) multi-role metadata verifier.
//!
//! Enforces domain-separated Ed25519 threshold signatures over exact raw payload
//! bytes, contiguous root key rotation, timestamp -> snapshot -> targets version
//! and digest binding, consistent snapshots, freeze/rollback protection, and
//! path-scoped delegated targets with cycle/depth bounds.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::ConstantTimeEq;

pub const MAX_ROOT_BYTES: usize = 1024 * 1024;
pub const MAX_TIMESTAMP_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
pub const MAX_TARGETS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SIGNATURES_PER_ENVELOPE: usize = 32;
pub const MAX_DELEGATION_DEPTH: usize = 4;
pub const SPEC_VERSION: &str = "1.0";

const KEY_ID_DOMAIN: &[u8] = b"LUNAOS-TUF-ED25519-KEY-V1\0";
const ROOT_DOMAIN: &[u8] = b"LUNAOS-TUF-ROOT-V1\0";
const TIMESTAMP_DOMAIN: &[u8] = b"LUNAOS-TUF-TIMESTAMP-V1\0";
const SNAPSHOT_DOMAIN: &[u8] = b"LUNAOS-TUF-SNAPSHOT-V1\0";
const TARGETS_DOMAIN: &[u8] = b"LUNAOS-TUF-TARGETS-V1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TufError {
    PayloadTooLarge,
    InvalidJson,
    InvalidRoleType,
    UnsupportedSpecVersion,
    ZeroVersion,
    ExpiredMetadata,
    RollbackDetected,
    NonContiguousRootVersion,
    ConsistentSnapshotRequired,
    InvalidKey,
    KeyIdMismatch,
    InvalidRoleDefinition,
    DuplicateSignatureKey,
    TooManySignatures,
    InvalidSignatureEncoding,
    InsufficientSignatures,
    MissingMetadataEntry,
    MetadataLengthMismatch,
    MetadataDigestMismatch,
    MetadataVersionMismatch,
    InvalidTargetPath,
    TargetNotFound,
    TargetLengthMismatch,
    TargetDigestMismatch,
    DelegationDepthExceeded,
    DelegationCycle,
    DelegationPathViolation,
    ArithmeticOverflow,
}

impl fmt::Display for TufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for TufError {}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeySignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedEnvelope<'a> {
    pub payload: &'a [u8],
    pub signatures: &'a [KeySignature],
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TufKey {
    pub keytype: String,
    pub public_key_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RoleKeys {
    pub keyids: Vec<String>,
    pub threshold: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RootRoles {
    pub root: RoleKeys,
    pub timestamp: RoleKeys,
    pub snapshot: RoleKeys,
    pub targets: RoleKeys,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RootMetadata {
    pub spec_version: String,
    pub meta_type: String,
    pub version: u64,
    pub expires_at: u64,
    pub consistent_snapshot: bool,
    pub keys: BTreeMap<String, TufKey>,
    pub roles: RootRoles,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileHashes {
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MetaFile {
    pub version: u64,
    pub length: u64,
    pub hashes: FileHashes,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TimestampMetadata {
    pub spec_version: String,
    pub meta_type: String,
    pub version: u64,
    pub expires_at: u64,
    pub meta: BTreeMap<String, MetaFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadata {
    pub spec_version: String,
    pub meta_type: String,
    pub version: u64,
    pub expires_at: u64,
    pub meta: BTreeMap<String, MetaFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TargetDescription {
    pub length: u64,
    pub hashes: FileHashes,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegatedRole {
    pub name: String,
    pub keyids: Vec<String>,
    pub threshold: u32,
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub terminating: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Delegations {
    pub keys: BTreeMap<String, TufKey>,
    pub roles: Vec<DelegatedRole>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TargetsMetadata {
    pub spec_version: String,
    pub meta_type: String,
    pub version: u64,
    pub expires_at: u64,
    pub targets: BTreeMap<String, TargetDescription>,
    #[serde(default)]
    pub delegations: Option<Delegations>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackState {
    pub root_version: u64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedUpdateState {
    pub root: RootMetadata,
    pub timestamp: TimestampMetadata,
    pub snapshot: SnapshotMetadata,
    pub targets: TargetsMetadata,
    pub state: RollbackState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegatedTargetInput<'a> {
    pub role_name: &'a str,
    pub envelope: SignedEnvelope<'a>,
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0_u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub fn compute_key_id(public_key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(public_key);
    let digest: [u8; 32] = hasher.finalize().into();
    encode_hex(&digest)
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn constant_time_digest_eq(actual: &[u8; 32], expected: &[u8; 32]) -> bool {
    bool::from(actual.ct_eq(expected))
}

pub const fn threshold_satisfied(
    threshold: usize,
    authorized_keys: usize,
    valid_unique_sigs: usize,
) -> bool {
    threshold >= 1 && threshold <= authorized_keys && valid_unique_sigs >= threshold
}

fn domain_message(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + payload.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(payload);
    message
}

fn validate_key_map(
    keys: &BTreeMap<String, TufKey>,
) -> Result<BTreeMap<String, [u8; 32]>, TufError> {
    let mut decoded = BTreeMap::new();
    for (id, key) in keys {
        if key.keytype != "ed25519" {
            return Err(TufError::InvalidKey);
        }
        let raw = decode_hex_fixed::<32>(&key.public_key_hex).ok_or(TufError::InvalidKey)?;
        if VerifyingKey::from_bytes(&raw).is_err() {
            return Err(TufError::InvalidKey);
        }
        if compute_key_id(&raw) != *id {
            return Err(TufError::KeyIdMismatch);
        }
        decoded.insert(id.clone(), raw);
    }
    Ok(decoded)
}

fn validate_role_keys(
    role: &RoleKeys,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<BTreeSet<String>, TufError> {
    let threshold = role.threshold as usize;
    if threshold == 0 || role.keyids.is_empty() || threshold > role.keyids.len() {
        return Err(TufError::InvalidRoleDefinition);
    }
    let mut unique = BTreeSet::new();
    for keyid in &role.keyids {
        if !keys.contains_key(keyid) || !unique.insert(keyid.clone()) {
            return Err(TufError::InvalidRoleDefinition);
        }
    }
    Ok(unique)
}

fn verify_role_signatures(
    domain: &[u8],
    envelope: SignedEnvelope<'_>,
    max_bytes: usize,
    role: &RoleKeys,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<(), TufError> {
    if envelope.payload.is_empty() || envelope.payload.len() > max_bytes {
        return Err(TufError::PayloadTooLarge);
    }
    if envelope.signatures.len() > MAX_SIGNATURES_PER_ENVELOPE {
        return Err(TufError::TooManySignatures);
    }
    let authorized = validate_role_keys(role, keys)?;
    let message = domain_message(domain, envelope.payload);
    let mut seen_sig_keys = BTreeSet::new();
    let mut valid_count = 0_usize;

    for sig_entry in envelope.signatures {
        if !seen_sig_keys.insert(sig_entry.keyid.as_str()) {
            return Err(TufError::DuplicateSignatureKey);
        }
        if !authorized.contains(sig_entry.keyid.as_str()) {
            continue;
        }
        let raw_key = keys.get(&sig_entry.keyid).ok_or(TufError::InvalidKey)?;
        let verifying_key = VerifyingKey::from_bytes(raw_key).map_err(|_| TufError::InvalidKey)?;
        let raw_sig =
            decode_hex_fixed::<64>(&sig_entry.sig).ok_or(TufError::InvalidSignatureEncoding)?;
        let signature =
            Signature::from_slice(&raw_sig).map_err(|_| TufError::InvalidSignatureEncoding)?;
        if verifying_key.verify_strict(&message, &signature).is_ok() {
            valid_count += 1;
        }
    }

    if !threshold_satisfied(role.threshold as usize, authorized.len(), valid_count) {
        return Err(TufError::InsufficientSignatures);
    }
    Ok(())
}

fn validate_freshness(
    spec_version: &str,
    meta_type: &str,
    expected_type: &str,
    version: u64,
    last_version: u64,
    expires_at: u64,
    now_unix_seconds: u64,
) -> Result<(), TufError> {
    if spec_version != SPEC_VERSION {
        return Err(TufError::UnsupportedSpecVersion);
    }
    if meta_type != expected_type {
        return Err(TufError::InvalidRoleType);
    }
    if version == 0 {
        return Err(TufError::ZeroVersion);
    }
    if version < last_version {
        return Err(TufError::RollbackDetected);
    }
    if now_unix_seconds >= expires_at {
        return Err(TufError::ExpiredMetadata);
    }
    Ok(())
}

fn validate_root_structure(root: &RootMetadata) -> Result<BTreeMap<String, [u8; 32]>, TufError> {
    if !root.consistent_snapshot {
        return Err(TufError::ConsistentSnapshotRequired);
    }
    let decoded_keys = validate_key_map(&root.keys)?;
    let _ = validate_role_keys(&root.roles.root, &decoded_keys)?;
    let _ = validate_role_keys(&root.roles.timestamp, &decoded_keys)?;
    let _ = validate_role_keys(&root.roles.snapshot, &decoded_keys)?;
    let _ = validate_role_keys(&root.roles.targets, &decoded_keys)?;
    Ok(decoded_keys)
}

pub fn verify_trusted_root(
    envelope: SignedEnvelope<'_>,
    pinned_keys: &BTreeMap<String, [u8; 32]>,
    pinned_root_role: &RoleKeys,
    now_unix_seconds: u64,
) -> Result<RootMetadata, TufError> {
    verify_role_signatures(
        ROOT_DOMAIN,
        envelope,
        MAX_ROOT_BYTES,
        pinned_root_role,
        pinned_keys,
    )?;
    let root: RootMetadata =
        serde_json::from_slice(envelope.payload).map_err(|_| TufError::InvalidJson)?;
    validate_freshness(
        &root.spec_version,
        &root.meta_type,
        "root",
        root.version,
        1,
        root.expires_at,
        now_unix_seconds,
    )?;
    let decoded = validate_root_structure(&root)?;
    // A newly loaded root must also be valid under its own root threshold.
    verify_role_signatures(
        ROOT_DOMAIN,
        envelope,
        MAX_ROOT_BYTES,
        &root.roles.root,
        &decoded,
    )?;
    Ok(root)
}

/// Rotate from trusted `current` root to `next_envelope`.
/// Enforces contiguous `version == current.version + 1` and requires threshold
/// satisfaction under both old and new root key sets.
pub fn verify_root_rotation(
    current: &RootMetadata,
    next_envelope: SignedEnvelope<'_>,
    now_unix_seconds: u64,
) -> Result<RootMetadata, TufError> {
    let current_keys = validate_root_structure(current)?;
    verify_role_signatures(
        ROOT_DOMAIN,
        next_envelope,
        MAX_ROOT_BYTES,
        &current.roles.root,
        &current_keys,
    )?;
    let next: RootMetadata =
        serde_json::from_slice(next_envelope.payload).map_err(|_| TufError::InvalidJson)?;
    let expected_version = current
        .version
        .checked_add(1)
        .ok_or(TufError::ArithmeticOverflow)?;
    if next.version == 0 {
        return Err(TufError::ZeroVersion);
    }
    if next.version < current.version {
        return Err(TufError::RollbackDetected);
    }
    if next.version != expected_version {
        return Err(TufError::NonContiguousRootVersion);
    }
    validate_freshness(
        &next.spec_version,
        &next.meta_type,
        "root",
        next.version,
        expected_version,
        next.expires_at,
        now_unix_seconds,
    )?;
    let next_keys = validate_root_structure(&next)?;
    verify_role_signatures(
        ROOT_DOMAIN,
        next_envelope,
        MAX_ROOT_BYTES,
        &next.roles.root,
        &next_keys,
    )?;
    Ok(next)
}

fn verify_meta_binding(
    entry: &MetaFile,
    actual_bytes: &[u8],
    actual_version: u64,
) -> Result<(), TufError> {
    if entry.version == 0 || actual_version != entry.version {
        return Err(TufError::MetadataVersionMismatch);
    }
    if actual_bytes.len() as u64 != entry.length {
        return Err(TufError::MetadataLengthMismatch);
    }
    let expected_digest =
        decode_hex_fixed::<32>(&entry.hashes.sha256).ok_or(TufError::MetadataDigestMismatch)?;
    let actual_digest = sha256_bytes(actual_bytes);
    if !constant_time_digest_eq(&actual_digest, &expected_digest) {
        return Err(TufError::MetadataDigestMismatch);
    }
    Ok(())
}

/// Verify the complete TUF role chain (Root -> Timestamp -> Snapshot -> Targets)
/// against a previously persisted `RollbackState`.
pub fn verify_update_metadata(
    root: &RootMetadata,
    timestamp_env: SignedEnvelope<'_>,
    snapshot_env: SignedEnvelope<'_>,
    targets_env: SignedEnvelope<'_>,
    previous: &RollbackState,
    now_unix_seconds: u64,
) -> Result<VerifiedUpdateState, TufError> {
    if root.version < previous.root_version {
        return Err(TufError::RollbackDetected);
    }
    let keys = validate_root_structure(root)?;
    if now_unix_seconds >= root.expires_at {
        return Err(TufError::ExpiredMetadata);
    }

    verify_role_signatures(
        TIMESTAMP_DOMAIN,
        timestamp_env,
        MAX_TIMESTAMP_BYTES,
        &root.roles.timestamp,
        &keys,
    )?;
    let timestamp: TimestampMetadata =
        serde_json::from_slice(timestamp_env.payload).map_err(|_| TufError::InvalidJson)?;
    validate_freshness(
        &timestamp.spec_version,
        &timestamp.meta_type,
        "timestamp",
        timestamp.version,
        previous.timestamp_version,
        timestamp.expires_at,
        now_unix_seconds,
    )?;

    let snapshot_meta = timestamp
        .meta
        .get("snapshot.json")
        .ok_or(TufError::MissingMetadataEntry)?;
    verify_role_signatures(
        SNAPSHOT_DOMAIN,
        snapshot_env,
        MAX_SNAPSHOT_BYTES,
        &root.roles.snapshot,
        &keys,
    )?;
    let snapshot: SnapshotMetadata =
        serde_json::from_slice(snapshot_env.payload).map_err(|_| TufError::InvalidJson)?;
    validate_freshness(
        &snapshot.spec_version,
        &snapshot.meta_type,
        "snapshot",
        snapshot.version,
        previous.snapshot_version,
        snapshot.expires_at,
        now_unix_seconds,
    )?;
    verify_meta_binding(snapshot_meta, snapshot_env.payload, snapshot.version)?;

    let targets_meta = snapshot
        .meta
        .get("targets.json")
        .ok_or(TufError::MissingMetadataEntry)?;
    verify_role_signatures(
        TARGETS_DOMAIN,
        targets_env,
        MAX_TARGETS_BYTES,
        &root.roles.targets,
        &keys,
    )?;
    let targets: TargetsMetadata =
        serde_json::from_slice(targets_env.payload).map_err(|_| TufError::InvalidJson)?;
    validate_freshness(
        &targets.spec_version,
        &targets.meta_type,
        "targets",
        targets.version,
        previous.targets_version,
        targets.expires_at,
        now_unix_seconds,
    )?;
    verify_meta_binding(targets_meta, targets_env.payload, targets.version)?;

    for target_path in targets.targets.keys() {
        validate_target_path(target_path)?;
    }
    for meta_key in snapshot.meta.keys() {
        validate_target_path(meta_key)?;
    }

    Ok(VerifiedUpdateState {
        root: root.clone(),
        state: RollbackState {
            root_version: root.version,
            timestamp_version: timestamp.version,
            snapshot_version: snapshot.version,
            targets_version: targets.version,
        },
        timestamp,
        snapshot,
        targets,
    })
}

pub fn validate_target_path(path: &str) -> Result<(), TufError> {
    if path.is_empty() || path.len() > 512 || path.starts_with('/') || path.ends_with('/') {
        return Err(TufError::InvalidTargetPath);
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(TufError::InvalidTargetPath);
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(TufError::InvalidTargetPath);
        }
    }
    Ok(())
}

fn path_matches_prefix(target_path: &str, prefix: &str) -> Result<bool, TufError> {
    if prefix.ends_with('/') {
        let dir = &prefix[..prefix.len() - 1];
        validate_target_path(dir)?;
        Ok(target_path.starts_with(prefix))
    } else {
        validate_target_path(prefix)?;
        Ok(target_path == prefix)
    }
}

/// Resolve and verify a target inside `targets` or a bounded chain of delegated
/// target roles signed against snapshot metadata.
pub fn resolve_delegated_target(
    update: &VerifiedUpdateState,
    target_path: &str,
    delegated_chain: &[DelegatedTargetInput<'_>],
    now_unix_seconds: u64,
) -> Result<TargetDescription, TufError> {
    validate_target_path(target_path)?;
    if let Some(desc) = update.targets.targets.get(target_path) {
        return Ok(desc.clone());
    }
    if delegated_chain.len() > MAX_DELEGATION_DEPTH {
        return Err(TufError::DelegationDepthExceeded);
    }

    let mut current_targets = update.targets.clone();
    let mut visited = BTreeSet::new();
    visited.insert("targets".to_owned());

    for step in delegated_chain {
        if step.role_name.is_empty()
            || step.role_name.contains('/')
            || step.role_name.contains('\\')
            || step.role_name.contains("..")
            || step.role_name.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(TufError::InvalidTargetPath);
        }
        if !visited.insert(step.role_name.to_owned()) {
            return Err(TufError::DelegationCycle);
        }
        let delegations = current_targets
            .delegations
            .as_ref()
            .ok_or(TufError::TargetNotFound)?;
        let role_def = delegations
            .roles
            .iter()
            .find(|r| r.name == step.role_name)
            .ok_or(TufError::TargetNotFound)?;
        let mut allowed = false;
        for prefix in &role_def.path_prefixes {
            if path_matches_prefix(target_path, prefix)? {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(TufError::DelegationPathViolation);
        }
        let decoded_keys = validate_key_map(&delegations.keys)?;
        let role_keys = RoleKeys {
            keyids: role_def.keyids.clone(),
            threshold: role_def.threshold,
        };
        verify_role_signatures(
            TARGETS_DOMAIN,
            step.envelope,
            MAX_TARGETS_BYTES,
            &role_keys,
            &decoded_keys,
        )?;
        let meta_name = format!("{}.json", step.role_name);
        let snap_entry = update
            .snapshot
            .meta
            .get(&meta_name)
            .ok_or(TufError::MissingMetadataEntry)?;
        let delegated: TargetsMetadata =
            serde_json::from_slice(step.envelope.payload).map_err(|_| TufError::InvalidJson)?;
        validate_freshness(
            &delegated.spec_version,
            &delegated.meta_type,
            "targets",
            delegated.version,
            1,
            delegated.expires_at,
            now_unix_seconds,
        )?;
        verify_meta_binding(snap_entry, step.envelope.payload, delegated.version)?;
        if let Some(desc) = delegated.targets.get(target_path) {
            return Ok(desc.clone());
        }
        if role_def.terminating {
            return Err(TufError::TargetNotFound);
        }
        current_targets = delegated;
    }

    Err(TufError::TargetNotFound)
}

pub fn verify_target_bytes(target: &TargetDescription, bytes: &[u8]) -> Result<(), TufError> {
    if bytes.len() as u64 != target.length {
        return Err(TufError::TargetLengthMismatch);
    }
    let expected =
        decode_hex_fixed::<32>(&target.hashes.sha256).ok_or(TufError::TargetDigestMismatch)?;
    let actual = sha256_bytes(bytes);
    if !constant_time_digest_eq(&actual, &expected) {
        return Err(TufError::TargetDigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_key(seed: u8) -> (SigningKey, String, TufKey) {
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let pub_bytes = signer.verifying_key().to_bytes();
        let id = compute_key_id(&pub_bytes);
        let tuf_key = TufKey {
            keytype: "ed25519".to_owned(),
            public_key_hex: encode_hex(&pub_bytes),
        };
        (signer, id, tuf_key)
    }

    fn sign(domain: &[u8], payload: &[u8], signers: &[(&SigningKey, &str)]) -> Vec<KeySignature> {
        let msg = domain_message(domain, payload);
        signers
            .iter()
            .map(|(sk, id)| KeySignature {
                keyid: (*id).to_owned(),
                sig: encode_hex(&sk.sign(&msg).to_bytes()),
            })
            .collect()
    }

    fn meta_entry(version: u64, bytes: &[u8]) -> MetaFile {
        MetaFile {
            version,
            length: bytes.len() as u64,
            hashes: FileHashes {
                sha256: encode_hex(&sha256_bytes(bytes)),
            },
        }
    }

    #[test]
    fn full_tuf_chain_verifies_and_blocks_duplicate_sig_replay() {
        let (r1, r1_id, r1_key) = make_key(1);
        let (r2, r2_id, r2_key) = make_key(2);
        let (ts, ts_id, ts_key) = make_key(3);
        let (sn, sn_id, sn_key) = make_key(4);
        let (tg, tg_id, tg_key) = make_key(5);

        let mut keys = BTreeMap::new();
        keys.insert(r1_id.clone(), r1_key);
        keys.insert(r2_id.clone(), r2_key);
        keys.insert(ts_id.clone(), ts_key);
        keys.insert(sn_id.clone(), sn_key);
        keys.insert(tg_id.clone(), tg_key);

        let root = RootMetadata {
            spec_version: SPEC_VERSION.to_owned(),
            meta_type: "root".to_owned(),
            version: 1,
            expires_at: 1000,
            consistent_snapshot: true,
            keys,
            roles: RootRoles {
                root: RoleKeys {
                    keyids: vec![r1_id.clone(), r2_id.clone()],
                    threshold: 2,
                },
                timestamp: RoleKeys {
                    keyids: vec![ts_id.clone()],
                    threshold: 1,
                },
                snapshot: RoleKeys {
                    keyids: vec![sn_id.clone()],
                    threshold: 1,
                },
                targets: RoleKeys {
                    keyids: vec![tg_id.clone()],
                    threshold: 1,
                },
            },
        };
        let root_raw = serde_json::to_vec(&root).unwrap();
        let dup_sigs = sign(ROOT_DOMAIN, &root_raw, &[(&r1, &r1_id), (&r1, &r1_id)]);
        let pinned_keys = validate_root_structure(&root).unwrap();
        assert_eq!(
            verify_trusted_root(
                SignedEnvelope {
                    payload: &root_raw,
                    signatures: &dup_sigs
                },
                &pinned_keys,
                &root.roles.root,
                10,
            ),
            Err(TufError::DuplicateSignatureKey)
        );
        let good_root_sigs = sign(ROOT_DOMAIN, &root_raw, &[(&r1, &r1_id), (&r2, &r2_id)]);
        let verified_root = verify_trusted_root(
            SignedEnvelope {
                payload: &root_raw,
                signatures: &good_root_sigs,
            },
            &pinned_keys,
            &root.roles.root,
            10,
        )
        .unwrap();

        let payload_bytes = b"lunaos-app-bundle";
        let mut target_map = BTreeMap::new();
        target_map.insert(
            "apps/org.lunaos.term/1.0.0.pkg".to_owned(),
            TargetDescription {
                length: payload_bytes.len() as u64,
                hashes: FileHashes {
                    sha256: encode_hex(&sha256_bytes(payload_bytes)),
                },
            },
        );
        let targets = TargetsMetadata {
            spec_version: SPEC_VERSION.to_owned(),
            meta_type: "targets".to_owned(),
            version: 1,
            expires_at: 500,
            targets: target_map,
            delegations: None,
        };
        let targets_raw = serde_json::to_vec(&targets).unwrap();
        let targets_sigs = sign(TARGETS_DOMAIN, &targets_raw, &[(&tg, &tg_id)]);

        let mut snap_meta = BTreeMap::new();
        snap_meta.insert("targets.json".to_owned(), meta_entry(1, &targets_raw));
        let snapshot = SnapshotMetadata {
            spec_version: SPEC_VERSION.to_owned(),
            meta_type: "snapshot".to_owned(),
            version: 1,
            expires_at: 500,
            meta: snap_meta,
        };
        let snapshot_raw = serde_json::to_vec(&snapshot).unwrap();
        let snapshot_sigs = sign(SNAPSHOT_DOMAIN, &snapshot_raw, &[(&sn, &sn_id)]);

        let mut ts_meta = BTreeMap::new();
        ts_meta.insert("snapshot.json".to_owned(), meta_entry(1, &snapshot_raw));
        let timestamp = TimestampMetadata {
            spec_version: SPEC_VERSION.to_owned(),
            meta_type: "timestamp".to_owned(),
            version: 1,
            expires_at: 100,
            meta: ts_meta,
        };
        let timestamp_raw = serde_json::to_vec(&timestamp).unwrap();
        let timestamp_sigs = sign(TIMESTAMP_DOMAIN, &timestamp_raw, &[(&ts, &ts_id)]);

        let prev = RollbackState {
            root_version: 1,
            timestamp_version: 1,
            snapshot_version: 1,
            targets_version: 1,
        };
        let verified = verify_update_metadata(
            &verified_root,
            SignedEnvelope {
                payload: &timestamp_raw,
                signatures: &timestamp_sigs,
            },
            SignedEnvelope {
                payload: &snapshot_raw,
                signatures: &snapshot_sigs,
            },
            SignedEnvelope {
                payload: &targets_raw,
                signatures: &targets_sigs,
            },
            &prev,
            10,
        )
        .unwrap();
        let target = verified
            .targets
            .targets
            .get("apps/org.lunaos.term/1.0.0.pkg")
            .unwrap();
        assert!(verify_target_bytes(target, payload_bytes).is_ok());
        assert_eq!(
            verify_target_bytes(target, b"tampered-bundle!!"),
            Err(TufError::TargetDigestMismatch)
        );
    }

    #[test]
    fn root_rotation_requires_contiguous_version_and_both_thresholds() {
        let (r1, r1_id, r1_key) = make_key(11);
        let (r2, r2_id, r2_key) = make_key(12);
        let mut keys = BTreeMap::new();
        keys.insert(r1_id.clone(), r1_key);
        let root_v1 = RootMetadata {
            spec_version: SPEC_VERSION.to_owned(),
            meta_type: "root".to_owned(),
            version: 1,
            expires_at: 1000,
            consistent_snapshot: true,
            keys,
            roles: RootRoles {
                root: RoleKeys {
                    keyids: vec![r1_id.clone()],
                    threshold: 1,
                },
                timestamp: RoleKeys {
                    keyids: vec![r1_id.clone()],
                    threshold: 1,
                },
                snapshot: RoleKeys {
                    keyids: vec![r1_id.clone()],
                    threshold: 1,
                },
                targets: RoleKeys {
                    keyids: vec![r1_id.clone()],
                    threshold: 1,
                },
            },
        };
        let mut keys_v2 = BTreeMap::new();
        keys_v2.insert(r2_id.clone(), r2_key);
        let mut root_v2 = root_v1.clone();
        root_v2.version = 2;
        root_v2.keys = keys_v2;
        root_v2.roles = RootRoles {
            root: RoleKeys {
                keyids: vec![r2_id.clone()],
                threshold: 1,
            },
            timestamp: RoleKeys {
                keyids: vec![r2_id.clone()],
                threshold: 1,
            },
            snapshot: RoleKeys {
                keyids: vec![r2_id.clone()],
                threshold: 1,
            },
            targets: RoleKeys {
                keyids: vec![r2_id.clone()],
                threshold: 1,
            },
        };
        let v2_raw = serde_json::to_vec(&root_v2).unwrap();
        let only_old = sign(ROOT_DOMAIN, &v2_raw, &[(&r1, &r1_id)]);
        assert_eq!(
            verify_root_rotation(
                &root_v1,
                SignedEnvelope {
                    payload: &v2_raw,
                    signatures: &only_old
                },
                10,
            ),
            Err(TufError::InsufficientSignatures)
        );
        let both = sign(ROOT_DOMAIN, &v2_raw, &[(&r1, &r1_id), (&r2, &r2_id)]);
        assert!(
            verify_root_rotation(
                &root_v1,
                SignedEnvelope {
                    payload: &v2_raw,
                    signatures: &both
                },
                10,
            )
            .is_ok()
        );
        let mut root_v3 = root_v2.clone();
        root_v3.version = 3;
        let v3_raw = serde_json::to_vec(&root_v3).unwrap();
        let v3_sigs = sign(ROOT_DOMAIN, &v3_raw, &[(&r1, &r1_id), (&r2, &r2_id)]);
        assert_eq!(
            verify_root_rotation(
                &root_v1,
                SignedEnvelope {
                    payload: &v3_raw,
                    signatures: &v3_sigs
                },
                10,
            ),
            Err(TufError::NonContiguousRootVersion)
        );
    }

    #[test]
    fn target_paths_reject_traversal_and_prefix_confusion() {
        assert!(validate_target_path("apps/org.lunaos.demo/1.0.pkg").is_ok());
        for bad in [
            "",
            "/abs/path",
            "apps/../etc/passwd",
            "apps/./file",
            "apps//file",
            "apps/dir/",
            "apps\\file",
            "apps/\nfile",
        ] {
            assert_eq!(validate_target_path(bad), Err(TufError::InvalidTargetPath));
        }
        assert!(path_matches_prefix("org/lunaos/app", "org/lunaos/").unwrap());
        assert!(!path_matches_prefix("org/lunaos_evil/app", "org/lunaos/").unwrap());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_threshold_and_freshness_invariants() {
        let threshold: usize = kani::any();
        let authorized: usize = kani::any();
        let valid: usize = kani::any();
        let ok = threshold_satisfied(threshold, authorized, valid);
        if threshold == 0 || threshold > authorized || valid < threshold {
            assert!(!ok);
        } else {
            assert!(ok);
        }

        let version: u64 = kani::any();
        let last: u64 = kani::any();
        let expires: u64 = kani::any();
        let now: u64 = kani::any();
        let res = validate_freshness(SPEC_VERSION, "root", "root", version, last, expires, now);
        if version == 0 || version < last || now >= expires {
            assert!(res.is_err());
        } else {
            assert!(res.is_ok());
        }
    }
}
