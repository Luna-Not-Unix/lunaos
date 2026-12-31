#![forbid(unsafe_code)]
#![deny(warnings)]

//! Signed boot-bundle manifest verifier, anti-rollback gate, and TPM 2.0
//! SHA-256 PCR event-log policy evaluator.
//!
//! Enforces domain-separated threshold Ed25519 signatures over exact raw
//! manifest bytes, production rejection of development keys, strict monotonic
//! security versions (even for recovery images), exact artifact length/digest
//! binding, and SHA-256 PCR extend replay verification.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::ConstantTimeEq;

pub const MAX_BOOT_MANIFEST_BYTES: usize = 256 * 1024;
pub const MAX_PCR_INDEX: u8 = 23;
pub const MAX_PCR_EVENTS: usize = 1024;
pub const PRODUCTION_MIN_THRESHOLD: u32 = 2;

const BOOT_DOMAIN: &[u8] = b"LUNAOS-BOOT-MANIFEST-V1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BootError {
    PayloadTooLarge,
    InvalidJson,
    UnsupportedSchemaVersion,
    InvalidModeKey,
    InvalidKey,
    DuplicateSignatureKey,
    InsufficientSignatures,
    RollbackDetected,
    PlatformMismatch,
    ArtifactLengthMismatch,
    ArtifactDigestMismatch,
    InvalidPcrIndex,
    TooManyEvents,
    PcrPolicyMismatch,
    MissingPcrValue,
}

impl fmt::Display for BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for BootError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMode {
    Development,
    Production,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum BootSlot {
    A,
    B,
    Recovery,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BootArtifactRef {
    pub length: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BootManifest {
    pub schema_version: u32,
    pub platform_id: String,
    pub slot: BootSlot,
    pub security_version: u64,
    pub kernel: BootArtifactRef,
    pub root_task: BootArtifactRef,
    pub composition: BootArtifactRef,
    #[serde(default)]
    pub dtb: Option<BootArtifactRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedBootKey {
    pub key_id: String,
    pub public_key: [u8; 32],
    pub dev_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootSignature {
    pub key_id: String,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug)]
pub struct BootArtifacts<'a> {
    pub kernel: &'a [u8],
    pub root_task: &'a [u8],
    pub composition: &'a [u8],
    pub dtb: Option<&'a [u8]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PcrEvent {
    pub pcr_index: u8,
    pub digest: [u8; 32],
}

fn decode_hex_32(text: &str) -> Result<[u8; 32], BootError> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(BootError::ArtifactDigestMismatch);
    }
    let bytes = text.as_bytes();
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_lower(bytes[i * 2]).ok_or(BootError::ArtifactDigestMismatch)?;
        let lo = hex_lower(bytes[i * 2 + 1]).ok_or(BootError::ArtifactDigestMismatch)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub const fn security_version_allowed(security_version: u64, hardware_min_version: u64) -> bool {
    security_version > 0 && security_version >= hardware_min_version
}

fn verify_artifact(expected: &BootArtifactRef, bytes: &[u8]) -> Result<(), BootError> {
    if bytes.len() as u64 != expected.length {
        return Err(BootError::ArtifactLengthMismatch);
    }
    let expected_hash = decode_hex_32(&expected.sha256)?;
    let actual_hash: [u8; 32] = Sha256::digest(bytes).into();
    if !bool::from(actual_hash.ct_eq(&expected_hash)) {
        return Err(BootError::ArtifactDigestMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct BootPolicy<'a> {
    pub mode: BootMode,
    pub expected_platform_id: &'a str,
    pub hardware_min_version: u64,
    pub trusted_keys: &'a [TrustedBootKey],
    pub required_threshold: u32,
}

/// Authenticate a boot manifest and every referenced payload before handoff.
/// In `BootMode::Production`, development-tagged keys are rejected and at least
/// `PRODUCTION_MIN_THRESHOLD` distinct trusted signatures are mandatory.
pub fn verify_boot_bundle(
    policy: &BootPolicy<'_>,
    raw_manifest: &[u8],
    signatures: &[BootSignature],
    artifacts: &BootArtifacts<'_>,
) -> Result<BootManifest, BootError> {
    if raw_manifest.is_empty() || raw_manifest.len() > MAX_BOOT_MANIFEST_BYTES {
        return Err(BootError::PayloadTooLarge);
    }
    let effective_threshold = match policy.mode {
        BootMode::Production => policy.required_threshold.max(PRODUCTION_MIN_THRESHOLD),
        BootMode::Development => policy.required_threshold.max(1),
    };

    let mut key_map: BTreeMap<&str, &TrustedBootKey> = BTreeMap::new();
    for key in policy.trusted_keys {
        if policy.mode == BootMode::Production && key.dev_only {
            continue;
        }
        key_map.insert(key.key_id.as_str(), key);
    }

    let mut msg = Vec::with_capacity(BOOT_DOMAIN.len() + raw_manifest.len());
    msg.extend_from_slice(BOOT_DOMAIN);
    msg.extend_from_slice(raw_manifest);

    let mut seen = BTreeSet::new();
    let mut valid_sigs = 0_u32;
    for sig in signatures {
        if !seen.insert(sig.key_id.as_str()) {
            return Err(BootError::DuplicateSignatureKey);
        }
        let Some(trusted) = key_map.get(sig.key_id.as_str()) else {
            if policy.mode == BootMode::Production
                && policy
                    .trusted_keys
                    .iter()
                    .any(|k| k.key_id == sig.key_id && k.dev_only)
            {
                return Err(BootError::InvalidModeKey);
            }
            continue;
        };
        let verifying_key =
            VerifyingKey::from_bytes(&trusted.public_key).map_err(|_| BootError::InvalidKey)?;
        let signature = Signature::from_bytes(&sig.signature);
        if verifying_key.verify_strict(&msg, &signature).is_ok() {
            valid_sigs = valid_sigs.saturating_add(1);
        }
    }
    if valid_sigs < effective_threshold {
        return Err(BootError::InsufficientSignatures);
    }

    let manifest: BootManifest =
        serde_json::from_slice(raw_manifest).map_err(|_| BootError::InvalidJson)?;
    if manifest.schema_version != 1 {
        return Err(BootError::UnsupportedSchemaVersion);
    }
    if manifest.platform_id != policy.expected_platform_id {
        return Err(BootError::PlatformMismatch);
    }
    // Even Recovery images must never bypass hardware anti-rollback floors.
    if !security_version_allowed(manifest.security_version, policy.hardware_min_version) {
        return Err(BootError::RollbackDetected);
    }

    verify_artifact(&manifest.kernel, artifacts.kernel)?;
    verify_artifact(&manifest.root_task, artifacts.root_task)?;
    verify_artifact(&manifest.composition, artifacts.composition)?;
    match (&manifest.dtb, artifacts.dtb) {
        (Some(expected), Some(bytes)) => verify_artifact(expected, bytes)?,
        (Some(_), None) | (None, Some(_)) => return Err(BootError::ArtifactLengthMismatch),
        (None, None) => {}
    }

    Ok(manifest)
}

pub fn extend_pcr_sha256(current: &[u8; 32], event_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(current);
    hasher.update(event_digest);
    hasher.finalize().into()
}

/// Replay a TPM 2.0 SHA-256 PCR event log from zeroed registers and compare
/// every PCR index required by `expected_policy` in constant time.
pub fn verify_pcr_policy(
    events: &[PcrEvent],
    expected_policy: &BTreeMap<u8, [u8; 32]>,
) -> Result<BTreeMap<u8, [u8; 32]>, BootError> {
    if events.len() > MAX_PCR_EVENTS {
        return Err(BootError::TooManyEvents);
    }
    let mut bank: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for event in events {
        if event.pcr_index > MAX_PCR_INDEX {
            return Err(BootError::InvalidPcrIndex);
        }
        let current = bank.get(&event.pcr_index).copied().unwrap_or([0_u8; 32]);
        bank.insert(event.pcr_index, extend_pcr_sha256(&current, &event.digest));
    }
    for (pcr_index, expected) in expected_policy {
        if *pcr_index > MAX_PCR_INDEX {
            return Err(BootError::InvalidPcrIndex);
        }
        let actual = bank.get(pcr_index).ok_or(BootError::MissingPcrValue)?;
        if !bool::from(actual.ct_eq(expected)) {
            return Err(BootError::PcrPolicyMismatch);
        }
    }
    Ok(bank)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    fn art(bytes: &[u8]) -> BootArtifactRef {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        BootArtifactRef {
            length: bytes.len() as u64,
            sha256: hex(&digest),
        }
    }

    fn sign(raw: &[u8], key: &SigningKey, id: &str) -> BootSignature {
        let mut msg = Vec::with_capacity(BOOT_DOMAIN.len() + raw.len());
        msg.extend_from_slice(BOOT_DOMAIN);
        msg.extend_from_slice(raw);
        BootSignature {
            key_id: id.to_owned(),
            signature: key.sign(&msg).to_bytes(),
        }
    }

    #[test]
    fn production_boot_requires_threshold_rejects_dev_keys_and_rollback() {
        let k1 = SigningKey::from_bytes(&[1; 32]);
        let k2 = SigningKey::from_bytes(&[2; 32]);
        let kdev = SigningKey::from_bytes(&[3; 32]);
        let trusted = vec![
            TrustedBootKey {
                key_id: "release-1".to_owned(),
                public_key: k1.verifying_key().to_bytes(),
                dev_only: false,
            },
            TrustedBootKey {
                key_id: "release-2".to_owned(),
                public_key: k2.verifying_key().to_bytes(),
                dev_only: false,
            },
            TrustedBootKey {
                key_id: "dev-key".to_owned(),
                public_key: kdev.verifying_key().to_bytes(),
                dev_only: true,
            },
        ];
        let artifacts = BootArtifacts {
            kernel: b"sel4-kernel",
            root_task: b"root-task",
            composition: b"{}",
            dtb: None,
        };
        let manifest = BootManifest {
            schema_version: 1,
            platform_id: "qemu-arm-virt".to_owned(),
            slot: BootSlot::A,
            security_version: 5,
            kernel: art(artifacts.kernel),
            root_task: art(artifacts.root_task),
            composition: art(artifacts.composition),
            dtb: None,
        };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let good_sigs = vec![sign(&raw, &k1, "release-1"), sign(&raw, &k2, "release-2")];

        let policy = BootPolicy {
            mode: BootMode::Production,
            expected_platform_id: "qemu-arm-virt",
            hardware_min_version: 5,
            trusted_keys: &trusted,
            required_threshold: 2,
        };
        assert!(verify_boot_bundle(&policy, &raw, &good_sigs, &artifacts).is_ok());
        // Reject rollback even if validly signed.
        let higher_hw = BootPolicy {
            hardware_min_version: 6,
            ..policy.clone()
        };
        assert_eq!(
            verify_boot_bundle(&higher_hw, &raw, &good_sigs, &artifacts),
            Err(BootError::RollbackDetected)
        );
        // Reject dev key in production mode.
        let dev_sigs = vec![sign(&raw, &k1, "release-1"), sign(&raw, &kdev, "dev-key")];
        assert_eq!(
            verify_boot_bundle(&policy, &raw, &dev_sigs, &artifacts),
            Err(BootError::InvalidModeKey)
        );
        // Reject single signature in production even if caller asks for threshold 1.
        let one_sig = vec![sign(&raw, &k1, "release-1")];
        let low_threshold = BootPolicy {
            required_threshold: 1,
            ..policy
        };
        assert_eq!(
            verify_boot_bundle(&low_threshold, &raw, &one_sig, &artifacts),
            Err(BootError::InsufficientSignatures)
        );
    }

    #[test]
    fn pcr_event_log_replay_detects_tampering() {
        let e1 = Sha256::digest(b"loader").into();
        let e2 = Sha256::digest(b"kernel").into();
        let events = vec![
            PcrEvent {
                pcr_index: 4,
                digest: e1,
            },
            PcrEvent {
                pcr_index: 4,
                digest: e2,
            },
        ];
        let expected_pcr4 = extend_pcr_sha256(&extend_pcr_sha256(&[0; 32], &e1), &e2);
        let mut policy = BTreeMap::new();
        policy.insert(4, expected_pcr4);
        assert!(verify_pcr_policy(&events, &policy).is_ok());

        let tampered_events = vec![
            PcrEvent {
                pcr_index: 4,
                digest: e2,
            },
            PcrEvent {
                pcr_index: 4,
                digest: e1,
            },
        ];
        assert_eq!(
            verify_pcr_policy(&tampered_events, &policy),
            Err(BootError::PcrPolicyMismatch)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_anti_rollback_monotonicity() {
        let sec_ver: u64 = kani::any();
        let hw_min: u64 = kani::any();
        let allowed = security_version_allowed(sec_ver, hw_min);
        if sec_ver == 0 || sec_ver < hw_min {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
    }
}
