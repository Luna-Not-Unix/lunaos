#![forbid(unsafe_code)]
#![deny(warnings)]

//! A/B immutable signed system update engine integrating `luna-boot`,
//! `luna-tuf`, `luna-pkg`, and `luna-audit`.
//!
//! Enforces strict anti-rollback floors across A, B, and Recovery slots,
//! bounded trial-boot attempts with automatic fallback to the last confirmed
//! healthy slot, constant-time dm-verity root-hash verification, atomic
//! fsynced state persistence, and hash-chained audit recording for every state
//! transition.

use luna_audit::{AuditError, AuditKind, AuditLog, AuditSeverity};
use luna_boot::{BootArtifacts, BootError, BootPolicy, BootSignature, verify_boot_bundle};
use luna_pkg::{ArchiveEntry, ArchivePolicy, PackageTransaction, PkgError};
use luna_tuf::{TargetDescription, TufError, verify_target_bytes};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use subtle::ConstantTimeEq;

pub const DEFAULT_MAX_TRIAL_ATTEMPTS: u32 = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateError {
    InvalidSlotTarget,
    SlotNotStaged,
    SlotNotTrial,
    NoHealthyFallback,
    RollbackRejected,
    AttemptsExhausted,
    DmVerityMismatch,
    InvalidDigest,
    BootVerify(BootError),
    TufVerify(TufError),
    PkgVerify(PkgError),
    Audit(AuditError),
    Io(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for UpdateError {}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SlotId {
    A,
    B,
    Recovery,
}

impl SlotId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
            Self::Recovery => "recovery",
        }
    }

    pub const fn other_active(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B | Self::Recovery => Self::A,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SlotState {
    Empty,
    Staged,
    PendingTrial,
    BootedUnconfirmed,
    ConfirmedHealthy,
    Bad,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SlotRecord {
    pub state: SlotState,
    pub security_version: u64,
    pub dm_verity_root_hex: String,
    pub remaining_attempts: u32,
}

impl Default for SlotRecord {
    fn default() -> Self {
        Self {
            state: SlotState::Empty,
            security_version: 0,
            dm_verity_root_hex: String::new(),
            remaining_attempts: 0,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AbUpdateState {
    pub schema_version: u32,
    pub active_slot: SlotId,
    pub last_healthy_slot: SlotId,
    pub min_security_version: u64,
    pub max_trial_attempts: u32,
    pub slot_a: SlotRecord,
    pub slot_b: SlotRecord,
    pub recovery: SlotRecord,
}

pub struct StagedUpdate<'a> {
    pub raw_manifest: &'a [u8],
    pub signatures: &'a [BootSignature],
    pub artifacts: &'a BootArtifacts<'a>,
    pub dm_verity_image: &'a [u8],
    pub expected_dm_verity_root_hex: &'a str,
}

impl AbUpdateState {
    pub fn initial_production(
        active_slot: SlotId,
        security_version: u64,
        dm_verity_root_hex: String,
    ) -> Result<Self, UpdateError> {
        if security_version == 0 || !is_hex_64(&dm_verity_root_hex) {
            return Err(UpdateError::InvalidDigest);
        }
        let healthy = SlotRecord {
            state: SlotState::ConfirmedHealthy,
            security_version,
            dm_verity_root_hex,
            remaining_attempts: 0,
        };
        let mut state = Self {
            schema_version: 1,
            active_slot,
            last_healthy_slot: active_slot,
            min_security_version: security_version,
            max_trial_attempts: DEFAULT_MAX_TRIAL_ATTEMPTS,
            slot_a: SlotRecord::default(),
            slot_b: SlotRecord::default(),
            recovery: SlotRecord::default(),
        };
        *state.slot_mut(active_slot) = healthy;
        Ok(state)
    }

    pub fn slot(&self, id: SlotId) -> &SlotRecord {
        match id {
            SlotId::A => &self.slot_a,
            SlotId::B => &self.slot_b,
            SlotId::Recovery => &self.recovery,
        }
    }

    fn slot_mut(&mut self, id: SlotId) -> &mut SlotRecord {
        match id {
            SlotId::A => &mut self.slot_a,
            SlotId::B => &mut self.slot_b,
            SlotId::Recovery => &mut self.recovery,
        }
    }

    pub fn inactive_slot(&self) -> SlotId {
        self.last_healthy_slot.other_active()
    }

    /// Stage a verified signed boot bundle into the inactive slot only after
    /// passing `luna-boot` threshold signatures, anti-rollback, and dm-verity
    /// root-hash validation.
    pub fn stage_verified_update(
        &mut self,
        policy: &BootPolicy<'_>,
        bundle: &StagedUpdate<'_>,
        audit: &mut AuditLog,
        timestamp_ns: u64,
    ) -> Result<SlotId, UpdateError> {
        let floor = policy.hardware_min_version.max(self.min_security_version);
        let enforced_policy = BootPolicy {
            hardware_min_version: floor,
            ..policy.clone()
        };
        let manifest = verify_boot_bundle(
            &enforced_policy,
            bundle.raw_manifest,
            bundle.signatures,
            bundle.artifacts,
        )
        .map_err(UpdateError::BootVerify)?;
        verify_dm_verity_root(bundle.dm_verity_image, bundle.expected_dm_verity_root_hex)?;
        if manifest.security_version < self.min_security_version {
            return Err(UpdateError::RollbackRejected);
        }

        let target = self.inactive_slot();
        if target == self.last_healthy_slot {
            return Err(UpdateError::InvalidSlotTarget);
        }
        let max_attempts = self.max_trial_attempts;
        *self.slot_mut(target) = SlotRecord {
            state: SlotState::PendingTrial,
            security_version: manifest.security_version,
            dm_verity_root_hex: bundle.expected_dm_verity_root_hex.to_owned(),
            remaining_attempts: max_attempts,
        };
        self.active_slot = target;

        audit
            .append(
                timestamp_ns,
                "luna-updater",
                AuditKind::PackageVerified,
                AuditSeverity::Info,
                &[
                    ("slot".to_owned(), target.as_str().to_owned()),
                    (
                        "security_version".to_owned(),
                        manifest.security_version.to_string(),
                    ),
                ],
            )
            .map_err(UpdateError::Audit)?;
        Ok(target)
    }

    /// Record a boot attempt on the currently selected slot. Exhausting trial
    /// attempts marks the slot `Bad` and rolls back automatically to the last
    /// confirmed healthy slot (never below `min_security_version`).
    pub fn record_boot_attempt(
        &mut self,
        audit: &mut AuditLog,
        timestamp_ns: u64,
    ) -> Result<SlotId, UpdateError> {
        let current = self.active_slot;
        let min_ver = self.min_security_version;
        let action = {
            let rec = self.slot_mut(current);
            match rec.state {
                SlotState::ConfirmedHealthy => {
                    if rec.security_version < min_ver {
                        return Err(UpdateError::RollbackRejected);
                    }
                    return Ok(current);
                }
                SlotState::PendingTrial | SlotState::BootedUnconfirmed => {
                    if rec.security_version < min_ver || rec.remaining_attempts == 0 {
                        rec.state = SlotState::Bad;
                        true
                    } else {
                        rec.remaining_attempts -= 1;
                        rec.state = SlotState::BootedUnconfirmed;
                        false
                    }
                }
                _ => true,
            }
        };
        if action {
            self.rollback_to_healthy(audit, timestamp_ns)
        } else {
            Ok(current)
        }
    }

    /// Mark the active trial slot healthy and monotonically ratchet
    /// `min_security_version` upward.
    pub fn confirm_healthy(
        &mut self,
        audit: &mut AuditLog,
        timestamp_ns: u64,
    ) -> Result<(), UpdateError> {
        let active = self.active_slot;
        let min_ver = self.min_security_version;
        let rec = self.slot_mut(active);
        if !matches!(
            rec.state,
            SlotState::BootedUnconfirmed | SlotState::PendingTrial
        ) {
            return Err(UpdateError::SlotNotTrial);
        }
        if rec.security_version < min_ver {
            return Err(UpdateError::RollbackRejected);
        }
        rec.state = SlotState::ConfirmedHealthy;
        rec.remaining_attempts = 0;
        let committed_ver = rec.security_version;
        self.last_healthy_slot = active;
        self.min_security_version = min_ver.max(committed_ver);

        audit
            .append(
                timestamp_ns,
                "luna-updater",
                AuditKind::PackageActivated,
                AuditSeverity::Info,
                &[
                    ("slot".to_owned(), active.as_str().to_owned()),
                    ("min_security_version".to_owned(), committed_ver.to_string()),
                ],
            )
            .map_err(UpdateError::Audit)?;
        Ok(())
    }

    pub fn rollback_to_healthy(
        &mut self,
        audit: &mut AuditLog,
        timestamp_ns: u64,
    ) -> Result<SlotId, UpdateError> {
        let fallback = self.last_healthy_slot;
        let fb_rec = self.slot(fallback);
        if fb_rec.state != SlotState::ConfirmedHealthy
            || fb_rec.security_version < self.min_security_version
        {
            return Err(UpdateError::NoHealthyFallback);
        }
        let failed = self.active_slot;
        if failed != fallback {
            self.slot_mut(failed).state = SlotState::Bad;
        }
        self.active_slot = fallback;
        audit
            .append(
                timestamp_ns,
                "luna-updater",
                AuditKind::UpdateRolledBack,
                AuditSeverity::Warning,
                &[
                    ("failed_slot".to_owned(), failed.as_str().to_owned()),
                    ("fallback_slot".to_owned(), fallback.as_str().to_owned()),
                ],
            )
            .map_err(UpdateError::Audit)?;
        Ok(fallback)
    }

    /// Persist update state atomically with fsync on file and parent directory.
    pub fn save_atomic(&self, path: &Path) -> Result<(), UpdateError> {
        let parent = path
            .parent()
            .ok_or_else(|| UpdateError::Io("state path has no parent".to_owned()))?;
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| UpdateError::Io("invalid state filename".to_owned()))?;
        let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| UpdateError::Io(e.to_string()))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| UpdateError::Io(e.to_string()))?;
        let res = (|| -> std::io::Result<()> {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()
        })();
        drop(file);
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(UpdateError::Io(err.to_string()));
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(UpdateError::Io(err.to_string()));
        }
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, UpdateError> {
        let raw = fs::read(path).map_err(|e| UpdateError::Io(e.to_string()))?;
        serde_json::from_slice(&raw).map_err(|e| UpdateError::Io(e.to_string()))
    }
}

/// End-to-end TUF + package archive + transactional commit + audit pipeline.
pub fn install_tuf_verified_package(
    package_id: &str,
    target: &TargetDescription,
    payload_bytes: &[u8],
    entries: &[ArchiveEntry],
    policy: &ArchivePolicy,
    audit: &mut AuditLog,
    timestamp_ns: u64,
) -> Result<(), UpdateError> {
    if let Err(err) = verify_target_bytes(target, payload_bytes) {
        let _ = audit.append(
            timestamp_ns,
            "luna-pm",
            AuditKind::PackageRejected,
            AuditSeverity::Warning,
            &[("package".to_owned(), package_id.to_owned())],
        );
        return Err(UpdateError::TufVerify(err));
    }
    let expected_hash: [u8; 32] = Sha256::digest(payload_bytes).into();
    let mut txn = PackageTransaction::begin(package_id, target.length, expected_hash);
    txn.stage().map_err(UpdateError::PkgVerify)?;
    if let Err(err) = txn.verify(payload_bytes, entries, policy) {
        let _ = audit.append(
            timestamp_ns,
            "luna-pm",
            AuditKind::PackageRejected,
            AuditSeverity::Warning,
            &[("package".to_owned(), package_id.to_owned())],
        );
        return Err(UpdateError::PkgVerify(err));
    }
    txn.commit().map_err(UpdateError::PkgVerify)?;
    audit
        .append(
            timestamp_ns,
            "luna-pm",
            AuditKind::PackageActivated,
            AuditSeverity::Info,
            &[("package".to_owned(), package_id.to_owned())],
        )
        .map_err(UpdateError::Audit)?;
    Ok(())
}

pub fn verify_dm_verity_root(image: &[u8], expected_hex: &str) -> Result<(), UpdateError> {
    let expected = decode_hex_32(expected_hex).ok_or(UpdateError::InvalidDigest)?;
    let actual: [u8; 32] = Sha256::digest(image).into();
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(UpdateError::DmVerityMismatch);
    }
    Ok(())
}

fn is_hex_64(text: &str) -> bool {
    decode_hex_32(text).is_some()
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use luna_boot::{BootArtifactRef, BootManifest, BootMode, BootSlot, TrustedBootKey};

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    fn art(bytes: &[u8]) -> BootArtifactRef {
        BootArtifactRef {
            length: bytes.len() as u64,
            sha256: hex(&Sha256::digest(bytes)),
        }
    }

    fn sign_manifest(raw: &[u8], key: &SigningKey, id: &str) -> BootSignature {
        let mut msg = Vec::with_capacity(24 + raw.len());
        msg.extend_from_slice(b"LUNAOS-BOOT-MANIFEST-V1\0");
        msg.extend_from_slice(raw);
        BootSignature {
            key_id: id.to_owned(),
            signature: key.sign(&msg).to_bytes(),
        }
    }

    #[test]
    fn ab_update_trials_confirms_and_rolls_back_on_exhaustion() {
        let k1 = SigningKey::from_bytes(&[1; 32]);
        let k2 = SigningKey::from_bytes(&[2; 32]);
        let trusted = vec![
            TrustedBootKey {
                key_id: "rel-1".to_owned(),
                public_key: k1.verifying_key().to_bytes(),
                dev_only: false,
            },
            TrustedBootKey {
                key_id: "rel-2".to_owned(),
                public_key: k2.verifying_key().to_bytes(),
                dev_only: false,
            },
        ];
        let artifacts = BootArtifacts {
            kernel: b"sel4-v2",
            root_task: b"root-v2",
            composition: b"{}",
            dtb: None,
        };
        let rootfs = b"immutable-squashfs-v2";
        let rootfs_hash = hex(&Sha256::digest(rootfs));
        let manifest = BootManifest {
            schema_version: 1,
            platform_id: "qemu-arm-virt".to_owned(),
            slot: BootSlot::B,
            security_version: 2,
            kernel: art(artifacts.kernel),
            root_task: art(artifacts.root_task),
            composition: art(artifacts.composition),
            dtb: None,
        };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let sigs = vec![
            sign_manifest(&raw, &k1, "rel-1"),
            sign_manifest(&raw, &k2, "rel-2"),
        ];
        let policy = BootPolicy {
            mode: BootMode::Production,
            expected_platform_id: "qemu-arm-virt",
            hardware_min_version: 1,
            trusted_keys: &trusted,
            required_threshold: 2,
        };

        let mut audit = AuditLog::new(32).unwrap();
        let mut state = AbUpdateState::initial_production(SlotId::A, 1, "a".repeat(64)).unwrap();
        state.max_trial_attempts = 2;
        let bundle = StagedUpdate {
            raw_manifest: &raw,
            signatures: &sigs,
            artifacts: &artifacts,
            dm_verity_image: rootfs,
            expected_dm_verity_root_hex: &rootfs_hash,
        };
        let target = state
            .stage_verified_update(&policy, &bundle, &mut audit, 10)
            .unwrap();
        assert_eq!(target, SlotId::B);
        assert_eq!(state.record_boot_attempt(&mut audit, 20).unwrap(), SlotId::B);
        assert_eq!(state.record_boot_attempt(&mut audit, 30).unwrap(), SlotId::B);
        // Third attempt exhausts max_trial_attempts (2) and rolls back to Slot A.
        assert_eq!(state.record_boot_attempt(&mut audit, 40).unwrap(), SlotId::A);
        assert_eq!(state.slot(SlotId::B).state, SlotState::Bad);
        assert_eq!(state.active_slot, SlotId::A);
        assert!(audit.verify().is_ok());

        // Re-stage v2 and confirm healthy -> ratchets min_security_version to 2.
        state
            .stage_verified_update(&policy, &bundle, &mut audit, 50)
            .unwrap();
        assert_eq!(state.record_boot_attempt(&mut audit, 60).unwrap(), SlotId::B);
        state.confirm_healthy(&mut audit, 70).unwrap();
        assert_eq!(state.min_security_version, 2);
        assert_eq!(state.last_healthy_slot, SlotId::B);
        assert!(audit.verify().is_ok());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_slot_toggle_and_bounds() {
        assert_eq!(SlotId::A.other_active(), SlotId::B);
        assert_eq!(SlotId::B.other_active(), SlotId::A);
        assert_eq!(SlotId::Recovery.other_active(), SlotId::A);
    }
}
