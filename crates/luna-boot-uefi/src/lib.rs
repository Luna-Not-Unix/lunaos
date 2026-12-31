#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(warnings)]

//! Zero-allocation `no_std` binary boot-bundle header verifier for UEFI/firmware
//! pre-kernel loaders.
//!
//! Avoids heap allocation and JSON parsing inside the early boot trust base:
//! parses a fixed 120-byte big-endian signed header (`LUNAOSB1`), verifies a
//! domain-separated Ed25519 threshold signature against enrolled firmware keys,
//! enforces monotonic anti-rollback floors, and verifies exact kernel +
//! root-task SHA-256 digests in constant time.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const HEADER_MAGIC: &[u8; 8] = b"LUNAOSB1";
pub const HEADER_LEN: usize = 120;
pub const MIN_PRODUCTION_SIGNATURES: usize = 2;
const SIG_DOMAIN: &[u8] = b"LUNAOS-UEFI-HEADER-V1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UefiVerifyError {
    BadHeaderLength,
    BadMagic,
    UnsupportedVersion,
    InvalidSlot,
    RollbackDetected,
    InvalidKey,
    DuplicateKeyIndex,
    InsufficientSignatures,
    LengthMismatch,
    DigestMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UefiSlot {
    A,
    B,
    Recovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UefiBootHeader {
    pub format_version: u32,
    pub slot: UefiSlot,
    pub security_version: u64,
    pub kernel_len: u64,
    pub kernel_sha256: [u8; 32],
    pub root_task_len: u64,
    pub root_task_sha256: [u8; 32],
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UefiSignature {
    pub key_index: u8,
    pub signature: [u8; 64],
}

pub fn parse_header(raw: &[u8]) -> Result<UefiBootHeader, UefiVerifyError> {
    if raw.len() != HEADER_LEN {
        return Err(UefiVerifyError::BadHeaderLength);
    }
    if &raw[0..8] != HEADER_MAGIC {
        return Err(UefiVerifyError::BadMagic);
    }
    let format_version = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if format_version != 1 {
        return Err(UefiVerifyError::UnsupportedVersion);
    }
    let slot = match raw[12] {
        0 => UefiSlot::A,
        1 => UefiSlot::B,
        2 => UefiSlot::Recovery,
        _ => return Err(UefiVerifyError::InvalidSlot),
    };
    if raw[13..16].iter().any(|&b| b != 0) || raw[108..120].iter().any(|&b| b != 0) {
        return Err(UefiVerifyError::UnsupportedVersion);
    }
    let flags = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let security_version = u64::from_be_bytes([
        raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
    ]);
    let kernel_len = u64::from_be_bytes([
        raw[28], raw[29], raw[30], raw[31], raw[32], raw[33], raw[34], raw[35],
    ]);
    let mut kernel_sha256 = [0u8; 32];
    kernel_sha256.copy_from_slice(&raw[36..68]);
    let root_task_len = u64::from_be_bytes([
        raw[68], raw[69], raw[70], raw[71], raw[72], raw[73], raw[74], raw[75],
    ]);
    let mut root_task_sha256 = [0u8; 32];
    root_task_sha256.copy_from_slice(&raw[76..108]);

    Ok(UefiBootHeader {
        format_version,
        slot,
        security_version,
        kernel_len,
        kernel_sha256,
        root_task_len,
        root_task_sha256,
        flags,
    })
}

pub fn encode_header(header: &UefiBootHeader) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0..8].copy_from_slice(HEADER_MAGIC);
    out[8..12].copy_from_slice(&header.format_version.to_be_bytes());
    out[12] = match header.slot {
        UefiSlot::A => 0,
        UefiSlot::B => 1,
        UefiSlot::Recovery => 2,
    };
    out[16..20].copy_from_slice(&header.flags.to_be_bytes());
    out[20..28].copy_from_slice(&header.security_version.to_be_bytes());
    out[28..36].copy_from_slice(&header.kernel_len.to_be_bytes());
    out[36..68].copy_from_slice(&header.kernel_sha256);
    out[68..76].copy_from_slice(&header.root_task_len.to_be_bytes());
    out[76..108].copy_from_slice(&header.root_task_sha256);
    out
}

pub fn verify_uefi_bundle(
    header_raw: &[u8],
    signatures: &[UefiSignature],
    enrolled_keys: &[[u8; 32]],
    min_security_version: u64,
    kernel_bytes: &[u8],
    root_task_bytes: &[u8],
) -> Result<UefiBootHeader, UefiVerifyError> {
    let header = parse_header(header_raw)?;
    if header.security_version == 0 || header.security_version < min_security_version {
        return Err(UefiVerifyError::RollbackDetected);
    }

    let mut msg = [0u8; SIG_DOMAIN.len() + HEADER_LEN];
    msg[..SIG_DOMAIN.len()].copy_from_slice(SIG_DOMAIN);
    msg[SIG_DOMAIN.len()..].copy_from_slice(header_raw);

    let mut seen_mask = 0u64;
    let mut valid_count = 0usize;
    for sig in signatures {
        let idx = sig.key_index as usize;
        if idx >= 64 || idx >= enrolled_keys.len() {
            continue;
        }
        let bit = 1u64 << idx;
        if seen_mask & bit != 0 {
            return Err(UefiVerifyError::DuplicateKeyIndex);
        }
        seen_mask |= bit;
        let vk = VerifyingKey::from_bytes(&enrolled_keys[idx])
            .map_err(|_| UefiVerifyError::InvalidKey)?;
        let ed_sig = Signature::from_bytes(&sig.signature);
        if vk.verify_strict(&msg, &ed_sig).is_ok() {
            valid_count += 1;
        }
    }
    if valid_count < MIN_PRODUCTION_SIGNATURES {
        return Err(UefiVerifyError::InsufficientSignatures);
    }

    if kernel_bytes.len() as u64 != header.kernel_len
        || root_task_bytes.len() as u64 != header.root_task_len
    {
        return Err(UefiVerifyError::LengthMismatch);
    }
    let k_hash: [u8; 32] = Sha256::digest(kernel_bytes).into();
    let r_hash: [u8; 32] = Sha256::digest(root_task_bytes).into();
    if !bool::from(k_hash.ct_eq(&header.kernel_sha256))
        || !bool::from(r_hash.ct_eq(&header.root_task_sha256))
    {
        return Err(UefiVerifyError::DigestMismatch);
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn uefi_no_std_header_verifies_and_blocks_rollback_and_dup_keys() {
        let kernel = b"sel4-kernel-elf";
        let root_task = b"lunacore-step5-elf";
        let hdr = UefiBootHeader {
            format_version: 1,
            slot: UefiSlot::A,
            security_version: 3,
            kernel_len: kernel.len() as u64,
            kernel_sha256: Sha256::digest(kernel).into(),
            root_task_len: root_task.len() as u64,
            root_task_sha256: Sha256::digest(root_task).into(),
            flags: 0,
        };
        let raw = encode_header(&hdr);
        let k0 = SigningKey::from_bytes(&[10; 32]);
        let k1 = SigningKey::from_bytes(&[11; 32]);
        let enrolled = [k0.verifying_key().to_bytes(), k1.verifying_key().to_bytes()];
        let mut msg = [0u8; SIG_DOMAIN.len() + HEADER_LEN];
        msg[..SIG_DOMAIN.len()].copy_from_slice(SIG_DOMAIN);
        msg[SIG_DOMAIN.len()..].copy_from_slice(&raw);
        let sig0 = UefiSignature {
            key_index: 0,
            signature: k0.sign(&msg).to_bytes(),
        };
        let sig1 = UefiSignature {
            key_index: 1,
            signature: k1.sign(&msg).to_bytes(),
        };

        assert_eq!(
            verify_uefi_bundle(&raw, &[sig0, sig1], &enrolled, 3, kernel, root_task),
            Ok(hdr)
        );
        assert_eq!(
            verify_uefi_bundle(&raw, &[sig0, sig0], &enrolled, 3, kernel, root_task),
            Err(UefiVerifyError::DuplicateKeyIndex)
        );
        assert_eq!(
            verify_uefi_bundle(&raw, &[sig0, sig1], &enrolled, 4, kernel, root_task),
            Err(UefiVerifyError::RollbackDetected)
        );
        assert_eq!(
            verify_uefi_bundle(&raw, &[sig0, sig1], &enrolled, 3, b"tampered-kernel", root_task),
            Err(UefiVerifyError::DigestMismatch)
        );
    }
}
