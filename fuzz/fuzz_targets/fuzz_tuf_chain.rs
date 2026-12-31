#![no_main]
use libfuzzer_sys::fuzz_target;
use luna_tuf::{
    compute_key_id, validate_target_path, verify_trusted_root, KeySignature, RoleKeys,
    SignedEnvelope, TufError,
};
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    if let Ok(path) = std::str::from_utf8(data) {
        if validate_target_path(path).is_ok() {
            assert!(!path.starts_with('/'));
            assert!(!path.ends_with('/'));
            assert!(!path.contains('\\'));
            assert!(!path.split('/').any(|s| s.is_empty() || s == "." || s == ".."));
        }
    }
    if data.len() < 32 {
        return;
    }
    let key_bytes: [u8; 32] = data[0..32].try_into().expect("fixed key");
    let key_id = compute_key_id(&key_bytes);
    let mut keys = BTreeMap::new();
    keys.insert(key_id.clone(), key_bytes);
    let role = RoleKeys {
        keyids: vec![key_id.clone()],
        threshold: 1,
    };
    let dup = vec![
        KeySignature {
            keyid: key_id.clone(),
            sig: "00".repeat(64),
        },
        KeySignature {
            keyid: key_id,
            sig: "00".repeat(64),
        },
    ];
    let payload = &data[32..];
    if !payload.is_empty() {
        assert_eq!(
            verify_trusted_root(
                SignedEnvelope {
                    payload,
                    signatures: &dup,
                },
                &keys,
                &role,
                1,
            ),
            Err(TufError::DuplicateSignatureKey)
        );
    }
});
