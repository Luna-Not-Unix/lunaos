#![forbid(unsafe_code)]
#![deny(warnings)]

//! Cryptographic verifier and fail-closed launch-plan compiler.
//! Signatures cover the exact raw JSON payload bytes. Parsing is performed only
//! after strict Ed25519 verification; duplicate and unknown struct fields fail.

use ed25519_dalek::{Signature, VerifyingKey};
use luna_egressd::{EgressRule, Protocol};
use luna_policyc::{
    Arch, FsAccess, LandlockPlan, PolicyError, SeccompProgram, compile_cgroup_profile,
    compile_landlock_plan, compile_seccomp, generate_selinux_cil,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    InvalidSignature,
    PublisherKeyIdMismatch,
    InvalidPublicKey,
    InvalidPayload,
    ExpiredMetadata,
    MetadataRollback,
    ZeroVersion,
    PackageDigestMismatch,
    InvalidFsVerityDigest,
    InvalidManifest,
    UnsupportedProfile,
    Policy(PolicyError),
    FsVerityUnavailable,
    FsVerityMismatch,
    RollbackStore(io::ErrorKind),
}
impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for VerifyError {}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Publisher {
    pub name: String,
    pub key_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SandboxTier {
    Standard,
    Microvm,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    pub tier: SandboxTier,
    pub profile: String,
    #[serde(default = "default_network_mode")]
    pub network_mode: String,
}
fn default_network_mode() -> String {
    "none".to_owned()
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum FileAccess {
    #[serde(rename = "read")]
    Read,
    #[serde(rename = "write")]
    Write,
    #[serde(rename = "read-write")]
    ReadWrite,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileGrant {
    pub path: String,
    pub access: FileAccess,
    #[serde(default = "default_revocable")]
    pub revocable: bool,
}
fn default_revocable() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProtocol {
    Tcp,
    Udp,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NetworkGrant {
    pub protocol: NetworkProtocol,
    pub host: String,
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    #[serde(default)]
    pub files: Vec<FileGrant>,
    #[serde(default)]
    pub network: Vec<NetworkGrant>,
    pub camera: bool,
    pub microphone: bool,
    pub screen_capture: bool,
    pub clipboard_read: bool,
    pub clipboard_write: bool,
    pub location: bool,
    pub notifications: bool,
    pub removable_devices: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_max_bytes: u64,
    #[serde(default)]
    pub memory_swap_max_bytes: u64,
    pub pids_max: u32,
    pub cpu_quota_percent: u32,
    #[serde(default = "default_io_weight")]
    pub io_weight: u32,
}
fn default_io_weight() -> u32 {
    100
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub app_id: String,
    pub version: String,
    pub publisher: Publisher,
    pub package_digest: String,
    pub entrypoint: Vec<String>,
    pub sandbox: SandboxSpec,
    pub permissions: Permissions,
    pub resources: ResourceLimits,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedMetadataPayload {
    pub metadata_version: u64,
    pub expires_at: u64,
    pub fsverity_digest: String,
    pub manifest: Manifest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedManifest {
    metadata_version: u64,
    expires_at: u64,
    fsverity_digest: [u8; 32],
    manifest: Manifest,
    raw_payload_sha256: [u8; 32],
}
impl VerifiedManifest {
    pub fn metadata_version(&self) -> u64 {
        self.metadata_version
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn fsverity_digest(&self) -> &[u8; 32] {
        &self.fsverity_digest
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn raw_payload_sha256(&self) -> &[u8; 32] {
        &self.raw_payload_sha256
    }

    /// Consume the signed candidate and require a matching kernel fs-verity
    /// measurement before it can be compiled into a launch plan.
    pub fn verify_installed_file(
        self,
        path: &Path,
    ) -> Result<IntegrityVerifiedManifest, VerifyError> {
        verify_fsverity_measurement(path, &self.fsverity_digest)?;
        Ok(IntegrityVerifiedManifest { verified: self })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntegrityVerifiedManifest {
    verified: VerifiedManifest,
}

impl IntegrityVerifiedManifest {
    pub fn manifest(&self) -> &Manifest {
        &self.verified.manifest
    }
    pub fn metadata_version(&self) -> u64 {
        self.verified.metadata_version
    }
    pub fn raw_payload_sha256(&self) -> &[u8; 32] {
        &self.verified.raw_payload_sha256
    }
}

const MAX_SIGNED_METADATA_BYTES: usize = 1024 * 1024;
const MAX_FILE_GRANTS: usize = 64;
const MAX_NETWORK_GRANTS: usize = 64;
const MAX_PORTS_PER_GRANT: usize = 64;

fn has_control_chars(value: &str) -> bool {
    value.bytes().any(|b| b.is_ascii_control())
}

fn is_valid_package_digest(digest: &str) -> bool {
    digest.len() == 71
        && digest.starts_with("sha256:")
        && digest.as_bytes()[7..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn is_valid_app_id(app_id: &str) -> bool {
    (3..=96).contains(&app_id.len())
        && app_id.as_bytes()[0].is_ascii_alphanumeric()
        && !app_id.contains("..")
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn decode_hex_32(text: &str) -> Result<[u8; 32], VerifyError> {
    if text.len() != 64 {
        return Err(VerifyError::InvalidFsVerityDigest);
    }
    let mut out = [0_u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        let start = index * 2;
        *slot = u8::from_str_radix(&text[start..start + 2], 16)
            .map_err(|_| VerifyError::InvalidFsVerityDigest)?;
    }
    Ok(out)
}

fn package_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn metadata_gate(
    version: u64,
    last: u64,
    expires: u64,
    now: u64,
    signature_valid: bool,
) -> Result<(), VerifyError> {
    if !signature_valid {
        return Err(VerifyError::InvalidSignature);
    }
    if version == 0 {
        return Err(VerifyError::ZeroVersion);
    }
    if version <= last {
        return Err(VerifyError::MetadataRollback);
    }
    if now >= expires {
        return Err(VerifyError::ExpiredMetadata);
    }
    Ok(())
}

fn validate_manifest(manifest: &Manifest) -> Result<(), VerifyError> {
    if manifest.schema_version != 1
        || !is_valid_app_id(&manifest.app_id)
        || manifest.version.is_empty()
        || manifest.version.len() > 64
        || has_control_chars(&manifest.version)
        || manifest.version.trim() != manifest.version
        || manifest.publisher.name.is_empty()
        || manifest.publisher.name.len() > 128
        || has_control_chars(&manifest.publisher.name)
        || manifest.publisher.name.trim() != manifest.publisher.name
        || manifest.publisher.key_id.len() < 16
        || manifest.publisher.key_id.len() > 128
        || has_control_chars(&manifest.publisher.key_id)
        || manifest
            .publisher
            .key_id
            .bytes()
            .any(|b| b.is_ascii_whitespace())
        || !is_valid_package_digest(&manifest.package_digest)
        || manifest.entrypoint.is_empty()
        || manifest.entrypoint.len() > 64
        || manifest
            .entrypoint
            .iter()
            .any(|arg| arg.is_empty() || arg.len() > 4096 || has_control_chars(arg))
        || manifest.resources.io_weight == 0
        || manifest.resources.io_weight > 10_000
    {
        return Err(VerifyError::InvalidManifest);
    }
    luna_policyc::normalize_absolute_path(&manifest.entrypoint[0]).map_err(VerifyError::Policy)?;
    if manifest.sandbox.profile != "strict-desktop-v1" {
        return Err(VerifyError::UnsupportedProfile);
    }
    if manifest.resources.memory_max_bytes < 16 * 1024 * 1024
        || manifest.resources.memory_swap_max_bytes != 0
        || !(2..=65_536).contains(&manifest.resources.pids_max)
        || !(1..=1000).contains(&manifest.resources.cpu_quota_percent)
    {
        return Err(VerifyError::InvalidManifest);
    }
    if manifest.sandbox.network_mode != "none" && manifest.sandbox.network_mode != "brokered" {
        return Err(VerifyError::InvalidManifest);
    }
    if !manifest.permissions.network.is_empty() && manifest.sandbox.network_mode != "brokered" {
        return Err(VerifyError::InvalidManifest);
    }
    if manifest.permissions.network.len() > MAX_NETWORK_GRANTS
        || manifest.permissions.files.len() > MAX_FILE_GRANTS
    {
        return Err(VerifyError::InvalidManifest);
    }
    let mut seen_net: Vec<(NetworkProtocol, String)> =
        Vec::with_capacity(manifest.permissions.network.len());
    for grant in &manifest.permissions.network {
        let normalized_host =
            luna_egressd::normalize_host(&grant.host).map_err(|_| VerifyError::InvalidManifest)?;
        if grant.ports.is_empty()
            || grant.ports.len() > MAX_PORTS_PER_GRANT
            || grant.ports.contains(&0)
        {
            return Err(VerifyError::InvalidManifest);
        }
        let mut sorted_ports = grant.ports.clone();
        sorted_ports.sort_unstable();
        if sorted_ports.windows(2).any(|w| w[0] == w[1]) {
            return Err(VerifyError::InvalidManifest);
        }
        if seen_net
            .iter()
            .any(|(proto, host)| *proto == grant.protocol && host == &normalized_host)
        {
            return Err(VerifyError::InvalidManifest);
        }
        seen_net.push((grant.protocol, normalized_host));
    }
    let mut seen_files: Vec<String> = Vec::with_capacity(manifest.permissions.files.len());
    for file in &manifest.permissions.files {
        // Write-only grants require a distinct, audited Landlock directory/file
        // model. Reject them rather than accidentally widening them to read-write.
        if file.access == FileAccess::Write {
            return Err(VerifyError::InvalidManifest);
        }
        let normalized =
            luna_policyc::normalize_absolute_path(&file.path).map_err(VerifyError::Policy)?;
        if !luna_policyc::path_is_strictly_beneath("/run/luna/portals", normalized.as_str()) {
            return Err(VerifyError::InvalidManifest);
        }
        if seen_files
            .iter()
            .any(|existing| existing == normalized.as_str())
        {
            return Err(VerifyError::InvalidManifest);
        }
        seen_files.push(normalized.as_str().to_owned());
    }
    Ok(())
}

/// Verify exact payload bytes before parsing any attacker-controlled policy fields.
/// The caller must supply the high-water mark from the durable RollbackLedger.
pub fn verify_signed_metadata(
    raw_payload: &[u8],
    signature_bytes: &[u8],
    trusted_public_key: &[u8; 32],
    expected_key_id: &str,
    package_bytes: &[u8],
    last_verified_version: u64,
    now_unix_seconds: u64,
) -> Result<VerifiedManifest, VerifyError> {
    if raw_payload.len() > MAX_SIGNED_METADATA_BYTES {
        return Err(VerifyError::InvalidPayload);
    }
    if signature_bytes.len() != 64 {
        return Err(VerifyError::InvalidSignature);
    }
    let key =
        VerifyingKey::from_bytes(trusted_public_key).map_err(|_| VerifyError::InvalidPublicKey)?;
    let signature =
        Signature::from_slice(signature_bytes).map_err(|_| VerifyError::InvalidSignature)?;
    key.verify_strict(raw_payload, &signature)
        .map_err(|_| VerifyError::InvalidSignature)?;

    // The exact signed bytes above are passed to the parser without reserialization.
    let payload: SignedMetadataPayload =
        serde_json::from_slice(raw_payload).map_err(|_| VerifyError::InvalidPayload)?;
    if payload.manifest.publisher.key_id != expected_key_id {
        return Err(VerifyError::PublisherKeyIdMismatch);
    }
    metadata_gate(
        payload.metadata_version,
        last_verified_version,
        payload.expires_at,
        now_unix_seconds,
        true,
    )?;
    if package_digest(package_bytes) != payload.manifest.package_digest {
        return Err(VerifyError::PackageDigestMismatch);
    }
    validate_manifest(&payload.manifest)?;
    let fsverity_digest = decode_hex_32(&payload.fsverity_digest)?;
    let raw_payload_sha256: [u8; 32] = Sha256::digest(raw_payload).into();
    Ok(VerifiedManifest {
        metadata_version: payload.metadata_version,
        expires_at: payload.expires_at,
        fsverity_digest,
        manifest: payload.manifest,
        raw_payload_sha256,
    })
}

pub fn verify_fsverity_measurement(path: &Path, expected: &[u8; 32]) -> Result<(), VerifyError> {
    let file =
        luna_sys::open_file_readonly_beneath(path).map_err(|_| VerifyError::FsVerityUnavailable)?;
    let measured =
        luna_sys::measure_fsverity_sha256(&file).map_err(|_| VerifyError::FsVerityUnavailable)?;
    if &measured != expected {
        return Err(VerifyError::FsVerityMismatch);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RiskTier {
    Tier1Orbit,
    Tier2Microvm,
}

#[derive(Clone, Debug)]
pub struct LaunchPlan {
    pub app_id: String,
    pub tier: RiskTier,
    pub seccomp: SeccompProgram,
    pub landlock: LandlockPlan,
    pub cgroup: luna_policyc::CgroupProfile,
    pub selinux_cil: luna_policyc::CilPolicy,
    pub egress_rules: Vec<EgressRule>,
}

pub fn compile_launch_plan(
    verified: &IntegrityVerifiedManifest,
    arch: Arch,
    mcs_categories: (u16, u16),
) -> Result<LaunchPlan, VerifyError> {
    let manifest = &verified.verified.manifest;
    validate_manifest(manifest)?;
    let seccomp = compile_seccomp(arch, &manifest.sandbox.profile).map_err(VerifyError::Policy)?;
    let mut path_rules = vec![
        ("/app".to_owned(), FsAccess::READ_ONLY),
        ("/usr".to_owned(), FsAccess::READ_ONLY),
        ("/lib".to_owned(), FsAccess::READ_ONLY),
        ("/lib64".to_owned(), FsAccess::READ_ONLY),
        ("/bin".to_owned(), FsAccess::READ_ONLY),
        ("/run/luna/overlay".to_owned(), FsAccess::READ_WRITE),
        (
            format!("/var/lib/luna/apps/{}", manifest.app_id),
            FsAccess::READ_WRITE,
        ),
        ("/run/luna/portals".to_owned(), FsAccess::READ_ONLY),
    ];
    for grant in &manifest.permissions.files {
        path_rules.push((
            grant.path.clone(),
            match grant.access {
                FileAccess::Read => FsAccess::READ_ONLY,
                FileAccess::Write => return Err(VerifyError::InvalidManifest),
                FileAccess::ReadWrite => FsAccess::READ_WRITE,
            },
        ));
    }
    let landlock = compile_landlock_plan(&path_rules).map_err(VerifyError::Policy)?;
    let cgroup = compile_cgroup_profile(
        manifest.resources.pids_max,
        manifest.resources.memory_max_bytes,
        manifest.resources.cpu_quota_percent,
        manifest.resources.io_weight,
    )
    .map_err(VerifyError::Policy)?;
    let selinux_cil = generate_selinux_cil(&manifest.app_id, mcs_categories.0, mcs_categories.1)
        .map_err(VerifyError::Policy)?;
    let egress_rules = manifest
        .permissions
        .network
        .iter()
        .map(|grant| EgressRule {
            host: grant.host.clone(),
            protocol: match grant.protocol {
                NetworkProtocol::Tcp => Protocol::Tcp,
                NetworkProtocol::Udp => Protocol::Udp,
            },
            ports: grant.ports.clone(),
        })
        .collect();
    Ok(LaunchPlan {
        app_id: manifest.app_id.clone(),
        tier: match manifest.sandbox.tier {
            SandboxTier::Standard => RiskTier::Tier1Orbit,
            SandboxTier::Microvm => RiskTier::Tier2Microvm,
        },
        seccomp,
        landlock,
        cgroup,
        selinux_cil,
        egress_rules,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeError {
    Unsupported,
    KvmUnavailable,
    InvalidMicroVmConfig,
    ImageDigestMismatch,
}
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RuntimeError {}

pub trait SandboxRuntime {
    fn validate(&self, plan: &LaunchPlan) -> Result<(), RuntimeError>;
}

/// The current ORBIT launch interface does not accept a LunaOS pre-exec hook.
/// Refuse execution rather than relying on ORBIT's experimental internal filter.
pub struct OrbitHardenedRuntime;
impl SandboxRuntime for OrbitHardenedRuntime {
    fn validate(&self, _plan: &LaunchPlan) -> Result<(), RuntimeError> {
        let _ = luna_sys::landlock_abi().map_err(|_| RuntimeError::Unsupported)?;
        Err(RuntimeError::Unsupported)
    }
}

/// Only built for disposable live-kernel CI processes. It applies the exact
/// generated policies to the current single-threaded test process.
#[cfg(feature = "ci-direct-runtime")]
pub struct DirectHardenedLinuxRuntime;
#[cfg(feature = "ci-direct-runtime")]
impl DirectHardenedLinuxRuntime {
    pub fn confine_current_process(&self, plan: &LaunchPlan) -> io::Result<()> {
        luna_sys::apply_hardening(&plan.landlock, &plan.seccomp, &[])
    }
}

#[derive(Clone, Debug)]
pub struct KvmMicroVmConfig {
    pub qemu_path: PathBuf,
    pub kernel_path: PathBuf,
    pub initrd_path: PathBuf,
    pub kernel_sha256: [u8; 32],
    pub initrd_sha256: [u8; 32],
    pub memory_mib: u32,
    pub vcpus: u8,
    pub guest_cid: u32,
}

pub struct KvmMicroVmRuntime {
    pub config: KvmMicroVmConfig,
}

fn sha256_file_handle(mut file: File) -> Result<[u8; 32], RuntimeError> {
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut HashingWriter(&mut hash))
        .map_err(|_| RuntimeError::InvalidMicroVmConfig)?;
    Ok(hash.finalize().into())
}
struct HashingWriter<'a>(&'a mut Sha256);
impl io::Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SandboxRuntime for KvmMicroVmRuntime {
    fn validate(&self, plan: &LaunchPlan) -> Result<(), RuntimeError> {
        if plan.tier != RiskTier::Tier2Microvm
            || !(128..=8192).contains(&self.config.memory_mib)
            || !(1..=8).contains(&self.config.vcpus)
            || self.config.guest_cid < 3
        {
            return Err(RuntimeError::InvalidMicroVmConfig);
        }
        luna_sys::probe_kvm().map_err(|_| RuntimeError::KvmUnavailable)?;
        // Open each artifact once via openat2 (no symlinks/magiclinks) to avoid TOCTOU
        // between metadata validation and SHA-256 measurement.
        let _qemu_file = luna_sys::open_file_readonly_beneath(&self.config.qemu_path)
            .map_err(|_| RuntimeError::InvalidMicroVmConfig)?;
        let kernel_file = luna_sys::open_file_readonly_beneath(&self.config.kernel_path)
            .map_err(|_| RuntimeError::InvalidMicroVmConfig)?;
        let initrd_file = luna_sys::open_file_readonly_beneath(&self.config.initrd_path)
            .map_err(|_| RuntimeError::InvalidMicroVmConfig)?;
        if sha256_file_handle(kernel_file)? != self.config.kernel_sha256
            || sha256_file_handle(initrd_file)? != self.config.initrd_sha256
        {
            return Err(RuntimeError::ImageDigestMismatch);
        }
        // The VMM process still needs a dedicated host-side Landlock/seccomp profile
        // and an authenticated vsock service. Never launch unconfined QEMU.
        Err(RuntimeError::Unsupported)
    }
}

pub struct RollbackRequest<'a> {
    pub raw_payload: &'a [u8],
    pub signature: &'a [u8],
    pub trusted_key: &'a [u8; 32],
    pub expected_key_id: &'a str,
    pub package: &'a [u8],
    pub installed_package_path: &'a Path,
    pub now_unix_seconds: u64,
}

#[derive(Debug)]
pub struct RollbackLedger {
    path: PathBuf,
    lock_path: PathBuf,
}

impl RollbackLedger {
    pub fn new(path: PathBuf) -> Result<Self, VerifyError> {
        let parent = path.parent().ok_or(VerifyError::InvalidManifest)?;
        if !parent.is_absolute() {
            return Err(VerifyError::InvalidManifest);
        }
        let filename = path
            .file_name()
            .ok_or(VerifyError::InvalidManifest)?
            .to_string_lossy();
        Ok(Self {
            lock_path: parent.join(format!("{filename}.lock")),
            path,
        })
    }

    pub fn verify_and_advance(
        &self,
        request: RollbackRequest<'_>,
    ) -> Result<IntegrityVerifiedManifest, VerifyError> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.lock_path)
            .map_err(|e| VerifyError::RollbackStore(e.kind()))?;
        if !lock
            .metadata()
            .map_err(|e| VerifyError::RollbackStore(e.kind()))?
            .is_file()
        {
            return Err(VerifyError::RollbackStore(io::ErrorKind::InvalidInput));
        }
        luna_sys::lock_exclusive(&lock).map_err(|e| VerifyError::RollbackStore(e.kind()))?;
        let result = (|| {
            let last = luna_sys::read_version_file(&self.path)
                .map_err(|e| VerifyError::RollbackStore(e.kind()))?
                .unwrap_or(0);
            let verified = verify_signed_metadata(
                request.raw_payload,
                request.signature,
                request.trusted_key,
                request.expected_key_id,
                request.package,
                last,
                request.now_unix_seconds,
            )?;
            let integrity_verified =
                verified.verify_installed_file(request.installed_package_path)?;
            luna_sys::atomic_write_version(&self.path, integrity_verified.metadata_version())
                .map_err(|e| VerifyError::RollbackStore(e.kind()))?;
            Ok(integrity_verified)
        })();
        if let Err(error) = luna_sys::unlock(&lock) {
            return Err(VerifyError::RollbackStore(error.kind()));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> Manifest {
        Manifest {
            schema_version: 1,
            app_id: "org.lunaos.example".into(),
            version: "1.0.0".into(),
            publisher: Publisher {
                name: "LunaOS Test".into(),
                key_id: "0123456789abcdef".into(),
            },
            package_digest: format!("sha256:{}", "0".repeat(64)),
            entrypoint: vec!["/app/bin/main".into()],
            sandbox: SandboxSpec {
                tier: SandboxTier::Standard,
                profile: "strict-desktop-v1".into(),
                network_mode: "none".into(),
            },
            permissions: Permissions {
                files: vec![],
                network: vec![],
                camera: false,
                microphone: false,
                screen_capture: false,
                clipboard_read: false,
                clipboard_write: false,
                location: false,
                notifications: false,
                removable_devices: false,
            },
            resources: ResourceLimits {
                memory_max_bytes: 64 * 1024 * 1024,
                memory_swap_max_bytes: 0,
                pids_max: 64,
                cpu_quota_percent: 100,
                io_weight: 100,
            },
        }
    }

    #[test]
    fn metadata_manifest_validation_is_strict() {
        assert!(validate_manifest(&sample_manifest()).is_ok());
        let mut bad = sample_manifest();
        bad.permissions.network.push(NetworkGrant {
            protocol: NetworkProtocol::Tcp,
            host: "example.com".into(),
            ports: vec![443],
        });
        assert_eq!(validate_manifest(&bad), Err(VerifyError::InvalidManifest));

        let mut bad_host = sample_manifest();
        bad_host.sandbox.network_mode = "brokered".into();
        bad_host.permissions.network.push(NetworkGrant {
            protocol: NetworkProtocol::Tcp,
            host: "0177.0.0.1".into(),
            ports: vec![443],
        });
        assert_eq!(
            validate_manifest(&bad_host),
            Err(VerifyError::InvalidManifest)
        );

        let mut dup_port = sample_manifest();
        dup_port.sandbox.network_mode = "brokered".into();
        dup_port.permissions.network.push(NetworkGrant {
            protocol: NetworkProtocol::Tcp,
            host: "example.com".into(),
            ports: vec![443, 443],
        });
        assert_eq!(
            validate_manifest(&dup_port),
            Err(VerifyError::InvalidManifest)
        );

        let mut bad_entry = sample_manifest();
        bad_entry.entrypoint = vec!["relative/bin".into()];
        assert!(validate_manifest(&bad_entry).is_err());

        let mut ctrl_entry = sample_manifest();
        ctrl_entry.entrypoint = vec!["/app/bin/main".into(), "--arg\nspoof".into()];
        assert_eq!(
            validate_manifest(&ctrl_entry),
            Err(VerifyError::InvalidManifest)
        );

        let mut bad_app_id = sample_manifest();
        bad_app_id.app_id = "..".into();
        assert_eq!(
            validate_manifest(&bad_app_id),
            Err(VerifyError::InvalidManifest)
        );

        let mut dup_file = sample_manifest();
        dup_file.permissions.files.push(FileGrant {
            path: "/run/luna/portals/doc".into(),
            access: FileAccess::Read,
            revocable: true,
        });
        dup_file.permissions.files.push(FileGrant {
            path: "/run/luna/portals/doc".into(),
            access: FileAccess::ReadWrite,
            revocable: true,
        });
        assert_eq!(
            validate_manifest(&dup_file),
            Err(VerifyError::InvalidManifest)
        );
    }

    #[test]
    fn invalid_signature_is_rejected_before_json_parse() {
        let result = verify_signed_metadata(
            b"not json",
            &[0; 64],
            &[0; 32],
            "0123456789abcdef",
            b"package",
            0,
            1,
        );
        assert!(matches!(
            result,
            Err(VerifyError::InvalidPublicKey) | Err(VerifyError::InvalidSignature)
        ));
    }

    #[test]
    fn signed_payload_must_name_the_trusted_publisher_key_id() {
        use ed25519_dalek::{Signer, SigningKey};

        let package = b"package bytes";
        let mut manifest = sample_manifest();
        manifest.package_digest = package_digest(package);
        let payload = SignedMetadataPayload {
            metadata_version: 1,
            expires_at: 100,
            fsverity_digest: "00".repeat(32),
            manifest,
        };
        let raw = serde_json::to_vec(&payload).unwrap();
        let signer = SigningKey::from_bytes(&[7; 32]);
        let signature = signer.sign(&raw);
        let public_key = signer.verifying_key().to_bytes();

        assert_eq!(
            verify_signed_metadata(
                &raw,
                &signature.to_bytes(),
                &public_key,
                "different-trusted-key",
                package,
                0,
                2,
            ),
            Err(VerifyError::PublisherKeyIdMismatch)
        );
        assert!(
            verify_signed_metadata(
                &raw,
                &signature.to_bytes(),
                &public_key,
                "0123456789abcdef",
                package,
                0,
                2,
            )
            .is_ok()
        );
    }

    #[test]
    fn metadata_gate_rejects_rollback_and_expiry_without_overflow() {
        assert_eq!(
            metadata_gate(u64::MAX, u64::MAX - 1, u64::MAX, 1, true),
            Ok(())
        );
        assert_eq!(
            metadata_gate(1, u64::MAX, u64::MAX, 1, true),
            Err(VerifyError::MetadataRollback)
        );
        assert_eq!(
            metadata_gate(1, 0, u64::MAX, u64::MAX, true),
            Err(VerifyError::ExpiredMetadata)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_tuf_rollback_monotonicity() {
        let version: u64 = kani::any();
        let last: u64 = kani::any();
        let expires: u64 = kani::any();
        let now: u64 = kani::any();
        let signature_valid: bool = kani::any();
        let invalid = !signature_valid || version == 0 || version <= last || now >= expires;
        if invalid {
            assert!(metadata_gate(version, last, expires, now, signature_valid).is_err());
        }
        if signature_valid && version > last && now < expires {
            assert!(metadata_gate(version, last, expires, now, signature_valid).is_ok());
        }
    }
}
