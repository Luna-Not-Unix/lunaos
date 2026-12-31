# LunaOS Third-Party Security Audit Readiness Scope

> **IMPORTANT DISCLOSURE:** This document prepares LunaOS for an independent third-party security audit. It is **NOT** an audit report, certification, or security guarantee. No physical board IOMMU/SMMU/TPM attestation run or independent external penetration test has been executed yet.

## 1. Exact TCB inventory

| Layer | Path | Safety posture | Verification status |
|---|---|---|---|
| Policy compiler & BPF verifier | `crates/luna-policyc/` | `#![forbid(unsafe_code)]` | Unit, proptest, Kani, libFuzzer |
| Portal authorization & IPC framing | `crates/luna-portald/` | `#![forbid(unsafe_code)]` | Unit, proptest, Kani, libFuzzer |
| Egress/SSRF filter | `crates/luna-egressd/` | `#![forbid(unsafe_code)]` | Unit, proptest, Kani, libFuzzer |
| Signed manifest & rollback ledger | `crates/luna-launchd/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer |
| Linux syscall boundary | `crates/luna-sys/` | **ONLY `unsafe` Rust crate** | Live Landlock/seccomp/TSYNC/FD CI + 7 freestanding hostile C attacks |
| Multi-role TUF verifier | `crates/luna-tuf/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer |
| Tamper-evident audit chain | `crates/luna-audit/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer |
| Archive & transaction verifier | `crates/luna-pkg/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer |
| Step 5 composition graph verifier | `crates/luna-comp/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer, Python mutant suite (14/14 blocked) |
| Signed boot & PCR verifier | `crates/luna-boot/` | `#![forbid(unsafe_code)]` | Unit, Kani, libFuzzer |
| `no_std` UEFI header verifier | `crates/luna-boot-uefi/` | `#![forbid(unsafe_code)]`, `no_std` | Unit tests |
| A/B updater & `luna-ctl` CLI | `crates/luna-updater/` | `#![forbid(unsafe_code)]` | Unit tests |
| seL4 Step 4 capability prototype | `platform/lunacore/step4/` | `no_std` AArch64 | Pinned Nix + QEMU CI |
| seL4 Step 5 composition image | `platform/lunacore/step5/` | `no_std` AArch64 | Generated from `step5-composition.json`; FIPS 180-4 SHA-256 chain verified |
| Experimental Debian installer | `installer/` | Bash/whiptail | `validate-installer.py` (24/24) + live-build QEMU smoke |

## 2. Primary audit focus areas for external reviewers

1. **`crates/luna-sys/src/lib.rs`**: audit every `unsafe` block (`openat2`, `landlock_*`, `seccomp TSYNC`, `SO_PEERPIDFD`, `SCM_RIGHTS` cleanup, `close_range`, `FS_IOC_MEASURE_VERITY`, `atomic_write_version`).
2. **`crates/luna-tuf` + `crates/luna-boot` + `crates/luna-boot-uefi`**: cryptographic domain separation, signature malleability, threshold counting, root rotation continuity, JSON duplicate-key handling, and anti-rollback state persistence under sudden power loss.
3. **`platform/lunacore/step4` + `platform/lunacore/step5`**: non-MCS seL4 17.0.0 `fault_ep` lookup semantics, child CSpace isolation, W^X ELF loading, bounded restart/revocation, and remaining bootstrap retained authority.
4. **Hardware & DMA boundary**: execute `tests/hardware-dma/run-dma-check.sh` + `dma_isolation_test` and `tests/hardware-tpm/verify_tpm_pcr.sh` on every supported physical reference board; test real IOMMU/SMMU fault injection with hostile PCIe/DMA devices.
5. **Known out-of-scope / unresolved items**:
   - `OrbitHardenedRuntime` and `KvmMicroVmRuntime` in `luna-launchd` intentionally fail closed (`Err(RuntimeError::Unsupported)`) until the ORBIT pre-exec hook and host-confined VMM/vsock service are complete.
   - No real physical-board Secure Boot key enrollment, TPM NV monotonic counter hardware integration, or ARM SMMUv3/Intel VT-d fault injection has been executed yet.
   - No external cryptographic or systems-security firm has audited this repository yet.
   - The Debian installer preview (`installer/`) is NOT the hardened seL4 LunaCore OS image.

## 3. Auditor reproduction commands

```bash
python3 scripts/check_security_baseline.py
python3 scripts/verify_composition.py security/policies/step5-composition.json
python3 scripts/gen_step5_manifest.py --check
python3 installer/tests/validate-installer.py
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets -- --test-threads=1
bash scripts/lunacore-step2-build.sh
bash scripts/lunacore-step5-build.sh
```
