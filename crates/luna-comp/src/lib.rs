#![forbid(unsafe_code)]
#![deny(warnings)]

//! Declarative LunaCore/ORBIT system composition manifest and static
//! capability-graph verifier (Step 5 foundation).
//!
//! Fails closed if a proposed system graph violates least-privilege invariants:
//! - Untrusted workloads (`App`, `TellModule`) cannot hold `Untyped`,
//!   `DeviceMmio`, `IrqHandler`, `AsidPool`, `VSpace`, `CNode`, or `Grant`.
//! - No direct untrusted-to-untrusted IPC or capability delegation.
//! - `PolicyEvaluator` and `UserInterface` cannot hold hardware/pool/Grant caps.
//! - Hardware MMIO regions and IRQs have exactly one owner; DMA requires IOMMU
//!   when enforced by the platform budget.
//! - Client endpoint badges are non-zero and unique per server/contract.
//! - Total reserved memory and object pools fit within platform RAM.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_TASKS: usize = 256;
pub const MAX_CAPABILITIES: usize = 4096;
pub const MAX_IPC_CONTRACTS: usize = 256;
pub const PAGE_SIZE: u64 = 4096;
pub const MAX_CSPACE_BITS: u8 = 20;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompError {
    UnsupportedSchemaVersion,
    InvalidIdentifier,
    InvalidDigest,
    InvalidBudget,
    DuplicateTask,
    UnknownTask,
    InvalidTaskLimits,
    DuplicateContract,
    UnknownContract,
    InvalidContract,
    ForbiddenCapability,
    ForbiddenGrantRight,
    DirectUntrustedIpc,
    DuplicateSlot,
    SlotOutOfBounds,
    MissingOrZeroBadge,
    DuplicateBadge,
    InvalidMmioRange,
    OverlappingMmioRange,
    DuplicateIrqOwner,
    MissingIommuDomain,
    UntypedDelegationCycle,
    MemoryBudgetExceeded,
    TooManyEntries,
    InvalidJson,
}

impl fmt::Display for CompError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for CompError {}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TaskRole {
    Bootstrap,
    Supervisor,
    Driver,
    CoreService,
    Broker,
    PolicyEvaluator,
    UserInterface,
    App,
    TellModule,
}

impl TaskRole {
    pub const fn is_untrusted_workload(self) -> bool {
        matches!(self, Self::App | Self::TellModule)
    }

    pub const fn is_hardware_forbidden(self) -> bool {
        matches!(
            self,
            Self::App | Self::TellModule | Self::PolicyEvaluator | Self::UserInterface
        )
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RestartPolicy {
    Never,
    OnFaultBounded { max_restarts: u32 },
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub name: String,
    pub role: TaskRole,
    pub binary_sha256: String,
    pub object_pool_bytes: u64,
    pub memory_max_bytes: u64,
    pub cspace_size_bits: u8,
    pub priority: u8,
    pub restart_policy: RestartPolicy,
    #[serde(default)]
    pub dma_capable: bool,
    #[serde(default)]
    pub iommu_domain_id: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CapKind {
    Endpoint,
    Notification,
    Untyped,
    Frame,
    DeviceMmio,
    IrqHandler,
    CNode,
    VSpace,
    AsidPool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum CapRight {
    Read,
    Write,
    Grant,
    GrantReply,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MmioRange {
    pub base_paddr: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CapGrant {
    pub id: String,
    pub from: String,
    pub to: String,
    pub slot: u32,
    pub kind: CapKind,
    pub rights: Vec<CapRight>,
    #[serde(default)]
    pub badge: Option<u64>,
    #[serde(default)]
    pub contract_id: Option<String>,
    #[serde(default)]
    pub mmio: Option<MmioRange>,
    #[serde(default)]
    pub irq: Option<u32>,
    #[serde(default = "default_true")]
    pub revocable: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IpcContract {
    pub id: String,
    pub version: u32,
    pub server: String,
    pub max_request_bytes: u32,
    pub max_response_bytes: u32,
    pub max_extra_caps: u8,
    pub rate_limit_per_sec: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlatformBudget {
    pub platform_id: String,
    pub total_ram_bytes: u64,
    pub kernel_reserved_bytes: u64,
    pub root_pool_max_bytes: u64,
    pub require_iommu_for_dma: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SystemComposition {
    pub schema_version: u32,
    pub platform: PlatformBudget,
    pub tasks: Vec<TaskSpec>,
    pub ipc_contracts: Vec<IpcContract>,
    pub capabilities: Vec<CapGrant>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CompositionReport {
    pub platform_id: String,
    pub task_count: usize,
    pub untrusted_task_count: usize,
    pub capability_count: usize,
    pub ipc_contract_count: usize,
    pub mmio_regions_assigned: usize,
    pub irqs_assigned: usize,
    pub total_allocated_bytes: u64,
    pub remaining_ram_bytes: u64,
}

fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn is_valid_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub const fn role_may_receive_cap(role: TaskRole, kind: CapKind, has_grant: bool) -> bool {
    if role.is_hardware_forbidden() {
        if has_grant {
            return false;
        }
        if matches!(
            kind,
            CapKind::Untyped | CapKind::DeviceMmio | CapKind::IrqHandler | CapKind::AsidPool
        ) {
            return false;
        }
    }
    if role.is_untrusted_workload() && matches!(kind, CapKind::CNode | CapKind::VSpace) {
        return false;
    }
    true
}

pub const fn ranges_overlap(start_a: u64, size_a: u64, start_b: u64, size_b: u64) -> bool {
    let Some(end_a) = start_a.checked_add(size_a) else {
        return true;
    };
    let Some(end_b) = start_b.checked_add(size_b) else {
        return true;
    };
    start_a < end_b && start_b < end_a
}

pub fn verify_composition_json(raw: &[u8]) -> Result<CompositionReport, CompError> {
    let comp: SystemComposition =
        serde_json::from_slice(raw).map_err(|_| CompError::InvalidJson)?;
    verify_composition(&comp)
}

pub fn verify_composition(comp: &SystemComposition) -> Result<CompositionReport, CompError> {
    if comp.schema_version != 1 {
        return Err(CompError::UnsupportedSchemaVersion);
    }
    if !is_valid_name(&comp.platform.platform_id)
        || comp.platform.total_ram_bytes == 0
        || comp.platform.kernel_reserved_bytes == 0
        || comp.platform.kernel_reserved_bytes >= comp.platform.total_ram_bytes
        || comp.platform.root_pool_max_bytes == 0
        || comp.platform.root_pool_max_bytes > comp.platform.total_ram_bytes
    {
        return Err(CompError::InvalidBudget);
    }
    if comp.tasks.is_empty()
        || comp.tasks.len() > MAX_TASKS
        || comp.capabilities.len() > MAX_CAPABILITIES
        || comp.ipc_contracts.len() > MAX_IPC_CONTRACTS
    {
        return Err(CompError::TooManyEntries);
    }

    let mut tasks: BTreeMap<&str, &TaskSpec> = BTreeMap::new();
    let mut total_allocated = comp.platform.kernel_reserved_bytes;
    let mut untrusted_count = 0_usize;

    for task in &comp.tasks {
        if !is_valid_name(&task.name) {
            return Err(CompError::InvalidIdentifier);
        }
        if !is_valid_sha256_hex(&task.binary_sha256) {
            return Err(CompError::InvalidDigest);
        }
        if task.cspace_size_bits == 0
            || task.cspace_size_bits > MAX_CSPACE_BITS
            || task.memory_max_bytes == 0
            || task.memory_max_bytes % PAGE_SIZE != 0
        {
            return Err(CompError::InvalidTaskLimits);
        }
        if task.dma_capable {
            if task.role != TaskRole::Driver {
                return Err(CompError::ForbiddenCapability);
            }
            if comp.platform.require_iommu_for_dma
                && !matches!(task.iommu_domain_id, Some(id) if id > 0)
            {
                return Err(CompError::MissingIommuDomain);
            }
        }
        if tasks.insert(task.name.as_str(), task).is_some() {
            return Err(CompError::DuplicateTask);
        }
        if task.role.is_untrusted_workload() {
            untrusted_count += 1;
        }
        total_allocated = total_allocated
            .checked_add(task.memory_max_bytes)
            .and_then(|v| v.checked_add(task.object_pool_bytes))
            .ok_or(CompError::MemoryBudgetExceeded)?;
        if total_allocated > comp.platform.total_ram_bytes {
            return Err(CompError::MemoryBudgetExceeded);
        }
    }

    let mut contracts: BTreeMap<&str, &IpcContract> = BTreeMap::new();
    for contract in &comp.ipc_contracts {
        if !is_valid_name(&contract.id) {
            return Err(CompError::InvalidIdentifier);
        }
        if contract.version == 0
            || contract.max_request_bytes == 0
            || contract.max_request_bytes > 65_536
            || contract.max_response_bytes > 65_536
            || contract.max_extra_caps > 4
            || contract.rate_limit_per_sec == 0
        {
            return Err(CompError::InvalidContract);
        }
        let Some(server_task) = tasks.get(contract.server.as_str()) else {
            return Err(CompError::UnknownTask);
        };
        if server_task.role.is_untrusted_workload() {
            return Err(CompError::ForbiddenCapability);
        }
        if contracts.insert(contract.id.as_str(), contract).is_some() {
            return Err(CompError::DuplicateContract);
        }
    }

    let mut used_slots: BTreeSet<(&str, u32)> = BTreeSet::new();
    let mut cap_ids: BTreeSet<&str> = BTreeSet::new();
    let mut mmio_ranges: Vec<MmioRange> = Vec::new();
    let mut irqs_seen: BTreeSet<u32> = BTreeSet::new();
    let mut server_badges: BTreeSet<(&str, u64)> = BTreeSet::new();
    let mut untyped_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for cap in &comp.capabilities {
        if !is_valid_name(&cap.id) || !cap_ids.insert(cap.id.as_str()) {
            return Err(CompError::InvalidIdentifier);
        }
        let from_task = tasks.get(cap.from.as_str()).ok_or(CompError::UnknownTask)?;
        let to_task = tasks.get(cap.to.as_str()).ok_or(CompError::UnknownTask)?;

        // Untrusted tasks must never speak directly to each other or delegate caps.
        if from_task.role.is_untrusted_workload() && to_task.role.is_untrusted_workload() {
            return Err(CompError::DirectUntrustedIpc);
        }
        if from_task.role.is_untrusted_workload() {
            return Err(CompError::ForbiddenCapability);
        }

        let max_slots = 1_u32 << to_task.cspace_size_bits;
        if cap.slot >= max_slots {
            return Err(CompError::SlotOutOfBounds);
        }
        if !used_slots.insert((cap.to.as_str(), cap.slot)) {
            return Err(CompError::DuplicateSlot);
        }

        let has_grant = cap
            .rights
            .iter()
            .any(|r| matches!(r, CapRight::Grant | CapRight::GrantReply));
        if !role_may_receive_cap(to_task.role, cap.kind, has_grant) {
            if has_grant && to_task.role.is_hardware_forbidden() {
                return Err(CompError::ForbiddenGrantRight);
            }
            return Err(CompError::ForbiddenCapability);
        }

        if cap.kind == CapKind::DeviceMmio {
            if to_task.role != TaskRole::Driver {
                return Err(CompError::ForbiddenCapability);
            }
            let range = cap.mmio.as_ref().ok_or(CompError::InvalidMmioRange)?;
            if range.size_bytes == 0
                || range.base_paddr % PAGE_SIZE != 0
                || range.size_bytes % PAGE_SIZE != 0
                || range.base_paddr.checked_add(range.size_bytes).is_none()
            {
                return Err(CompError::InvalidMmioRange);
            }
            if mmio_ranges.iter().any(|existing| {
                ranges_overlap(
                    existing.base_paddr,
                    existing.size_bytes,
                    range.base_paddr,
                    range.size_bytes,
                )
            }) {
                return Err(CompError::OverlappingMmioRange);
            }
            mmio_ranges.push(range.clone());
        } else if cap.mmio.is_some() {
            return Err(CompError::InvalidMmioRange);
        }

        if cap.kind == CapKind::IrqHandler {
            if to_task.role != TaskRole::Driver {
                return Err(CompError::ForbiddenCapability);
            }
            let irq = cap.irq.ok_or(CompError::DuplicateIrqOwner)?;
            if !irqs_seen.insert(irq) {
                return Err(CompError::DuplicateIrqOwner);
            }
        } else if cap.irq.is_some() {
            return Err(CompError::DuplicateIrqOwner);
        }

        if cap.kind == CapKind::Endpoint {
            if let Some(contract_id) = cap.contract_id.as_deref() {
                let contract = contracts
                    .get(contract_id)
                    .ok_or(CompError::UnknownContract)?;
                let is_send = cap.rights.contains(&CapRight::Write);
                let is_recv = cap.rights.contains(&CapRight::Read);
                let is_server = cap.to == contract.server;
                if is_recv && !is_server {
                    return Err(CompError::ForbiddenCapability);
                }
                if is_send && !is_server {
                    let badge = cap.badge.ok_or(CompError::MissingOrZeroBadge)?;
                    if badge == 0 {
                        return Err(CompError::MissingOrZeroBadge);
                    }
                    if !server_badges.insert((contract.id.as_str(), badge)) {
                        return Err(CompError::DuplicateBadge);
                    }
                }
            } else if to_task.role.is_untrusted_workload() {
                // Untrusted apps may only receive contract-bound broker endpoints.
                return Err(CompError::UnknownContract);
            }
        }

        if cap.kind == CapKind::Untyped {
            untyped_edges
                .entry(cap.from.as_str())
                .or_default()
                .push(cap.to.as_str());
        }
    }

    // Detect any cycle in Untyped memory-pool delegation using iterative DFS.
    let mut color: BTreeMap<&str, u8> = BTreeMap::new(); // 0=unvisited, 1=visiting, 2=done
    for start in tasks.keys().copied() {
        if color.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
        color.insert(start, 1);
        while let Some((node, idx)) = stack.last_mut() {
            let neighbors = untyped_edges.get(*node).map(Vec::as_slice).unwrap_or(&[]);
            if *idx < neighbors.len() {
                let next = neighbors[*idx];
                *idx += 1;
                match color.get(next).copied().unwrap_or(0) {
                    1 => return Err(CompError::UntypedDelegationCycle),
                    0 => {
                        color.insert(next, 1);
                        stack.push((next, 0));
                    }
                    _ => {}
                }
            } else {
                color.insert(*node, 2);
                stack.pop();
            }
        }
    }

    Ok(CompositionReport {
        platform_id: comp.platform.platform_id.clone(),
        task_count: comp.tasks.len(),
        untrusted_task_count: untrusted_count,
        capability_count: comp.capabilities.len(),
        ipc_contract_count: comp.ipc_contracts.len(),
        mmio_regions_assigned: mmio_ranges.len(),
        irqs_assigned: irqs_seen.len(),
        total_allocated_bytes: total_allocated,
        remaining_ram_bytes: comp.platform.total_ram_bytes - total_allocated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn base_composition() -> SystemComposition {
        SystemComposition {
            schema_version: 1,
            platform: PlatformBudget {
                platform_id: "qemu-arm-virt".to_owned(),
                total_ram_bytes: 256 * 1024 * 1024,
                kernel_reserved_bytes: 16 * 1024 * 1024,
                root_pool_max_bytes: 16 * 1024 * 1024,
                require_iommu_for_dma: true,
            },
            tasks: vec![
                TaskSpec {
                    name: "bootstrap".to_owned(),
                    role: TaskRole::Bootstrap,
                    binary_sha256: digest('1'),
                    object_pool_bytes: 16 * 1024 * 1024,
                    memory_max_bytes: 4 * 1024 * 1024,
                    cspace_size_bits: 12,
                    priority: 255,
                    restart_policy: RestartPolicy::Never,
                    dma_capable: false,
                    iommu_domain_id: None,
                },
                TaskSpec {
                    name: "console-drv".to_owned(),
                    role: TaskRole::Driver,
                    binary_sha256: digest('2'),
                    object_pool_bytes: 0,
                    memory_max_bytes: 2 * 1024 * 1024,
                    cspace_size_bits: 6,
                    priority: 200,
                    restart_policy: RestartPolicy::OnFaultBounded { max_restarts: 3 },
                    dma_capable: false,
                    iommu_domain_id: None,
                },
                TaskSpec {
                    name: "console-svc".to_owned(),
                    role: TaskRole::Broker,
                    binary_sha256: digest('3'),
                    object_pool_bytes: 0,
                    memory_max_bytes: 4 * 1024 * 1024,
                    cspace_size_bits: 6,
                    priority: 180,
                    restart_policy: RestartPolicy::OnFaultBounded { max_restarts: 3 },
                    dma_capable: false,
                    iommu_domain_id: None,
                },
                TaskSpec {
                    name: "app-demo".to_owned(),
                    role: TaskRole::App,
                    binary_sha256: digest('4'),
                    object_pool_bytes: 0,
                    memory_max_bytes: 4 * 1024 * 1024,
                    cspace_size_bits: 4,
                    priority: 100,
                    restart_policy: RestartPolicy::Never,
                    dma_capable: false,
                    iommu_domain_id: None,
                },
            ],
            ipc_contracts: vec![IpcContract {
                id: "console.v1".to_owned(),
                version: 1,
                server: "console-svc".to_owned(),
                max_request_bytes: 4096,
                max_response_bytes: 4096,
                max_extra_caps: 0,
                rate_limit_per_sec: 120,
            }],
            capabilities: vec![
                CapGrant {
                    id: "uart-mmio".to_owned(),
                    from: "bootstrap".to_owned(),
                    to: "console-drv".to_owned(),
                    slot: 1,
                    kind: CapKind::DeviceMmio,
                    rights: vec![CapRight::Read, CapRight::Write],
                    badge: None,
                    contract_id: None,
                    mmio: Some(MmioRange {
                        base_paddr: 0x0900_0000,
                        size_bytes: 4096,
                    }),
                    irq: None,
                    revocable: false,
                },
                CapGrant {
                    id: "app-console-ep".to_owned(),
                    from: "bootstrap".to_owned(),
                    to: "app-demo".to_owned(),
                    slot: 1,
                    kind: CapKind::Endpoint,
                    rights: vec![CapRight::Write],
                    badge: Some(0x201),
                    contract_id: Some("console.v1".to_owned()),
                    mmio: None,
                    irq: None,
                    revocable: true,
                },
            ],
        }
    }

    #[test]
    fn valid_composition_passes_and_violations_fail_closed() {
        let report = verify_composition(&base_composition()).unwrap();
        assert_eq!(report.task_count, 4);
        assert_eq!(report.untrusted_task_count, 1);

        let mut app_mmio = base_composition();
        app_mmio.capabilities.push(CapGrant {
            id: "bad-mmio".to_owned(),
            from: "bootstrap".to_owned(),
            to: "app-demo".to_owned(),
            slot: 2,
            kind: CapKind::DeviceMmio,
            rights: vec![CapRight::Read],
            badge: None,
            contract_id: None,
            mmio: Some(MmioRange {
                base_paddr: 0x0a00_0000,
                size_bytes: 4096,
            }),
            irq: None,
            revocable: false,
        });
        assert_eq!(
            verify_composition(&app_mmio),
            Err(CompError::ForbiddenCapability)
        );

        let mut grant_leak = base_composition();
        grant_leak.capabilities[1].rights.push(CapRight::Grant);
        assert_eq!(
            verify_composition(&grant_leak),
            Err(CompError::ForbiddenGrantRight)
        );

        let mut zero_badge = base_composition();
        zero_badge.capabilities[1].badge = Some(0);
        assert_eq!(
            verify_composition(&zero_badge),
            Err(CompError::MissingOrZeroBadge)
        );

        let mut cycle = base_composition();
        cycle.capabilities.push(CapGrant {
            id: "u1".to_owned(),
            from: "bootstrap".to_owned(),
            to: "console-svc".to_owned(),
            slot: 2,
            kind: CapKind::Untyped,
            rights: vec![CapRight::Write],
            badge: None,
            contract_id: None,
            mmio: None,
            irq: None,
            revocable: false,
        });
        cycle.capabilities.push(CapGrant {
            id: "u2".to_owned(),
            from: "console-svc".to_owned(),
            to: "bootstrap".to_owned(),
            slot: 2,
            kind: CapKind::Untyped,
            rights: vec![CapRight::Write],
            badge: None,
            contract_id: None,
            mmio: None,
            irq: None,
            revocable: false,
        });
        assert_eq!(
            verify_composition(&cycle),
            Err(CompError::UntypedDelegationCycle)
        );

        let mut dma_no_iommu = base_composition();
        dma_no_iommu.tasks[1].dma_capable = true;
        assert_eq!(
            verify_composition(&dma_no_iommu),
            Err(CompError::MissingIommuDomain)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn verify_role_isolation_and_mmio_overlap() {
        assert!(!role_may_receive_cap(
            TaskRole::App,
            CapKind::Untyped,
            false
        ));
        assert!(!role_may_receive_cap(
            TaskRole::App,
            CapKind::DeviceMmio,
            false
        ));
        assert!(!role_may_receive_cap(
            TaskRole::App,
            CapKind::IrqHandler,
            false
        ));
        assert!(!role_may_receive_cap(
            TaskRole::App,
            CapKind::Endpoint,
            true
        ));
        assert!(!role_may_receive_cap(
            TaskRole::TellModule,
            CapKind::CNode,
            false
        ));
        assert!(!role_may_receive_cap(
            TaskRole::PolicyEvaluator,
            CapKind::DeviceMmio,
            false
        ));
        assert!(!role_may_receive_cap(
            TaskRole::UserInterface,
            CapKind::Untyped,
            false
        ));

        let a: u64 = kani::any();
        let sa: u64 = kani::any();
        let b: u64 = kani::any();
        let sb: u64 = kani::any();
        if a.checked_add(sa).is_none() || b.checked_add(sb).is_none() {
            assert!(ranges_overlap(a, sa, b, sb));
        }
    }
}
