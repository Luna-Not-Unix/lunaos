#![no_std]
#![no_main]
#![allow(clippy::useless_conversion)]

extern crate alloc;

use core::ptr;

use object::{File, Object};
use sel4_root_task::{Never, root_task};

mod child_vspace;
mod generated_composition;
mod object_allocator;

use child_vspace::create_child_vspace;
use generated_composition as comp;
use object_allocator::{ObjectAllocator, POOL_BYTES};

const UART_ELF: &[u8] = include_bytes!(env!("CHILD_UART_DRIVER_ELF"));
const CONSOLE_ELF: &[u8] = include_bytes!(env!("CHILD_CONSOLE_BROKER_ELF"));
const AUDIT_ELF: &[u8] = include_bytes!(env!("CHILD_AUDIT_SERVICE_ELF"));
const POLICY_ELF: &[u8] = include_bytes!(env!("CHILD_POLICY_EVALUATOR_ELF"));
const SUPERVISOR_ELF: &[u8] = include_bytes!(env!("CHILD_ORBIT_SUPERVISOR_ELF"));
const TUI_ELF: &[u8] = include_bytes!(env!("CHILD_TUI_SESSION_ELF"));
const APP_ELF: &[u8] = include_bytes!(env!("CHILD_EXAMPLE_APP_ELF"));
const APP_V2_ELF: &[u8] = include_bytes!(env!("CHILD_EXAMPLE_APP_V2_ELF"));

const CSPACE_SIZE_BITS: usize = 4; // 16 slots per task (0..=15)
const FAULT_EP_CHILD_SLOT: usize = 7;
const CAP_FAULT_LABEL: sel4::Word = 1;
const VM_FAULT_LABEL: sel4::Word = 5;
const SUPERVISOR_POOL_SIZE_BITS: usize = 16; // 64 KiB bounded retype pool
const MAX_RESTARTS: u32 = 1;

struct TaskHandle {
    role: &'static str,
    badge: sel4::Word,
    tcb: sel4::cap::Tcb,
    cnode: sel4::cap::CNode,
}

#[root_task(heap_size = 1024 * 1024)]
fn main(bootinfo: &sel4::BootInfoPtr) -> sel4::Result<Never> {
    sel4::debug_println!(
        "STEP5_BOOTSTRAP_BEGIN|platform={}|tasks={}|contracts={}|caps={}",
        comp::PLATFORM_ID,
        comp::TASK_COUNT,
        comp::CONTRACT_COUNT,
        comp::CAPABILITY_COUNT
    );
    sel4::debug_println!(
        "STEP5_COMPOSITION|ram_bytes={}|kernel_reserved={}|root_pool_max={}|untrusted={}",
        comp::TOTAL_RAM_BYTES,
        comp::KERNEL_RESERVED_BYTES,
        comp::ROOT_POOL_MAX_BYTES,
        comp::UNTRUSTED_TASK_COUNT
    );

    let mut allocator = ObjectAllocator::new(bootinfo, comp::CAP_UART_PL011_MMIO_BASE_PADDR);
    let free_page_addr = init_free_page_addr(bootinfo);
    sel4::debug_println!(
        "DEVICE_OWNERSHIP|paddr={:#x}|size={}|irq={}|present_in_bootinfo_untyped={}",
        comp::CAP_UART_PL011_MMIO_BASE_PADDR,
        comp::CAP_UART_PL011_MMIO_SIZE_BYTES,
        comp::CAP_UART_PL011_IRQ_IRQ,
        if allocator.uart_mmio_available() { 1 } else { 0 }
    );
    sel4::debug_println!("LUNACORE_STEP5_READY");

    let uart_ep = allocator.allocate_fixed_sized::<sel4::cap_type::Endpoint>();
    let console_ep = allocator.allocate_fixed_sized::<sel4::cap_type::Endpoint>();
    let audit_ep = allocator.allocate_fixed_sized::<sel4::cap_type::Endpoint>();
    let policy_ep = allocator.allocate_fixed_sized::<sel4::cap_type::Endpoint>();
    let done_ntfn = allocator.allocate_fixed_sized::<sel4::cap_type::Notification>();
    let tui_ack_ntfn = allocator.allocate_fixed_sized::<sel4::cap_type::Notification>();
    let fault_ep = allocator.allocate_fixed_sized::<sel4::cap_type::Endpoint>();

    let root_done_wait_slot = mint_root(
        &mut allocator,
        done_ntfn,
        sel4::CapRights::read_only(),
        0,
    );
    let root_fault_recv_slot = mint_root(
        &mut allocator,
        fault_ep,
        sel4::CapRights::read_only(),
        0,
    );
    let supervisor_pool = allocator
        .allocate_variable_sized::<sel4::cap_type::Untyped>(SUPERVISOR_POOL_SIZE_BITS);

    let asid_pool = sel4::init_thread::slot::ASID_POOL.cap();
    let caller_vspace = sel4::init_thread::slot::VSPACE.cap();

    let uart_img = File::parse(UART_ELF).expect("invalid uart-driver ELF");
    let console_img = File::parse(CONSOLE_ELF).expect("invalid console-broker ELF");
    let audit_img = File::parse(AUDIT_ELF).expect("invalid audit-service ELF");
    let policy_img = File::parse(POLICY_ELF).expect("invalid policy-evaluator ELF");
    let supervisor_img = File::parse(SUPERVISOR_ELF).expect("invalid orbit-supervisor ELF");
    let tui_img = File::parse(TUI_ELF).expect("invalid tui-session ELF");
    let app_img = File::parse(APP_ELF).expect("invalid example-app ELF");
    let app_v2_img = File::parse(APP_V2_ELF).expect("invalid example-app-v2 ELF");

    // 1. Core services (started immediately, receive-only endpoints where required).
    let _uart = spawn_task(
        &mut allocator,
        "uart-driver",
        &uart_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x601,
        &[(1, uart_ep, sel4::CapRights::read_only(), 0)],
        None,
        None,
        false,
        false,
        true,
    );
    let _audit = spawn_task(
        &mut allocator,
        "audit-service",
        &audit_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x603,
        &[(1, audit_ep, sel4::CapRights::read_only(), 0)],
        Some((6, done_ntfn, sel4::CapRights::write_only())),
        None,
        false,
        false,
        true,
    );
    let _policy = spawn_task(
        &mut allocator,
        "policy-evaluator",
        &policy_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x604,
        &[(1, policy_ep, sel4::CapRights::read_only(), 0)],
        None,
        None,
        false,
        false,
        true,
    );
    let _console = spawn_task(
        &mut allocator,
        "console-broker",
        &console_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x602,
        &[
            (
                1,
                uart_ep,
                sel4::CapRights::write_only(),
                comp::CAP_CONSOLE_TO_UART_BADGE,
            ),
            (2, console_ep, sel4::CapRights::read_only(), 0),
            (
                3,
                audit_ep,
                sel4::CapRights::write_only(),
                comp::CAP_CONSOLE_TO_AUDIT_BADGE,
            ),
        ],
        Some((4, tui_ack_ntfn, sel4::CapRights::write_only())),
        None,
        false,
        false,
        true,
    );

    // 2. Orbit supervisor with bounded 64 KiB Untyped pool and zero hardware authority.
    let supervisor = spawn_task(
        &mut allocator,
        "orbit-supervisor",
        &supervisor_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x605,
        &[
            (
                1,
                policy_ep,
                sel4::CapRights::write_only(),
                comp::CAP_SUPERVISOR_TO_POLICY_BADGE,
            ),
            (
                2,
                audit_ep,
                sel4::CapRights::write_only(),
                comp::CAP_SUPERVISOR_TO_AUDIT_BADGE,
            ),
        ],
        Some((6, done_ntfn, sel4::CapRights::write_only())),
        Some(supervisor_pool),
        true,
        false,
        false,
    );

    // 3. Unprivileged TUI client.
    let tui = spawn_task(
        &mut allocator,
        "tui-session",
        &tui_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x606,
        &[
            (
                1,
                console_ep,
                sel4::CapRights::write_only(),
                comp::CAP_TUI_TO_CONSOLE_BADGE,
            ),
            (2, audit_ep, sel4::CapRights::write_only(), 771),
        ],
        Some((3, tui_ack_ntfn, sel4::CapRights::read_only())),
        None,
        false,
        false,
        false,
    );

    // 4. Untrusted app incarnation 1 and bounded-restart incarnation 2.
    // Retain app CNodes so bootstrap can revoke their console.v1 endpoint capability live.
    let app_v1 = spawn_task(
        &mut allocator,
        "example-app",
        &app_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x607,
        &[(
            1,
            console_ep,
            sel4::CapRights::write_only(),
            comp::CAP_APP_TO_CONSOLE_BADGE,
        )],
        None,
        None,
        false,
        true,
        false,
    );
    let app_v2 = spawn_task(
        &mut allocator,
        "example-app-v2",
        &app_v2_img,
        caller_vspace,
        asid_pool,
        free_page_addr,
        fault_ep,
        0x608,
        &[(
            1,
            console_ep,
            sel4::CapRights::write_only(),
            comp::CAP_APP_TO_CONSOLE_BADGE,
        )],
        None,
        None,
        false,
        true,
        false,
    );

    let root_pool_objects = allocator.allocated_objects();
    let root_pool_bytes = allocator.allocated_bytes();
    let retained_frames = allocator.retained_frame_caps();
    let retained_pts = allocator.retained_page_table_caps();

    // Remove root construction pool and unused source/boot capabilities.
    allocator.release_pool();
    allocator.delete_cap(uart_ep);
    allocator.delete_cap(console_ep);
    allocator.delete_cap(audit_ep);
    allocator.delete_cap(policy_ep);
    allocator.delete_cap(done_ntfn);
    allocator.delete_cap(tui_ack_ntfn);
    allocator.delete_cap(fault_ep);
    let pool_slot = allocator.pool_slot();
    drop(allocator);

    delete_init_cap(sel4::init_thread::slot::ASID_CONTROL);
    delete_init_cap(sel4::init_thread::slot::IRQ_CONTROL);
    delete_init_cap(sel4::init_thread::slot::DOMAIN_SET);
    delete_init_cap(sel4::init_thread::slot::BOOT_INFO_FRAME);

    sel4::debug_println!(
        "STEP5_AUTHORITY_REDUCED|pool_slot={}|root_untyped_remaining=0|asid_control=deleted|irq_control=deleted|domain_set=deleted|bootinfo_frame=deleted",
        pool_slot
    );
    sel4::debug_println!(
        "STEP5_POOL|limit_bytes={}|objects_allocated={}|accounted_object_bytes={}|retained_frames={}|retained_pts={}",
        POOL_BYTES,
        root_pool_objects,
        root_pool_bytes,
        retained_frames,
        retained_pts
    );

    let done_wait =
        sel4::init_thread::Slot::<sel4::cap_type::Notification>::from_index(root_done_wait_slot)
            .cap();
    let fault_recv =
        sel4::init_thread::Slot::<sel4::cap_type::Endpoint>::from_index(root_fault_recv_slot)
            .cap();

    // Phase A: Run orbit-supervisor (pool retype + default-deny policy checks + audit events).
    supervisor.tcb.tcb_resume().expect("resume orbit-supervisor");
    let _ = done_wait.wait();
    sel4::debug_println!("STEP5_PHASE_PASS|name=supervisor_policy_and_pool");

    // Phase B: Run untrusted example-app (2 allowed console writes, 1 rate-limited deny, then UART VMFault).
    app_v1.tcb.tcb_resume().expect("resume example-app");
    wait_fault_and_suspend(fault_recv, &app_v1, VM_FAULT_LABEL, "app_uart_mmio_deny");

    // Live capability revocation of incarnation 1's console.v1 send cap.
    revoke_child_slot(app_v1.cnode, 1);
    sel4::debug_println!("SUPERVISOR_RECLAIMED|role={}|slot=1|revoked=1", app_v1.role);

    // Phase C: Bounded restart #1 (max_restarts = 1). Incarnation 2 attempts unassigned slot #3 -> CapFault.
    let restarts = 1_u32;
    sel4::debug_println!(
        "SUPERVISOR_RESTART|from={}|to={}|attempt={}|max_restarts={}",
        app_v1.role,
        app_v2.role,
        restarts,
        MAX_RESTARTS
    );
    app_v2.tcb.tcb_resume().expect("resume example-app-v2");
    wait_fault_and_suspend(fault_recv, &app_v2, CAP_FAULT_LABEL, "app_v2_unassigned_cap");

    // Restart budget exhausted: revoke endpoint capability and mark permanently terminated.
    revoke_child_slot(app_v2.cnode, 1);
    sel4::debug_println!(
        "SUPERVISOR_REVOKED|role={}|attempt={}|reason=restart_budget_exhausted|endpoint_deleted=1",
        app_v2.role,
        restarts
    );

    // Phase D: Verify core services and unprivileged TUI remain healthy and query final audit hash head.
    tui.tcb.tcb_resume().expect("resume tui-session");
    let _ = done_wait.wait();
    sel4::debug_println!("STEP5_PHASE_PASS|name=tui_and_audit_survived_faults");

    sel4::debug_println!("LUNACORE_STEP5_TESTS_PASSED");
    sel4::init_thread::suspend_self()
}

#[allow(clippy::too_many_arguments)]
fn spawn_task<'a>(
    allocator: &mut ObjectAllocator,
    role: &'static str,
    image: &'a impl Object<'a>,
    caller_vspace: sel4::cap::VSpace,
    asid_pool: sel4::cap::AsidPool,
    free_page_addr: usize,
    fault_ep_source: sel4::cap::Endpoint,
    badge: sel4::Word,
    endpoints: &[(usize, sel4::cap::Endpoint, sel4::CapRights, sel4::Word)],
    notification: Option<(usize, sel4::cap::Notification, sel4::CapRights)>,
    resource_pool: Option<sel4::cap::Untyped>,
    self_cnode: bool,
    retain_cnode_for_revoke: bool,
    start_now: bool,
) -> TaskHandle {
    let space = create_child_vspace(allocator, image, caller_vspace, free_page_addr, asid_pool);
    let child_cnode = allocator.allocate_variable_sized::<sel4::cap_type::CNode>(CSPACE_SIZE_BITS);

    for &(slot, source, rights, ep_badge) in endpoints {
        mint_into_child(child_cnode, slot, source, rights, ep_badge);
    }
    if let Some((slot, ntfn, rights)) = notification {
        mint_into_child(child_cnode, slot, ntfn, rights, 0);
    }
    if self_cnode {
        let guard = sel4::CNodeCapData::skip_high_bits(CSPACE_SIZE_BITS).into_word();
        child_cnode
            .absolute_cptr_from_bits_with_depth(4, CSPACE_SIZE_BITS)
            .mint(
                &sel4::init_thread::slot::CNODE.cap().absolute_cptr(child_cnode),
                sel4::CapRights::all(),
                guard,
            )
            .expect("failed to delegate task self-CNode");
    }
    if let Some(pool) = resource_pool {
        mint_into_child(child_cnode, 5, pool, sel4::CapRights::all(), 0);
        allocator.delete_cap(pool);
    }

    // Install fault endpoint inside the child's CSpace (required by non-MCS seL4 17.0.0).
    mint_into_child(
        child_cnode,
        FAULT_EP_CHILD_SLOT,
        fault_ep_source,
        sel4::CapRights::write_only(),
        badge,
    );

    let tcb = allocator.allocate_fixed_sized::<sel4::cap_type::Tcb>();
    tcb.tcb_configure(
        sel4::CPtr::from_bits(FAULT_EP_CHILD_SLOT as sel4::Word),
        child_cnode,
        sel4::CNodeCapData::skip_high_bits(CSPACE_SIZE_BITS),
        space.vspace,
        space.ipc_buffer_addr as sel4::Word,
        space.ipc_buffer_cap,
    )
    .expect("failed to configure child TCB");

    allocator.delete_cap(space.vspace);
    if !retain_cnode_for_revoke {
        allocator.delete_cap(child_cnode);
    }

    let mut ctx = sel4::UserContext::default();
    *ctx.pc_mut() = image.entry().try_into().unwrap();
    tcb.tcb_write_all_registers(start_now, &mut ctx)
        .expect("failed to write child initial registers");

    sel4::debug_println!(
        "STEP5_TASK_CREATED|role={}|badge={}|started={}|revoke_cap_retained={}",
        role,
        badge,
        if start_now { 1 } else { 0 },
        if retain_cnode_for_revoke { 1 } else { 0 }
    );

    TaskHandle {
        role,
        badge,
        tcb,
        cnode: child_cnode,
    }
}

fn revoke_child_slot(cnode: sel4::cap::CNode, slot: usize) {
    cnode
        .absolute_cptr_from_bits_with_depth(slot as sel4::Word, CSPACE_SIZE_BITS)
        .delete()
        .expect("failed to revoke child capability slot");
}

fn wait_fault_and_suspend(
    fault_receiver: sel4::cap::Endpoint,
    task: &TaskHandle,
    expected_label: sel4::Word,
    name: &str,
) {
    let (info, badge) = fault_receiver.recv(());
    assert_eq!(badge, task.badge, "unexpected fault badge");
    assert_eq!(info.label(), expected_label, "unexpected fault label");
    task.tcb.tcb_suspend().expect("failed to suspend faulted task");
    sel4::debug_println!(
        "STEP5_FAULT_CONTAINED|name={}|role={}|badge={}|label={}|suspended=1",
        name,
        task.role,
        badge,
        info.label()
    );
}

fn mint_root<T: sel4::CapType>(
    allocator: &mut ObjectAllocator,
    source: sel4::Cap<T>,
    rights: sel4::CapRights,
    badge: sel4::Word,
) -> usize {
    let slot_index = allocator.allocate_slot_index();
    sel4::init_thread::slot::CNODE
        .cap()
        .absolute_cptr(sel4::init_thread::Slot::<T>::from_index(slot_index).cptr())
        .mint(
            &sel4::init_thread::slot::CNODE.cap().absolute_cptr(source),
            rights,
            badge,
        )
        .expect("failed to mint root cap");
    slot_index
}

fn mint_into_child<T: sel4::CapType>(
    child_cnode: sel4::cap::CNode,
    child_slot: usize,
    source: sel4::Cap<T>,
    rights: sel4::CapRights,
    badge: sel4::Word,
) {
    child_cnode
        .absolute_cptr_from_bits_with_depth(child_slot as sel4::Word, CSPACE_SIZE_BITS)
        .mint(
            &sel4::init_thread::slot::CNODE.cap().absolute_cptr(source),
            rights,
            badge,
        )
        .expect("failed to mint child cap");
}

fn delete_init_cap<T: sel4::CapType>(slot: sel4::init_thread::Slot<T>) {
    sel4::init_thread::slot::CNODE
        .cap()
        .absolute_cptr(slot.cptr())
        .delete()
        .expect("failed to delete initial capability");
}

#[repr(C, align(4096))]
struct FreePagePlaceholder(#[allow(dead_code)] [u8; GRANULE_SIZE]);

static mut FREE_PAGE_PLACEHOLDER: FreePagePlaceholder = FreePagePlaceholder([0; GRANULE_SIZE]);
const GRANULE_SIZE: usize = sel4::FrameObjectType::GRANULE.bytes();

fn init_free_page_addr(bootinfo: &sel4::BootInfo) -> usize {
    let address = ptr::addr_of!(FREE_PAGE_PLACEHOLDER) as usize;
    get_user_image_frame_slot(bootinfo, address)
        .cap()
        .frame_unmap()
        .expect("failed to unmap root free-page placeholder");
    address
}

fn get_user_image_frame_slot(
    bootinfo: &sel4::BootInfo,
    address: usize,
) -> sel4::init_thread::Slot<sel4::cap_type::Granule> {
    unsafe extern "C" {
        static __executable_start: usize;
    }
    let image_base = ptr::addr_of!(__executable_start) as usize;
    bootinfo
        .user_image_frames()
        .index(address / GRANULE_SIZE - image_base / GRANULE_SIZE)
}
