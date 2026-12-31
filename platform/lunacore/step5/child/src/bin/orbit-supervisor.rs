#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const AUDIT_LOG_LABEL: sel4::Word = 0x30;
const POLICY_EVAL_LABEL: sel4::Word = 0x40;
const AUDIT_CODE_SUPERVISOR_INIT: sel4::Word = 10;
const AUDIT_CODE_POLICY_CHECK: sel4::Word = 11;

fn main() -> ! {
    let policy_ep = sel4::cap::Endpoint::from_bits(1);
    let audit_ep = sel4::cap::Endpoint::from_bits(2);
    let self_cnode = sel4::cap::CNode::from_bits(4).absolute_cptr_for_self();
    let pool = sel4::cap::Untyped::from_bits(5);
    let done = sel4::cap::Notification::from_bits(6);

    // Prove supervisor owns its delegated bounded Untyped pool (64 KiB) by retyping one Endpoint.
    pool.untyped_retype(&sel4::ObjectBlueprint::Endpoint, &self_cnode, 11, 1)
        .expect("supervisor bounded retype failed");
    sel4::debug_println!("STEP5_SUPERVISOR_POOL_OK|retyped_slot=11");

    // Emit supervisor startup audit record.
    sel4::with_ipc_buffer_mut(|buf| {
        buf.msg_regs_mut()[0] = AUDIT_CODE_SUPERVISOR_INIT;
        buf.msg_regs_mut()[1] = 1;
    });
    audit_ep.send(sel4::MessageInfo::new(AUDIT_LOG_LABEL, 0, 0, 2));

    // Evaluate default-deny policy decisions for console_v1 (allow), device_mmio (deny), untyped (deny), irq (deny).
    for req in [1 as sel4::Word, 2, 3, 4] {
        sel4::with_ipc_buffer_mut(|buf| {
            buf.msg_regs_mut()[0] = req;
        });
        policy_ep.send(sel4::MessageInfo::new(POLICY_EVAL_LABEL, 0, 0, 1));
        sel4::with_ipc_buffer_mut(|buf| {
            buf.msg_regs_mut()[0] = AUDIT_CODE_POLICY_CHECK;
            buf.msg_regs_mut()[1] = req;
        });
        audit_ep.send(sel4::MessageInfo::new(AUDIT_LOG_LABEL, 0, 0, 2));
    }

    sel4::debug_println!("STEP5_TASK_READY|role=orbit-supervisor");
    done.signal();
    loop {
        sel4::r#yield();
    }
}
