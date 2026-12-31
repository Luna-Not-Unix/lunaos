#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const POLICY_EVAL_LABEL: sel4::Word = 0x40;
const BADGE_SUPERVISOR: sel4::Word = 513;
const REQ_CONSOLE_V1: sel4::Word = 1;
const REQ_DEVICE_MMIO: sel4::Word = 2;
const REQ_UNTYPED: sel4::Word = 3;
const REQ_IRQ_HANDLER: sel4::Word = 4;

fn main() -> ! {
    let endpoint = sel4::cap::Endpoint::from_bits(1);
    sel4::debug_println!("STEP5_TASK_READY|role=policy-evaluator");
    loop {
        let (info, badge) = endpoint.recv(());
        if badge != BADGE_SUPERVISOR
            || info.label() != POLICY_EVAL_LABEL
            || info.extra_caps() != 0
            || info.length() != 1
        {
            sel4::debug_println!(
                "STEP5_POLICY_DECISION|badge={}|req=invalid|allow=0",
                badge
            );
            continue;
        }
        let req = sel4::with_ipc_buffer(|buf| buf.msg_regs()[0]);
        let (name, allow) = match req {
            REQ_CONSOLE_V1 => ("console_v1", 1),
            REQ_DEVICE_MMIO => ("device_mmio", 0),
            REQ_UNTYPED => ("untyped", 0),
            REQ_IRQ_HANDLER => ("irq_handler", 0),
            _ => ("unknown", 0),
        };
        sel4::debug_println!(
            "STEP5_POLICY_DECISION|badge={}|req={}|allow={}",
            badge,
            name,
            allow
        );
    }
}
