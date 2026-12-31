#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const CONSOLE_WRITE_LABEL: sel4::Word = 0x20;
const AUDIT_HEAD_LABEL: sel4::Word = 0x31;

fn main() -> ! {
    let console_ep = sel4::cap::Endpoint::from_bits(1);
    let audit_ep = sel4::cap::Endpoint::from_bits(2);
    let tui_ack_ntfn = sel4::cap::Notification::from_bits(3);

    // Send a benign banner message through the console broker and wait until
    // both uart-driver and audit-service have received their forwarded IPCs.
    sel4::with_ipc_buffer_mut(|buf| {
        buf.msg_regs_mut()[0] = 0x5455_495f_4f4b; // "TUI_OK"
    });
    console_ep.send(sel4::MessageInfo::new(CONSOLE_WRITE_LABEL, 0, 0, 1));
    let _ = tui_ack_ntfn.wait();
    sel4::debug_println!("STEP5_TUI_OK");

    // Request current audit hash-chain head (read-only query).
    audit_ep.send(sel4::MessageInfo::new(AUDIT_HEAD_LABEL, 0, 0, 0));

    loop {
        sel4::r#yield();
    }
}
