#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const UART_TX_LABEL: sel4::Word = 0x10;
const CONSOLE_WRITE_LABEL: sel4::Word = 0x20;
const AUDIT_LOG_LABEL: sel4::Word = 0x30;
const BADGE_TUI: sel4::Word = 1025;
const BADGE_APP: sel4::Word = 1026;
const AUDIT_CODE_CONSOLE_OK: sel4::Word = 1;
const AUDIT_CODE_CONSOLE_DENY: sel4::Word = 2;

fn main() -> ! {
    let uart_ep = sel4::cap::Endpoint::from_bits(1);
    let console_ep = sel4::cap::Endpoint::from_bits(2);
    let audit_ep = sel4::cap::Endpoint::from_bits(3);
    let tui_ack_ntfn = sel4::cap::Notification::from_bits(4);

    let mut tui_count: u32 = 0;
    let mut app_count: u32 = 0;

    sel4::debug_println!("STEP5_TASK_READY|role=console-broker");
    loop {
        let (info, badge) = console_ep.recv(());
        if info.label() != CONSOLE_WRITE_LABEL || info.extra_caps() != 0 || info.length() != 1 {
            sel4::debug_println!(
                "STEP5_CONSOLE_DENY|badge={}|reason=bad_frame",
                badge
            );
            send_audit(audit_ep, AUDIT_CODE_CONSOLE_DENY, badge);
            continue;
        }
        let word = sel4::with_ipc_buffer(|buf| buf.msg_regs()[0]);
        let allowed = match badge {
            BADGE_TUI => {
                tui_count = tui_count.saturating_add(1);
                tui_count <= 4
            }
            BADGE_APP => {
                app_count = app_count.saturating_add(1);
                app_count <= 2
            }
            _ => false,
        };
        if !allowed {
            sel4::debug_println!(
                "STEP5_CONSOLE_DENY|badge={}|reason=rate_or_badge|word={:#x}",
                badge,
                word
            );
            send_audit(audit_ep, AUDIT_CODE_CONSOLE_DENY, badge);
            continue;
        }
        sel4::debug_println!("STEP5_CONSOLE_ALLOW|badge={}|word={:#x}", badge, word);
        sel4::with_ipc_buffer_mut(|buf| {
            buf.msg_regs_mut()[0] = badge;
            buf.msg_regs_mut()[1] = word;
        });
        uart_ep.send(sel4::MessageInfo::new(UART_TX_LABEL, 0, 0, 2));
        send_audit(audit_ep, AUDIT_CODE_CONSOLE_OK, word);
        if badge == BADGE_TUI {
            tui_ack_ntfn.signal();
        }
    }
}

fn send_audit(audit_ep: sel4::cap::Endpoint, code: sel4::Word, value: sel4::Word) {
    sel4::with_ipc_buffer_mut(|buf| {
        buf.msg_regs_mut()[0] = code;
        buf.msg_regs_mut()[1] = value;
    });
    audit_ep.send(sel4::MessageInfo::new(AUDIT_LOG_LABEL, 0, 0, 2));
}
