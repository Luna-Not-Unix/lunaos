#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const UART_TX_LABEL: sel4::Word = 0x10;
const BADGE_CONSOLE_TO_UART: sel4::Word = 257;

fn main() -> ! {
    let endpoint = sel4::cap::Endpoint::from_bits(1);
    sel4::debug_println!("STEP5_TASK_READY|role=uart-driver");
    loop {
        let (info, badge) = endpoint.recv(());
        if badge != BADGE_CONSOLE_TO_UART
            || info.label() != UART_TX_LABEL
            || info.extra_caps() != 0
            || info.length() != 2
        {
            sel4::debug_println!(
                "STEP5_UART_REJECTED|badge={}|label={}|len={}|extra_caps={}",
                badge,
                info.label(),
                info.length(),
                info.extra_caps()
            );
            continue;
        }
        let (client_badge, word) =
            sel4::with_ipc_buffer(|buf| (buf.msg_regs()[0], buf.msg_regs()[1]));
        sel4::debug_println!(
            "STEP5_UART_TX|src_badge={}|client_badge={}|word={:#x}",
            badge,
            client_badge,
            word
        );
    }
}
