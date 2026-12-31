#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

const CONSOLE_WRITE_LABEL: sel4::Word = 0x20;

fn main() -> ! {
    let console_ep = sel4::cap::Endpoint::from_bits(1);

    // 1. Two permitted messages (within console-broker rate limit of 2).
    for msg in [0x4150_5031_u64, 0x4150_5032_u64] {
        sel4::with_ipc_buffer_mut(|buf| {
            buf.msg_regs_mut()[0] = msg as sel4::Word;
        });
        console_ep.send(sel4::MessageInfo::new(CONSOLE_WRITE_LABEL, 0, 0, 1));
    }

    // 2. Third message exceeds rate limit and must be denied and audited.
    sel4::with_ipc_buffer_mut(|buf| {
        buf.msg_regs_mut()[0] = 0x4150_5033_u64;
    });
    console_ep.send(sel4::MessageInfo::new(CONSOLE_WRITE_LABEL, 0, 0, 1));

    // 3. Direct hardware UART access (0x0900_0000) must trigger a kernel VMFault.
    let val = unsafe { core::ptr::read_volatile(0x0900_0000usize as *const u32) };
    sel4::debug_println!("STEP5_UNEXPECTED|app_read_uart_mmio|val={:#x}", val);
    loop {
        sel4::r#yield();
    }
}
