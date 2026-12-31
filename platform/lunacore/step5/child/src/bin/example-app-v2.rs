#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;

fn main() -> ! {
    // Bounded restart incarnation #2: slot 3 is unassigned and must trigger a kernel CapFault.
    sel4::cap::Endpoint::from_bits(3).send(sel4::MessageInfo::new(0x99, 0, 0, 0));
    sel4::debug_println!("STEP5_UNEXPECTED|app_v2_unassigned_cap_succeeded");
    loop {
        sel4::r#yield();
    }
}
