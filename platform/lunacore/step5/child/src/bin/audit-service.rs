#![no_std]
#![no_main]
#[path = "../runtime.rs"]
mod runtime;
#[path = "../sha256.rs"]
mod sha256;

const AUDIT_LOG_LABEL: sel4::Word = 0x30;
const AUDIT_HEAD_LABEL: sel4::Word = 0x31;
const BADGE_SUPERVISOR: sel4::Word = 769;
const BADGE_CONSOLE: sel4::Word = 770;
const BADGE_TUI: sel4::Word = 771;
const AUDIT_DOMAIN: &[u8] = b"LUNAOS-STEP5-AUDIT\0";

// NIST FIPS 180-4 SHA-256("abc")
const NIST_ABC: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

fn main() -> ! {
    let observed = sha256::digest(b"abc");
    if observed != NIST_ABC {
        sel4::debug_println!("STEP5_UNEXPECTED|sha256_selftest_failed");
        loop {
            sel4::r#yield();
        }
    }
    sel4::debug_println!("STEP5_AUDIT_SELFTEST_OK");

    let endpoint = sel4::cap::Endpoint::from_bits(1);
    let done = sel4::cap::Notification::from_bits(6);
    let mut seq: u64 = 0;
    let mut head = [0u8; 32];

    sel4::debug_println!("STEP5_TASK_READY|role=audit-service");
    loop {
        let (info, badge) = endpoint.recv(());
        if info.extra_caps() != 0 {
            sel4::debug_println!("STEP5_AUDIT_REJECTED|badge={}|reason=extra_caps", badge);
            continue;
        }
        if info.label() == AUDIT_HEAD_LABEL && badge == BADGE_TUI && info.length() == 0 {
            print_hex_head("STEP5_AUDIT_HEAD", seq, &head);
            done.signal();
            continue;
        }
        if info.label() != AUDIT_LOG_LABEL
            || info.length() != 2
            || (badge != BADGE_SUPERVISOR && badge != BADGE_CONSOLE)
        {
            sel4::debug_println!(
                "STEP5_AUDIT_REJECTED|badge={}|label={}|len={}",
                badge,
                info.label(),
                info.length()
            );
            continue;
        }
        let (code, value) = sel4::with_ipc_buffer(|buf| (buf.msg_regs()[0], buf.msg_regs()[1]));
        seq = seq.saturating_add(1);
        let mut h = sha256::Sha256::new();
        h.update(AUDIT_DOMAIN);
        h.update(&head);
        h.update(&seq.to_be_bytes());
        h.update(&(badge as u64).to_be_bytes());
        h.update(&(code as u64).to_be_bytes());
        h.update(&(value as u64).to_be_bytes());
        head = h.finalize();
        print_hex_event(seq, badge, code, value, &head);
    }
}

fn hex_char(n: u8) -> u8 {
    match n {
        0..=9 => b'0' + n,
        _ => b'a' + (n - 10),
    }
}

fn format_hex(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = hex_char(b >> 4);
        out[i * 2 + 1] = hex_char(b & 0x0f);
    }
    out
}

fn print_hex_head(tag: &str, seq: u64, digest: &[u8; 32]) {
    let hex_buf = format_hex(digest);
    let hex_str = core::str::from_utf8(&hex_buf).unwrap();
    sel4::debug_println!("{}|seq={}|hash={}", tag, seq, hex_str);
}

fn print_hex_event(
    seq: u64,
    badge: sel4::Word,
    code: sel4::Word,
    value: sel4::Word,
    digest: &[u8; 32],
) {
    let hex_buf = format_hex(digest);
    let hex_str = core::str::from_utf8(&hex_buf).unwrap();
    sel4::debug_println!(
        "STEP5_AUDIT_EVENT|seq={}|badge={}|code={}|value={}|hash={}",
        seq,
        badge,
        code,
        value,
        hex_str
    );
}
