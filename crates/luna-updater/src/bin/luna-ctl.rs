#![forbid(unsafe_code)]
#![deny(warnings)]

use luna_audit::{AuditEntry, verify_chain};
use luna_comp::verify_composition_json;
use luna_updater::{AbUpdateState, verify_dm_verity_root};
use std::env;
use std::fs;
use std::process::ExitCode;

fn decode_hex_32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 || !text.is_ascii() {
        return Err("expected 64-char lowercase hex SHA-256".to_owned());
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = u8::from_str_radix(&text[i * 2..i * 2 + 1], 16)
            .map_err(|_| "invalid hex digest".to_owned())?;
        let lo = u8::from_str_radix(&text[i * 2 + 1..i * 2 + 2], 16)
            .map_err(|_| "invalid hex digest".to_owned())?;
        if bytes[i * 2].is_ascii_uppercase() || bytes[i * 2 + 1].is_ascii_uppercase() {
            return Err("hex digest must be lowercase".to_owned());
        }
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Err(
            "usage: luna-ctl {verify-composition FILE | verify-audit FILE [ANCHOR_HEX START_SEQ] | verify-dm-verity IMAGE ROOT_HEX | update-status STATE_JSON}".to_owned(),
        );
    }
    match args[0].as_str() {
        "verify-composition" => {
            if args.len() != 2 {
                return Err("usage: luna-ctl verify-composition FILE".to_owned());
            }
            let raw = fs::read(&args[1]).map_err(|e| format!("read failed: {e}"))?;
            let report = verify_composition_json(&raw).map_err(|e| format!("{e:?}"))?;
            let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
        "verify-audit" => {
            if args.len() != 2 && args.len() != 4 {
                return Err("usage: luna-ctl verify-audit FILE [ANCHOR_HEX START_SEQ]".to_owned());
            }
            let text = fs::read_to_string(&args[1]).map_err(|e| format!("read failed: {e}"))?;
            let mut entries = Vec::new();
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry =
                    serde_json::from_str(line).map_err(|e| format!("invalid JSONL: {e}"))?;
                entries.push(entry);
            }
            let (anchor, start_seq) = if args.len() == 4 {
                (
                    decode_hex_32(&args[2])?,
                    args[3]
                        .parse::<u64>()
                        .map_err(|_| "invalid start_seq".to_owned())?,
                )
            } else {
                ([0u8; 32], 1)
            };
            let head = verify_chain(&entries, &anchor, start_seq).map_err(|e| format!("{e:?}"))?;
            print!("AUDIT_CHAIN_OK entries={} head=", entries.len());
            for b in head {
                print!("{b:02x}");
            }
            println!();
            Ok(())
        }
        "verify-dm-verity" => {
            if args.len() != 3 {
                return Err("usage: luna-ctl verify-dm-verity IMAGE ROOT_HEX".to_owned());
            }
            let image = fs::read(&args[1]).map_err(|e| format!("read failed: {e}"))?;
            verify_dm_verity_root(&image, &args[2]).map_err(|e| format!("{e:?}"))?;
            println!("DM_VERITY_ROOT_OK");
            Ok(())
        }
        "update-status" => {
            if args.len() != 2 {
                return Err("usage: luna-ctl update-status STATE_JSON".to_owned());
            }
            let state =
                AbUpdateState::load(std::path::Path::new(&args[1])).map_err(|e| format!("{e:?}"))?;
            let json = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
            println!("{json}");
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("luna-ctl: {msg}");
            ExitCode::FAILURE
        }
    }
}
