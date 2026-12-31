#!/usr/bin/env python3
"""Verify LunaCore Step 5 QEMU serial output and independently recompute the audit SHA-256 chain."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys

AUDIT_DOMAIN = b"LUNAOS-STEP5-AUDIT\0"


def fail(msg: str) -> None:
    raise SystemExit("STEP5_TESTS_FAIL: " + msg)


def matching(lines: list[str], prefix: str) -> list[str]:
    return [line[line.find(prefix):] for line in lines if prefix in line]


def fields(row: str) -> dict[str, str]:
    if "|" not in row:
        fail(f"malformed record: {row!r}")
    return dict(part.split("=", 1) for part in row.split("|", 1)[1].split("|") if "=" in part)


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        fail("usage: check-step5-results.py LOG ARTIFACT_DIR QEMU_STATUS")
    log_path = pathlib.Path(argv[1])
    artifact_dir = pathlib.Path(argv[2])
    qemu_status = int(argv[3])
    if not log_path.is_file():
        fail(f"missing log file: {log_path}")
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()

    if sum(line.count("LUNACORE_STEP5_READY") for line in lines) != 1:
        fail("expected exactly one LUNACORE_STEP5_READY marker")
    if sum(line.count("LUNACORE_STEP5_TESTS_PASSED") for line in lines) != 1:
        fail("expected exactly one LUNACORE_STEP5_TESTS_PASSED marker")
    if matching(lines, "STEP5_UNEXPECTED|"):
        fail("an unexpected/adversarial operation succeeded")
    if matching(lines, "STEP5_UART_REJECTED|"):
        fail("uart-driver rejected an unexpected message")
    if matching(lines, "STEP5_AUDIT_REJECTED|"):
        fail("audit-service rejected an unexpected message")

    if not matching(lines, "STEP5_AUDIT_SELFTEST_OK"):
        fail("audit-service SHA-256 NIST self-test missing")

    tasks = [fields(r) for r in matching(lines, "STEP5_TASK_CREATED|")]
    roles = {t.get("role") for t in tasks}
    expected_roles = {
        "uart-driver", "console-broker", "audit-service", "policy-evaluator",
        "orbit-supervisor", "tui-session", "example-app", "example-app-v2",
    }
    if len(tasks) != 8 or roles != expected_roles:
        fail(f"task role mismatch: {roles}")

    # Verify default-deny policy evaluator decisions.
    decisions = {(d.get("req"), d.get("allow")) for d in (fields(r) for r in matching(lines, "STEP5_POLICY_DECISION|"))}
    expected_decisions = {
        ("console_v1", "1"),
        ("device_mmio", "0"),
        ("untyped", "0"),
        ("irq_handler", "0"),
    }
    if decisions != expected_decisions:
        fail(f"policy decisions mismatch: {decisions}")

    # Verify console-broker rate limiting denied the 3rd app message.
    denies = [fields(r) for r in matching(lines, "STEP5_CONSOLE_DENY|")]
    if not any(d.get("badge") == "1026" and d.get("reason") == "rate_or_badge" for d in denies):
        fail("expected rate-limit denial for example-app badge 1026")

    # Verify UART TX only saw authorized badge 257.
    uart_tx = [fields(r) for r in matching(lines, "STEP5_UART_TX|")]
    if len(uart_tx) != 3 or not all(u.get("src_badge") == "257" for u in uart_tx):
        fail(f"unexpected UART TX records: {uart_tx}")

    # Verify faults, bounded restart, and live capability revocation.
    faults = [(f.get("name"), f.get("badge"), f.get("label"), f.get("suspended")) for f in (fields(r) for r in matching(lines, "STEP5_FAULT_CONTAINED|"))]
    expected_faults = {
        ("app_uart_mmio_deny", "1543", "5", "1"),
        ("app_v2_unassigned_cap", "1544", "1", "1"),
    }
    if len(faults) != 2 or set(faults) != expected_faults:
        fail(f"fault containment mismatch: {faults}")
    if not matching(lines, "SUPERVISOR_RECLAIMED|role=example-app|slot=1|revoked=1"):
        fail("missing live capability revocation for example-app")
    if not matching(lines, "SUPERVISOR_RESTART|from=example-app|to=example-app-v2|attempt=1|max_restarts=1"):
        fail("missing bounded restart record")
    if not matching(lines, "SUPERVISOR_REVOKED|role=example-app-v2|attempt=1|reason=restart_budget_exhausted|endpoint_deleted=1"):
        fail("missing permanent revocation after restart budget exhausted")
    if not matching(lines, "STEP5_SUPERVISOR_POOL_OK|retyped_slot=11"):
        fail("supervisor bounded pool retype missing")
    if not matching(lines, "STEP5_TUI_OK"):
        fail("tui-session did not survive faults")

    # Independently recompute and verify the entire FIPS 180-4 SHA-256 audit hash chain!
    events = [fields(r) for r in matching(lines, "STEP5_AUDIT_EVENT|")]
    heads = [fields(r) for r in matching(lines, "STEP5_AUDIT_HEAD|")]
    if not events or len(heads) != 1:
        fail(f"expected audit events and one head, got {len(events)} events and {len(heads)} heads")

    head_digest = bytes(32)
    for idx, ev in enumerate(events, start=1):
        seq = int(ev["seq"])
        badge = int(ev["badge"])
        code = int(ev["code"])
        value = int(ev["value"])
        if seq != idx:
            fail(f"audit seq gap: expected {idx}, got {seq}")
        h = hashlib.sha256()
        h.update(AUDIT_DOMAIN)
        h.update(head_digest)
        h.update(seq.to_bytes(8, "big"))
        h.update(badge.to_bytes(8, "big"))
        h.update(code.to_bytes(8, "big"))
        h.update(value.to_bytes(8, "big"))
        head_digest = h.digest()
        if head_digest.hex() != ev["hash"]:
            fail(f"audit chain mismatch at seq={seq}: expected {head_digest.hex()}, got {ev['hash']}")
    if heads[0].get("seq") != str(len(events)) or heads[0].get("hash") != head_digest.hex():
        fail(f"audit head mismatch: {heads[0]} vs seq={len(events)} hash={head_digest.hex()}")

    if qemu_status not in (0, 124):
        fail(f"unexpected QEMU exit status {qemu_status}")

    artifact_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "status": "passed",
        "tasks": len(tasks),
        "policy_decisions": sorted(list(d) for d in decisions),
        "uart_tx_count": len(uart_tx),
        "console_denies": len(denies),
        "audit_events_verified": len(events),
        "audit_head_sha256": head_digest.hex(),
        "faults": [list(f) for f in sorted(faults)],
        "qemu_exit_status": qemu_status,
    }
    (artifact_dir / "step5-results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("STEP5_TESTS_PASS=1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
