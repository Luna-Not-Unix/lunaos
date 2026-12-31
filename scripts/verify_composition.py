#!/usr/bin/env python3
"""Static capability-graph verifier for LunaCore/ORBIT Step 5 compositions.

Mirrors the Rust invariants enforced in `crates/luna-comp/src/lib.rs` so
declarative compositions can be audited in Python-only environments as well.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

PAGE_SIZE = 4096
MAX_CSPACE_BITS = 20
MAX_TASKS = 256
MAX_CAPABILITIES = 4096
MAX_IPC_CONTRACTS = 256
UNTRUSTED_ROLES = {"app", "tell_module"}
HARDWARE_FORBIDDEN_ROLES = {"app", "tell_module", "policy_evaluator", "user_interface"}
FORBIDDEN_HW_CAPS = {"untyped", "device_mmio", "irq_handler", "asid_pool"}
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def verify_composition(comp: dict) -> dict:
    if comp.get("schema_version") != 1:
        raise ValueError("unsupported schema_version")
    platform = comp.get("platform", {})
    pid = platform.get("platform_id", "")
    total_ram = platform.get("total_ram_bytes", 0)
    kernel_res = platform.get("kernel_reserved_bytes", 0)
    root_max = platform.get("root_pool_max_bytes", 0)
    require_iommu = platform.get("require_iommu_for_dma")
    if (
        not NAME_RE.fullmatch(pid)
        or not isinstance(total_ram, int)
        or not isinstance(kernel_res, int)
        or not isinstance(root_max, int)
        or not isinstance(require_iommu, bool)
        or total_ram <= 0
        or kernel_res <= 0
        or kernel_res >= total_ram
        or root_max <= 0
        or root_max > total_ram
    ):
        raise ValueError("invalid platform budget")

    raw_tasks = comp.get("tasks", [])
    raw_contracts = comp.get("ipc_contracts", [])
    raw_caps = comp.get("capabilities", [])
    if not raw_tasks or len(raw_tasks) > MAX_TASKS or len(raw_caps) > MAX_CAPABILITIES or len(raw_contracts) > MAX_IPC_CONTRACTS:
        raise ValueError("composition entry count out of bounds")

    tasks: dict[str, dict] = {}
    allocated = kernel_res
    untrusted_count = 0
    for t in raw_tasks:
        name = t.get("name", "")
        role = t.get("role", "")
        if not NAME_RE.fullmatch(name) or name in tasks:
            raise ValueError(f"invalid or duplicate task name: {name!r}")
        if not SHA256_RE.fullmatch(t.get("binary_sha256", "")):
            raise ValueError(f"invalid binary_sha256 for task {name}")
        cbits = t.get("cspace_size_bits", 0)
        mem = t.get("memory_max_bytes", 0)
        pool = t.get("object_pool_bytes", 0)
        if not (1 <= cbits <= MAX_CSPACE_BITS) or mem <= 0 or mem % PAGE_SIZE != 0 or pool < 0:
            raise ValueError(f"invalid limits for task {name}")
        if t.get("dma_capable", False):
            if role != "driver":
                raise ValueError(f"non-driver task {name} cannot be dma_capable")
            if require_iommu and not (isinstance(t.get("iommu_domain_id"), int) and t["iommu_domain_id"] > 0):
                raise ValueError(f"driver {name} requires positive iommu_domain_id")
        tasks[name] = t
        if role in UNTRUSTED_ROLES:
            untrusted_count += 1
        allocated += mem + pool
        if allocated > total_ram:
            raise ValueError("memory budget exceeded total_ram_bytes")

    contracts: dict[str, dict] = {}
    for c in raw_contracts:
        cid = c.get("id", "")
        server = c.get("server", "")
        if not NAME_RE.fullmatch(cid) or cid in contracts:
            raise ValueError(f"invalid or duplicate contract: {cid!r}")
        if server not in tasks or tasks[server]["role"] in UNTRUSTED_ROLES:
            raise ValueError(f"contract {cid} references invalid server {server!r}")
        if c.get("version", 0) < 1 or not (1 <= c.get("max_request_bytes", 0) <= 65536):
            raise ValueError(f"invalid contract bounds: {cid}")
        if not (0 <= c.get("max_response_bytes", -1) <= 65536) or not (0 <= c.get("max_extra_caps", -1) <= 4):
            raise ValueError(f"invalid contract response/caps bounds: {cid}")
        if c.get("rate_limit_per_sec", 0) < 1:
            raise ValueError(f"invalid contract rate limit: {cid}")
        contracts[cid] = c

    seen_caps: set[str] = set()
    used_slots: set[tuple[str, int]] = set()
    mmio_ranges: list[tuple[int, int]] = []
    irqs: set[int] = set()
    badges: set[tuple[str, int]] = set()
    untyped_edges: dict[str, list[str]] = {}

    for cap in raw_caps:
        cid = cap.get("id", "")
        if not NAME_RE.fullmatch(cid) or cid in seen_caps:
            raise ValueError(f"invalid or duplicate capability id: {cid!r}")
        seen_caps.add(cid)
        src = cap.get("from", "")
        dst = cap.get("to", "")
        if src not in tasks or dst not in tasks:
            raise ValueError(f"capability {cid} references unknown task")
        src_role = tasks[src]["role"]
        dst_role = tasks[dst]["role"]
        if src_role in UNTRUSTED_ROLES and dst_role in UNTRUSTED_ROLES:
            raise ValueError(f"direct untrusted IPC/delegation forbidden: {cid}")
        if src_role in UNTRUSTED_ROLES:
            raise ValueError(f"untrusted task {src} cannot delegate capability {cid}")

        slot = cap.get("slot", -1)
        if not (0 <= slot < (1 << tasks[dst]["cspace_size_bits"])):
            raise ValueError(f"slot out of bounds for {cid}")
        if (dst, slot) in used_slots:
            raise ValueError(f"duplicate slot {slot} in task {dst}")
        used_slots.add((dst, slot))

        kind = cap.get("kind", "")
        rights = cap.get("rights", [])
        has_grant = "grant" in rights or "grant_reply" in rights
        if dst_role in HARDWARE_FORBIDDEN_ROLES and (has_grant or kind in FORBIDDEN_HW_CAPS):
            raise ValueError(f"forbidden capability/grant {kind} for role {dst_role} ({cid})")
        if dst_role in UNTRUSTED_ROLES and kind in {"c_node", "v_space"}:
            raise ValueError(f"untrusted workload cannot hold {kind} ({cid})")

        mmio = cap.get("mmio")
        if kind == "device_mmio":
            if dst_role != "driver" or not isinstance(mmio, dict):
                raise ValueError(f"invalid device_mmio cap: {cid}")
            base = mmio.get("base_paddr", -1)
            size = mmio.get("size_bytes", 0)
            if base < 0 or size <= 0 or base % PAGE_SIZE != 0 or size % PAGE_SIZE != 0:
                raise ValueError(f"unaligned device_mmio range: {cid}")
            for ob, osz in mmio_ranges:
                if base < ob + osz and ob < base + size:
                    raise ValueError(f"overlapping device_mmio range: {cid}")
            mmio_ranges.append((base, size))
        elif mmio is not None:
            raise ValueError(f"unexpected mmio field on non-MMIO cap: {cid}")

        irq = cap.get("irq")
        if kind == "irq_handler":
            if dst_role != "driver" or not isinstance(irq, int) or irq < 0:
                raise ValueError(f"invalid irq_handler cap: {cid}")
            if irq in irqs:
                raise ValueError(f"duplicate IRQ owner for irq {irq}")
            irqs.add(irq)
        elif irq is not None:
            raise ValueError(f"unexpected irq field on non-IRQ cap: {cid}")

        if kind == "endpoint":
            contract_id = cap.get("contract_id")
            if contract_id is not None:
                if contract_id not in contracts:
                    raise ValueError(f"unknown contract_id {contract_id!r} on {cid}")
                contract = contracts[contract_id]
                is_server = dst == contract["server"]
                if "read" in rights and not is_server:
                    raise ValueError(f"non-server {dst} cannot hold receive right on {contract_id}")
                if "write" in rights and not is_server:
                    badge = cap.get("badge")
                    if not isinstance(badge, int) or badge <= 0:
                        raise ValueError(f"missing or zero badge on client endpoint {cid}")
                    if (contract_id, badge) in badges:
                        raise ValueError(f"duplicate badge {badge} on contract {contract_id}")
                    badges.add((contract_id, badge))
            elif dst_role in UNTRUSTED_ROLES:
                raise ValueError(f"untrusted endpoint {cid} must bind to an IPC contract")

        if kind == "untyped":
            untyped_edges.setdefault(src, []).append(dst)

    # Iterative cycle detection on untyped delegation graph
    color: dict[str, int] = {}
    for start in tasks:
        if color.get(start, 0) != 0:
            continue
        stack = [(start, 0)]
        color[start] = 1
        while stack:
            node, idx = stack[-1]
            nbrs = untyped_edges.get(node, [])
            if idx < len(nbrs):
                stack[-1] = (node, idx + 1)
                nxt = nbrs[idx]
                c = color.get(nxt, 0)
                if c == 1:
                    raise ValueError(f"untyped delegation cycle involving {nxt}")
                if c == 0:
                    color[nxt] = 1
                    stack.append((nxt, 0))
            else:
                color[node] = 2
                stack.pop()

    return {
        "platform_id": pid,
        "task_count": len(tasks),
        "untrusted_task_count": untrusted_count,
        "capability_count": len(raw_caps),
        "ipc_contract_count": len(contracts),
        "mmio_regions_assigned": len(mmio_ranges),
        "irqs_assigned": len(irqs),
        "total_allocated_bytes": allocated,
        "remaining_ram_bytes": total_ram - allocated,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: verify_composition.py COMPOSITION.json", file=sys.stderr)
        return 2
    path = Path(argv[1])
    data = json.loads(path.read_text(encoding="utf-8"))
    report = verify_composition(data)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
