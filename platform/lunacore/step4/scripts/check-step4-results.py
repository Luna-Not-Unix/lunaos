#!/usr/bin/env python3
import json
import pathlib
import sys

if len(sys.argv) != 4:
    raise SystemExit("STEP4_TESTS_FAIL: usage: check-step4-results.py LOG ARTIFACT_DIR QEMU_STATUS")

log_path = pathlib.Path(sys.argv[1])
artifact_dir = pathlib.Path(sys.argv[2])
try:
    qemu_status = int(sys.argv[3])
except ValueError as exc:
    raise SystemExit(f"STEP4_TESTS_FAIL: invalid QEMU status {sys.argv[3]!r}") from exc
if not log_path.is_file():
    raise SystemExit(f"STEP4_TESTS_FAIL: missing log file: {log_path}")
lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()

def matching(prefix):
    return [line[line.find(prefix):] for line in lines if prefix in line]

def fields(row):
    if "|" not in row:
        raise SystemExit(f"STEP4_TESTS_FAIL: malformed structured record: {row!r}")
    return dict(
        part.split("=", 1)
        for part in row.split("|", 1)[1].split("|")
        if "=" in part
    )

def require(condition, message):
    if not condition:
        raise SystemExit("STEP4_TESTS_FAIL: " + message)

ready_count = sum(line.count("LUNACORE_READY") for line in lines)
final_count = sum(line.count("LUNACORE_CAPABILITY_TESTS_PASSED") for line in lines)
require(ready_count == 1, f"expected one ready marker, got {ready_count}")
require(final_count == 1, f"expected one final marker, got {final_count}")
require(any("STEP4_BOOTSTRAP_BEGIN|" in line for line in lines), "bootstrap start missing")

expected_tests = {
    "authorized_ipc",
    "unassigned_endpoint",
    "memory_isolation",
    "device_access",
    "resource_allocation",
    "fault_containment",
}
passed_rows = matching("TEST_PASS|")
require(len(passed_rows) == len(expected_tests), f"expected {len(expected_tests)} TEST_PASS records, got {len(passed_rows)}")
passed_tests = {fields(row).get("name") for row in passed_rows}
require(passed_tests == expected_tests, f"test categories differ: {passed_tests}")

tasks = [fields(row) for row in matching("TASK_CREATED|")]
expected_roles = {
    "service",
    "app-endpoint",
    "app-memory-read",
    "app-memory-write",
    "app-device",
    "app-resource",
}
require(len(tasks) == 6, f"expected six independent child tasks, got {len(tasks)}")
require({row.get("role") for row in tasks} == expected_roles, "task role set mismatch")
for key in ("tcb_slot", "cnode_source_slot", "vspace_source_slot"):
    values = {row.get(key) for row in tasks}
    require(len(values) == 6, f"{key} identities are not unique: {values}")

faults = [fields(row) for row in matching("FAULT_CONTAINED|")]
expected_faults = {
    ("unassigned_endpoint", "1282", "1"),
    ("service_memory_read", "1283", "5"),
    ("service_memory_write", "1286", "5"),
    ("device_address", "1284", "5"),
    ("service_resource_pool", "1285", "1"),
}
require(len(faults) == len(expected_faults), f"expected {len(expected_faults)} FAULT_CONTAINED records, got {len(faults)}")
seen_faults = {
    (row.get("name"), row.get("badge"), row.get("label"))
    for row in faults
}
require(seen_faults == expected_faults, f"fault badges/labels differ: {seen_faults}")
require(all(row.get("suspended") == "1" for row in faults), "a faulted task was not suspended")

cap_rows = matching("CAPINV|")
caps = [fields(row) for row in cap_rows]
require(bool(caps), "runtime capability inventory is empty")
cap_ids = [row.get("id") for row in caps]
require(all(cap_ids), "CAPINV record missing id")
require(len(cap_ids) == len(set(cap_ids)), f"duplicate CAPINV ids detected: {cap_ids}")
require(any(row.get("id") == "active-child-frame-mappings" and int(row.get("object_count", "0")) > 0 for row in caps),
        "retained child frame capabilities missing")
require(any(row.get("id") == "active-child-page-tables" and int(row.get("object_count", "0")) > 0 for row in caps),
        "retained page-table capabilities missing")
require(any(row.get("id") == "initial-asid-pool" for row in caps), "retained ASID pool not inventoried")
require(any(row.get("id") == "service-canary-root-map-cap" for row in caps), "service canary mapping cap missing")
require(any(
    row.get("id") == "request-endpoint-service-copy"
    and row.get("rights") == "receive_only,no_grant"
    and row.get("child_slot") == "1"
    for row in caps
), "service did not receive a receive-only endpoint")
require(any(
    row.get("id") == "request-endpoint-app-copy"
    and row.get("rights") == "send_only,no_grant,badge=513"
    and row.get("child_slot") == "1"
    for row in caps
), "application did not receive the restricted send-only endpoint")
require(any(
    row.get("id") == "service-resource-pool"
    and row.get("recipient") == "service"
    and row.get("child_slot") == "5"
    and row.get("size_bytes") == "65536"
    for row in caps
), "bounded 64 KiB service pool missing")
require(any(row.get("id") == "service-allocated-endpoint" and row.get("child_slot") == "6" for row in caps),
        "service successful bounded allocation missing")

for row in caps:
    if row.get("recipient", "").startswith("app-"):
        require(
            row.get("type") not in {"Untyped", "IRQControl", "DeviceFrame", "ASIDPool"},
            f"application received a forbidden capability: {row}",
        )
        require("grant=true" not in row.get("rights", ""), f"application got grant authority: {row}")

authority = matching("ROOT_AUTHORITY_REDUCED|")
require(len(authority) == 1, f"expected one root authority reduction record, got {len(authority)}")
authority_fields = fields(authority[0])
expected_authority = {
    "root_untyped_caps_remaining": "0",
    "asid_control": "deleted",
    "asid_pool": "retained_active_vspaces",
    "irq_control": "deleted",
    "domain_set": "deleted",
    "bootinfo_frame": "deleted",
}
for key, expected in expected_authority.items():
    require(authority_fields.get(key) == expected, f"root authority {key} must be {expected!r}, got {authority_fields.get(key)!r}")

pool_rows = [fields(row) for row in matching("POOL|")]
require(len(pool_rows) == 1, f"expected one root POOL record, got {len(pool_rows)}")
require(pool_rows[0].get("limit_bytes") == "16777216", "root pool is not 16 MiB")
require(int(pool_rows[0].get("objects_allocated", "0")) > 0, "root pool allocated no objects")
accounted = int(pool_rows[0].get("accounted_object_bytes", "0"))
require(0 < accounted <= 16777216, f"root pool accounted bytes out of range: {accounted}")

service_canary = matching("STEP4_SERVICE_CANARY_OK|")
service_requests = matching("STEP4_SERVICE_REQUEST_OK|")
service_heartbeats = matching("STEP4_SERVICE_HEARTBEAT_OK|")
service_pool = [fields(row) for row in matching("STEP4_SERVICE_POOL_ACCOUNTING|")]
require(bool(service_canary), "service failed its own private canary check")
require(bool(service_requests), "authorized app request did not reach service")
require(len(service_heartbeats) >= 2, "service did not respond before and after faults")
require(len(service_pool) >= 3, "service allocation counter lacks before/after samples")
require(service_pool[0].get("phase") == "initial", "service initial allocation sample missing")
require(all(row.get("allocations") == "1" for row in service_pool),
        f"service allocation count changed after app attempt: {service_pool}")
for row in service_pool:
    total = int(row.get("pool_bytes", "0"))
    used = int(row.get("allocated_bytes", "-1"))
    rem = int(row.get("remaining_accounted_bytes", "-1"))
    require(total == 65536 and used > 0 and rem >= 0 and used + rem == total,
            f"service pool arithmetic mismatch: {row}")
for key in ("pool_bytes", "allocated_bytes", "remaining_accounted_bytes"):
    require(
        all(row.get(key) == service_pool[0].get(key) for row in service_pool),
        f"service pool accounting changed for {key}: {service_pool}",
    )

device_model = matching("DEVICE_ACCESS_MODEL|")
require(len(device_model) == 1, f"expected one device isolation model record, got {len(device_model)}")
device_fields = fields(device_model[0])
require(device_fields.get("device_caps_delegated") == "0", "device caps were delegated")
require(device_fields.get("device_mmio_mappings_in_apps") == "0", "device MMIO was mapped into apps")
require(not matching("STEP4_UNEXPECTED|"), "an adversarial operation unexpectedly succeeded")
require(not matching("STEP4_SERVICE_UNEXPECTED|"), "service received an unexpected message")

# The device check is a user-mode load from an unmapped QEMU address. It is not
# an IOMMU/SMMU or DMA-isolation test.
require(any(row.get("name") == "device_address" and row.get("label") == "5" for row in faults),
        "unmapped device-address load did not produce a VMFault")

require(qemu_status in (0, 124), f"unexpected QEMU exit status {qemu_status}")
require(final_count == 1, "QEMU stopped before the final capability-test marker")

inventory = {
    "schema_version": 1,
    "source": "event-sourced runtime serial inventory from the Step 4 QEMU image",
    "tasks": tasks,
    "capabilities": caps,
    "faults": faults,
    "root_pool": pool_rows[0],
    "service_pool_accounting": service_pool,
    "authority_reduction": authority_fields,
    "tests_passed": sorted(passed_tests),
    "ready_marker_count": ready_count,
    "final_marker_count": final_count,
    "qemu_exit_status": qemu_status,
}
artifact_dir.mkdir(parents=True, exist_ok=True)
(artifact_dir / "capability-inventory.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")

report = {
    "status": "passed",
    "tests_required": sorted(expected_tests),
    "tests_passed": sorted(passed_tests),
    "faults": faults,
    "separate_child_tasks": len(tasks),
    "capability_inventory_entries": len(caps),
    "service_pool_accounting": service_pool,
    "qemu_exit_status": qemu_status,
    "final_marker": "LUNACORE_CAPABILITY_TESTS_PASSED",
}
(artifact_dir / "test-results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print("STEP4_TESTS_PASS=1")
