#!/usr/bin/env python3
"""Static consistency checks for LunaOS hardening reference files.

This is not a kernel build, runtime security test, or sandbox certification.
"""
from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_text(relative: str) -> str:
    path = ROOT / relative
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read {relative}: {exc}")


def parse_kconfig(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        disabled = re.fullmatch(r"# (CONFIG_[A-Z0-9_]+) is not set", line.strip())
        if disabled:
            key, value = disabled.group(1), "n"
        else:
            match = re.fullmatch(r"(CONFIG_[A-Z0-9_]+)=(.*)", line.strip())
            if not match:
                continue
            key, value = match.groups()
        if key in values:
            fail(f"duplicate kernel setting {key} on line {line_number}")
        values[key] = value
    return values


def parse_sysctl(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if "=" not in stripped:
            fail(f"invalid sysctl line {line_number}")
        key, value = (part.strip() for part in stripped.split("=", 1))
        if key in values:
            fail(f"duplicate sysctl key {key} on line {line_number}")
        values[key] = value
    return values


def check_paths(paths: object, field: str) -> None:
    if not isinstance(paths, list) or not paths:
        fail(f"{field} must be a non-empty array")
    for value in paths:
        if not isinstance(value, str):
            fail(f"{field} entries must be strings")
        path = PurePosixPath(value)
        if not path.is_absolute() or value == "/" or ".." in path.parts:
            fail(f"{field} contains an unsafe path: {value!r}")


def main() -> None:
    kconfig = parse_kconfig(read_text("security/kernel/lunaos-security.config"))
    required_kernel = {
        "CONFIG_SECURITY": "y",
        "CONFIG_SECURITY_SELINUX": "y",
        "CONFIG_SECURITY_SELINUX_BOOTPARAM": "n",
        "CONFIG_SECURITY_SELINUX_DEVELOP": "n",
        "CONFIG_SECURITY_SELINUX_DISABLE": "n",
        "CONFIG_SECURITY_SELINUX_CHECKREQPROT_VALUE": "0",
        "CONFIG_SECURITY_LANDLOCK": "y",
        "CONFIG_SECURITY_YAMA": "y",
        "CONFIG_SECURITY_LOCKDOWN_LSM": "y",
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY": "y",
        "CONFIG_SECCOMP": "y",
        "CONFIG_SECCOMP_FILTER": "y",
        "CONFIG_HARDENED_USERCOPY": "y",
        "CONFIG_FORTIFY_SOURCE": "y",
        "CONFIG_STRICT_KERNEL_RWX": "y",
        "CONFIG_STRICT_MODULE_RWX": "y",
        "CONFIG_STACKPROTECTOR_STRONG": "y",
        "CONFIG_RANDOMIZE_BASE": "y",
        "CONFIG_INIT_ON_ALLOC_DEFAULT_ON": "y",
        "CONFIG_INIT_ON_FREE_DEFAULT_ON": "y",
        "CONFIG_SLAB_FREELIST_RANDOM": "y",
        "CONFIG_SLAB_FREELIST_HARDENED": "y",
        "CONFIG_SLAB_MERGE_DEFAULT": "n",
        "CONFIG_SHUFFLE_PAGE_ALLOCATOR": "y",
        "CONFIG_SECURITY_DMESG_RESTRICT": "y",
        "CONFIG_COMPAT_BRK": "n",
        "CONFIG_LEGACY_TIOCSTI": "n",
        "CONFIG_BPF_UNPRIV_DEFAULT_OFF": "y",
        "CONFIG_MODULE_SIG": "y",
        "CONFIG_MODULE_SIG_FORCE": "y",
        "CONFIG_MODULE_SIG_ALL": "y",
        "CONFIG_DEBUG_FS": "n",
        "CONFIG_PROC_KCORE": "n",
        "CONFIG_PROC_VMCORE": "n",
        "CONFIG_DEVMEM": "n",
        "CONFIG_DEVKMEM": "n",
        "CONFIG_IO_URING": "n",
        "CONFIG_KEXEC": "n",
        "CONFIG_KEXEC_FILE": "n",
    }
    for key, expected in required_kernel.items():
        actual = kconfig.get(key)
        if actual != expected:
            fail(f"{key} must be {expected!r}, found {actual!r}")

    expected_lsm = "landlock,lockdown,yama,integrity,selinux"
    if kconfig.get("CONFIG_LSM", "").strip('"') != expected_lsm:
        fail("CONFIG_LSM does not match the reviewed LunaOS LSM order")

    drivers_kconfig = parse_kconfig(read_text("security/kernel/lunaos-drivers.config"))
    conflicts = [
        key for key, value in drivers_kconfig.items()
        if key in kconfig and kconfig[key] != value
    ]
    if conflicts:
        fail(f"driver Kconfig conflicts with security Kconfig: {', '.join(sorted(conflicts))}")

    cmdline_lines = [
        line.strip()
        for line in read_text("security/boot/kernel-command-line.txt").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if len(cmdline_lines) != 1:
        fail("kernel command line reference must contain exactly one active parameter line")
    cmdline_tokens = set(cmdline_lines[0].split())
    required_cmdline = {
        f"lsm={expected_lsm}",
        "security=selinux",
        "lockdown=confidentiality",
        "init_on_alloc=1",
        "init_on_free=1",
        "slab_nomerge",
        "page_alloc.shuffle=1",
        "pti=on",
        "vsyscall=none",
        "debugfs=off",
        "oops=panic",
    }
    missing_cmdline = sorted(required_cmdline - cmdline_tokens)
    if missing_cmdline:
        fail(f"kernel command line missing required hardening tokens: {', '.join(missing_cmdline)}")
    forbidden_cmdline = {
        "selinux=0",
        "enforcing=0",
        "lockdown=none",
        "mitigations=off",
        "pti=off",
        "init=/bin/sh",
    }
    present_forbidden = sorted(forbidden_cmdline & cmdline_tokens)
    if present_forbidden:
        fail(f"kernel command line contains forbidden tokens: {', '.join(present_forbidden)}")

    sysctls = parse_sysctl(read_text("security/sysctl/99-lunaos-hardening.conf"))
    required_sysctls = {
        "kernel.kptr_restrict": "2",
        "kernel.dmesg_restrict": "1",
        "kernel.perf_event_paranoid": "3",
        "kernel.yama.ptrace_scope": "2",
        "kernel.unprivileged_bpf_disabled": "1",
        "kernel.kexec_load_disabled": "1",
        "kernel.randomize_va_space": "2",
        "kernel.sysrq": "0",
        "kernel.panic_on_oops": "1",
        "vm.unprivileged_userfaultfd": "0",
        "dev.tty.ldisc_autoload": "0",
        "fs.suid_dumpable": "0",
        "fs.protected_hardlinks": "1",
        "fs.protected_symlinks": "1",
        "fs.protected_fifos": "2",
        "fs.protected_regular": "2",
        "net.core.bpf_jit_harden": "2",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.conf.default.rp_filter": "1",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.default.accept_redirects": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.conf.default.send_redirects": "0",
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.default.accept_source_route": "0",
        "net.ipv4.conf.all.log_martians": "1",
        "net.ipv4.icmp_echo_ignore_broadcasts": "1",
        "net.ipv4.icmp_ignore_bogus_error_responses": "1",
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv6.conf.all.accept_redirects": "0",
        "net.ipv6.conf.default.accept_redirects": "0",
        "net.ipv6.conf.all.accept_source_route": "0",
        "net.ipv6.conf.default.accept_source_route": "0",
        "net.ipv6.conf.all.use_tempaddr": "2",
        "net.ipv6.conf.default.use_tempaddr": "2",
    }
    for key, expected in required_sysctls.items():
        actual = sysctls.get(key)
        if actual != expected:
            fail(f"{key} must be {expected!r}, found {actual!r}")

    try:
        policy = tomllib.loads(read_text("security/policies/default-app.toml"))
    except tomllib.TOMLDecodeError as exc:
        fail(f"default app policy is not valid TOML: {exc}")

    try:
        manifest_schema = json.loads(read_text("security/policies/app-manifest.schema.json"))
    except json.JSONDecodeError as exc:
        fail(f"application manifest schema is not valid JSON: {exc}")
    try:
        envelope_schema = json.loads(read_text("security/policies/signed-envelope.schema.json"))
    except json.JSONDecodeError as exc:
        fail(f"signed envelope schema is not valid JSON: {exc}")
    if envelope_schema.get("additionalProperties") is not False:
        fail("signed envelope schema must disallow additionalProperties")
    for req_field in ("metadata_version", "expires_at", "fsverity_digest", "manifest"):
        if req_field not in envelope_schema.get("required", []):
            fail(f"signed envelope schema missing required field {req_field}")
    app_id_schema = manifest_schema.get("properties", {}).get("app_id", {})
    if app_id_schema.get("maxLength") != 96 or app_id_schema.get("minLength") != 3:
        fail("application manifest schema app_id length bounds must match policyc/launchd (3..=96)")
    swap_schema = (
        manifest_schema.get("properties", {})
        .get("resources", {})
        .get("properties", {})
        .get("memory_swap_max_bytes", {})
    )
    if swap_schema.get("const") != 0:
        fail("application manifest schema must enforce memory_swap_max_bytes const 0")
    file_access_enum = (
        manifest_schema.get("properties", {})
        .get("permissions", {})
        .get("properties", {})
        .get("files", {})
        .get("items", {})
        .get("properties", {})
        .get("access", {})
        .get("enum", [])
    )
    if "write" in file_access_enum:
        fail("application manifest schema must not allow write-only file grants until modeled")
    if resources := policy.get("resources", {}):
        if resources.get("memory_swap_max_bytes", -1) != 0:
            fail("default app policy must enforce zero swap (memory_swap_max_bytes = 0)")
        if not 1 <= resources.get("io_weight", 0) <= 10_000:
            fail("default app policy io_weight must be between 1 and 10000")

    try:
        comp_schema = json.loads(read_text("security/policies/system-composition.schema.json"))
        step5_comp = json.loads(read_text("security/policies/step5-composition.json"))
    except json.JSONDecodeError as exc:
        fail(f"system composition schema/manifest is not valid JSON: {exc}")
    if comp_schema.get("additionalProperties") is not False:
        fail("system composition schema must disallow additionalProperties")
    try:
        from verify_composition import verify_composition
        verify_composition(step5_comp)
    except Exception as exc:
        fail(f"Step 5 system composition failed verification: {exc}")
    permission_schema = manifest_schema.get("properties", {}).get("permissions", {})
    explicit_permissions = {
        "camera", "microphone", "screen_capture", "clipboard_read",
        "clipboard_write", "location", "notifications", "removable_devices",
    }
    if not explicit_permissions.issubset(set(permission_schema.get("required", []))):
        fail("application manifest schema must require every permission decision explicitly")
    permission_properties = permission_schema.get("properties", {})
    for permission in explicit_permissions:
        definition = permission_properties.get(permission, {})
        if definition.get("type") != "boolean" or definition.get("default") is not False:
            fail(f"application permission {permission} must be a boolean defaulting to denied")

    if policy.get("schema_version") != 1:
        fail("default app policy schema_version must be 1")
    if policy.get("trust_level") != "untrusted":
        fail("default app policy must classify the example as untrusted")

    isolation = policy.get("isolation", {})
    if isolation.get("backend") != "orbit" or isolation.get("network_mode") != "none":
        fail("default app policy must use ORBIT with network disabled")

    filesystem = policy.get("filesystem", {})
    check_paths(filesystem.get("read_only_paths"), "filesystem.read_only_paths")
    check_paths(filesystem.get("read_write_paths"), "filesystem.read_write_paths")
    if filesystem.get("host_paths") != []:
        fail("default app policy must not expose host paths")

    permissions = policy.get("permissions", {})
    if not permissions or any(value is not False for value in permissions.values()):
        fail("all default app permissions must be explicitly false")

    sandbox = policy.get("sandbox", {})
    if sandbox.get("landlock") != "required":
        fail("Landlock must be required by the default app policy")
    if not sandbox.get("seccomp_profile") or not sandbox.get("selinux_domain"):
        fail("default app policy must name a seccomp profile and SELinux domain")
    if sandbox.get("capabilities") != [] or sandbox.get("devices") != []:
        fail("default app policy must grant no capabilities or devices")
    if sandbox.get("inherited_descriptors") != []:
        fail("default app policy must inherit no descriptors")

    resources = policy.get("resources", {})
    if resources.get("memory_max_bytes", 0) <= 0:
        fail("a positive memory limit is required")
    if resources.get("pids_max", 0) < 2:
        fail("pids_max must permit the init process and at least one child")
    if not 1 <= resources.get("cpu_quota_percent", 0) <= 100:
        fail("cpu_quota_percent must be between 1 and 100")

    print("LunaOS static security baseline: PASS")
    print("Scope: reference configuration and example policy consistency only.")
    print("Not tested: Kconfig merge, kernel boot, SELinux, Landlock, seccomp, ORBIT or escape resistance.")


if __name__ == "__main__":
    main()
