#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Fail-closed TPM 2.0 measured-boot hardware verification script.
set -Eeuo pipefail

fail() { printf 'TPM_VERIFY_FAIL: %s\n' "$*" >&2; exit 1; }

TPM_DIR=/sys/class/tpm/tpm0
[[ -d "$TPM_DIR" ]] || fail "no TPM device present at $TPM_DIR"
[[ -r "$TPM_DIR/tpm_version_major" ]] || fail "TPM version attribute missing"
VER=$(tr -d '[:space:]' < "$TPM_DIR/tpm_version_major")
[[ "$VER" == "2" ]] || fail "TPM major version must be 2, found: $VER"

PCR_DIR="$TPM_DIR/pcr-sha256"
[[ -d "$PCR_DIR" ]] || fail "TPM 2.0 SHA-256 PCR bank missing ($PCR_DIR)"
for idx in 0 1 2 3 4 5 6 7; do
  [[ -r "$PCR_DIR/$idx" ]] || fail "PCR SHA-256 register $idx unreadable"
done

EVENT_LOG=/sys/kernel/security/tpm0/binary_bios_measurements
[[ -r "$EVENT_LOG" ]] || fail "TPM binary BIOS event log missing ($EVENT_LOG)"
EVENT_BYTES=$(wc -c < "$EVENT_LOG")
(( EVENT_BYTES > 0 )) || fail "TPM event log is empty"

printf 'TPM2_HARDWARE_OK version=%s event_log_bytes=%s\n' "$VER" "$EVENT_BYTES"
