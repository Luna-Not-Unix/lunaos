#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Fail-closed hardware IOMMU/SMMU DMA isolation audit for target boards.
set -Eeuo pipefail

fail() { printf 'DMA_ISOLATION_FAIL: %s\n' "$*" >&2; exit 1; }

[[ -r /proc/cmdline ]] || fail "/proc/cmdline unreadable"
CMDLINE=$(cat /proc/cmdline)
for bad in iommu=pt intel_iommu=off amd_iommu=off iommu.passthrough=1; do
  if [[ " $CMDLINE " == *" $bad "* ]]; then
    fail "insecure IOMMU kernel flag present: $bad"
  fi
done

GROUP_DIR=/sys/kernel/iommu_groups
[[ -d "$GROUP_DIR" ]] || fail "IOMMU groups directory missing ($GROUP_DIR)"
GROUP_COUNT=$(find "$GROUP_DIR" -mindepth 1 -maxdepth 1 -type d | wc -l)
(( GROUP_COUNT > 0 )) || fail "zero IOMMU groups detected — DMA isolation is NOT active"

SHARED=0
for grp in "$GROUP_DIR"/*; do
  [[ -d "$grp/devices" ]] || continue
  devs=$(find "$grp/devices" -mindepth 1 -maxdepth 1 | wc -l)
  if (( devs > 1 )); then
    printf 'WARN: shared IOMMU group %s (%s devices — review ACS isolation)\n' "$(basename "$grp")" "$devs"
    SHARED=$((SHARED + 1))
  fi
done

FIRMWARE_TABLE="none"
for tbl in /sys/firmware/acpi/tables/DMAR /sys/firmware/acpi/tables/IVRS /sys/firmware/acpi/tables/IORT; do
  if [[ -e "$tbl" ]]; then
    FIRMWARE_TABLE="$(basename "$tbl")"
    break
  fi
done
printf 'DMA_HARDWARE_INFO groups=%s shared_groups=%s firmware_table=%s\n' "$GROUP_COUNT" "$SHARED" "$FIRMWARE_TABLE"

if [[ -x "${1:-}" ]]; then
  "$1"
fi
echo "DMA_ISOLATION_CHECK_OK"
