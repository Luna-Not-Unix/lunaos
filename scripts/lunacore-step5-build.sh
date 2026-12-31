#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="$ROOT/platform/lunacore/step2.lock.json"
WORK="${LUNACORE_STEP5_WORKDIR:-$ROOT/out/lunacore-step5}"
SOURCES="$WORK/sources"
ORBIT_ROOT="$SOURCES/Orbit"
RUST_SEL4_ROOT="$SOURCES/rust-sel4"
ARTIFACTS="$WORK/artifacts"
STEP5_SOURCE="$ROOT/platform/lunacore/step5"

die() { printf '[lunacore-step5] ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '[lunacore-step5] %s\n' "$*"; }

python3 "$ROOT/scripts/verify_composition.py" "$ROOT/security/policies/step5-composition.json"
python3 "$ROOT/scripts/gen_step5_manifest.py" --check

lock_value() {
  python3 - "$LOCK" "$1" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as s:
    v = json.load(s)
for part in sys.argv[2].split("."):
    v = v[part]
print(v)
PY
}

ORBIT_URL="$(lock_value orbit.repository)"
ORBIT_REV="$(lock_value orbit.revision)"
RUST_SEL4_URL="$(lock_value rust_sel4.repository)"
RUST_SEL4_REV="$(lock_value rust_sel4.revision)"
RUST_TOOLCHAIN="$(lock_value rust_sel4.rust_toolchain)"

clone_at() {
  local url="$1" rev="$2" dest="$3" fmt="$4"
  mkdir -p "$(dirname "$dest")"
  git init --quiet --object-format="$fmt" --initial-branch=step5 "$dest"
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch --quiet --depth 1 origin "$rev"
  git -C "$dest" checkout --quiet --detach FETCH_HEAD
  [[ "$(git -C "$dest" rev-parse HEAD)" == "$rev" ]] || die "revision mismatch for $url"
}

[[ -n "$WORK" && "$WORK" != "/" && "$WORK" != "$ROOT" ]] || die "unsafe WORK path"
umask 077
rm -rf -- "$WORK"
mkdir -p "$SOURCES" "$ARTIFACTS"

log "Fetching pinned Orbit and rust-sel4 revisions"
clone_at "$ORBIT_URL" "$ORBIT_REV" "$ORBIT_ROOT" "sha256"
clone_at "$RUST_SEL4_URL" "$RUST_SEL4_REV" "$RUST_SEL4_ROOT" "sha1"

log "Building pinned seL4 kernel, QEMU, and cross-compiler via Nix"
(
  cd "$RUST_SEL4_ROOT"
  nix-build -A worlds.default.seL4 --no-out-link > "$WORK/sel4-prefix.txt"
  nix-build -A pkgs.build.this.qemuForSeL4 --no-out-link > "$WORK/qemu-store.txt"
  nix-build -A pkgs.host.aarch64.none.stdenv.cc --no-out-link > "$WORK/cross-cc-store.txt"
)

SEL4_PREFIX="$(cat "$WORK/sel4-prefix.txt")"
QEMU_BIN="$(cat "$WORK/qemu-store.txt")/bin/qemu-system-aarch64"
CROSS_CC_STORE="$(cat "$WORK/cross-cc-store.txt")"
CROSS_GCC=""
for cand in "$CROSS_CC_STORE"/bin/*gcc; do
  if [[ -x "$cand" && "$cand" != *gcc-ar* && "$cand" != *gcc-nm* && "$cand" != *gcc-ranlib* ]]; then
    CROSS_GCC="$cand"
    break
  fi
done
[[ -n "$CROSS_GCC" ]] || die "AArch64 cross compiler missing"
CROSS_AR="${CROSS_GCC%gcc}ar"

export ROOT WORK ARTIFACTS ORBIT_ROOT RUST_SEL4_ROOT STEP5_SOURCE
export SEL4_PREFIX QEMU_BIN CROSS_GCC CROSS_AR RUST_TOOLCHAIN

(
  cd "$RUST_SEL4_ROOT"
  nix-shell -A shellForHacking --run '
    set -Eeuo pipefail
    rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rust-src
    export RUSTUP_TOOLCHAIN="$RUST_TOOLCHAIN"
    export SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C LANG=C
    export CARGO_INCREMENTAL=0
    export CC="$CROSS_GCC" AR="$CROSS_AR"
    export SEL4_PREFIX SEL4_KERNEL="$SEL4_PREFIX/bin/kernel.elf"
    export SEL4_PLATFORM_INFO="$SEL4_PREFIX/support/platform_gen.json"
    export RUST_TARGET_PATH="$ORBIT_ROOT/L4/toolchain/targets"
    export CARGO_TARGET_AARCH64_SEL4_LINKER=rust-lld

    RUST_SEL4_TARGET="$WORK/target-rust-sel4"
    CARGO_TARGET_DIR="$RUST_SEL4_TARGET" cargo build \
      --manifest-path "$RUST_SEL4_ROOT/Cargo.toml" --locked --release \
      --target aarch64-unknown-none \
      -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem \
      --package sel4-kernel-loader
    CARGO_TARGET_DIR="$RUST_SEL4_TARGET" cargo build \
      --manifest-path "$RUST_SEL4_ROOT/Cargo.toml" --locked --release \
      --package sel4-kernel-loader-add-payload

    STEP5_WORK="$ORBIT_ROOT/L4/phase5-work"
    STEP5_TARGET="$WORK/target-step5"
    rm -rf -- "$STEP5_WORK"
    mkdir -p "$STEP5_WORK/.cargo"
    cp -a "$STEP5_SOURCE/." "$STEP5_WORK/"
    cp "$ORBIT_ROOT/L4/toolchain/cargo-config.toml" "$STEP5_WORK/.cargo/config.toml"
    cp "$RUST_SEL4_ROOT/Cargo.lock" "$STEP5_WORK/Cargo.lock"

    export CARGO_TARGET_DIR="$STEP5_TARGET"
    export RUSTFLAGS="-Zunstable-options --remap-path-prefix=$STEP5_WORK=/build"
    CHILD_DIR="$STEP5_TARGET/aarch64-unknown-none/release"
    ROOT_ELF="$STEP5_TARGET/aarch64-sel4/release/lunacore-step5-bootstrap.elf"
    BINS=(uart-driver console-broker audit-service policy-evaluator orbit-supervisor tui-session example-app example-app-v2)

    child_bin() {
      if [[ -s "$CHILD_DIR/$1" ]]; then printf "%s" "$CHILD_DIR/$1"; else printf "%s" "$CHILD_DIR/$1.elf"; fi
    }
    build_all() {
      local mode="$1"
      local lock_args=()
      [[ "$mode" == "locked" ]] && lock_args+=(--locked)
      cargo build --manifest-path "$STEP5_WORK/Cargo.toml" "${lock_args[@]}" --release \
        --package lunacore-step5-child --bins --target aarch64-unknown-none \
        -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem
      CHILD_UART_DRIVER_ELF="$(child_bin uart-driver)" \
      CHILD_CONSOLE_BROKER_ELF="$(child_bin console-broker)" \
      CHILD_AUDIT_SERVICE_ELF="$(child_bin audit-service)" \
      CHILD_POLICY_EVALUATOR_ELF="$(child_bin policy-evaluator)" \
      CHILD_ORBIT_SUPERVISOR_ELF="$(child_bin orbit-supervisor)" \
      CHILD_TUI_SESSION_ELF="$(child_bin tui-session)" \
      CHILD_EXAMPLE_APP_ELF="$(child_bin example-app)" \
      CHILD_EXAMPLE_APP_V2_ELF="$(child_bin example-app-v2)" \
      cargo build --manifest-path "$STEP5_WORK/Cargo.toml" --locked --release \
        --package lunacore-step5 --bin lunacore-step5-bootstrap --target aarch64-sel4 \
        -Z build-std=core,alloc,compiler_builtins -Z build-std-features=compiler-builtins-mem
    }

    cargo clean --manifest-path "$STEP5_WORK/Cargo.toml"
    build_all update
    mkdir -p "$ARTIFACTS/first-build"
    for b in "${BINS[@]}"; do cp "$(child_bin "$b")" "$ARTIFACTS/first-build/$b"; done
    cp "$ROOT_ELF" "$ARTIFACTS/first-build/lunacore-step5-bootstrap.elf"

    cargo clean --manifest-path "$STEP5_WORK/Cargo.toml"
    build_all locked
    : > "$ARTIFACTS/binary-hashes.txt"
    for b in "${BINS[@]}"; do
      h1="$(sha256sum "$ARTIFACTS/first-build/$b" | awk "{print \$1}")"
      h2="$(sha256sum "$(child_bin "$b")" | awk "{print \$1}")"
      test "$h1" = "$h2"
      printf "%s %s\n" "$b" "$h2" >> "$ARTIFACTS/binary-hashes.txt"
    done
    r1="$(sha256sum "$ARTIFACTS/first-build/lunacore-step5-bootstrap.elf" | awk "{print \$1}")"
    r2="$(sha256sum "$ROOT_ELF" | awk "{print \$1}")"
    test "$r1" = "$r2"
    printf "lunacore-step5-bootstrap %s\n" "$r2" >> "$ARTIFACTS/binary-hashes.txt"
    cp "$ROOT_ELF" "$ARTIFACTS/lunacore-step5-bootstrap.elf"

    STEP5_BOOT="$ARTIFACTS/lunacore-step5-qemu.elf"
    "$RUST_SEL4_TARGET/release/sel4-kernel-loader-add-payload" \
      --sel4-prefix "$SEL4_PREFIX" \
      --loader "$RUST_SEL4_TARGET/aarch64-unknown-none/release/sel4-kernel-loader" \
      --app "$ROOT_ELF" --out-file "$STEP5_BOOT" --verbose 2> "$ARTIFACTS/payload-build.log"

    QEMU_LOG="$ARTIFACTS/qemu-step5.serial.log"
    QEMU_STATUS=0
    timeout --signal=TERM --kill-after=5s 60s "$QEMU_BIN" \
      -machine virt,virtualization=on -cpu cortex-a57 -smp 2 -m 2048 \
      -display none -monitor none -serial stdio -no-reboot \
      -kernel "$STEP5_BOOT" > "$QEMU_LOG" 2>&1 || QEMU_STATUS=$?
    python3 "$STEP5_SOURCE/scripts/check-step5-results.py" "$QEMU_LOG" "$ARTIFACTS" "$QEMU_STATUS"
    python3 "$ROOT/scripts/verify_artifact_manifest.py" create "$ARTIFACTS" --output "$WORK/step5-artifact-manifest.json"
    cp "$WORK/step5-artifact-manifest.json" "$ARTIFACTS/step5-artifact-manifest.json"
  '
)
log "LUNACORE_STEP5_VALIDATION_COMPLETE"
