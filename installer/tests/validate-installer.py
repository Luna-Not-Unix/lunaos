#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[2]
installer = (root / "installer/lib/lunaos-install").read_text()
tui = (root / "installer/bin/lunaos-installer").read_text()
builder = (root / "installer/build-iso.sh").read_text()

required = {
    "whole-disk check": 'lsblk -dnro TYPE "$DISK"' in installer,
    "canonical non-symlink device check": 'readlink -f -- "$DISK"' in installer and '[[ ! -L "$DISK" ]]' in installer,
    "active boot/live medium guard": 'findmnt -n -o SOURCE "$mp"' in installer,
    "read-only disk guard": 'blockdev --getro "$DISK"' in installer,
    "explicit disk erase confirmation": 'LUNAOS_DISK_ERASE_CONFIRM' in installer,
    "minimum disk size guard": '16 * 1024 * 1024 * 1024' in installer,
    "EFI mount hardening": 'umask=0077,nodev,nosuid,noexec' in installer,
    "yescrypt password hashing": 'chpasswd -c YESCRYPT' in installer,
    "password cleared after use": 'unset PASSWORD' in installer,
    "hardened GRUB kernel command line": 'init_on_alloc=1 init_on_free=1 slab_nomerge' in installer,
    "restricted grub.cfg permissions": 'chmod 0600 "$ROOT/boot/grub/grub.cfg"' in installer,
    "sysctl hardening installed": '99-lunaos-hardening.conf' in installer and '99-lunaos-hardening.conf' in builder,
    "UEFI bootloader": '--target=x86_64-efi' in installer,
    "legacy BIOS bootloader": '--target=i386-pc' in installer,
    "Debian bootstrap": 'debootstrap --arch=amd64' in installer,
    "experimental status disclosure": 'not yet delivered by this preview' in installer,
    "TUI destructive confirmation": 'FINAL DISK CONFIRMATION' in tui,
    "TUI cleanup trap": 'trap cleanup EXIT' in tui,
    "TUI password control-char guard": '[[:cntrl:]]' in tui,
    "Debian security updates enabled": '--security false' not in builder and '--security true' in builder,
    "portable basename ISO checksum": 'sha256sum lunaos-installer-amd64.iso' in builder,
    "sudoers env_reset and secure_path": 'env_reset' in builder and 'secure_path=' in builder,
    "hybrid ISO output": 'iso-hybrid' in builder,
    "GRUB 2 BIOS and UEFI live boot": '--bootloaders grub-pc,grub-efi' in builder,
}
failed = [name for name, passed in required.items() if not passed]
for name, passed in required.items():
    print(f"{'PASS' if passed else 'FAIL'} {name}")
if failed:
    raise SystemExit(f"{len(failed)} installer checks failed")
