#!/usr/bin/env python3
"""Deterministic SHA-256 artifact manifest generator and verifier.

Compatible with the KernelGhost-gif/actions integrity workflow contract:
records normalized relative paths and SHA-256 digests, refuses symlinks,
path traversal, unexpected extra files, missing files, and modified bytes.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path, PurePosixPath


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_rel(raw: str) -> str:
    p = PurePosixPath(raw)
    if (
        not raw
        or p.is_absolute()
        or "\\" in raw
        or "\x00" in raw
        or any(part in ("", ".", "..") for part in p.parts)
    ):
        raise ValueError(f"unsafe manifest path: {raw!r}")
    return p.as_posix()


def create_manifest(directory: Path, output: Path) -> None:
    if not directory.is_dir():
        raise SystemExit(f"FAIL: not a directory: {directory}")
    out_resolved = output.resolve()
    dir_resolved = directory.resolve()
    if out_resolved == dir_resolved or dir_resolved in out_resolved.parents:
        raise SystemExit("FAIL: manifest output must be stored outside the hashed directory")
    files: dict[str, dict[str, object]] = {}
    for item in sorted(directory.rglob("*")):
        if item.is_symlink():
            raise SystemExit(f"FAIL: refusing symlink in artifact directory: {item}")
        if not item.is_file():
            continue
        rel = safe_rel(item.relative_to(directory).as_posix())
        files[rel] = {"sha256": sha256_file(item), "size": item.stat().st_size}
    manifest = {"schema_version": 1, "algorithm": "sha256", "files": files}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Created artifact manifest: {output} ({len(files)} files)")


def verify_manifest(directory: Path, manifest_path: Path) -> None:
    if not directory.is_dir():
        raise SystemExit(f"FAIL: not a directory: {directory}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or manifest.get("algorithm") != "sha256":
        raise SystemExit("FAIL: unsupported manifest format")
    expected = manifest.get("files")
    if not isinstance(expected, dict):
        raise SystemExit("FAIL: manifest files field must be an object")

    seen: set[str] = set()
    for raw_rel, meta in expected.items():
        rel = safe_rel(raw_rel)
        target = directory / rel
        if target.is_symlink() or not target.is_file():
            raise SystemExit(f"FAIL: missing or non-regular artifact file: {rel}")
        exp_hash = meta.get("sha256", "")
        exp_size = meta.get("size", -1)
        if not (isinstance(exp_hash, str) and len(exp_hash) == 64 and all(c in "0123456789abcdef" for c in exp_hash)):
            raise SystemExit(f"FAIL: malformed sha256 for {rel}")
        if target.stat().st_size != exp_size:
            raise SystemExit(f"FAIL: size mismatch for {rel}")
        if sha256_file(target) != exp_hash:
            raise SystemExit(f"FAIL: digest mismatch for {rel}")
        seen.add(rel)

    for item in sorted(directory.rglob("*")):
        if item.is_symlink():
            raise SystemExit(f"FAIL: unexpected symlink in artifact directory: {item}")
        if item.is_file():
            rel = safe_rel(item.relative_to(directory).as_posix())
            if rel not in seen:
                raise SystemExit(f"FAIL: unmanifested extra file: {rel}")
    print(f"Artifact manifest VERIFIED: {len(seen)} files")


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[1] == "create" and argv[3] == "--output":
        create_manifest(Path(argv[2]), Path(argv[4]))
        return 0
    if len(argv) == 4 and argv[1] == "verify":
        verify_manifest(Path(argv[2]), Path(argv[3]))
        return 0
    print("usage:\n  verify_artifact_manifest.py create DIR --output MANIFEST.json\n  verify_artifact_manifest.py verify DIR MANIFEST.json", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
