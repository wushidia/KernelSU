#!/usr/bin/env python3
"""Prepare verified ARM32 KSUD assets without committing generated binaries."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSET_DIR = REPO_ROOT / "userspace" / "ksud" / "bin" / "arm"
MANIFEST_PATH = ASSET_DIR / "assets.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_apk(path, url, expected_sha256):
    if path is not None:
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError("Magisk APK exceeds the 16 MiB download limit")
    actual = sha256(data)
    if actual != expected_sha256:
        raise ValueError(f"Magisk APK SHA-256 mismatch: expected {expected_sha256}, got {actual}")
    return data


def validate_elf(data, elf_type, description):
    if len(data) < 52 or data[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError(f"{description} must be a little-endian ELF32 binary")
    actual_type, machine = struct.unpack_from("<HH", data, 16)
    if actual_type != elf_type or machine != 40:
        raise ValueError(f"{description} must be ARM ELF type {elf_type}, machine 40")


def atomic_write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def prepare_busybox(config, apk_path, output_dir):
    apk = read_apk(
        apk_path,
        config["source_apk_url"],
        config["source_apk_sha256"],
    )
    with zipfile.ZipFile(io.BytesIO(apk)) as archive:
        busybox = archive.read(config["zip_entry"])
    actual = sha256(busybox)
    if actual != config["sha256"]:
        raise ValueError(f"BusyBox SHA-256 mismatch: expected {config['sha256']}, got {actual}")
    validate_elf(busybox, 2, "BusyBox")
    output = output_dir / config["file"]
    atomic_write(output, busybox, 0o755)
    print(f"prepared {output}: sha256={actual}")


def prepare_lkm(config, source, output_dir):
    data = source.read_bytes()
    validate_elf(data, 1, "Kernel module")
    prefix = b"vermagic="
    start = data.find(prefix)
    expected_tokens = config["vermagic"].split()
    actual_vermagic = None
    if start >= 0:
        end = data.find(b"\0", start + len(prefix))
        if end >= 0:
            actual_vermagic = data[start + len(prefix):end].decode("ascii", errors="replace")
    if actual_vermagic is None or actual_vermagic.split() != expected_tokens:
        raise ValueError(
            f"Kernel module vermagic mismatch: expected {config['vermagic']!r}, "
            f"got {actual_vermagic!r}"
        )
    output = output_dir / config["file"]
    atomic_write(output, data, 0o644)
    print(f"prepared {output}: sha256={sha256(data)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--magisk-apk",
        type=Path,
        help="use this Magisk v30.4 APK instead of downloading the verified release",
    )
    parser.add_argument(
        "--kernelsu-ko",
        type=Path,
        required=True,
        help="ARM32 KernelSU module built for the exact A.291 kernel release",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ASSET_DIR,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    prepare_busybox(manifest["busybox"], args.magisk_apk, args.output_dir)
    prepare_lkm(manifest["lkm"], args.kernelsu_ko, args.output_dir)


if __name__ == "__main__":
    main()
