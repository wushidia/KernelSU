#!/usr/bin/env python3
"""Prepare ARM32 KSUD assets and verify only the final file SHA-256 hashes."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
ASSET_DIR = REPO_ROOT / "userspace" / "ksud" / "bin" / "arm"
MANIFEST_PATH = ASSET_DIR / "assets.json"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_apk(path, url):
    if path is not None:
        return path.read_bytes()
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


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


def verify_final_hash(data, config, description):
    actual = sha256(data)
    if actual != config["sha256"]:
        raise ValueError(
            f"{description} SHA-256 mismatch: expected {config['sha256']}, got {actual}"
        )
    return actual


def prepare_busybox(config, apk_path, output_dir):
    apk = read_apk(apk_path, config["source_apk_url"])
    with zipfile.ZipFile(io.BytesIO(apk)) as archive:
        busybox = archive.read(config["zip_entry"])
    actual = verify_final_hash(busybox, config, "BusyBox")
    output = output_dir / config["file"]
    atomic_write(output, busybox, 0o755)
    print(f"prepared {output}: sha256={actual}")


def prepare_lkm(config, source, output_dir):
    data = source.read_bytes()
    actual = verify_final_hash(data, config, "Kernel module")
    output = output_dir / config["file"]
    atomic_write(output, data, 0o644)
    print(f"prepared {output}: sha256={actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--magisk-apk",
        type=Path,
        help="use this Magisk v30.4 APK instead of downloading the release",
    )
    parser.add_argument(
        "--kernelsu-ko",
        type=Path,
        required=True,
        help="KernelSU module whose final SHA-256 must match assets.json",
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
