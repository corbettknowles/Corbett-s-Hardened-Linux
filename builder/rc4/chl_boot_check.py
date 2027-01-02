"""Validate the installed kernel and staged initramfs inside the Pacman root."""

import hashlib
from pathlib import Path
import subprocess
import sys


def verify(path, digest):
    if path.resolve(strict=True) != path or not path.is_file():
        raise RuntimeError(f"Missing or redirected boot image: {path}")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise RuntimeError(f"Changed boot image: {path}")


def main():
    # Use only the fixed pins supplied by the verified build worker. The
    # receipt must never exist after a failed hash or decompression check.
    kver, kernel_hash, initrd_hash = sys.argv[1:]
    directory = Path("/run/chl-boot")
    image = directory / "initrd.zst"
    verify(Path("/usr/lib/modules") / kver / "vmlinuz", kernel_hash)
    verify(image, initrd_hash)
    subprocess.run(["/usr/bin/zstd", "-qt", image], check=True)
    with (directory / "passed").open("x", encoding="ascii") as receipt:
        receipt.write(f"{kernel_hash} {initrd_hash}\n")


if __name__ == "__main__":
    main()
