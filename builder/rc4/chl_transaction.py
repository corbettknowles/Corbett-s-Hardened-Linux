"""Run a single offline package transaction in the builder's private namespaces.

This helper is launched as PID 1 by unshare. It must never mount anything in
the parent namespace. The live installer has its own independent transaction.
"""

import hashlib
import os
from pathlib import Path
import subprocess
import sys


KVER = "7.1.2-corbett-hardened-7.1.2-xfce"
KERNEL_SHA256 = "fcf69e731e7db6e5bd7fb9eb0eaf86474f2adcf46226c9e49cb95f8cdfeb6f92"
INITRD_SHA256 = "4ec643d5897e655848be41c784eb0a1d1e8aa2cc76e17020bd7945c3bb61d066"
HOOK = f"""[Trigger]
Type = Package
Operation = Install
Operation = Upgrade
Target = linux-chl-xfce
[Action]
Description = Validating CHL kernel and Toybox initramfs for Limine...
When = PostTransaction
Exec = /usr/bin/python3.14 -IBS /run/chl-boot/check {KVER} {KERNEL_SHA256} {INITRD_SHA256}
"""


def verify_image(path, expected):
    """Check the actual bytes and reject redirection of any path component."""
    if path.resolve(strict=True) != path or not path.is_file():
        raise RuntimeError(f"Unsafe boot image: {path}")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise RuntimeError(f"Unexpected boot image digest: {path}")


def require_isolation(parent_namespaces, root, command):
    # Fix: PID 1 alone does not establish isolation of mounts or networking.
    # Require changed namespace IDs before considering any filesystem mutation.
    if os.getpid() != 1 or os.geteuid() != 0:
        raise RuntimeError("CHL package worker requires isolated PID 1")
    for name, parent in zip(("mnt", "pid", "net", "ipc"), parent_namespaces, strict=True):
        if os.readlink(f"/proc/self/ns/{name}") == parent:
            raise RuntimeError(f"Shared {name} namespace")
    if not root.is_absolute() or root == Path("/") or root.resolve(strict=True) != root:
        raise RuntimeError("Unsafe package transaction root")
    if (not command or command[0] != "/usr/bin/pacman" or "-U" not in command
            or command.count("--root") != 1 or "--hookdir" in command
            or command[command.index("--root") + 1:command.index("--root") + 2] != [str(root)]):
        raise RuntimeError("Expected a single offline Pacman transaction for this root")
    for name in ("proc", "dev", "run"):
        path = root / name
        if not path.is_dir() or path.resolve(strict=True) != path:
            raise RuntimeError(f"Missing or redirected mount point: {path}")
        # util-linux returns 32 only for a confirmed non-mountpoint. Treat
        # a probe error as unsafe, including a failed check for bind mounts.
        status = subprocess.run(["/usr/bin/mountpoint", "-q", path]).returncode
        if status == 0:
            raise SystemExit(90)
        if status != 32:
            raise RuntimeError(f"Cannot determine mount state: {path}")


def mount_runtime(root):
    # Keep /proc read-only. Never bind the host /dev or /run as a whole.
    for name, filesystem, options in (
        ("proc", "proc", "nosuid,nodev,noexec,ro"),
        ("dev", "tmpfs", "nosuid,noexec,mode=755"),
        ("run", "tmpfs", "nosuid,nodev,mode=755"),
    ):
        subprocess.run(["/usr/bin/mount", "-t", filesystem, "-o", options,
                        filesystem, root / name], check=True)
    dev = root / "dev"
    for name in ("null", "zero", "full", "random", "urandom"):
        device = Path("/dev") / name
        if device.is_symlink() or not device.is_char_device():
            raise RuntimeError(f"Missing character device: {device}")
        (dev / name).touch(exist_ok=False)
        subprocess.run(["/usr/bin/mount", "--bind", device, dev / name], check=True)
    (dev / "fd").symlink_to("/proc/self/fd")
    for index, name in enumerate(("stdin", "stdout", "stderr")):
        (dev / name).symlink_to(f"fd/{index}")
    (dev / "shm").mkdir(mode=0o700)
    (dev / "shm").chmod(0o1777)


def stage_hook(root, initrd, check_source):
    """Keep the hook private and transaction-only in the new tmpfs."""
    import shutil

    runtime = root / "run"
    if runtime.resolve(strict=True) != runtime:
        raise RuntimeError("Redirected transaction runtime")
    directory = runtime / "chl-boot"
    directory.mkdir(mode=0o700)
    verify_image(initrd, INITRD_SHA256)
    image = directory / "initrd.zst"
    with initrd.open("rb") as src, image.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    image.chmod(0o600)
    verify_image(image, INITRD_SHA256)
    for name, data in (("90-mkinitcpio-install.hook", HOOK), ("check", check_source)):
        with (directory / name).open("x", encoding="utf-8") as dest:
            dest.write(data)
    return directory


def require_hook(root, directory):
    # A successful Pacman exit alone is insufficient if a hook was skipped.
    receipt = directory / "passed"
    if (not receipt.is_file() or receipt.resolve(strict=True) != receipt
            or receipt.read_bytes() != f"{KERNEL_SHA256} {INITRD_SHA256}\n".encode("ascii")):
        raise RuntimeError("Missing or invalid CHL boot hook receipt")
    verify_image(root / "usr/lib/modules" / KVER / "vmlinuz", KERNEL_SHA256)
    verify_image(directory / "initrd.zst", INITRD_SHA256)


def main(arguments):
    parents = arguments[:4]
    root, initrd = map(Path, arguments[4:6])
    check_source, *command = arguments[6:]
    require_isolation(parents, root, command)
    mount_runtime(root)
    directory = stage_hook(root, initrd, check_source)
    # Keep the parent's stdin and stderr intact for the reviewed JACK prompts.
    result = subprocess.run([*command, "--hookdir", directory],
                            env={**os.environ, "SYSTEMD_OFFLINE": "1"})
    if result.returncode:
        raise SystemExit(result.returncode if result.returncode > 0 else 128 - result.returncode)
    require_hook(root, directory)


if __name__ == "__main__":
    main(sys.argv[1:])
