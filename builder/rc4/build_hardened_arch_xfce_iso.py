#!/usr/bin/env python3
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git
"""Build a UEFI-only Corbett's Hardened Linux live/install/update ISO.

This script is tailored to Corbett's existing tree layout but every important
path can be overridden on the command line.

Run as root, for example:

  sudo python3 build_hardened_arch_iso.py \
      --version 1.10-alpha \
      --repo-url 'https://sourceforge.net/projects/hardened-linux-updater/files/updates/update-xfce.json/download' \
      --install-tools

The generated ISO is intended for UEFI systems. Secure Boot must be disabled
unless the Limine binary and kernel are signed with a key trusted by firmware.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import getpass
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Iterable, Sequence


HOST_PACKAGES = [
    "squashfs-tools",
    "libisoburn",
    "dosfstools",
    "mtools",
    "rsync",
    "zstd",
    "cpio",
    "btrfs-progs",
    "gptfdisk",
    "parted",
    "curl",
    "jq",
    "strace",
]

HOST_COMMANDS = [
    "readelf",
    "/usr/bin/visudo",
    "rsync",
    "mksquashfs",
    "unsquashfs",
    "xorriso",
    "mkfs.fat",
    "mcopy",
    "zstd",
    "cpio",
    "find",
]

LIVE_TOOLS = [
    "bsdtar",
    "pacman-key",
    "sgdisk",
    "partprobe",
    "mkfs.fat",
    "mkfs.btrfs",
    "btrfs",
    "rsync",
    "lsblk",
    "blkid",
    "findmnt",
    "mount",
    "umount",
    "chroot",
    "udevadm",
    "systemctl",
    "useradd",
    "chpasswd",
    "curl",
    "jq",
    "sha512sum",
    "sort",
    "sed",
    "awk",
    "grep",
    "mountpoint",
    "readlink",
    "head",
    "tail",
    "tr",
    "mktemp",
    "mv",
    "sync",
    "reboot",
    "chmod",
    "rm",
    "mkdir",
    "cp",
    "strace",
]

DOLPHIN_RUNTIME = {
    "udisks2": [
        "usr/bin/udisksctl", "usr/lib/udisks2/udisksd",
        "usr/lib/systemd/system/udisks2.service",
        "usr/share/dbus-1/system-services/org.freedesktop.UDisks2.service",
        "usr/share/polkit-1/actions/org.freedesktop.UDisks2.policy",
    ],
    "polkit-gnome": ["usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1"],
    "xdg-desktop-portal-gtk": [
        "usr/lib/xdg-desktop-portal-gtk",
        "usr/lib/systemd/user/xdg-desktop-portal-gtk.service",
        "usr/share/dbus-1/services/org.freedesktop.impl.portal.desktop.gtk.service",
        "usr/share/xdg-desktop-portal/portals/gtk.portal",
    ],
}

LIVE_PACKAGES = [
    # Pacman and its ABI providers are required by the RC4 package lock.
    *DOLPHIN_RUNTIME,
    "xfconf",
    "strace",
    "fish",
    "nano",
]

LIVE_PACKAGE_BINARIES = {
    **DOLPHIN_RUNTIME,
    "xfconf": ["usr/bin/xfconf-query"],
    "strace": ["usr/bin/strace"],
    "fish": ["usr/bin/fish"],
    "nano": ["usr/bin/nano"],
}

REQUIRED_KERNEL_CONFIG = {
    "CONFIG_EFI": "y",
    "CONFIG_EFIVAR_FS": "y",
    "CONFIG_IKCONFIG": "y",
    "CONFIG_SECURITY": "y",
    "CONFIG_SECURITY_SELINUX": "y",
    "CONFIG_AUDIT": "y",
    "CONFIG_AUDITSYSCALL": "y",
    "CONFIG_MODULE_SIG": "y",
    "CONFIG_MODULE_SIG_FORCE": "y",
    "CONFIG_MODULE_SIG_ALL": "y",
    "CONFIG_CPU_MITIGATIONS": "y",
    "CONFIG_MITIGATION_SSB": "y",
    "CONFIG_RESET_ATTACK_MITIGATION": "y",
    "CONFIG_EFI_STUB": "y",
    "CONFIG_BLK_DEV_INITRD": "y",
    "CONFIG_DEVTMPFS": "y",
    "CONFIG_DEVTMPFS_MOUNT": "y",
    "CONFIG_BLK_DEV_LOOP": "y",
    "CONFIG_ISO9660_FS": "y",
    "CONFIG_SQUASHFS": "y",
    "CONFIG_SQUASHFS_ZSTD": "y",
    "CONFIG_OVERLAY_FS": "y",
    "CONFIG_TMPFS": "y",
    "CONFIG_RD_ZSTD": "y",
    "CONFIG_EFI_PARTITION": "y",
    "CONFIG_SQUASHFS_XATTR": "y",
    "CONFIG_SCSI": "y",
    "CONFIG_BLK_DEV_SD": "y",
    "CONFIG_USB_SUPPORT": "y",
    "CONFIG_USB": "y",
    "CONFIG_USB_XHCI_HCD": "y",
    "CONFIG_USB_XHCI_PCI": "y",
    "CONFIG_USB_STORAGE": "y",
}


class BuildError(RuntimeError):
    pass


def original_user_home() -> Path:
    user = os.environ.get("SUDO_USER")
    if user:
        return Path(pwd.getpwnam(user).pw_dir)
    return Path.home()


# === Process execution and build path safety ===
def run(
    cmd: Sequence[str | os.PathLike[str]],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    capture: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    argv = [os.fspath(x) for x in cmd]
    print("+", shlex.join(argv), flush=True)
    return subprocess.run(
        argv,
        cwd=os.fspath(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=capture,
        check=check,
    )


def require_root() -> None:
    if os.geteuid() != 0:
        raise BuildError(
            "Run this builder as root, for example: sudo python3 build_hardened_arch_iso.py ..."
        )


def safe_remove_tree(path: Path, home: Path) -> None:
    resolved = path.resolve()
    forbidden = {Path("/"), home.resolve(), Path("/home"), Path("/root"), Path("/mnt")}
    if resolved in forbidden or len(resolved.parts) < 4:
        raise BuildError(f"Refusing to remove unsafe path: {resolved}")
    if resolved.exists():
        shutil.rmtree(resolved)


def write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(mode)


def copy_file(src: Path, dst: Path, mode: int | None = None) -> None:
    if not src.exists():
        raise BuildError(f"Required file not found: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst, follow_symlinks=False)
    if mode is not None:
        dst.chmod(mode)


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def command_in_root(root: Path, name: str) -> Path | None:
    for rel in (
        f"usr/local/sbin/{name}",
        f"usr/local/bin/{name}",
        f"usr/sbin/{name}",
        f"usr/bin/{name}",
        f"sbin/{name}",
        f"bin/{name}",
    ):
        p = root / rel
        # Absolute symlinks are valid inside the future initramfs even
        # though they can appear broken when followed from the host.
        if p.exists() or p.is_symlink():
            return p
    return None


def copy_path_preserving_links(src: Path, root: Path) -> None:
    """Copy src and its symlink target chain to the same absolute paths below root."""
    src = Path(src)
    seen: set[Path] = set()
    current = src
    while True:
        if current in seen:
            break
        seen.add(current)
        dst = root / current.relative_to("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if current.is_symlink():
            target = os.readlink(current)
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            os.symlink(target, dst)
            next_path = (current.parent / target).resolve() if not target.startswith("/") else Path(target)
            current = next_path
            continue
        shutil.copy2(current, dst)
        break


def ldd_dependencies(binary: Path) -> list[Path]:
    cp = run(["ldd", binary], capture=True, check=False)
    if cp.returncode != 0:
        # Static binaries commonly produce a non-zero exit code.
        return []
    deps: list[Path] = []
    for line in cp.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        match = re.search(r"=>\s+(/[^\s]+)", line)
        if match:
            deps.append(Path(match.group(1)))
            continue
        match = re.match(r"(/[^\s]+)\s+\(", line)
        if match:
            deps.append(Path(match.group(1)))
    return deps


def stage_host_tool(root: Path, name: str) -> None:
    if command_in_root(root, name):
        return
    found = shutil.which(name)
    if not found:
        raise BuildError(f"Host command is missing and cannot be staged into the live root: {name}")
    binary = Path(found).resolve()
    print(f"Staging missing live tool: {name} ({binary})")
    copy_path_preserving_links(Path(found), root)
    if Path(found).is_symlink():
        copy_path_preserving_links(binary, root)
    for dep in ldd_dependencies(binary):
        copy_path_preserving_links(dep, root)


def install_host_tools() -> None:
    if not shutil.which("pacman"):
        raise BuildError("--install-tools currently supports an Arch host with pacman.")
    if os.geteuid() != 0 and shutil.which("sudo"):
        run(["sudo", "pacman", "-S", "--needed", "--noconfirm", *HOST_PACKAGES])
    else:
        run(["pacman", "-S", "--needed", "--noconfirm", *HOST_PACKAGES])


def check_host_tools() -> None:
    missing = [name for name in HOST_COMMANDS if not shutil.which(name)]
    if missing:
        packages = " ".join(HOST_PACKAGES)
        raise BuildError(
            "Missing host commands: "
            + ", ".join(missing)
            + f"\nInstall them with:\n  sudo pacman -S --needed {packages}\n"
            + "or rerun this builder with --install-tools."
        )


def kernel_release(kernel_src: Path, kernel_build: Path) -> str:
    release = kernel_build / "include/config/kernel.release"
    if not release.is_file() or release.resolve() != release:
        raise BuildError("Missing or redirected prebuilt kernel release")
    value = release.read_text().strip()
    if not re.fullmatch(r"7\.1\.2[-A-Za-z0-9_.+]*-xfce", value):
        raise BuildError(f"Expected the prebuilt 7.1.2 XFCE kernel, got {value!r}")
    return value


def parse_kernel_config(config_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in config_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def check_kernel_config(config_path: Path) -> None:
    cfg = parse_kernel_config(config_path)
    bad: list[str] = []
    for key, wanted in REQUIRED_KERNEL_CONFIG.items():
        actual = cfg.get(key, "not set")
        if actual != wanted:
            bad.append(f"{key}={actual} (need {wanted})")
    if bad:
        raise BuildError(
            "The XFCE ISO requires these features built into the kernel:\n  "
            + "\n  ".join(bad)
            + "\nRebuild the kernel with them set to =y, then rerun the builder."
        )


def ensure_toybox_applets(initramfs_root: Path) -> None:
    toybox_candidates = [
        initramfs_root / "bin/toybox",
        initramfs_root / "usr/bin/toybox",
    ]
    toybox = next((p for p in toybox_candidates if p.exists()), None)
    required = [
        "sh",
        "mount",
        "umount",
        "mkdir",
        "cat",
        "sleep",
        "switch_root",
        "losetup",
        "blkid",
        "head",
        "grep",
    ]
    if toybox is None:
        missing = [x for x in required if command_in_root(initramfs_root, x) is None]
        if missing:
            raise BuildError(
                "The base initramfs has no Toybox binary and is missing: " + ", ".join(missing)
            )
        return

    cp = run([toybox], capture=True, check=False)
    # Toybox versions may print their applet list to stdout or stderr and
    # may return nonzero when invoked without an applet.
    listing = (cp.stdout or "") + "\n" + (cp.stderr or "")
    supported = set(re.findall(r"[A-Za-z0-9_.+-]+", listing))
    for name in required:
        if command_in_root(initramfs_root, name):
            continue
        if name not in supported:
            raise BuildError(f"Toybox in the initramfs does not provide required applet: {name}")
        link = initramfs_root / "bin" / name
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("toybox", link)


@dataclasses.dataclass
class BuildPaths:
    home: Path
    runtime_root: Path
    kernel_src: Path
    kernel_build: Path
    kernel_artifacts: Path
    initramfs_stage: Path
    theme_dir: Path
    limine_dir: Path
    work: Path
    output: Path

    @property
    def live_root(self) -> Path:
        return self.work / "live-root"

    @property
    def iso_root(self) -> Path:
        return Path(os.environ["CHL_PRIVATE_ISO_ROOT"]) if "CHL_PRIVATE_ISO_ROOT" in os.environ else self.work / "iso-root"

    @property
    def initramfs_root(self) -> Path:
        return self.work / "live-initramfs"

    @property
    def esp_root(self) -> Path:
        return self.work / "esp-root"

    @property
    def esp_image(self) -> Path:
        return self.work / "hardened-arch-esp.img"

    @property
    def live_initrd(self) -> Path:
        return self.work / "initramfs-live.img.zst"


@dataclasses.dataclass
class BuildConfig:
    version: str
    release_channel: str
    repo_url: str
    volume_label: str
    jobs: int
    force: bool
    keep_work: bool
    public_build: bool


# A reviewed inventory is independent of the live ALPM database.
_NATIVE_DIR = Path("/home/corbett/chl-native-target")
_NATIVE_PIN = os.environ.get("CHL_TARGET_MANIFEST_SHA256", "")
_NATIVE_QT = b"CHL_NATIVE_TARGET_VERIFIED_V1"


# === Offline Qt verification and distribution requirements ===
def _check_qt_abi(binary: Path, root: Path) -> None:
    """Compare versioned Qt imports offline. Never run the target or its loader."""
    if (not binary.is_file() or binary.is_symlink() or _NATIVE_QT not in binary.read_bytes()
            or b"SDDM remains the recommended default" not in binary.read_bytes()
            # Older launchers hide the optional shell even with a new backend.
            or b"Open MPI and Zsh are optional." not in binary.read_bytes()
            or b"--accept-installation-risk=" not in binary.read_bytes()
            or b"CHL_STEP " not in binary.read_bytes()
            or b"/usr/local/sbin/hardened-install" not in binary.read_bytes()):
        raise BuildError(f"Missing or stale native Qt installer: {binary}")

    def symbols(path, imports):
        output = subprocess.check_output(["readelf", "-W", "--dyn-syms", path],
                                         text=True, env={**os.environ, "LC_ALL": "C"})
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 8 or not parts[0].endswith(":") or "@Qt_" not in parts[7]:
                continue
            if (parts[6] == "UND") == imports and parts[4] == "GLOBAL":
                yield parts[7].replace("@@", "@")

    required = set(symbols(binary, True))
    if not any(name.startswith("qt_version_tag@Qt_6.") for name in required):
        raise BuildError("Qt installer lacks a Qt 6 version tag")
    for module in ("Core", "Widgets", "Gui", "Network"):
        lib = (root / f"usr/lib/libQt6{module}.so.6").resolve()
        if lib.parent != root / "usr/lib" or not lib.is_file():
            raise BuildError(f"Missing or redirected target Qt library: {module}")
        required.difference_update(symbols(lib, False))
    if required:
        raise BuildError(f"Unresolved target Qt symbols in {binary}: {sorted(required)[:8]}")


def _reject_integration(value, location):
    import re
    if re.search(r"flatpak|flathub|revokefs-fuse", value, re.I):
        raise ValueError(f"Prohibited Flatpak integration in {location}")


def _check_distribution(root):
    """Read only package and system integration data. Never follow guest links."""
    import os, re, stat, mmap
    from pathlib import Path
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f"Invalid distribution root: {root}")

    def failed(error):
        raise error

    # update-mime-database emits passive descriptions even without a handler.
    # This exception is deliberately tied to the exact signed provider and output.
    import hashlib
    descriptions = {
        "usr/share/mime/application/vnd.flatpak.xml": "4aad98c57cb6557aa5d1fe83dacf817ac3bf2b470a1768d695a9fb08eebacccc",
        "usr/share/mime/application/vnd.flatpak.ref.xml": "2ddca95aa7354f76711da105b4a0d0b1eed6287519d1ada74b81b77b77c5782a",
        "usr/share/mime/application/vnd.flatpak.repo.xml": "a5763ff21d133522b2757259081000beb5f46babce1bdb81a363cd23a76b24b1",
    }
    def verify_description(key, digest):
        item = root / key
        st = item.lstat()
        if (item.resolve() != item or not stat.S_ISREG(st.st_mode)
                or (st.st_uid, st.st_gid, st.st_nlink, stat.S_IMODE(st.st_mode)) != (0, 0, 1, 0o644)
                or hashlib.sha256(item.read_bytes()).hexdigest() != digest):
            raise ValueError(f"Unverified MIME data: {key}")

    if any(os.path.lexists(root / key) for key in descriptions):
        provider = "usr/share/mime/packages/freedesktop.org.xml"
        owners, versions = _rc4_index(root)
        if (versions.get("shared-mime-info") != "2.5.1-2" or owners.get(provider) != "shared-mime-info"
                or any(key in owners for key in descriptions)):
            raise ValueError("Unexpected Flatpak MIME data provider")
        verify_description(provider, "fca2775a037ee19846281cdcbaa36792467d526a060398d1a02e0186b503ea0d")
        for key, digest in descriptions.items():
            verify_description(key, digest)

    for base in ("etc", "usr", "opt", "var/lib", "var/cache/pacman/pkg", "home", "root"):
        start = root / base
        if start.resolve() != start:
            raise ValueError(f"Redirected distribution directory: {base}")
        if not start.exists():
            continue
        for folder, dirs, files in os.walk(start, onerror=failed):
            parent = Path(folder)
            rel = parent.relative_to(root).as_posix()
            if base in ("home", "root"):
                # Check only standard per-user integration locations.
                if rel == "home":
                    continue
                if rel == "root" or rel.count("/") == 1:
                    dirs[:] = [d for d in dirs if d in (".local", ".config", ".var")]
                elif rel.endswith("/.local"):
                    dirs[:] = [d for d in dirs if d == "share"]
                elif rel.endswith("/.local/share"):
                    dirs[:] = [d for d in dirs if d in ("applications", "flatpak")]
            for name in dirs + files:
                key = rel + "/" + name
                if key in descriptions:
                    verify_description(key, descriptions[key])
                    continue
                _reject_integration(name, key)
                path = parent / name
                if path.is_symlink():
                    _reject_integration(os.readlink(path), key)
                    continue
                if not stat.S_ISREG(path.lstat().st_mode):
                    continue
                if name in ("passwd", "shadow", "group", "gshadow") and rel == "etc":
                    with path.open("rb") as stream:
                        for row in stream:
                            if row.partition(b":")[0].lower() == b"flatpak":
                                raise ValueError(f"Prohibited service identity in {key}")
                    continue
                if rel.startswith("var/lib/pacman/local/") and name in ("desc", "files"):
                    section = ""
                    for row in path.read_text(errors="replace").splitlines():
                        if row.startswith("%"):
                            section = row
                        elif section in ("%NAME%", "%DEPENDS%", "%PROVIDES%", "%FILES%"):
                            _reject_integration(row, key)
                    continue
                if not (rel.startswith(("etc", "usr", "opt")) or name.endswith(".desktop")):
                    continue
                if name.endswith((".service", ".socket", ".timer", ".desktop", ".hook", ".policy",
                                  ".rules", ".activate", ".preset", ".portal", ".flatpakrepo")) or "/sysusers.d/" in key or \
                        "/tmpfiles.d/" in key or key == "etc/pacman.conf" or "/pacman.d/hooks/" in key:
                    lines = path.read_text(errors="replace").splitlines()
                    for row in lines:
                        # The shared XDG unit's upstream human-readable description
                        # names Flatpak. Still validate every executable and directive.
                        if (key == "usr/lib/systemd/user/xdg-document-portal.service"
                                and row == "Description=flatpak document portal service"
                                and "ExecStart=/usr/lib/xdg-document-portal" in lines
                                and "BusName=org.freedesktop.portal.Documents" in lines):
                            continue
                        if not row.lstrip().startswith(("#", ";")):
                            _reject_integration(row, key)
                elif rel.startswith(("usr/bin", "usr/lib", "usr/local", "opt")) and (
                        ".so" in name or path.stat().st_mode & 0o111):
                    with path.open("rb") as stream:
                        if stream.read(4) == b"\x7fELF":
                            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
                                if image.find(b"libflatpak.so") >= 0:
                                    raise ValueError(f"Prohibited Flatpak library reference in {key}")


def _distribution_gate(root):
    try:
        _check_distribution(root)
    except (OSError, ValueError) as error:
        raise BuildError(f"CHL package policy failed for {root}: {error}") from error


# RC4 desktop packages belong to ALPM, including plugins, data, translations
# and links whose names do not look like KDE libraries.
_RC4_KDE = frozenset("attica dolphin kbookmarks kcmutils kcodecs kcolorscheme kcompletion kconfig kconfigwidgets kcoreaddons kcrash kdbusaddons kfilemetadata kguiaddons ki18n kiconthemes kio kitemviews kjobwidgets knewstuff knotifications konsole kparts kpty kservice ktextwidgets kwidgetsaddons kwindowsystem kxmlgui solid sonnet".split())
_RC4_XFCE = frozenset("gtk-layer-shell libxfce4ui libxfce4util libxfce4windowing xfce4-panel xfce4-session xfce4-settings xfce4-whiskermenu-plugin xfconf xfdesktop xfwm4".split())
_RC4_DEFAULT_HASHES = {'etc/environment.d/90-hardened-accessibility.conf': 'f1cf58ef76759237c51bf7cdfd9d7d99bf51b42d8c90fedf3e362d4d8d32767e',
 'etc/skel/.config/autostart/hardened-xfce-first-login.desktop': '7bc85f46a8c930a6b2eeaf03991480bff12e4dc21597e94ea6d267a755188d25',
 'etc/skel/.config/kdeglobals': '4d5874d2a48f6b83da2b81ce963d3bb50e069747eb745c3a33f9e4328a036296',
 'etc/skel/.config/xfce-mimeapps.list': '8dcce287e6ffff9ebe8efdd7ee1a392c4dbd9bde312876e9221b791506f83848',
 'etc/skel/.config/xfce4/helpers.rc': '92015f373bc9488bd4881521cf60dc13cfcd378390bc32381b613bd97563443d',
 'etc/skel/.config/xfce4/panel/launcher-14/chl-network-status.desktop': '26c8ba14bcfb9968365638bb89d815000f24e2d657482b9dcb45a1d0152b5578',
 'etc/skel/.config/xfce4/panel/launcher-3/firefox.desktop': '406f0655122413fadc22cddcd7075e692e30c2d80b9554708f1337993155d05e',
 'etc/skel/.config/xfce4/panel/launcher-4/chromium.desktop': 'f8cbb4396bf098251a5ba0b26b14d43b203cbc6becf177b736e412e76b2489af',
 'etc/skel/.config/xfce4/panel/launcher-5/org.kde.konsole.desktop': '89ff4ca22eb36562274fadfd654b7450ba2c58257d9d9bb37a0f9b7afa8e2f2f',
 'etc/skel/.config/xfce4/panel/launcher-6/org.kde.dolphin.desktop': '42d07d74c648dc96ea5a7e26adbab47ea777b38dbaea087fe105e16b0a6480e9',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/accessibility.xml': 'a650c1ea167c76a0fc8e0158d014978a96b3f0dfb9ac5e5d9aa0147e6e48454b',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml': '8fec2c453316eccb7da76cbd976a75688235fdf4fdf01318cd252ddad0179a56',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-keyboard-shortcuts.xml': '4c2e1dac4f4798994c787a86a6465059533cf1b73f33fae777831bc7749c41b1',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-notifyd.xml': 'a9af2de12b91d3d27863a08c4e7b76ee05b9358ad1cce35e3b6d297c8c27cf7a',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml': 'ca390e2bb5050e610d428c68b300302486569f821686bd45e9e76321f6babefb',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-session.xml': '394e267f0f4b29acdfbfa61f5bbfbecc02540770341450d3e83a27e83347ddbf',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml': 'a57f76df6a5e97c22bbd9810c502bcde5aee8349c24beb99a7fa973071ad00d0',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml': '09901ca4d7238e5c4a913eaeeb02e16897304042430de790b6e42a50047465e8',
 'etc/xdg/autostart/xfce-polkit-gnome-authentication-agent-1.desktop': '74c94c5f7893d714e04ec7d8b8520c978a5748757a0cdcf5128492f09f31b643',
 'usr/lib/sddm/sddm.conf.d/default.conf': '33f8cedbcaa4f1843714c8c4c7b7499d9c427abc39dcc848aac3d8c5da4588d8',
 'usr/lib/sddm/sddm.conf.d/zz-chl-deep-explorer.conf': '002490c6c8fdda94cc395cc034c652f082f1ad7aad042b5ff8f97abbf30ac1aa',
 'usr/local/bin/hardened-toggle-orca': 'ce6075a9f71b082adff58432456f32cc3ffd40eb9709128d6f301310671f7a25',
 'usr/local/bin/hardened-xfce-first-login': '4b54e031fb47c014e762112ef20d80810e1290c6988305ef630bfb75ce86892f',
 'usr/share/backgrounds/chl/CHL-Deep-Space-Explorer.png': 'f3d77260c868d418288e5cb666ca3c6a692eaa7ba316a367fffde6815b7fce8a',
 'usr/share/color-schemes/CHL-Graphite.colors': 'b42f55f0a28909c81c2a30422cabadfe721ced4d270ffff2c44eac4e99ca5369',
 'usr/share/icons/hicolor/128x128/apps/hardened-start.png': 'a6ff4322c975a93ab2938d7c2d99b1e2427795d5a056d469b8f864af77c4c3ec',
 'usr/share/icons/hicolor/256x256/apps/hardened-start.png': 'b85a8dbe8db78afd53f97492640007f92de8da9fd87f7a3b9cebf57a26ac0cb9',
 'usr/share/icons/hicolor/48x48/apps/hardened-start.png': '7c6745e9289feab909f26f206525c0463a5ebf275f05982219b29f5f52181c4f',
 'usr/share/icons/hicolor/64x64/apps/hardened-start.png': 'e29212d574bbb1f354274bf128c1475bfb87ef916dfc4f9252e8175ca8505ac2',
 'usr/share/licenses/chl-desktop-theme/COPYING': '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
 'usr/share/licenses/chl-desktop-theme/NOTICE': '69dfb6454d8294d08c0a327876c612cba9a957b7e469dc6ca537d65bb5ac30bc',
 'usr/share/licenses/chl-desktop-theme/xfwm4-AUTHORS': '7034e452509dea56566407e67d1ef0f62c7c23c2514ecb2d28f43245894b7575',
 'usr/share/licenses/chl-desktop-theme/xfwm4-COPYING': 'e1aa57b16350b3f421e49bd8b9401252d2b667616def1718c72576286249ae4f',
 'usr/share/licenses/chl-sddm-deep-explorer/COPYING': '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
 'usr/share/licenses/chl-sddm-deep-explorer/NOTICE': '42a52a7944c95db299b0179c640456deb4a0af995fbdffd03cfa4663f092de01',
 'usr/share/licenses/chl-xfce-defaults/COPYING': '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986',
 'usr/share/licenses/chl-xfce-defaults/NOTICE': '1327031b28edc6b13c15cf98b6771a0f365a04dcf34edf7e9d3a0bd33ab40471',
 'usr/share/pixmaps/hardened-start.png': 'e29212d574bbb1f354274bf128c1475bfb87ef916dfc4f9252e8175ca8505ac2',
 'usr/share/sddm/themes/chl-deep-explorer/Main.qml': 'fbab88891497bf64112ff1b00418033959a21e03eb121e092ecd527239c621b6',
 'usr/share/sddm/themes/chl-deep-explorer/assets/CHL-Deep-Space-Explorer.webp': 'c98bce8e410cbf82190aff0330e66eb0d65cc8193ae855418ca238f265b445fa',
 'usr/share/sddm/themes/chl-deep-explorer/metadata.desktop': '5a548436be8af570395687b532f8aa10d0f0c3e9b5a8ead962ebca09dcaa1748',
 'usr/share/sddm/themes/chl-deep-explorer/theme.conf': '555c2a0081907a776139f61e69a1b986ba4d9878fa6ff83f468929e676a3c3e1',
 'usr/share/themes/CHL-Graphite-Transparent/gtk-3.0/gtk.css': 'e795d7ea4d24851d38740483f1a180c8c724f0c71b094b41ba03fa3c1eef5da2',
 'usr/share/themes/CHL-Graphite-Transparent/gtk-4.0/gtk.css': 'ca165b2dbb741e65007c8c01718f24f0bbdd77ef8f012e6629496f7ff2de886b',
 'usr/share/themes/CHL-Graphite-Transparent/index.theme': '9a809d5536a3202907335dfee0152a06b51933f3604a209d2c27a1416da0403c',
 'usr/share/themes/CHL-Graphite/gtk-3.0/gtk.css': 'fc35d2ed9ca1e50646324c6c7970172ba6a763adc2c0b46542c416b58ece2e6b',
 'usr/share/themes/CHL-Graphite/gtk-4.0/gtk.css': 'ca165b2dbb741e65007c8c01718f24f0bbdd77ef8f012e6629496f7ff2de886b',
 'usr/share/themes/CHL-Graphite/index.theme': '6dcbcc30cbf830a96a9d818925d41b7496d1760e46b9d9ed7658a0519ad4a6d1',
 'usr/share/themes/CHL-Graphite/xfce-notify-4.0/gtk.css': '31ed8381182c2b876e9091e581ec007bbb5c8ad3a0ba7cd21f55d5187634f8e5',
 'usr/share/themes/CHL-Graphite/xfwm4/README': '476798a7bd0bbdd1f9643597b982fb46fa9db11c3a64b0c9cb0ba14f0675eef1',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-active.png': '287812376e2ed7e8c2059a86c071bdba5287d077805444d1ecbaec31893a0c08',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-active.xpm': 'ec392db3d0ae05f71d971d23caeb637fb570eb2e4e718f7ced53481de84991fe',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-inactive.png': '287812376e2ed7e8c2059a86c071bdba5287d077805444d1ecbaec31893a0c08',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-inactive.xpm': '9fade152b303f9e6c641330101eb61b3133deb0f1dd6a695b515160cef278d65',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-active.png': '1c2ee006375baee855f571df0146e502afca33b255d7f33689ee5b1855dde9f0',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-active.xpm': 'e2c4f9e83116f1b4762481b90f84b65243ec225a5eb4dff7052976c6727a4190',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-inactive.png': '1c2ee006375baee855f571df0146e502afca33b255d7f33689ee5b1855dde9f0',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-inactive.xpm': '72e9b1c5f4722022d34b2fcac286aa83aba112ead03d8a1e4521dfa2482affeb',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-active.png': '5648af0221fcff5c72bf69fbe6c10b5de4a3aadbd289eeddfe6aa24a25e11264',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-active.xpm': '0c7a9836644ab41d8ae20156f2a5cfc2abea315776e3bb631f7f3bb52d01683f',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-inactive.png': '5648af0221fcff5c72bf69fbe6c10b5de4a3aadbd289eeddfe6aa24a25e11264',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-inactive.xpm': 'b6b3393df9fa0d7e421e47477dfbe7f1d5b8577fb88f6cb405a49984da28dd20',
 'usr/share/themes/CHL-Graphite/xfwm4/close-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/close-active.xpm': '395c6727d78c79e509882dc035d66ec88aa0abe2c4a2564a487addcf5f83b71b',
 'usr/share/themes/CHL-Graphite/xfwm4/close-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/close-inactive.xpm': '681d334a0332c39b0e432d55d89b8b757be570c73de5610b1b4ceef3f7ce65ce',
 'usr/share/themes/CHL-Graphite/xfwm4/close-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/close-prelight.xpm': '1c8740c8ee4904706260202a41cb5ec1abd6fccfddee4e5d1b8314888023418e',
 'usr/share/themes/CHL-Graphite/xfwm4/close-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/close-pressed.xpm': '31aee11001ec62f8bda1f8d394841cc9adeeb2179acd77e3808b50149a1a5bc8',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-active.xpm': '45f6755a845a19510305fa66efadd43c4a91c791e9289f2609b8c69da929811a',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-inactive.xpm': '8beeedb0aa4d72965c8932aff039392cd5b60d5ab603c09d627d47d588965e20',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-prelight.xpm': '1d00d739978465eec66ae6f20926d28ce77dea9b09d1ce94372a107e0e5709fd',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-pressed.xpm': '68189a934ea7932c3b5b5f6626be938d3be83413da7e51ae8deb931007598f99',
 'usr/share/themes/CHL-Graphite/xfwm4/left-active.png': '7ea5544cc20769799f968549115b16d43c61bf60a735776a1648f252b8045e81',
 'usr/share/themes/CHL-Graphite/xfwm4/left-active.xpm': 'e712cc757841138622612bb28ed88b74a6b5b3714333ad0e18f2d2844e0020d6',
 'usr/share/themes/CHL-Graphite/xfwm4/left-inactive.png': '7ea5544cc20769799f968549115b16d43c61bf60a735776a1648f252b8045e81',
 'usr/share/themes/CHL-Graphite/xfwm4/left-inactive.xpm': '78edce750bd496fa96f3764d26323cfc9d3e76d878b45a67b7a8330df2c72ddc',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-active.xpm': '8b190c1589a0d502af17328e6eb90165498326dc0c23a51bb365f948b5f8e0df',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-inactive.xpm': '1126b0ab9ea627ab0cc2b1e8ecf0e2c0717699feb2ca7579ab333e58fbfa418a',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-prelight.xpm': '4c83d0ffd14225211fa841816cfb2445d4e60c10567095346049d10c2c7683ef',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-pressed.xpm': '8273ca743d612f4bd24099cafbcf42a9715d33759436f7ecfd988bafbfedeecc',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-active.xpm': 'dac66d243cca2acba1ebc206ad68a043381601515068f164e89fd3d97f52cfa0',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-inactive.xpm': '8f8bed2e757f2017c88ce5502859a16ac2f9c78a6087efb4f784e72707193eb9',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-prelight.xpm': 'b87fd02d6cd8b189663cae6c392f52b1328d7434d752f9260acd13938bf1d018',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-pressed.xpm': 'c71d11c1e77044cc496f8abbd501c70aa3b78cc811d255fcb00fc08b30ec9a5c',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-active.png': '0155c2db1d4768cfedfdb9ec3954733cb9c7e354f6add845a5077bd8a2b93abb',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-active.xpm': 'b7be68074f401873222df258158431b2626fe7fad8dfb2c76c2a0bce81acc3a3',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-inactive.png': '0155c2db1d4768cfedfdb9ec3954733cb9c7e354f6add845a5077bd8a2b93abb',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-inactive.xpm': '3b21969b8e36d1444353ddcce05eb74671dc65e9a2d2ce57c95cba2e4a18b833',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-prelight.png': '0155c2db1d4768cfedfdb9ec3954733cb9c7e354f6add845a5077bd8a2b93abb',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-prelight.xpm': 'b7be68074f401873222df258158431b2626fe7fad8dfb2c76c2a0bce81acc3a3',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-pressed.png': '0155c2db1d4768cfedfdb9ec3954733cb9c7e354f6add845a5077bd8a2b93abb',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-pressed.xpm': '17f1e064dc89817d568e142c48467f4b0b445df9aafa19da15aa7a5bd14604d7',
 'usr/share/themes/CHL-Graphite/xfwm4/right-active.png': '481e015c6c139fc32261db22363a93bba30b8cd502b72c654dcece9e109458b2',
 'usr/share/themes/CHL-Graphite/xfwm4/right-active.xpm': '8e82b2edaa73c8e4e7706505933ccdf648579b59ed68e5fcaa7d9e8a80c13696',
 'usr/share/themes/CHL-Graphite/xfwm4/right-inactive.png': '481e015c6c139fc32261db22363a93bba30b8cd502b72c654dcece9e109458b2',
 'usr/share/themes/CHL-Graphite/xfwm4/right-inactive.xpm': 'cc5b528c6059aaff3c5f6f92318580c3a1ff5b528db15903a77bf8021abbd322',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-active.xpm': '2461f6831bf229c91ae5e45b4334eb335c694981b7d3e056b2acce782fd0a72d',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-inactive.xpm': '54892a5a4a17ca6e7e6aa6f6614b85533473a283f640b78fcd88d4641848e801',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-prelight.xpm': '0a303e0f2574b56db88dd0e66433927029fe286a05acbd936d5957a22b2e2aaa',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-pressed.xpm': 'ad1cc3f3f46af5d16afc4fc3979397e1bea9b7a24521ef0f06d175127ac82d94',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-active.xpm': 'c03a53bd80010a2d9a055dfe5af1a4e1be1aaa14c518705d1956b6dddb86556d',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-inactive.xpm': '931a0489eb0ca373fdfac7d74c4de2ef80eb5380fc8b37aa3305611e86552057',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-prelight.xpm': '2e523751c79f811e61af734f525e6d1b6fac9fec977e1bce71bf3fe9ba0161e4',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-pressed.xpm': 'fe078fe8c2d36ff303b0ae59b846db6f158150b1bff6f93ef8b0cb83dec8da3e',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-active.xpm': '2362b53b081d286801e6468f6503ded92147aabf037455b6c10e554b0fd75dd7',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-inactive.xpm': 'a26d52fdd1e74f06f9276b12a5cf81f141fd6b29ad0ec9824b02b3ff63a13e64',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-prelight.xpm': 'cc7a5391a81c3d67aeda90a6351b811d7ea1d17e5864e9362d4254c4ae4d7352',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-pressed.xpm': '47a2a000c3308e3d10103650c5fe6762b100fe729b18c1328bc62c7c0af43da3',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-active.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-active.xpm': 'ae393a2e2dda5a60a4ce9f009881ee32519d79dec5c8111dd60b91884c360826',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-inactive.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-inactive.xpm': '1c947bf996178fb167aa4c3c7ff4f219ebda564fdf7be4434883b158e51f9101',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-prelight.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-prelight.xpm': 'f3b5b725e6c05682951c029db314d82b10ca3f0219b6f8bc50a6b6f1d0df8fc6',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-pressed.png': 'fb493013be48ec59db3995b57a8431ba66e52ab4d041e79f649cec9bd318da61',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-pressed.xpm': '1c80d34eb557dd865bab0463a0c3bf6d9324afb0ba2e2e3f4d00e6b9675a9ab7',
 'usr/share/themes/CHL-Graphite/xfwm4/themerc': '10e9b506fc0d69dbaeb7360d94376743a1ef232662d6492f731e22dd2a43e48d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-active.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-active.xpm': '60570d1a771d27d920346ea5dbba8acfc587869486030eb0196e9d5f85d17a7d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-inactive.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-inactive.xpm': 'f20b53769f9df191ca28ea2b962076d5a42e5a086a0422ade0b4d0476a5e71c8',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-active.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-active.xpm': '60570d1a771d27d920346ea5dbba8acfc587869486030eb0196e9d5f85d17a7d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-inactive.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-inactive.xpm': 'f20b53769f9df191ca28ea2b962076d5a42e5a086a0422ade0b4d0476a5e71c8',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-active.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-active.xpm': '60570d1a771d27d920346ea5dbba8acfc587869486030eb0196e9d5f85d17a7d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-inactive.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-inactive.xpm': 'f20b53769f9df191ca28ea2b962076d5a42e5a086a0422ade0b4d0476a5e71c8',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-active.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-active.xpm': '60570d1a771d27d920346ea5dbba8acfc587869486030eb0196e9d5f85d17a7d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-inactive.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-inactive.xpm': 'f20b53769f9df191ca28ea2b962076d5a42e5a086a0422ade0b4d0476a5e71c8',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-active.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-active.xpm': '60570d1a771d27d920346ea5dbba8acfc587869486030eb0196e9d5f85d17a7d',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-inactive.png': '228bedd5c54dddb0fd0a8861d87ac3c50bcbc94d548746d06c06ec94e8bb560a',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-inactive.xpm': 'f20b53769f9df191ca28ea2b962076d5a42e5a086a0422ade0b4d0476a5e71c8',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-active.png': '5c5d518891d58894329d1c55e5e00816d63c8e227fda60d77bab4ffbec0ea8c4',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-active.xpm': 'a8d414ffe9543bdd0c3369e2155be1f9f60de69836fae70c5017d8e856adb5e1',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-inactive.png': '5c5d518891d58894329d1c55e5e00816d63c8e227fda60d77bab4ffbec0ea8c4',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-inactive.xpm': '1313514a4cfbafe17f4f2d36e6fff9a14013b8544568af1a3051bf4784625897',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-active.png': '3d076a6b50ebe52f3434f1a5cb7b630c62a99a8c8e94c20248b33d20e023b10d',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-active.xpm': '883af521f43d33833f3e2dd09ab755b8795f0e5ca31f9ef7ae6975d881e1300f',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-inactive.png': '3d076a6b50ebe52f3434f1a5cb7b630c62a99a8c8e94c20248b33d20e023b10d',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-inactive.xpm': 'e46e612e8be2de8c272519b066fe64d4485ed588ec2a8f895e7d805aace1d29e',
 'usr/share/xfce4/helpers/dolphin.desktop': 'fe66c4358b51ea70e971cf6eea1680ef7a255a1eb5449e9d0341434e0a6c1c0c',
 'usr/share/xfce4/helpers/konsole.desktop': '996c613e474ba782fbb848eca8c457b4b2b3fc50721ca9f45c12ae80a4e74ea7'}
_RC4_DESKTOP_OWNERS = {'etc/environment.d/90-hardened-accessibility.conf': 'chl-xfce-defaults',
 'etc/skel/.config/autostart/hardened-xfce-first-login.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/kdeglobals': 'chl-xfce-defaults',
 'etc/skel/.config/xfce-mimeapps.list': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/helpers.rc': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/panel/launcher-14/chl-network-status.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/panel/launcher-3/firefox.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/panel/launcher-4/chromium.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/panel/launcher-5/org.kde.konsole.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/panel/launcher-6/org.kde.dolphin.desktop': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/accessibility.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-keyboard-shortcuts.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-notifyd.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-panel.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-session.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfwm4.xml': 'chl-xfce-defaults',
 'etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xsettings.xml': 'chl-xfce-defaults',
 'etc/xdg/autostart/xfce-polkit-gnome-authentication-agent-1.desktop': 'chl-xfce-defaults',
 'etc/xdg/autostart/xfce4-power-manager.desktop': 'xfce4-power-manager',
 'etc/xdg/xfce4/helpers.rc': 'xfce4-settings',
 'etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-keyboard-shortcuts.xml': 'libxfce4ui',
 'etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-session.xml': 'xfce4-session',
 'usr/bin/chromium': 'chromium',
 'usr/bin/dolphin': 'dolphin',
 'usr/bin/firefox': 'firefox',
 'usr/bin/gsettings': 'glib2',
 'usr/bin/konsole': 'konsole',
 'usr/bin/networkctl': 'systemd',
 'usr/bin/pgrep': 'procps-ng',
 'usr/bin/sddm-greeter-qt6': 'sddm',
 'usr/bin/snapper': 'snapper',
 'usr/bin/snapperd': 'snapper',
 'usr/bin/startxfce4': 'xfce4-session',
 'usr/bin/xfce-open': 'libxfce4ui',
 'usr/bin/xfce4-accessibility-settings': 'xfce4-settings',
 'usr/bin/xfce4-appfinder': 'xfce4-appfinder',
 'usr/bin/xfce4-mime-helper': 'xfce4-settings',
 'usr/bin/xfce4-panel': 'xfce4-panel',
 'usr/bin/xfce4-power-manager': 'xfce4-power-manager',
 'usr/bin/xfce4-power-manager-settings': 'xfce4-power-manager',
 'usr/bin/xfce4-session': 'xfce4-session',
 'usr/bin/xfce4-settings-manager': 'xfce4-settings',
 'usr/bin/xfconf-query': 'xfconf',
 'usr/bin/xfdesktop': 'xfdesktop',
 'usr/bin/xfsettingsd': 'xfce4-settings',
 'usr/bin/xfwm4': 'xfwm4',
 'usr/bin/xrandr': 'xorg-xrandr',
 'usr/lib/dconf-service': 'dconf',
 'usr/lib/libdisplay-info.so.4': 'libdisplay-info',
 'usr/lib/libxfce4windowing-0.so.0': 'libxfce4windowing',
 'usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1': 'polkit-gnome',
 'usr/lib/qt6/plugins/imageformats/libqwebp.so': 'qt6-imageformats',
 'usr/lib/qt6/plugins/platforminputcontexts/libqtvirtualkeyboardplugin.so': 'qt6-virtualkeyboard',
 'usr/lib/qt6/qml/QtQuick/Controls/Basic/qmldir': 'qt6-declarative',
 'usr/lib/qt6/qml/QtQuick/Layouts/qmldir': 'qt6-declarative',
 'usr/lib/qt6/qml/QtQuick/VirtualKeyboard/qmldir': 'qt6-virtualkeyboard',
 'usr/lib/samba/libsamba-security-private-samba.so': 'smbclient',
 'usr/lib/sddm/sddm.conf.d/default.conf': 'sddm',
 'usr/lib/sddm/sddm.conf.d/zz-chl-deep-explorer.conf': 'chl-sddm-deep-explorer',
 'usr/lib/systemd/system/polkit.service': 'polkit',
 'usr/lib/systemd/system/snapper-cleanup.timer': 'snapper',
 'usr/lib/systemd/system/snapper-timeline.timer': 'snapper',
 'usr/lib/systemd/system/snapperd.service': 'snapper',
 'usr/lib/systemd/system/systemd-networkd.service': 'systemd',
 'usr/lib/systemd/system/systemd-resolved.service': 'systemd',
 'usr/lib/systemd/system/upower.service': 'upower',
 'usr/lib/systemd/user/at-spi-dbus-bus.service': 'at-spi2-core',
 'usr/lib/systemd/user/dconf.service': 'dconf',
 'usr/lib/systemd/user/orca.service': 'orca',
 'usr/lib/systemd/user/plasma-dolphin.service': 'dolphin',
 'usr/lib/systemd/user/speech-dispatcher.socket': 'speech-dispatcher',
 'usr/lib/systemd/user/xfce4-notifyd.service': 'xfce4-notifyd',
 'usr/lib/systemd/user/xfconfd.service': 'xfconf',
 'usr/lib/upowerd': 'upower',
 'usr/lib/xfce4/notifyd/xfce4-notifyd': 'xfce4-notifyd',
 'usr/lib/xfce4/panel/plugins/libpulseaudio-plugin.so': 'xfce4-pulseaudio-plugin',
 'usr/lib/xfce4/panel/plugins/libsystray.so': 'xfce4-panel',
 'usr/lib/xfce4/panel/plugins/libxfce4powermanager.so': 'xfce4-power-manager',
 'usr/local/bin/hardened-toggle-orca': 'chl-xfce-defaults',
 'usr/local/bin/hardened-xfce-first-login': 'chl-xfce-defaults',
 'usr/share/applications/chromium.desktop': 'chromium',
 'usr/share/applications/firefox.desktop': 'firefox',
 'usr/share/applications/org.kde.dolphin.desktop': 'dolphin',
 'usr/share/applications/org.kde.konsole.desktop': 'konsole',
 'usr/share/backgrounds/chl/CHL-Deep-Space-Explorer.png': 'chl-desktop-theme',
 'usr/share/color-schemes/CHL-Graphite.colors': 'chl-desktop-theme',
 'usr/share/dbus-1/services/org.kde.dolphin.FileManager1.service': 'dolphin',
 'usr/share/dbus-1/services/org.xfce.xfce4-notifyd.Notifications.service': 'xfce4-notifyd',
 'usr/share/fonts/noto/NotoSans-Regular.ttf': 'noto-fonts',
 'usr/share/icons/breeze-dark/index.theme': 'breeze-icons',
 'usr/share/icons/breeze/index.theme': 'breeze-icons',
 'usr/share/icons/breeze_cursors/index.theme': 'breeze-cursors',
 'usr/share/icons/hicolor/128x128/apps/hardened-start.png': 'chl-xfce-defaults',
 'usr/share/icons/hicolor/256x256/apps/hardened-start.png': 'chl-xfce-defaults',
 'usr/share/icons/hicolor/48x48/apps/hardened-start.png': 'chl-xfce-defaults',
 'usr/share/icons/hicolor/64x64/apps/hardened-start.png': 'chl-xfce-defaults',
 'usr/share/licenses/chl-desktop-theme/COPYING': 'chl-desktop-theme',
 'usr/share/licenses/chl-desktop-theme/NOTICE': 'chl-desktop-theme',
 'usr/share/licenses/chl-desktop-theme/xfwm4-AUTHORS': 'chl-desktop-theme',
 'usr/share/licenses/chl-desktop-theme/xfwm4-COPYING': 'chl-desktop-theme',
 'usr/share/licenses/chl-sddm-deep-explorer/COPYING': 'chl-sddm-deep-explorer',
 'usr/share/licenses/chl-sddm-deep-explorer/NOTICE': 'chl-sddm-deep-explorer',
 'usr/share/licenses/chl-xfce-defaults/COPYING': 'chl-xfce-defaults',
 'usr/share/licenses/chl-xfce-defaults/NOTICE': 'chl-xfce-defaults',
 'usr/share/pixmaps/hardened-start.png': 'chl-xfce-defaults',
 'usr/share/polkit-1/actions/org.xfce.power.policy': 'xfce4-power-manager',
 'usr/share/sddm/themes/chl-deep-explorer/Main.qml': 'chl-sddm-deep-explorer',
 'usr/share/sddm/themes/chl-deep-explorer/assets/CHL-Deep-Space-Explorer.webp': 'chl-sddm-deep-explorer',
 'usr/share/sddm/themes/chl-deep-explorer/metadata.desktop': 'chl-sddm-deep-explorer',
 'usr/share/sddm/themes/chl-deep-explorer/theme.conf': 'chl-sddm-deep-explorer',
 'usr/share/themes/Breeze-Dark/gtk-3.0/gtk.css': 'breeze-gtk',
 'usr/share/themes/Breeze-Dark/gtk-4.0/gtk.css': 'breeze-gtk',
 'usr/share/themes/CHL-Graphite-Transparent/gtk-3.0/gtk.css': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite-Transparent/gtk-4.0/gtk.css': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite-Transparent/index.theme': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/gtk-3.0/gtk.css': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/gtk-4.0/gtk.css': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/index.theme': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfce-notify-4.0/gtk.css': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/README': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-left-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/bottom-right-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/close-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/hide-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/left-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/left-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/left-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/left-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/maximize-toggled-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/menu-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/right-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/right-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/right-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/right-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/shade-toggled-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-prelight.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-prelight.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-pressed.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/stick-toggled-pressed.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/themerc': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-1-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-2-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-3-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-4-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/title-5-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-left-inactive.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-active.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-active.xpm': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-inactive.png': 'chl-desktop-theme',
 'usr/share/themes/CHL-Graphite/xfwm4/top-right-inactive.xpm': 'chl-desktop-theme',
 'usr/share/xfce4/helpers/dolphin.desktop': 'chl-xfce-defaults',
 'usr/share/xfce4/helpers/konsole.desktop': 'chl-xfce-defaults',
 'usr/share/xfce4/panel/plugins/power-manager-plugin.desktop': 'xfce4-power-manager',
 'usr/share/xfce4/panel/plugins/pulseaudio.desktop': 'xfce4-pulseaudio-plugin',
 'usr/share/xfce4/panel/plugins/systray.desktop': 'xfce4-panel',
 'usr/share/zsh/site-functions/_snapper': 'snapper'}
_RC4_COMMON_VERSIONS = {'adwaita-cursors': '51.0-1',
 'adwaita-fonts': '51.0-2',
 'adwaita-icon-theme': '51.0-1',
 'at-spi2-core': '2.62.2-1',
 'boost-libs': '1.93.0-1',
 'breeze-cursors': '6.8.4-1',
 'breeze-gtk': '6.8.4-1',
 'breeze-icons': '6.29.0-1.1',
 'chl-desktop-theme': '1.10-1.2',
 'chl-sddm-deep-explorer': '1.0-1.2',
 'chl-xfce-defaults': '1.10-1.2',
 'chromium': '159.0.8154.112-1',
 'cifs-utils': '7.9-1',
 'dconf': '51.0-1',
 'desktop-file-utils': '0.29-1',
 'dolphin': '27.03.70-1.1',
 'exo': '4.21.1-1.1',
 'firefox': '162.0.2-1',
 'fontconfig': '2:2.18.4-1',
 'garcon': '4.21.1-1.1',
 'gdk-pixbuf2': '2.44.8-1',
 'glib2': '2.90.3-1',
 'gnupg': '2.4.9-4',
 'gpgme': '2.3.1-1',
 'gsettings-desktop-schemas': '51.0-1',
 'gsettings-system-schemas': '51.0-1',
 'gtk-update-icon-cache': '1:4.24.2-1',
 'gtk3': '1:3.24.52-2',
 'hicolor-icon-theme': '0.18-1',
 'hwdata': '0.414-1',
 'konsole': '26.12.0-1.1',
 'ldb': '2:4.25.4-1',
 'libarchive': '3.8.12-2',
 'libcanberra': '1:0.30+r2+gc0620e4-6',
 'libdisplay-info': '0.4.0-1',
 'libgpg-error': '1.62-1',
 'libkeybinder3': '0.3.2-5',
 'libnotify': '0.8.9-1',
 'libpulse': '17.0+r134+g77d25a1e6-2',
 'librsvg': '2:2.63.5-1',
 'libwbclient': '2:4.25.4-1',
 'libwebp': '1.6.0-2',
 'libxfce4ui': '4.21.11.dev.r26.g5b1ccb4a14-1.1',
 'libxfce4util': '4.21.2.dev.r3.g820114d816-1.1',
 'libxfce4windowing': '4.21.0.dev.r9.ge405357240-1.2',
 'libxss': '1.2.5-1',
 'mailcap': '2.1.54-3',
 'noto-fonts': '1:2026.12.01-1',
 'orca': '51.2-1',
 'pango': '1:1.59.0-1',
 'pciutils': '3.15.0-1',
 'pipewire-pulse': '1:1.6.12-1',
 'polkit': '128-2',
 'polkit-gnome': '0.105-12',
 'procps-ng': '4.0.8-1',
 'python': '3.14.10-1',
 'qt6-base': '6.12.1-2',
 'qt6-declarative': '6.12.1-1',
 'qt6-imageformats': '6.12.1-2',
 'qt6-virtualkeyboard': '6.12.1-1',
 'sddm': '0.21.0-7.2',
 'simdutf': '9.3.3-1',
 'smbclient': '2:4.25.4-1',
 'snapper': '0.13.2-3',
 'speech-dispatcher': '0.12.1-3',
 'systemd': '263-1.1',
 'talloc': '2.6.0-1',
 'tevent': '1:0.17.4-2',
 'ttf-dejavu': '2.37+18+g9b5d1b2f-8',
 'ttf-liberation': '2.1.5-2',
 'upower': '1.91.6-1',
 'wireplumber': '0.5.21-1.1',
 'xdg-utils': '1.2.1-2',
 'xfce4-appfinder': '4.21.3-1.1',
 'xfce4-notifyd': '0.9.7-3',
 'xfce4-panel': '4.21.4.dev.r8.g50cc65dacb-1.1',
 'xfce4-power-manager': '4.21.2-1.1',
 'xfce4-pulseaudio-plugin': '0.5.1-1',
 'xfce4-session': '4.21.3.dev.r5.g6e9f78ef82-1.1',
 'xfce4-settings': '4.21.4.dev.r7.gbcc4144dc3-1.1',
 'xfconf': '4.21.3.dev.r9.g363eabbcac-1.1',
 'xfdesktop': '4.21.2.dev.r13.gb335f056af-1.1',
 'xfwm4': '4.21.0.dev.r4.gd7812add5b-1.1',
 'xorg-xrandr': '1.5.4-1'}
_RC4_CATALOG = {'boost-libs': ('1.93.0-1', 'b74a29795b24591cad043a88c8a29edbb4c436a5a848f7c62a4b4c002df18ef6'),
 'breeze-cursors': ('6.8.4-1', 'ba30993539dfaba493e59a568aa4a7ebe3fcf0c944b900112376d13a4f6dc1fa'),
 'breeze-gtk': ('6.8.4-1', '32ab1b282ebacba3f8f4a98442b48fd1f90693df86aa2cc66dc5600b23a1257e'),
 'chl-desktop-theme': ('1.10-1.2', '4db29e89f78907e69ac8b61c4b04c9c54b196029d3ac7d4e8166d8b5e6807978'),
 'chl-sddm-deep-explorer': ('1.0-1.2', 'db2c0fad700ee074ba9a94849c6239c5abfadd185f2af1467312e05738a25583'),
 'chl-xfce-defaults': ('1.10-1.2', '2a312961065ba52c3a365e88949b3a1482f1b01ce58b68cecc89f1347cb93543'),
 'chromium': ('159.0.8154.112-1', '51e132066ec93db8fbdd4e3367fb4c6bb54559da31d4de9312184129c1a4158f'),
 'cifs-utils': ('7.9-1', '086befab80425b7d08a7029ae3b4dcb1c97d98d4f27d3e090ab403a9e999c26e'),
 'exo': ('4.21.1-1.1', 'bee086f56c50e5c6b6b9ce1bfc4cce2d58946318d73eb98538a055f74c382c33'),
 'firefox': ('162.0.2-1', 'aa4263631dcdebf6e518054ffacb1a2585a8690b8c4a79cd6c6ca594aa9182b6'),
 'garcon': ('4.21.1-1.1', '5e9ffb420a2908c8b8162ed16eb2f57e6000698a24a7173b0a4ef4ff2094ea25'),
 'gsettings-system-schemas': ('51.0-1', 'a8aec16f9124e6b3fd38b5f50305ab8a7ac793f29eadbddf666e92cf01f833fa'),
 'ldb': ('2:4.25.4-1', '646a0fb824af425f93433ea85ed0757b96d0fc47d7521efda6c49627770e2137'),
 'libdisplay-info': ('0.4.0-1', '86eb10a6f7bf32d7fdcf10cbb370402290478c21ff7773956790ce437ba98236'),
 'libwbclient': ('2:4.25.4-1', 'fb86dd614e534a35c5fabd0b943b445e4e5ddf89bfb1bbbe185cd68aff675fcb'),
 'libwebp': ('1.6.0-2', 'a80e7edd3ddd27c6fd8cd83d0bd98d46b3f0279b7ee01f5baeded0d6f26f8975'),
 'libxfce4windowing': ('4.21.0.dev.r9.ge405357240-1.2', '0405731efd8db7a0d7ee4b2d458d6309ed6a41a63446d03e43084ba72c299052'),
 'libxss': ('1.2.5-1', '79fd8fc47e77f479e6e4229a6957f26a6dd549bac7e047bafecdcaf5fde58889'),
 'mailcap': ('2.1.54-3', '91d5c7a0583514f6398a1fff3abf71abd3d116f310c8a2ec81594c1ddc8bcbcf'),
 'noto-fonts': ('1:2026.12.01-1', 'f82423461ca278ba98c40e51d6166ae95db86cb4d6a094c39b4c8e991e511f6e'),
 'pciutils': ('3.15.0-1', '994429cef5db515b020bc5125faab04a441677837ebc16f03da53aecca213915'),
 'qt6-base': ('6.12.1-2', '37613eb9ac53b56120da031f1918d73195f2a55f3520301e0b319729328b2eb4'),
 'qt6-declarative': ('6.12.1-1', '381988b21cc4d6fbfb8007a247f19f1b9ab3f17555fb9d43c33739ce25477cc7'),
 'qt6-imageformats': ('6.12.1-2', '041f90fad8c232d73c4de635323c9cd07fc73364c1c149bc730691521074545d'),
 'qt6-virtualkeyboard': ('6.12.1-1', '8cf0bd0fee932c70a13720f2a19b1a98818f96b0d3f2126d6393fc24ee560a21'),
 'sddm': ('0.21.0-7.2', 'e31ae7fbaad01db6280e24638cdb39efc5e66e6a89780f11dd82c2533948a998'),
 'simdutf': ('9.3.3-1', '467877939c1cb41d40b7c8b6621d7c79d5743a09ac766f0244c45f6c8fdc58b6'),
 'smbclient': ('2:4.25.4-1', 'f7140de63290dc942500aa8a60acd4ebce45aa0fdff7b13e1414101b38d28585'),
 'snapper': ('0.13.2-3', 'd529af700bb7aac9197d55b2dc7a1f4a3599c6c04e965ef9a645fe7ba5643620'),
 'talloc': ('2.6.0-1', '893602d869f50d4a26f959436644ed7bc14dd49a4ccbbec69bd6d74f69dbc4ab'),
 'tevent': ('1:0.17.4-2', 'b4639db3d42c2ddbb26eca70b868843aafedce7b10218949848a17c5d4ebcd2b'),
 'ttf-dejavu': ('2.37+18+g9b5d1b2f-8', 'd46da489e776dd3d74def85d6d613509db408e9de7a7e3445c63832fd3798e65'),
 'ttf-liberation': ('2.1.5-2', 'cf3c0ae816f6086fc29481e6d82a928d35abde22924fb8cd936f13dd9fe4bd05'),
 'xfce4-appfinder': ('4.21.3-1.1', '01e8794f166373ca32263baffdcf43f8d5c9858db19f282d188f7ec9da84b3d5'),
 'xfce4-notifyd': ('0.9.7-3', '2de8f50b4323abe6fe53df3165a9a25fb1b5b7c1f56fa92660f2f3118c3399d4'),
 'xfce4-power-manager': ('4.21.2-1.1', '83eca75bdc608e7433899b1fb30d7977e4df5ca9d5dd193d9ce1529a127744e2'),
 'xfce4-pulseaudio-plugin': ('0.5.1-1', '29e5cbe91580bd4435c103f23733600bfed662175e04993ee2c7a72cd0a2d52d'),
 'xorg-xrandr': ('1.5.4-1', '6968da5335edf2dfe8c7c99c23f93404d9c68d15c8c638f701208d608336f209')}
_RC4_NOTICE = ("Corbett's Hardened Linux • XFCE 1.10 Alpha RC1\n"
 'Installer terms and safety acknowledgment • Draft 4 for review\n'
 '\n'
 'This alpha may fail to install, boot or authenticate. Keep an independent, tested backup. The live desktop '
 'does not require a password. You will choose credentials for the installed system.\n'
 '\n'
 'The installer repartitions the selected disk, creates an EFI partition and formats the system partition as '
 'Btrfs. All existing partitions and data on that disk may be permanently lost. Check the disk identity and '
 'capacity. This acknowledgment does not choose or erase a disk. A separate confirmation is required before '
 'erasure.\n'
 '\n'
 'By continuing I confirm that I am authorized to install on the selected device and understand the risk of '
 'losing its contents. I can cancel before confirming erasure.\n'
 '\n'
 'Privacy commitment\n'
 'CHL is a privacy- and security-focused distribution. Our commitment is that the CHL project does not '
 'collect, receive or store your personal data, tracking information or usage statistics. This installer '
 'does not request consent to telemetry. The acknowledgment and package choices are checked locally, without '
 'an acceptance record or remote registration.\n'
 '\n'
 'The installed system keeps local accounts, credential verifiers, package records and diagnostic logs on '
 'your device. These are separate from data collection by CHL. Network services and third-party applications '
 'you use may communicate with their providers. This acknowledgment does not authorize sharing your '
 'information.\n'
 '\n'
 'Third-party software and notices\n'
 'The respective authors and copyright holders retain their rights. Each component is governed by its own '
 'license. CHL signing identifies the package signer and does not imply upstream sponsorship. See the '
 'component notices and package license files for attribution and applicable terms.\n'
 '\n'
 'This acknowledgment applies only to starting this installer. It does not require accepting any additional '
 'software license, limit any right to obtain, run, study, copy, modify or redistribute software under the '
 'applicable licenses, restrict access to corresponding source, or waive any statutory rights. Declining '
 'stops this installation and does not limit use of the live environment.\n')
_RC4_BOOT_INPUTS = {
    'glycin': ('2.2.6-2', '18b80cacc116adee2a0be40b63d753673f7545839a66ae7bc2442998b1949369'),
    'linux-firmware': ('20261124-1', 'd1c506d1b41f3d7024836f227796474a56d23dcbaec1df9817054a021e7dd2e8'),
    'linux-firmware-amd': ('20261124-1', '245633a87b6bc0d0d3507ec4f8d25a53f9d06cd5da4d2c15f185a062a0efb0e7'),
    'linux-firmware-amdgpu': ('20261124-1', '3e740a3f332b89be7a3380da44e097e44b19a3507709d113676243903b53d8ce'),
    'linux-firmware-atheros': ('20261124-1', '8a9d3d6153f8e300ccb4dfc573751eeada38e2e4bf70b99f77fff147f259ebcd'),
    'linux-firmware-broadcom': ('20261124-1', '730a10093467c4c34d78e03bda569de71fa0c6a780d02146b295705833fcd77a'),
    'linux-firmware-cirrus': ('20261124-1', '0517d9653704a77755d913ed08ffef5c5955d12bf1bb3c3eee9660c2f3720b25'),
    'linux-firmware-intel': ('20261124-1', '75e277e2f2312f036ec9f6feb7713948fb70c205fc8a25bc023941091e5870fb'),
    'linux-firmware-mediatek': ('20261124-1', '8d11445c1fc2ad7d7de732d23d5ac57f417a3d18b4ffce655f3ff51d92ecc77c'),
    'linux-firmware-nvidia': ('20261124-1', 'cfc1af3e4d00376207aad6fce71b0c6cfdbfffe7d9458c34c9d3b6f078ab21ca'),
    'linux-firmware-other': ('20261124-1', 'd950c55672e0209520344327cd3e4d133aa652f94a55acc77877ec359e17dd12'),
    'linux-firmware-radeon': ('20261124-1', '519727984a09064e9d323bfd5bd48cf63d9f6de65311bda196e118499912e198'),
    'linux-firmware-realtek': ('20261124-1', '5dd395140fe96c825cbcb8ceed00a0d84bd6ce2ff7305563b059960c619272c7'),
    'linux-firmware-ti': ('20261124-1', '5e0df36385692029b416f34d947c7f6388e1d031d7839781a34499b66b5b83e8'),
    'linux-firmware-whence': ('20261124-1', '57f3167d16bc2ccaa6dc0db9d6d2c92de074aaf3a07644e61bb19abc316d5146'),
}
_RC4_COMMON_VERSIONS.update({name: item[0] for name, item in _RC4_BOOT_INPUTS.items()})
_RC4_CATALOG.update(_RC4_BOOT_INPUTS)
_RC4_DESKTOP = _RC4_KDE | _RC4_XFCE | frozenset(_RC4_COMMON_VERSIONS)
_RC4_FIXED = _RC4_DESKTOP | frozenset('fish nano archlinux-keyring audit btrfs-progs chl-mor-guard chl-systemd-user-pam dbus dbus-broker dbus-broker-units dbus-units espeak-ng gnupg gpgme libpipewire libselinux libsemanage libsepol libwireplumber linux-chl-xfce magnus orca pacman pam pambase pipewire pipewire-alsa pipewire-audio pipewire-jack policycoreutils python sddm selinux-refpolicy speech-dispatcher sudo systemd systemd-libs systemd-sysvcompat'.split())
# Pacman's versioned constraints still apply even if an older SONAME matches.
_RC4_KF_EXTRA = frozenset("breeze-icons karchive kdoctools kglobalaccel kirigami knotifyconfig kpackage kwallet syndication syntax-highlighting".split())
_RC4_KF = (_RC4_KDE - {"dolphin", "konsole"}) | _RC4_KF_EXTRA
_RC4_ADDONS = _RC4_KF_EXTRA | {
    "chl-systemd-user-pam", "systemd", "systemd-libs", "systemd-sysvcompat",
    "magnus", "libkeybinder3", "orca", "speech-dispatcher", "espeak-ng",
    "wireplumber", "libwireplumber", "pipewire", "libpipewire", "pipewire-audio",
    "pipewire-pulse", "pipewire-alsa", "pipewire-jack", "util-linux", "util-linux-libs",
    "kio-extras", "libkexiv2", "plasma-activities", "plasma-activities-stats",
    "qca-qt6", "qcoro", "pyside6", "shiboken6", "kcolorchooser", "chl-mor-guard",
}
_RC4_DENY = {"networkmanager", "network-manager-applet", "pulseaudio", "pipewire-media-session",
             "gnome-shell", "gnome-session", "flatpak", "polkit-kde-agent", "jack2", "dbus-daemon-units", "gdm", "libgdm", "plasma-desktop", "plasma-workspace"}


_RC4_GDM_PINS = {
    "gdm": "b555654df9f29c1b38edddaf42aedfb3b4ee3eda57bd89367522fba85babae27",
    "libgdm": "8fe6a0c50bf0f846452a033bf6a158dfb77da7cfc480184baf13cacb78213e80",
}
_RC4_GDM_PAM = {'etc/pam.d/gdm-autologin': '0fda57710eb0b31d7206c08f0544af19b88c9a899f62fbbe64247a277dc251c7',
    'etc/pam.d/gdm-fingerprint': 'b6333abf2818e19bdc7e7cfa13d82d57c970d0310d1727b3ed1a50432da22bb8',
    'etc/pam.d/gdm-launch-environment': 'caa7745ac22e778e0c2064af4b85b54334e55e75e0e1ec752face9224155f0f0',
    'etc/pam.d/gdm-password': 'c051aa2f23a5eb307413464c87f79db9fc1310d4e52bbf3784342e0da4adf9b7',
    'etc/pam.d/gdm-smartcard': '19fb9afddd084000f866e7234ed3c9ccfb7808f69ad2e88037a3d7a78cc9a01a'}
_RC4_FC = "etc/selinux/refpolicy/contexts/files/file_contexts"
_RC4_POLICY = "etc/selinux/refpolicy/policy/policy.35"
# December RC3 output. The source date in pkgver and the policy format
# number cannot identify this build. Pin the signed archive AND its contents.
_RC4_POLICY_PINS = {
    _RC4_POLICY: "f0ec288c2c20dd948729b6b9eaffb7e482d8ec7c8eb745c99d8544ca02924b34",
    _RC4_FC: "0d78a8836bdb5a5f4bf80063acc92c3bf1f3ff4290d27f1bc48f1b22eee59d64",
    _RC4_FC + ".homedirs": "c0b860770986ad9aec4db5cc31f396c828f6b436e3b8366e2a61371b25400c2c",
    _RC4_FC + ".subs_dist": "1d1f6fab65832ab76056ae0b22d6bf99a622e3c9bd7a88327d2612c24cd27cbd",
}
_CHL_SIGNER = "0E5194BE7FA32170FF43B481DE49BCEA33F64DB6"
# Desktop releases include the reviewed code, artwork and license notices.
_CHL_ARCH = {
    "selinux-refpolicy": "any", "sudo": "x86_64", "nano": "x86_64",
    "chl-desktop-theme": "any", "chl-sddm-deep-explorer": "any", "chl-xfce-defaults": "any",
}


def _rc4_policy_tree(root):
    """Check the actual bytes on live media and in the installed target."""
    import hashlib
    for key, expected in _RC4_POLICY_PINS.items():
        path = root / key
        if (path.resolve(strict=True) != path or not path.is_file()
                or hashlib.sha256(path.read_bytes()).hexdigest() != expected):
            raise ValueError(f"Unreviewed CHL SELinux content: {key}")
    # A second policy file can be selected by the loader even if .35 matches.
    compiled = root / _RC4_POLICY
    if set(compiled.parent.iterdir()) != {compiled}:
        raise ValueError("Unexpected additional SELinux policy")


def _rc4_chl_identity(name, filename, status):
    """Require the CHL signing identity in addition to gpgv success."""
    if name not in _CHL_ARCH:
        return
    version = (_RC4_CATALOG if name in _RC4_CATALOG else _RC4_LOCK)[name][0]
    signers = [line.split()[-1] for line in status.splitlines()
               if line.startswith(b"[GNUPG:] VALIDSIG ")]
    if (filename != f"{name}-{version}-{_CHL_ARCH[name]}.pkg.tar.zst"
            or signers != [_CHL_SIGNER.encode("ascii")]):
        raise BuildError(f"Unexpected CHL archive name or signer: {name}")


def _rc4_policy_member(name, key, attrs):
    # No second package may furnish a policy, a mapping or a context override.
    if (key == "etc/selinux/config" or key.startswith("etc/selinux/refpolicy/")
            or (key.startswith("etc/selinux/") and "/policy/" in key)):
        if name != "selinux-refpolicy":
            raise BuildError(f"Unexpected SELinux provider: {name} for {key}")
    if key in _RC4_POLICY_PINS and (attrs.get("type") != "file"
            or attrs.get("sha256digest") != _RC4_POLICY_PINS[key]):
        raise BuildError(f"CHL policy package content mismatch: {key}")
    if "/policy/" in key and key.startswith("etc/selinux/") and key != _RC4_POLICY:
        raise BuildError(f"Unexpected compiled policy: {key}")


def _rc4_gdm_profile(inventory, owners):
    """Only advertise a complete optional target profile. Never add GDM to live."""
    if not inventory.keys() & _RC4_GDM_PINS.keys():
        return set()
    for name in ("gdm", "libgdm", "gnome-session", "gnome-shell", "libselinux"):
        if name not in inventory:
            raise BuildError(f"Missing optional GDM dependency {name}")
    required = {"usr/bin/gdm", "etc/gdm/custom.conf", "etc/gdm/Xsession", "usr/lib/security/pam_gdm.so",
                "usr/lib/gdm/gdm-runtime-config", "usr/lib/gdm/gdm-session-worker",
                "usr/lib/systemd/system/gdm.service"} | set(_RC4_GDM_PAM)
    for key in sorted(required):
        if owners.get(key) != "gdm":
            raise BuildError(f"Expected signed GDM owner for {key}")
    for key in (_RC4_FC, "etc/selinux/refpolicy/policy/policy.35", "usr/lib/security/pam_selinux.so"):
        if key not in owners:
            raise BuildError(f"Missing signed SELinux input {key}")
    optional = {"gdm", "libgdm", "gnome-shell", "gnome-session"}
    # Include providers of required modules in the signed login profiles.
    for key in ("usr/lib/security/pam_fprintd.so", "usr/lib/security/pam_pkcs11.so"):
        if key not in owners:
            raise BuildError(f"Missing required GDM PAM provider {key}")
        optional.add(owners[key])
    optional.update(os.environ.get("CHL_GDM_EXTRA_PACKAGES", "").split())
    if optional - inventory.keys() or optional & (_RC4_DESKTOP | _RC4_ADDONS | set(_RC4_LOCK) | {
            "sddm", "pam", "pambase", "libselinux", "sudo", "systemd", "pacman", "glibc",
            owners[_RC4_FC], owners["etc/selinux/refpolicy/policy/policy.35"], owners["usr/lib/security/pam_selinux.so"]}):
        raise BuildError("Invalid optional GDM package selection")
    return optional


# === Signed package selection and ALPM checks ===
def _rc4_prepare_transaction(root, packages, expected, gpgdir):
    """ALPM 16 on x86_64. Prepare only. Never commit or use a sync database."""
    import ctypes as c
    import os
    from pathlib import Path
    root = Path(root)
    db = root / "var/lib/pacman"
    if not root.is_absolute() or root == Path("/") or db.resolve() != db or not db.is_dir():
        raise ValueError("Unsafe planning database")
    if db.samefile("/var/lib/pacman") or any((db / "local").glob("*/desc")):
        raise ValueError("An empty, independent planning database is required")
    if not expected or len(packages) != len(expected):
        raise ValueError("Incomplete target manifest")
    ptr, integer, string = c.c_void_p, c.c_int, c.c_char_p

    class File(c.Structure):
        _fields_ = [("name", string), ("size", c.c_int64), ("mode", c.c_uint)]

    class Files(c.Structure):
        _fields_ = [("count", c.c_size_t), ("files", c.POINTER(File))]

    lib = c.CDLL("/usr/lib/libalpm.so.16")
    def fn(name, result, *args):
        f = getattr(lib, "alpm_" + name)
        f.restype, f.argtypes = result, args
        return f

    err = integer()
    handle = fn("initialize", ptr, string, string, c.POINTER(integer))(
        os.fsencode(root), os.fsencode(db), c.byref(err))
    message = fn("strerror", string, integer)
    if not handle:
        raise ValueError(message(err.value).decode())
    def require(result, action):
        if result != 0:
            code = fn("errno", integer, ptr)(handle)
            raise ValueError(action + " — " + message(code).decode())
    opened = False
    try:
        require(fn("option_set_gpgdir", integer, ptr, string)(handle, os.fsencode(gpgdir)), "Keyring")
        require(fn("option_add_architecture", integer, ptr, string)(handle, b"x86_64"), "Architecture")
        require(fn("trans_init", integer, ptr, integer)(handle, 0), "Transaction")
        opened = True
        load = fn("pkg_load", integer, ptr, string, integer, integer, c.POINTER(ptr))
        add = fn("add_pkg", integer, ptr, ptr)
        name_of = fn("pkg_get_name", string, ptr)
        version_of = fn("pkg_get_version", string, ptr)
        files_of = fn("pkg_get_files", c.POINTER(Files), ptr)
        inventory, leaves, dirs = {}, {}, set()
        for archive in packages:
            obj = ptr()
            # ALPM_SIG_PACKAGE only. No optional, marginal or unknown trust.
            require(load(handle, os.fsencode(archive), 1, 1, c.byref(obj)), "Signature or payload " + Path(archive).name)
            try:
                name = name_of(obj).decode()
                if name in inventory:
                    raise ValueError("Duplicate package " + name)
                inventory[name] = version_of(obj).decode()
                entries = files_of(obj).contents
                for index in range(entries.count):
                    key = entries.files[index].name
                    folder = key.endswith(b"/")
                    key = key.removesuffix(b"/")
                    if any(p in (b"", b".", b"..") for p in key.split(b"/")):
                        raise ValueError("Invalid archive path")
                    if key in leaves or (not folder and key in dirs):
                        raise ValueError(f"Path collision {key!r} between {leaves.get(key,'directory')} and {name}")
                    if folder:
                        dirs.add(key)
                    else:
                        leaves[key] = name
                    parent = key.rpartition(b"/")[0]
                    while parent and parent not in dirs:
                        if parent in leaves:
                            raise ValueError(f"Non-directory package ancestor {parent!r}")
                        dirs.add(parent)
                        parent = parent.rpartition(b"/")[0]
                require(add(handle, obj), "Cannot select " + name)
            except BaseException:
                fn("pkg_free", integer, ptr)(obj)
                raise
        if inventory != expected:
            raise ValueError("Selected archive identity differs from reviewed package plan")
        detail = ptr()
        require(fn("trans_prepare", integer, ptr, c.POINTER(ptr))(handle, c.byref(detail)),
                "Incompatible packages, architecture or missing required dependency")
        if fn("trans_get_remove", ptr, ptr)(handle):
            raise ValueError("Unexpected package removal")
    finally:
        if opened:
            fn("trans_release", integer, ptr)(handle)
        fn("release", integer, ptr)(handle)


_RC4_MPI_PINS = {'hwloc': ('2.16.0-1', '0d68569cc2ed2f6a5f69f0acc560df40446c54be18c6794d188231c5ddae7dbb'),
 'libfabric': ('2.8.0-1', '4535b5097076d766240ddaeff04f22c58c7c249f203fc324c6fe194d418d3036'),
 'openmpi': ('5.0.11-2', '7726690346c4c3dcaa4ca0736fc2abf64cf57fe82e24aca5eff7b043d84d951f'),
 'openpmix': ('5.0.12-1', '7a22ebf16dfbfa330073f3bdb4474d229cafe8aebb3bb8da1b7fa7275c956628'),
 'openucx': ('1.20.1-4', '8dd47e3b2962b5575c3417236edf1437d02c24cfcf4766825e7591199523e13f'),
 'prrte': ('3.0.14-1', '4f4e6c1efb2d0f40d39271c6e02ce06ea04ebb2a3cae14179551c3590c9912f1')}


def _rc4_select(profile, available, archives, protected, forbidden):
    # All other packages, including every service and dependency, are immutable.
    options = ({"kcolorchooser"}, {"pyside6", "shiboken6"})
    mpi = set(('hwloc', 'libfabric', 'openmpi', 'openpmix', 'openucx', 'prrte'))
    # Keep existing profile IDs. Only an explicit trailing z may add Zsh.
    if profile.removesuffix("z") not in ("11", "10", "01", "00", "11m", "10m", "01m", "00m"):
        raise ValueError("Unknown selection. Use a reviewed XFCE profile.")
    selectable = set.union(*options) | mpi | {"zsh"}
    if selectable & set(protected):
        raise ValueError("Protected component in customization")
    if set(available) != set(archives) or len(set(archives.values())) != len(archives):
        raise ValueError("Ambiguous or incomplete archive map")
    if selectable - set(available) or set(protected) - set(available):
        raise ValueError("Missing required packages or incomplete option group")
    if (set(available) & set(forbidden) or
            any(n.startswith(("flatpak-", "chl-private", "chl-diagnostic")) for n in available)):
        raise ValueError("Incompatible package in the XFCE transaction")
    skip = set().union(*(names for enabled, names in zip(profile, options) if enabled == "0"))
    if not profile.endswith("z"):
        skip.add("zsh")
    if not profile.removesuffix("z").endswith("m"):
        skip.update(mpi)
    return {n: v for n, v in available.items() if n not in skip}



def _rc4_profiles(files):
    info = _rc4_payloads(files)
    return {name: rec[0].name for name, rec in info.items()}


def _rc4_menu(files, expected):
    """Build only reviewed profiles. Incompatible optional combinations stay visible."""
    archives = _rc4_profiles(files)
    versions = dict(line.split() for line in expected.splitlines())
    reasons = {}
    profiles = ("11", "10", "01", "00", "11m", "10m", "01m", "00m")
    for profile in (*profiles, *(code + "z" for code in profiles)):
        chosen = _rc4_select(profile, versions, archives, _RC4_FIXED, _RC4_DENY)
        names = {archives[n] for n in chosen}
        subset = [files[0]]
        for pkg, sig in zip(files[1::2], files[2::2]):
            if pkg.name in names:
                subset.extend([pkg, sig])
        try:
            _native_plan(subset, _native_inventory(chosen))
        except (ValueError, subprocess.CalledProcessError, BuildError) as error:
            if profile == "11":
                raise BuildError("Recommended transaction failed preflight") from error
            print("Rejected customization", profile, error, file=sys.stderr)
            reasons[profile] = (str(error) if isinstance(error, ValueError) else
                                "The verified Pacman transaction did not match this selection.")
        else:
            reasons[profile] = ""
    return archives, reasons


def _rc4_notice_files(files, expected):
    archives, reasons = _rc4_menu(files, expected)
    lines = ["Third-party software • Components included on this medium",
             "Copyright remains with each component's respective authors and contributors.",
             "The following are package declarations. For license texts and notices, see",
             "/usr/share/licenses/<package>/ and /usr/share/licenses/common/ where supplied.",
             "This inventory includes optional packages. No additional license assent is requested.", ""]
    for archive in files[1::2]:
        records = subprocess.check_output(["bsdtar", "-xOf", archive, ".PKGINFO"], text=True)
        meta = {}
        for line in records.splitlines():
            key, sep, value = line.partition(" = ")
            if sep and key in ("pkgname", "pkgver", "license"):
                meta.setdefault(key, []).append(value)
        if not meta.get("license"):
            raise BuildError("Review missing license declaration " + archive.name)
        lines.append(f"{meta['pkgname'][0]} {meta['pkgver'][0]} — {', '.join(meta['license'])}")
    return archives, {
        "choices.json": json.dumps(reasons, sort_keys=True) + "\n",
        "installation.txt": _RC4_NOTICE,
        "third-party.txt": "\n".join(lines) + "\n",
    }


def _rc4_desktop_files(root, owners, versions, expected, live=False):
    from pathlib import Path
    import hashlib, os
    root = Path(root)
    if live:
        _rc4_user_desktop(root / "home/hardened")
    for path, owner in expected.items():
        if owners.get(path) != owner or not (root / path).is_file():
            raise ValueError(f"Missing desktop provider {owner} for /{path}")
    for key, digest in _RC4_DEFAULT_HASHES.items():
        item = root / key
        if item.resolve() != item or hashlib.sha256(item.read_bytes()).hexdigest() != digest:
            raise ValueError("Desktop defaults changed " + key)
        if live and key.startswith("etc/skel/.config/"):
            user = root / "home/hardened" / key.removeprefix("etc/skel/")
            user_pin = _USER_XML_SHA256 if key == _DESKTOP_XML else digest
            if user.resolve() != user or not user.is_file() or hashlib.sha256(user.read_bytes()).hexdigest() != user_pin:
                raise ValueError("Live defaults differ " + key)
    for name, version in _RC4_COMMON_VERSIONS.items():
        if versions.get(name) != version:
            raise ValueError("Mismatched shared desktop input " + name)
    for key in ("usr/share/dbus-1/services/org.kde.plasma.Notifications.service",
                "usr/share/dbus-1/services/org.xfce.Thunar.FileManager1.service",
                "etc/skel/.config/xfce4/panel/launcher-5/xfce4-terminal.desktop",
                "etc/skel/.config/xfce4/panel/launcher-6/thunar.desktop"):
        if os.path.lexists(root / key):
            raise ValueError("Conflicting legacy desktop provider " + key)
    for key in ("usr/local/bin/hardened-toggle-orca", "usr/local/bin/hardened-xfce-first-login"):
        if not os.access(root/key, os.X_OK):
            raise ValueError("Inaccessible desktop helper " + key)
    for service, file in (("org.freedesktop.Notifications", "org.xfce.xfce4-notifyd.Notifications.service"),
                          ("org.freedesktop.FileManager1", "org.kde.dolphin.FileManager1.service")):
        found = []
        for base in ("usr/share", "usr/local/share"):
            for path in (root / base / "dbus-1/services").glob("*.service"):
                if not path.resolve().is_relative_to(root):
                    raise ValueError("Redirected session bus activation file")
                if any(line.strip().replace(" ", "") == "Name="+service
                       for line in path.read_text().splitlines()):
                    found.append(path.name)
        if found != [file]:
            raise ValueError(f"Expected one provider of {service}, found {found}")



def _rc4_gdm_config(root, pins, create=False):
    """Apply a single vendor-path alias. Never synthesize login rules."""
    from pathlib import Path
    import hashlib, os, re
    root = Path(root)
    if not root.is_absolute() or root == Path("/") or root.resolve() != root or (root/"etc").samefile("/etc"):
        raise ValueError("Unsafe GDM target")
    def regular(rel):
        p = root / rel
        if (p.resolve() != p or not p.is_file() or p.stat().st_nlink != 1 or
                p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o022):
            raise ValueError("Unsafe GDM input " + rel)
        return p
    for name, digest in pins.items():
        if hashlib.sha256(regular(name).read_bytes()).hexdigest() != digest:
            raise ValueError("Changed GDM login stack " + name)
    config = regular("etc/gdm/custom.conf").read_text()
    if re.search(r"(?im)^\s*(AutomaticLogin|TimedLogin)(Enable)?\s*=", config):
        raise ValueError("Unexpected GDM login override")
    fc = regular("etc/selinux/refpolicy/contexts/files/file_contexts")
    context = "system_u:object_r:xdm_exec_t"
    if not any(line.split() == ["/usr/libexec/gdm-runtime-config", "--", context]
               for line in fc.read_text().splitlines()):
        raise ValueError("Review changed GDM reference mapping")
    local = fc.with_name("file_contexts.local")
    if local.resolve() != local:
        raise ValueError("Redirected GDM policy override")
    old = regular(str(local.relative_to(root))).read_text() if local.exists() else ""
    key = "/usr/lib/gdm/gdm-runtime-config"
    expected = [key, "--", context]
    present = [row.split() for row in old.splitlines() if row.split()[:1] == [key]]
    if not present and create:
        with local.open("a" if local.exists() else "x") as stream:
            if old and not old.endswith("\n"):
                stream.write("\n")
            stream.write(key + "\t--\t" + context + "\n")
        return _rc4_gdm_config(root, pins)
    if present != [expected]:
        raise ValueError("Missing or conflicting GDM runtime label")




# === PAM transaction protection and target policy ===
def _rc4_pam_guard(root, create=False):
    """Apply only after initial provisioning. Never read or write host config."""
    from pathlib import Path
    import os, re
    root = Path(root)
    etc = root / "etc"
    conf = etc / "pacman.conf"
    hooks = etc / "pacman.d/hooks"
    hook = hooks / "00-chl-protect-pam.hook"
    deny = root / "usr/bin/false"
    if (not root.is_absolute() or root == Path("/") or root.resolve() != root
            or etc.samefile("/etc") or conf.resolve() != conf or not conf.is_file()
            or conf.stat().st_nlink != 1 or hooks.resolve() != hooks or hook.is_symlink()
            or deny.resolve() != deny or not deny.is_file() or not os.access(deny, os.X_OK)):
        raise ValueError("Unsafe or incomplete PAM guard destination")
    text = conf.read_bytes().decode()
    if len(re.findall(r"(?m)^[ \t]*\[options\][ \t]*$", text)) != 1:
        raise ValueError("Expected one Pacman options section")
    # The native pacman package spells out the same default the live image omits.
    in_options = seen_hookdir = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_options = line == "[options]"
        if re.match(r"(?i)HookDir\b", line):
            if (not in_options or seen_hookdir or
                    not re.fullmatch(r"HookDir[ \t]*=[ \t]*/etc/pacman\.d/hooks/?", line)):
                raise ValueError("Review non-default ALPM hook directories")
            seen_hookdir = True
    if re.search(r"(?m)^\s*IgnorePkg\s*=.*!", text):
        raise ValueError("Review negated Pacman ignore patterns")
    options = "IgnorePkg = pam pambase lib32-pam pam-* pambase-* chl-systemd-user-pam\nNoUpgrade = etc/pacman.conf etc/pacman.d/hooks/00-chl-protect-pam.hook\n"
    expected = """[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Package
Target = pam
Target = pambase
Target = lib32-pam
Target = pam-*
Target = pambase-*
Target = chl-systemd-user-pam

[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Path
Target = etc/pam.conf
Target = etc/pam.d/*
Target = etc/security/*
Target = usr/lib/pam.d/*
Target = usr/lib/security/*
Target = usr/lib32/security/*
Target = usr/lib/libpam*.so*
Target = usr/lib32/libpam*.so*
Target = usr/share/pam/*
Target = usr/share/factory/etc/pam.d/*

[Action]
Description = CHL protected PAM transaction blocked. Maintainer review required.
When = PreTransaction
Exec = /usr/bin/false
AbortOnFail
"""
    if create:
        if hook.exists() and hook.read_text() != expected:
            raise ValueError("Conflicting CHL PAM hook")
        if not hook.exists():
            hooks.mkdir(mode=0o755, parents=True, exist_ok=True)
            with hook.open("x") as output:
                output.write(expected)
            hook.chmod(0o644)
        if options not in text:
            text = re.sub(r"(?m)^([ \t]*\[options\][ \t]*\n)", lambda m: m[1] + options, text)
            conf.write_bytes(text.encode())
    if (options not in text.split("[options]", 1)[1].lstrip().split("[", 1)[0]
            or not hook.is_file() or hook.read_text() != expected
            or any(p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o022
                   for p in (etc, conf, hooks.parent, hooks, hook, deny))):
        raise ValueError("Missing, changed or unsafe Pacman PAM protection")


def _rc4_index(root):
    """Return unique non-directory ownership from the actual local database."""
    from pathlib import Path
    root = Path(root)
    db = root / "var/lib/pacman/local"
    if not root.is_absolute() or root == Path("/") or db.resolve() != db or db.samefile("/var/lib/pacman/local"):
        raise ValueError("Unsafe RC4 database")
    owners, versions = {}, {}
    for record in sorted(db.iterdir()):
        if record.name == "ALPM_DB_VERSION":
            continue
        if record.is_symlink() or not record.is_dir():
            raise ValueError("Unexpected ALPM database entry " + record.name)
        def field(filename, key):
            p = record / filename
            if p.is_symlink() or not p.is_file():
                raise ValueError("Invalid ALPM file " + str(p))
            data = p.read_text().splitlines()
            if not data and key == "FILES":
                return []  # empty ALPM metapackage
            start = data.index("%" + key + "%") + 1
            return data[start:data.index("", start)] if "" in data[start:] else data[start:]
        name, = field("desc", "NAME")
        version, = field("desc", "VERSION")
        if name in versions or record.name != name + "-" + version:
            raise ValueError("Duplicate or inconsistent package " + name)
        versions[name] = version
        for rel in field("files", "FILES"):
            if rel.endswith("/"):
                continue
            if any(token in ("", ".", "..") for token in rel.split("/")) or rel in owners:
                raise ValueError(f"Invalid or duplicate ALPM path {rel}: {owners.get(rel)}, {name}")
            owners[rel] = name
    if not versions:
        raise ValueError("Empty RC4 package database")
    return owners, versions


def _rc4_image(build, kver, image):
    # This RC4 x86 EFI kernel carries a gzip ELF payload with IKCONFIG.
    import struct, zlib
    for file in (image, build / ".config", build / "include/config/auto.conf"):
        if not file.is_file() or file.resolve() != file:
            raise BuildError("Missing or redirected kernel input: " + str(file))
    for name in (".config", "include/config/auto.conf"):
        check_kernel_config(build / name)
    raw = image.read_bytes()
    if len(raw) < 0x250 or raw[:2] != b"MZ" or raw[0x202:0x206] != b"HdrS":
        raise BuildError("Invalid EFI bzImage")
    offset, size = struct.unpack_from("<II", raw, 0x248)
    start = 512 * ((raw[0x1f1] or 4) + 1) + offset
    if not size or start + size > len(raw):
        raise BuildError("Truncated kernel payload")
    try:
        decoder = zlib.decompressobj(31)
        elf = decoder.decompress(raw[start:start+size], 256 << 20)
        marker = b"IKCFG_ST\x1f\x8b\x08"
        if (not decoder.eof or not elf.startswith(b"\x7fELF") or elf.count(marker) != 1 or
                b"Linux version " + kver.encode() + b" " not in elf):
            raise BuildError("Invalid embedded RC4 kernel release or configuration")
        conf = zlib.decompressobj(31)
        embedded = conf.decompress(elf[elf.index(marker)+8:], 4 << 20)
    except zlib.error as exc:
        raise BuildError("Expected the verified gzip RC4 kernel format") from exc
    if not conf.eof or not conf.unused_data.startswith(b"IKCFG_ED") or embedded != (build / ".config").read_bytes():
        raise BuildError("Kernel does not match its reviewed .config")
    if "MemoryOverwriteRequestControl\0".encode("utf-16le") not in raw:
        raise BuildError("MOR variable absent from EFI stub")
    return hashlib.sha256(raw).hexdigest()


def _rc4_audio(root):
    import os
    from pathlib import Path
    root = Path(root)
    owners, versions = _rc4_index(root)
    required = {
        "usr/bin/pipewire": "pipewire",
        "usr/lib/libpipewire-0.3.so.0": "libpipewire",
        "usr/lib/systemd/user/pipewire.socket": "pipewire",
        "usr/lib/systemd/user/pipewire-pulse.socket": "pipewire-pulse",
        "usr/bin/pipewire-pulse": "pipewire-pulse",
        "usr/lib/spa-0.2/alsa/libspa-alsa.so": "pipewire-audio",
        "usr/lib/alsa-lib/libasound_module_pcm_pipewire.so": "pipewire-audio",
        "etc/alsa/conf.d/50-pipewire.conf": "pipewire-audio",
        "etc/alsa/conf.d/99-pipewire-default.conf": "pipewire-alsa",
        "usr/bin/pw-jack": "pipewire-jack",
        "usr/lib/libjack.so.0": "pipewire-jack",
        "usr/bin/wireplumber": "wireplumber",
        "usr/lib/libwireplumber-0.5.so.0": "libwireplumber",
        "usr/share/wireplumber/scripts/monitors/alsa.lua": "wireplumber",
        "usr/lib/systemd/user/wireplumber.service": "wireplumber",
    }
    if "jack2" in versions:
        raise ValueError("Conflicting JACK provider")
    for rel, name in required.items():
        path = root / rel
        if owners.get(rel) != name or not os.path.lexists(path):
            raise ValueError(f"Expected audio provider {name} at {rel}")
        if rel.startswith("etc/alsa/"):
            dest = "usr/share/alsa/alsa.conf.d/" + path.name
            if (not path.is_symlink() or os.readlink(path) != "/" + dest or
                    owners.get(dest) != "pipewire-audio" or not (root / dest).is_file()):
                raise ValueError(f"Invalid PipeWire ALSA link {rel}")
    for link, unit in (("sockets.target.wants/pipewire.socket", "pipewire.socket"),
                       ("sockets.target.wants/pipewire-pulse.socket", "pipewire-pulse.socket"),
                       ("pipewire.service.wants/wireplumber.service", "wireplumber.service"),
                       ("pipewire-session-manager.service", "wireplumber.service")):
        path = root / "etc/systemd/user" / link
        if not path.is_symlink() or path.parent.resolve() != path.parent:
            raise ValueError(f"Missing per-user audio activation link {link}")
        target = os.path.normpath(os.path.join("/", str(path.parent.relative_to(root)), os.readlink(path)))
        if target != "/usr/lib/systemd/user/" + unit:
            raise ValueError(f"Unexpected per-user audio activation link {link}")


def _rc4_shutdown(root):
    import hashlib, stat
    from pathlib import Path
    key = "usr/lib/systemd/system-shutdown/chl-mor"
    root = Path(root)
    p = root / key
    if not p.is_file() or p.resolve() != p or _rc4_index(root)[0].get(key) != "chl-mor-guard":
        raise ValueError("Missing, redirected or unregistered CHL shutdown guard")
    st = p.stat()
    if ((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o755) or
            hashlib.sha256(p.read_bytes()).hexdigest() != "e3e070aa5a75e401e1799c8100f6ec404dfb5cd8119997a94a8a3811cc8e647b"):
        raise ValueError("CHL shutdown guard differs from reviewed binary")


def _rc4_mtree(data):
    import re
    def decode(token):
        return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), token.encode()).decode()
    defaults = {}
    for row in data.decode().splitlines():
        if not row or row.startswith("#"):
            continue
        key, *fields = row.split()
        if key == "/unset":
            for field in fields:
                defaults.pop(field, None)
            continue
        attrs = dict(x.split("=", 1) for x in fields if "=" in x)
        if key == "/set":
            defaults.update(attrs)
            continue
        attrs = defaults | attrs
        if not key.startswith("./") or key in ("./.PKGINFO", "./.BUILDINFO", "./.INSTALL", "./.CHANGELOG"):
            continue
        rel = decode(key[2:])
        if any(part in ("", ".", "..") for part in rel.split("/")) or "\n" in rel:
            raise ValueError(f"Unsafe package path {rel!r}")
        if attrs.get("type") != "dir":
            if "link" in attrs:
                attrs["link"] = decode(attrs["link"])
            yield rel, attrs



def _rc1_generated(root, owners, live):
    import os, hashlib, stat
    from pathlib import Path
    cache = {'usr/lib/gconv/gconv-modules.cache': '0fde9bfd93c2ac83b23f0ab2e89f438be92f3c368247410eff58ccc847d7a783',
 'usr/lib/gio/modules/giomodule.cache': '39a4b4f8d2c2782643f577d68c811f74a0815f0c7ec23145db18139331fd41c2',
 'usr/lib/gtk-3.0/3.0.0/immodules.cache': 'e761cdc59d552b056eae8f5764f21d9460b6d2edf0ee29d872c00c968297ecc4',
 'usr/lib/modules/7.1.2-corbett-hardened-7.1.2-xfce/modules.builtin.bin': '08ea9681459adeb1fdd1bc3faf5a0b8eb04ea4a24d0a79985922ec8b20d48ec0',
 'usr/share/applications/intent.cache': '7e33c6f043c0f81e1d684e121ffefed633d8b292d12d18f28f2ae5e3c7482961'}
    # Reproduced from the signed glibc locale hook and the two distinct
    # hardware database input sets. Do not accept arbitrary hook output.
    cache["usr/lib/locale/locale-archive"] = "7bf2da63b17127e5976936957419603a8b057f606dcf56de1e81e9256ad06a32"
    hw = "usr/lib/udev/hwdb.bin"
    cache[hw] = ("55c70b9538ed458dec0920bfa80e69e7eb25b64f23a54fc89a500aa3afded637" if live else
                 "e1db4fcedc9e33fca2dffa6e578d124012d4de0c3971f03fedf951ab926d068e")
    generated = set()
    def digest(path, mode=0o644):
        meta = path.lstat()
        if (path.resolve() != path or not stat.S_ISREG(meta.st_mode) or
                (meta.st_uid, meta.st_gid, meta.st_nlink, stat.S_IMODE(meta.st_mode)) != (0, 0, 1, mode)):
            raise ValueError(f"Unsafe cache metadata: {path}")
        return hashlib.sha256(path.read_bytes()).digest()
    for key, pin in cache.items():
        path = root / key
        if os.path.lexists(path):
            if key in owners or digest(path, 0o444 if key == hw else 0o644).hex() != pin:
                raise ValueError(f"Unexpected generated cache: {key}")
            generated.add(key)
    # ldconfig derives the SONAME alias from a package-owned symlink.
    # Verify both hops, the actual ELF, owners and full version-specific bytes.
    alias = "usr/lib/libvsscript.so"
    middle = "usr/lib/libvapoursynth-script.so.0"
    target = "usr/lib/python3.14/site-packages/vapoursynth/libvsscript.so"
    if os.path.lexists(root / alias):
        expected = ("3a17cb8ce878ca5a7317a2f306637020f830d5b3b54e2c97122706a23f4ed95b" if live else
                    "d99f1bb84b427a743040aaaa63b0b955cb548fe439f147e5aae982b2f9b7bd69")
        if (alias in owners or owners.get(middle) != "vapoursynth" or owners.get(target) != "vapoursynth"
                or digest(root / target, 0o755).hex() != expected):
            raise ValueError("Unverified VapourSynth alias provider")
        for key, link in ((alias, "libvapoursynth-script.so.0"), (middle, target[8:])):
            path = root / key
            meta = path.lstat()
            if (path.parent.resolve() != path.parent or not stat.S_ISLNK(meta.st_mode)
                    or (meta.st_uid, meta.st_gid, meta.st_nlink) != (0, 0, 1) or os.readlink(path) != link):
                raise ValueError("Unexpected VapourSynth alias: " + key)
        generated.add(alias)
    # Bind derived MIME files to both the signed provider XML and the full
    # independently regenerated output. Live includes gcr, target does not.
    base = root / "usr/share/mime"
    if base.resolve() != base or not base.is_dir():
        raise ValueError("Missing or redirected MIME database")
    providers = {"freedesktop.org.xml": "shared-mime-info", "io.systemd.xml": "systemd",
                 "kde6.xml": "kcoreaddons", "vapoursynth.xml": "vapoursynth"}
    if live:
        providers["gcr-crypto-types.xml"] = "gcr"
    tree = hashlib.sha256()
    def fail(error):
        raise error
    names = []
    for folder, dirs, files in os.walk(base, onerror=fail):
        if any((Path(folder) / name).is_symlink() for name in dirs):
            raise ValueError("Redirected MIME directory")
        names.extend(str((Path(folder) / name).relative_to(base)) for name in files)
    for name in sorted(names):
        key = "usr/share/mime/" + name
        if name.startswith("packages/"):
            if not owners.get(key) or owners[key] != providers.get(name[9:]):
                raise ValueError("Unverified MIME source " + key)
        else:
            if key in owners:
                raise ValueError("MIME cache shadows " + key)
            generated.add(key)
        tree.update(name.encode() + bytes(1) + digest(base/name))
    expected = ("4e751fc0eda71b0b3779cbcdf98cc48069ac3dddbfc5e97a0a734046346303f4" if live else
                "ad1f55c85fbd901bee7568701c20b37b0e87435767cb2c3f5e3b3af326f43aff")
    if tree.hexdigest() != expected:
        raise ValueError("MIME sources or generated outputs differ from the verified profile")
    return generated


def _rc1_metadata(root, versions, owners, live):
    """Additional post-transaction constraints. Do not change files here."""
    import hashlib, os, stat
    expected = {}
    if live:
        restricted = {'usr/bin/chage': ('shadow', '4.19.4.arch1-1', 'b5273fc51013b0871876ec0e1e8307212394ef39f943badd204671d704125478', 493),
 'usr/bin/expiry': ('shadow', '4.19.4.arch1-1', 'd40f2974d5759b178fa57670512137e87561629111fadb622d58bb7bcb152bec', 493),
 'usr/bin/fusermount3': ('fuse3', '3.18.2-1', 'a5d1d1e9eac4012cf1567c34a256d28913afa75d0f1f48c628d2ec162067865a', 493),
 'usr/bin/ksu': ('krb5', '1.22.2-1', '6b32974a8807273ff6fc09999a3065d202e82ec058cd9b06a1e274f205975c4a', 493),
 'usr/bin/sg': ('shadow', '4.19.4.arch1-1', 'c8400a2eb496f58c82fc02153daef40bd5584f2012e1d1f561591a9ce582448d', 493),
 'usr/lib/ssh/ssh-keysign': ('openssh', '10.4p1-2', '7351a87134d8ad92536fb7b4ac29a2ffdb480a850242770bb4a5844de17eda9c', 457)}
        for key, (owner, version, digest, mode) in restricted.items():
            if owners.get(key) != owner or versions.get(owner) != version:
                raise ValueError("Unapproved restricted utility version " + key)
            expected[key] = (mode, 0, 0, digest)
    # libutempter has a signed post-install tmpfiles transition. Require both
    # exact package ownership and the target group's actual numeric identity.
    rule = "usr/lib/tmpfiles.d/libutempter.conf"
    key = "usr/lib/utempter/utempter"
    group = root / "etc/group"
    if (versions.get("libutempter") != "1.2.3-1" or
            owners.get(rule) != "libutempter" or owners.get(key) != "libutempter" or
            group.resolve() != group or not group.is_file() or
            any(os.path.lexists(root/d/"libutempter.conf") for d in ("etc/tmpfiles.d", "run/tmpfiles.d"))):
        raise ValueError("Unverified libutempter package or tmpfiles override")
    gids = [line.split(":")[2] for line in group.read_text().splitlines() if line.startswith("utmp:")]
    if len(gids) != 1 or not gids[0].isdecimal() or not 0 < int(gids[0]) < 1000:
        raise ValueError("Invalid utmp group")
    expected[rule] = (0o644, 0, 0, "8fc708052bab79f707bacaa66fa1529808bc7e72316faf4038ad9c763ec7e80d")
    expected[key] = (0o2755, 0, int(gids[0]), "9150f9ffa80de194fad581239c4a020577fde45907e22a2e82693d71e66b99fa")
    for rel, (mode, uid, gid, digest) in expected.items():
        path = root / rel
        meta = path.lstat()
        if (path.resolve() != path or not stat.S_ISREG(meta.st_mode)
                or (stat.S_IMODE(meta.st_mode), meta.st_uid, meta.st_gid, meta.st_nlink) != (mode, uid, gid, 1)
                or hashlib.sha256(path.read_bytes()).hexdigest() != digest or
                any(k in os.listxattr(path) for k in ("security.capability", "system.posix_acl_access"))):
            raise ValueError("Unexpected effective privilege or payload " + rel)
    return expected


def _rc4_gate(root, desktop, denied, live=False):
    import os, gzip, hashlib, re, stat
    from pathlib import Path
    root = Path(root)
    owners, versions = _rc4_index(root)
    _rc4_policy_tree(root)
    if any(owners.get(key) != "selinux-refpolicy" for key in _RC4_POLICY_PINS):
        raise ValueError("Unexpected installed SELinux policy provider")
    problems = []
    if "gdm" in denied and any(os.path.lexists(root/k) for k in (
            "usr/bin/gdm", "usr/lib/systemd/system/gdm.service", "usr/lib/libgdm.so.1")):
        raise ValueError("Unrequested GDM payload")
    if any(os.path.lexists(root/k) for k in ("usr/bin/plasmashell", "usr/bin/startplasma-wayland",
           "usr/bin/startplasma-x11")):
        raise ValueError("Unexpected display manager or Plasma session")
    if set(versions) & set(denied) or set(desktop) - set(versions):
        raise ValueError(f"Forbidden {set(versions) & set(denied)} or missing {set(desktop) - set(versions)}")
    for key, package in {"usr/bin/dolphin": "dolphin", "usr/bin/konsole": "konsole",
                         "usr/bin/fish": "fish", "usr/bin/nano": "nano",
                         "usr/share/applications/org.kde.dolphin.desktop": "dolphin",
                         "usr/bin/false": "coreutils", "etc/pacman.conf": "pacman"}.items():
        if owners.get(key) != package or not (root / key).is_file():
            problems.append(f"{key} requires {package}")
    if (("chl-live-helpers" in versions) != live or
            (live and versions["chl-live-helpers"] != "1.10-1.1")):
        raise ValueError("Invalid live helper scope")
    caches = _rc1_generated(root, owners, live)
    policy = _rc1_metadata(root, versions, owners, live)
    # Only these live-only installer assets are generated outside packages.
    generated = {
                 "usr/share/plymouth/themes/hardened-arch/boot_logo2.png",
                 "usr/share/plymouth/themes/hardened-arch/hardened-arch.plymouth",
                 "usr/share/plymouth/themes/hardened-arch/hardened-arch.script"}
    for folder, names in {
        "bin": "enable-blackarch live-qt installer-qt update-qt",
        "sbin": "install update verify",
        "libexec": "sddm-xsetup plymouth-start plymouth-quit drm-trace"
    }.items():
        generated.update(f"usr/local/{folder}/hardened-{n}" for n in names.split())
    generated.update("usr/lib/systemd/system/hardened-" + name for name in (
        "installer.service", "installer.target", "update.service", "update.target",
        "verify.service", "verify.target", "recovery.target", "drm-trace.service",
        "plymouth-start.service", "plymouth-quit.service"))
    generated.add("usr/lib/systemd/system/graphical.target.wants/hardened-drm-trace.service")
    generated.add("usr/lib/systemd/user/chl-gnupg-runtime.service")
    for unit in ("gpg-agent", "gpg-agent-browser", "gpg-agent-extra", "gpg-agent-ssh", "dirmngr", "keyboxd"):
        generated.add("usr/lib/systemd/user/" + unit + ".socket.d/10-chl-runtime.conf")
    def fail(exc):
        raise exc
    for prefix in ("usr", "opt", "etc/pam.d"):
        base = root / prefix
        if base.is_symlink() or base.resolve() != base:
            raise ValueError(f"Unsafe ownership scan root {base}")
        if not base.exists():
            continue
        for parent, dirs, files in os.walk(base, onerror=fail):
            for name in files + [d for d in dirs if (Path(parent) / d).is_symlink()]:
                path = Path(parent) / name
                rel = str(path.relative_to(root))
                if rel in owners or rel in caches:
                    continue
                if live and (rel in generated or rel.startswith("usr/share/chl-target/")
                             or (rel == "etc/pam.d/sddm-autologin" and not path.is_symlink()
                                 and hashlib.sha256(path.read_bytes()).hexdigest() == _PAM_PINS[rel])):
                    continue
                if (not path.is_symlink() and path.is_file() and not path.stat().st_mode & 0o111
                        and re.fullmatch(r"usr/(?:share/(?:glib-2.0/schemas/gschemas.compiled|applications/mimeinfo.cache|icons/[^/]+/icon-theme.cache)|lib/modules/[^/]+/modules\.(?:dep|alias|symbols|softdep|weakdep|devname|builtin\.alias)(?:\.bin)?)", rel)):
                    continue
                problems.append("unowned " + rel)
    # Verify the installed mtree as well as the name. An owned path can still
    # contain an older overlay binary. Preserve locally administered /etc.
    for pkg, version in versions.items():
        record = root / "var/lib/pacman/local" / (pkg + "-" + version) / "mtree"
        if record.is_symlink() or not record.is_file():
            problems.append("missing mtree " + pkg)
            continue
        for rel, attrs in _rc4_mtree(gzip.decompress(record.read_bytes())):
            if owners.get(rel) != pkg:
                problems.append(f"{pkg} missing or wrong owner {rel}")
                continue
            if live and rel == "usr/lib/os-release" and pkg == "filesystem":
                continue  # generated CHL release branding, owner remains filesystem
            if not (rel.startswith(("usr/bin/", "usr/lib/", "usr/lib32/", "usr/include/", "usr/libexec/"))
                    or pkg in ('chl-live-helpers', 'chl-desktop-theme', 'chl-sddm-deep-explorer', 'chl-xfce-defaults') or rel in _RC4_DESKTOP_OWNERS
                    or pkg in desktop and rel.startswith("usr/")):
                continue
            path = root / rel
            valid = owners.get(rel) == pkg and path.parent.resolve() == path.parent
            if "link" in attrs:
                valid = (valid and path.is_symlink() and os.readlink(path) == attrs["link"]
                         and path.lstat().st_uid == int(attrs["uid"]) and path.lstat().st_gid == int(attrs["gid"]))
            else:
                valid = valid and not path.is_symlink() and path.is_file()
                if valid:
                    with path.open("rb") as stream:
                        valid = hashlib.file_digest(stream, "sha256").hexdigest() == attrs.get("sha256digest")
                    mode = stat.S_IMODE(path.stat().st_mode)
                    goal = (int(attrs["mode"], 8), int(attrs["uid"]), int(attrs["gid"]))
                    if rel in policy:
                        required = (0o2711 if rel == "usr/lib/utempter/utempter" else
                                    0o644 if rel == "usr/lib/tmpfiles.d/libutempter.conf" else policy[rel][0] | 0o4000)
                        if goal != (required, 0, 0) or attrs.get("sha256digest") != policy[rel][3]:
                            raise ValueError("Unexpected package metadata for " + rel)
                        goal = policy[rel][:3]
                    valid = valid and (mode, path.stat().st_uid, path.stat().st_gid) == goal
            if not valid:
                problems.append(f"{pkg} payload mismatch {rel}")
    if problems:
        raise ValueError(f"RC4 package ownership rejected {len(problems)} paths\n" + "\n".join(sorted(problems)))
    _rc4_desktop_files(root, owners, versions, _RC4_DESKTOP_OWNERS, live)
    _rc4_pam_guard(root)




def _rc4_qt_preflight(binary, archives):
    import tempfile
    packages = [p for p in archives if re.match(r"^qt6-base-[0-9]", p.name)]
    if len(packages) != 1:
        raise BuildError("One verified qt6-base package required")
    with tempfile.TemporaryDirectory(prefix="chl-qt-check-") as work:
        root = Path(work)
        lib = root / "usr/lib"
        lib.mkdir(parents=True)
        members = subprocess.check_output(["bsdtar", "-tf", packages[0]], text=True).splitlines()
        for module in ("Core", "Widgets", "Gui", "Network"):
            stem = f"libQt6{module}.so.6"
            member, = [m for m in members if re.fullmatch("usr/lib/" + re.escape(stem) + r"\.\d+\.\d+", m)]
            with (lib / stem).open("xb") as stream:
                subprocess.run(["bsdtar", "-xOf", packages[0], member], stdout=stream, check=True)
        _check_qt_abi(binary, root)


def _rc4_payloads(files):
    import gzip
    result = {}
    for pkg in files[1::2]:
        name, version = subprocess.check_output(["pacman", "-Qp", pkg], text=True).split()
        data = gzip.decompress(subprocess.check_output(["bsdtar", "-xOf", pkg, ".MTREE"]))
        result[name] = (pkg, version, dict(_rc4_mtree(data)))
    return result


_RC4_XINIT_SHA = "32c973e6aafb5a84fb8c93830950ba7417b1154d7b7861be51766343118111bb"


def _rc4_sddm_input(root, key, owner):
    # The signed SDDM package supplies the reviewed stacks in a new live root.
    hashes = {"etc/pam.d/sddm": _PAM_INPUTS["sddm"],
              "etc/pam.d/sddm-greeter": _PAM_PINS["etc/pam.d/sddm-greeter"]}
    if owner != "sddm" or key not in hashes:
        return False
    path = root / key
    st = path.lstat()
    return (path.resolve() == path and stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o644, 0, 0)
            and hashlib.sha256(path.read_bytes()).hexdigest() == hashes[key])


def _rc4_stock_xinit(root, key, owner, attrs):
    if (key, owner) != ("etc/X11/xinit/xinitrc", "xorg-xinit"):
        return False
    p = root / key
    st = p.lstat()
    return (p.resolve() == p and stat.S_ISREG(st.st_mode) and st.st_nlink == 1
            and (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o644, 0, 0)
            and hashlib.sha256(p.read_bytes()).hexdigest() == attrs.get("sha256digest")
            == _RC4_XINIT_SHA)



# Live only. Never add these inputs to the installed-target bundle.
_RC1_LIVE_PINS = {'appstream': ['1.1.3-1',
               'appstream-1.1.3-1-x86_64.pkg.tar.zst',
               '0c0a9f079fc5c449ae0fe01ff61567f33a591606cf3cb39e7030f9d15a6128b9'],
 'chl-live-helpers': ['1.10-1.1',
                      'chl-live-helpers-1.10-1.1-any.pkg.tar.zst',
                      '171a805117cf5fdadd3c7a1aa402e7270e57d284efae211cffbf9ca804ef7b52'],
 'compiler-rt': ['22.1.8-1',
                 'compiler-rt-22.1.8-1-x86_64.pkg.tar.zst',
                 'e7531589d13fcbacf3fe4a64624b2a62081f2532b690e77bbf88fbe0a5d1b75e'],
 'gcc': ['16.1.1+r346+g4e03491b401d-4',
         'gcc-16.1.1+r346+g4e03491b401d-4-x86_64.pkg.tar.zst',
         '346a52cc965b67f362d5b6701ec339eb43df8e68f8167a491a30847d15545a48'],
 'libdrm': ['2.4.134-1',
            'libdrm-2.4.134-1-x86_64.pkg.tar.zst',
            '29d101f13d219d01ee4aae25e8f84026e0740d747d56c37ea5573c4618e7df04'],
 'libevdev': ['1.13.6-1',
              'libevdev-1.13.6-1-x86_64.pkg.tar.zst',
              '47508ec2c1ca6bc21f692937d500d7f4b72b117d2bf15d7fe59adc6af4a98c2f'],
 'libfontenc': ['1.1.9-1',
                'libfontenc-1.1.9-1-x86_64.pkg.tar.zst',
                'd81a0725b82dd5e89cfd5e65b6502a281cac62c413e1170dc7c571a5f44c42f6'],
 'libice': ['1.1.2-1',
            'libice-1.1.2-1-x86_64.pkg.tar.zst',
            'bb613be39e5bc1707a39f895c178674bbda52f022da51612e7a10a386608e107'],
 'libinput': ['1.31.3-1',
              'libinput-1.31.3-1-x86_64.pkg.tar.zst',
              '9720a30d93827ac2856ced3ba54d64558562efef75b1331397d5fcee7287b2be'],
 'libpciaccess': ['0.19-1',
                  'libpciaccess-0.19-1-x86_64.pkg.tar.zst',
                  'ef533895e7688da61749bee185103435dbe635d9773d092fb0516e132817e39f'],
 'libsm': ['1.2.6-1', 'libsm-1.2.6-1-x86_64.pkg.tar.zst', 'ce334b07a9701ba6ef4d610257500f7b035dc1cdc0a658e056d293547cde0976'],
 'libx11': ['1.8.13-1',
            'libx11-1.8.13-1-x86_64.pkg.tar.zst',
            '251f58e0a9bc2cd69b8e708f239914e48e3a91cd1822220806d273be873d026f'],
 'libxau': ['1.0.12-1',
            'libxau-1.0.12-1-x86_64.pkg.tar.zst',
            '605c8b059c36792f4e0cc235acadf39d0762df6c7878825a1be01a00ae7ea21e'],
 'libxcb': ['1.17.0-1',
            'libxcb-1.17.0-1-x86_64.pkg.tar.zst',
            '2b2e7ac64b1d56c08a227c10bcab179605f2773f31db0a8c89f49f4e5b2f1292'],
 'libxcomposite': ['0.4.7-1',
                   'libxcomposite-0.4.7-1-x86_64.pkg.tar.zst',
                   '5d11e648ccccbd7cf19884a677441528d8546eb89a4fda57febb08446e619917'],
 'libxcursor': ['1.2.3-1',
                'libxcursor-1.2.3-1-x86_64.pkg.tar.zst',
                '2a90267877c2f5ffe6c41a8ef91e6def3b7720de7b4b2628b329373ce20c1b99'],
 'libxcvt': ['0.1.3-1',
             'libxcvt-0.1.3-1-x86_64.pkg.tar.zst',
             '0e402123056ca36d3462ea830d8b18275f8c3d30167b5cda9b8e690f58e53003'],
 'libxdamage': ['1.1.7-1',
                'libxdamage-1.1.7-1-x86_64.pkg.tar.zst',
                '36be52372da7f2f49f949fc8a0f3c6e4eaee6fb03761d67e17355bd15ea6cee6'],
 'libxdmcp': ['1.1.5-2',
              'libxdmcp-1.1.5-2-x86_64.pkg.tar.zst',
              '623c957c2fd4b427a0f5a531da44931f9f66521391ee0bd0e635479947036b65'],
 'libxext': ['1.3.7-1',
             'libxext-1.3.7-1-x86_64.pkg.tar.zst',
             'ac56905dc51bb652eca5f706fd7e7bb7ea81d4e057a236139fc769ce5ea10cf1'],
 'libxfixes': ['6.0.2-1',
               'libxfixes-6.0.2-1-x86_64.pkg.tar.zst',
               'd58ab2dbf326e36cf84792fe0dc12c34239ea04ac34159006a566103203db272'],
 'libxfont2': ['2.0.8-1',
               'libxfont2-2.0.8-1-x86_64.pkg.tar.zst',
               '6a6e19cba28dc8cb6ff4e94157c228b488783a3ff6784a8c50ef119d644c17b6'],
 'libxft': ['2.3.9-1',
            'libxft-2.3.9-1-x86_64.pkg.tar.zst',
            'a7841ed8e67dc3f94eca4672c8961329dfdd6b67836f8ac720a246d3aab02ecb'],
 'libxi': ['1.8.3-1', 'libxi-1.8.3-1-x86_64.pkg.tar.zst', '5ac5541f58978a3a5fab08c24f03da43200a7e9b25098e3e6da7bad7a0892cf0'],
 'libxinerama': ['1.1.6-1',
                 'libxinerama-1.1.6-1-x86_64.pkg.tar.zst',
                 '7a91e2e649d9b24946b2b8088c3d7f70fa0673a96d3bae80497f403e57fb7654'],
 'libxkbfile': ['1.2.0-1',
                'libxkbfile-1.2.0-1-x86_64.pkg.tar.zst',
                '78f14e9854c70527975cf2204a6dcbb55473ccda8f4da953b8f15618f167a0f3'],
 'libxpm': ['3.5.19-1',
            'libxpm-3.5.19-1-x86_64.pkg.tar.zst',
            'cb4df58d300485410132dcd0deeb209c0ef9a6e8d5280ec0f4cb532aba2c208e'],
 'libxrandr': ['1.5.5-1',
               'libxrandr-1.5.5-1-x86_64.pkg.tar.zst',
               '49d3a3596311477f8ad2e1735dae612013118802822f21ce22886f65103dd899'],
 'libxrender': ['0.9.12-1',
                'libxrender-0.9.12-1-x86_64.pkg.tar.zst',
                'fed0389073d5b107074eaab48cefcc2716e607865142cde5b579c8ceeefea142'],
 'libxshmfence': ['1.3.3-1',
                  'libxshmfence-1.3.3-1-x86_64.pkg.tar.zst',
                  '39d0f128e4efc393fcd3b42f20046ec0e854341b601f14b457d67add86036d13'],
 'libxt': ['1.3.1-1', 'libxt-1.3.1-1-x86_64.pkg.tar.zst', '5d4ee1f73c946cdd9b908b127157d6d826d198be982c91e199daf6bdd7f6b9ec'],
 'libxtst': ['1.2.5-1',
             'libxtst-1.2.5-1-x86_64.pkg.tar.zst',
             '7e036fc4ae02ec16d09efed08b111e33d4753aa959d12148461d653659a9f529'],
 'libxv': ['1.0.13-1',
           'libxv-1.0.13-1-x86_64.pkg.tar.zst',
           '9cae2311e50945fd5144575aa010da6009ca85d68a492f253920ac16c936e290'],
 'libxxf86vm': ['1.1.7-1',
                'libxxf86vm-1.1.7-1-x86_64.pkg.tar.zst',
                'b9215b44734a0149f6e9b3c9bfcbb5abef2b6f32b2767ed628bafc3f0cc38934'],
 'mesa': ['1:26.1.5-1',
          'mesa-1:26.1.5-1-x86_64.pkg.tar.zst',
          '24ab01582a716d8403c8c6b6aaddb9c448909491f074e560752b70ddd75a1ef4'],
 'pixman': ['0.46.4-1',
            'pixman-0.46.4-1-x86_64.pkg.tar.zst',
            'e87e665d25a2230a178d8490202e1d677fde5908f68ebedf7d987308fc26fcb6'],
 'plymouth': ['26.134.222-3',
              'plymouth-26.134.222-3-x86_64.pkg.tar.zst',
              '81b2f013974aca30ec7c9f9470ad6827467147076fbcf7b22492fadb6e35b124'],
 'shadow': ['4.19.4.arch1-1',
            'shadow-4.19.4.arch1-1-x86_64.pkg.tar.zst',
            'eee3933599a0b44fa9df71a1fe34b206f5dbd6c21ed9bc89dac504bd0aefa9aa'],
 'wayland': ['1.25.0-1',
             'wayland-1.25.0-1-x86_64.pkg.tar.zst',
             'abbbdae258e41f07ce9dec597e2fa4007d5bb74f13081032f82070d1f8f9ca71'],
 'xcb-proto': ['1.17.0-4',
               'xcb-proto-1.17.0-4-any.pkg.tar.zst',
               '98f661ef7c7e05eb7a687e859cf123a92806ceed8f55c0d70ddbac799988239a'],
 'xcb-util': ['0.4.1-2',
              'xcb-util-0.4.1-2-x86_64.pkg.tar.zst',
              '34ffaa2c68ac7985178a0cc379004fd40d0d0b1f02e48e8c0f4dc35b1e4946ea'],
 'xcb-util-image': ['0.4.1-3',
                    'xcb-util-image-0.4.1-3-x86_64.pkg.tar.zst',
                    'c77aec71c7fc172a8b6cf8af98ff9886fc290f7fc5715ec4cc9591842491e075'],
 'xcb-util-keysyms': ['0.4.1-5',
                      'xcb-util-keysyms-0.4.1-5-x86_64.pkg.tar.zst',
                      '312213911881c0742e2a825432feac761e863945b74bb3a6daca97a99778d35e'],
 'xcb-util-renderutil': ['0.3.10-2',
                         'xcb-util-renderutil-0.3.10-2-x86_64.pkg.tar.zst',
                         '4855eaf033ec72f27cce311ebf4b7c9bd8518c73ee3a372bd9b1cf7baaafa4dd'],
 'xcb-util-wm': ['0.4.2-2',
                 'xcb-util-wm-0.4.2-2-x86_64.pkg.tar.zst',
                 'aa4becb215290dc33fcf2938b4e5604fceaf1189e4d2d5688861001413fc888c'],
 'xorg-xprop': ['1.2.8-1',
                'xorg-xprop-1.2.8-1-x86_64.pkg.tar.zst',
                '05dcc5b1d6616fd7566f6616bc0868b72c1028c011b95732f445db76217f8510']}


def _rc1_restrict_shadow(root):
    # Reinstalling shadow restores passwd/gpasswd and the archive defaults
    # for three other utilities. Only drop that extra bit on the exact live
    # files whose reduced modes were reviewed. Never grant a bit here.
    _chl_alpm_root(root)
    owners, versions = _rc4_index(root)
    for rel, digest in {'usr/bin/chage': 'b5273fc51013b0871876ec0e1e8307212394ef39f943badd204671d704125478',
 'usr/bin/expiry': 'd40f2974d5759b178fa57670512137e87561629111fadb622d58bb7bcb152bec',
 'usr/bin/sg': 'c8400a2eb496f58c82fc02153daef40bd5584f2012e1d1f561591a9ce582448d'}.items():
        path = root / rel
        if (versions.get("shadow") != "4.19.4.arch1-1" or owners.get(rel) != "shadow"
                or path.resolve() != path or not path.is_file()):
            raise BuildError("Unverified shadow provider: " + rel)
        with path.open("rb") as stream:
            meta = os.fstat(stream.fileno())
            if ((meta.st_uid, meta.st_gid, meta.st_nlink, stat.S_IMODE(meta.st_mode)) != (0, 0, 1, 0o4755)
                    or hashlib.file_digest(stream, "sha256").hexdigest() != digest):
                raise BuildError("Unverified shadow metadata: " + rel)
            os.fchmod(stream.fileno(), 0o755)


def _rc1_live_packages(runtime, installed):
    import gzip
    extra = {}
    for name, (version, filename, digest) in _RC1_LIVE_PINS.items():
        if name not in ("plymouth", "chl-live-helpers") and installed.get(name) != version:
            raise BuildError(f"Review changed runtime provider: {name}")
        folder = Path(os.environ.get("CHL_LIVE_PACKAGE_DIR", "/var/cache/pacman/pkg"))
        if name == "chl-live-helpers":
            folder = Path(os.environ.get("CHL_LIVE_HELPERS_DIR", str(folder)))
        archive = folder / filename
        signature = folder / (filename + ".sig")
        for path in archive, signature:
            if not path.is_absolute() or path.resolve() != path or not path.is_file():
                raise BuildError(f"Missing or redirected live input: {path}")
        with archive.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise BuildError(f"Unreviewed live package: {name}")
        subprocess.run(["gpgv", "--keyring", "/etc/pacman.d/gnupg/pubring.gpg", signature, archive], check=True)
        record = _rc4_payloads([None, archive, signature])
        if list(record) != [name] or record[name][1] != version:
            raise BuildError(f"Incorrect live package identity: {name}")
        entries = record[name][2]
        if name in installed:
            old = runtime / "var/lib/pacman/local" / (name + "-" + version) / "mtree"
            if old.resolve() != old or dict(_rc4_mtree(gzip.decompress(old.read_bytes()))) != entries:
                raise BuildError(f"Live database differs from signed input: {name}")
        for rel, attrs in entries.items():
            if rel.startswith("etc/pam.d/"):
                path = runtime / rel
                if (path.resolve() != path or not path.is_file() or
                        hashlib.sha256(path.read_bytes()).hexdigest() != attrs.get("sha256digest")):
                    raise BuildError("Preserve customized PAM input: " + rel)
        extra.update(record)
    return extra


def _rc1_plymouth_default(runtime, key, name, attrs):
    if name != "plymouth" or key not in ("etc/plymouth/plymouthd.conf", "etc/logrotate.d/bootlog"):
        return False
    path = runtime / key
    meta = path.lstat()
    return (path.resolve() == path and stat.S_ISREG(meta.st_mode) and
            (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode), meta.st_nlink) == (0, 0, 0o644, 1)
            and hashlib.sha256(path.read_bytes()).hexdigest() == attrs["sha256digest"])


def _rc4_live_plan(runtime, xfce, files):
    """Use the same verified core packages, with independent live settings and database."""
    owned, installed = _rc4_index(runtime)
    candidates = _rc4_payloads(files)
    optional = _rc4_gdm_profile(candidates, {key: name for name, (_, _, entries)
                                              in candidates.items() for key in entries})
    # The runtime's Boost binaries link to MPI. Refresh the complete existing
    # group from the signed bundle. Installed profiles still choose independently.
    candidates = {name: rec for name, rec in candidates.items() if name not in optional and name != "zsh"}
    extra = _rc1_live_packages(runtime, installed)
    if not set(_RC4_MPI_PINS) <= installed.keys() or set(extra) & set(_RC4_LOCK):
        raise BuildError("Unexpected live MPI baseline or protected provider change")
    candidates.update(extra)
    selected = set(_RC4_DESKTOP) | _RC4_ADDONS | set(LIVE_PACKAGES) | set(_RC4_LOCK)
    selected.update(extra)
    selected.update(_RC4_MPI_PINS)
    # Offline Pacman -U has no sync repository to fetch missing transitive providers.
    selected.update({
        "alsa-card-profiles", "libebur128", "libfdk-aac", "libfreeaptx", "liblc3",
        "libldac", "libmysofa", "lilv", "lua", "lv2", "sbc", "serd", "sord",
        "spandsp", "sratom", "webrtc-audio-processing-1", "zix", "oniguruma",
        "docbook-xml", "docbook-xsl", "diffutils", "mkinitcpio", "mkinitcpio-busybox",
    })
    selected.update(n for n, (_, _, entries) in candidates.items()
                    if any(k.startswith(("usr/lib/modules/", "usr/lib/firmware/")) for k in entries))
    selected.update(n for n in candidates if n.startswith(("qt6-", "linux-firmware-")))
    # Cover missing providers of installer tools and unregistered upstream
    # files in either stage. ALPM must still resolve the complete transaction.
    tools = {"usr/bin/" + tool for tool in LIVE_TOOLS}
    for name, (_, version, entries) in candidates.items():
        if name in selected or name in installed or name == "pambase":
            continue
        if any(k.startswith(("usr/bin/", "usr/lib/", "usr/share/", "usr/include/"))
               and k not in owned and (k in tools or os.path.lexists(runtime/k) or os.path.lexists(xfce/k))
               for k in entries):
            selected.add(name)
    # Never mix the old Qt ABI with new desktop packages.
    selected.update(n for n in installed if n.startswith("qt6-"))
    if selected - candidates.keys():
        raise BuildError("Add signed live providers to native inventory: " + str(sorted(selected - candidates.keys())))
    if any(k in owned for k in _RC4_GDM_PATHS) or set(installed) & (_RC4_DENY - {"jack2"}):
        raise BuildError("Reconcile managed GDM or other forbidden packages in the source runtime")
    if selected & _RC4_DENY:
        raise BuildError("Forbidden package in RC4 live plan")
    if "jack2" in installed:
        _rc4_jack_source(runtime, installed, candidates["pipewire-jack"][1])
    providers = {}
    chosen = []
    for name in sorted(selected):
        package, version, entries = candidates[name]
        if name in _RC4_LOCK and version != _RC4_LOCK[name][0]:
            raise BuildError(f"Live package version mismatch: {name} {version}")
        if name == "dbus":
            helper = "usr/lib/dbus-daemon-launch-helper"
            path = runtime / helper
            if os.path.lexists(path):
                expected = entries.get(helper, {})
                st = path.lstat()
                if (not stat.S_ISREG(st.st_mode) or
                        (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) !=
                        (int(expected.get("mode", "-1"), 8), int(expected.get("uid", -1)),
                         int(expected.get("gid", -1)))):
                    raise BuildError("Review CHL D-Bus launch-helper permissions before replacement")
        for key in entries:
            if key in owned and owned[key] != name and not _rc4_transfer(
                    key, owned[key], name, selected, candidates):
                raise BuildError(f"Conflicting live owners for {key}: {owned[key]} and {name}")
            if (key not in owned and os.path.lexists(runtime/key) and not key.startswith("usr/")
                    and not _rc1_plymouth_default(runtime, key, name, entries[key])
                    and not _rc4_sddm_input(runtime, key, name)
                    and not _rc4_stock_xinit(runtime, key, name, entries[key])):
                raise BuildError(f"Review unregistered configuration before provisioning {key}")
            if key not in owned:
                providers[key] = name
        chosen.append(package)
    for legacy in ("usr/share/dbus-1/services/org.kde.plasma.Notifications.service",
                   "usr/share/dbus-1/services/org.xfce.Thunar.FileManager1.service",
                   "usr/share/dbus-1/services/org.xfce.Thunar.service"):
        if legacy in owned:
            raise BuildError("Review conflicting registered service " + legacy)
        if os.path.lexists(runtime/legacy):
            providers[legacy] = "obsolete session provider"
    return chosen, providers


# Exact non-directory paths from signed GDM and libgdm 51.2-1.1.
# Do not import staged login-manager files into the XFCE image.
_RC4_GDM_PATHS = frozenset("""\
etc/gdm/Xsession
etc/gdm/custom.conf
etc/pam.d/gdm-autologin
etc/pam.d/gdm-fingerprint
etc/pam.d/gdm-launch-environment
etc/pam.d/gdm-password
etc/pam.d/gdm-smartcard
usr/bin/gdm
usr/bin/gdm-config
usr/include/gdm/gdm-choice-list-pam-extension.h
usr/include/gdm/gdm-client-glue.h
usr/include/gdm/gdm-client.h
usr/include/gdm/gdm-custom-json-pam-extension.h
usr/include/gdm/gdm-pam-extensions-common.h
usr/include/gdm/gdm-pam-extensions.h
usr/include/gdm/gdm-sessions.h
usr/include/gdm/gdm-user-switching.h
usr/lib/gdm/gdm-auth-config-generic
usr/lib/gdm/gdm-new-session
usr/lib/gdm/gdm-runtime-config
usr/lib/gdm/gdm-session-worker
usr/lib/gdm/gdm-wayland-session
usr/lib/gdm/gdm-x-session
usr/lib/girepository-1.0/Gdm-1.0.typelib
usr/lib/libgdm.so
usr/lib/libgdm.so.1
usr/lib/libgdm.so.1.0.0
usr/lib/pkgconfig/gdm-pam-extensions.pc
usr/lib/pkgconfig/gdm.pc
usr/lib/security/pam_gdm.so
usr/lib/systemd/system/gdm.service
usr/lib/systemd/system/gnome-headless-session@.service
usr/lib/systemd/user/gnome-session@gnome-login.target.d/gnome-login.session.conf
usr/lib/sysusers.d/gdm.conf
usr/share/dbus-1/system.d/gdm.conf
usr/share/dconf/profile/gdm
usr/share/gdm/gdb-cmd
usr/share/gdm/gdm.schemas
usr/share/gdm/greeter-dconf-defaults
usr/share/gdm/greeter/applications/mime-dummy-handler.desktop
usr/share/gdm/greeter/applications/mimeapps.list
usr/share/gdm/greeter/wayland-sessions/gnome-greeter.desktop
usr/share/gdm/greeter/wayland-sessions/gnome-initial-setup.desktop
usr/share/gdm/locale.alias
usr/share/gir-1.0/Gdm-1.0.gir
usr/share/glib-2.0/schemas/org.gnome.login-screen.gschema.xml
usr/share/gnome-session/sessions/gnome-login.session
usr/share/locale/ab/LC_MESSAGES/gdm.mo
usr/share/locale/af/LC_MESSAGES/gdm.mo
usr/share/locale/am/LC_MESSAGES/gdm.mo
usr/share/locale/an/LC_MESSAGES/gdm.mo
usr/share/locale/ar/LC_MESSAGES/gdm.mo
usr/share/locale/as/LC_MESSAGES/gdm.mo
usr/share/locale/ast/LC_MESSAGES/gdm.mo
usr/share/locale/az/LC_MESSAGES/gdm.mo
usr/share/locale/be/LC_MESSAGES/gdm.mo
usr/share/locale/be@latin/LC_MESSAGES/gdm.mo
usr/share/locale/bg/LC_MESSAGES/gdm.mo
usr/share/locale/bn/LC_MESSAGES/gdm.mo
usr/share/locale/bn_IN/LC_MESSAGES/gdm.mo
usr/share/locale/br/LC_MESSAGES/gdm.mo
usr/share/locale/bs/LC_MESSAGES/gdm.mo
usr/share/locale/ca/LC_MESSAGES/gdm.mo
usr/share/locale/ca@valencia/LC_MESSAGES/gdm.mo
usr/share/locale/ckb/LC_MESSAGES/gdm.mo
usr/share/locale/crh/LC_MESSAGES/gdm.mo
usr/share/locale/cs/LC_MESSAGES/gdm.mo
usr/share/locale/csb/LC_MESSAGES/gdm.mo
usr/share/locale/cy/LC_MESSAGES/gdm.mo
usr/share/locale/da/LC_MESSAGES/gdm.mo
usr/share/locale/de/LC_MESSAGES/gdm.mo
usr/share/locale/dz/LC_MESSAGES/gdm.mo
usr/share/locale/el/LC_MESSAGES/gdm.mo
usr/share/locale/en@shaw/LC_MESSAGES/gdm.mo
usr/share/locale/en_CA/LC_MESSAGES/gdm.mo
usr/share/locale/en_GB/LC_MESSAGES/gdm.mo
usr/share/locale/eo/LC_MESSAGES/gdm.mo
usr/share/locale/es/LC_MESSAGES/gdm.mo
usr/share/locale/et/LC_MESSAGES/gdm.mo
usr/share/locale/eu/LC_MESSAGES/gdm.mo
usr/share/locale/fa/LC_MESSAGES/gdm.mo
usr/share/locale/fi/LC_MESSAGES/gdm.mo
usr/share/locale/fr/LC_MESSAGES/gdm.mo
usr/share/locale/fur/LC_MESSAGES/gdm.mo
usr/share/locale/fy/LC_MESSAGES/gdm.mo
usr/share/locale/ga/LC_MESSAGES/gdm.mo
usr/share/locale/gd/LC_MESSAGES/gdm.mo
usr/share/locale/gl/LC_MESSAGES/gdm.mo
usr/share/locale/gu/LC_MESSAGES/gdm.mo
usr/share/locale/gv/LC_MESSAGES/gdm.mo
usr/share/locale/he/LC_MESSAGES/gdm.mo
usr/share/locale/hi/LC_MESSAGES/gdm.mo
usr/share/locale/hr/LC_MESSAGES/gdm.mo
usr/share/locale/hu/LC_MESSAGES/gdm.mo
usr/share/locale/hy/LC_MESSAGES/gdm.mo
usr/share/locale/ia/LC_MESSAGES/gdm.mo
usr/share/locale/id/LC_MESSAGES/gdm.mo
usr/share/locale/is/LC_MESSAGES/gdm.mo
usr/share/locale/it/LC_MESSAGES/gdm.mo
usr/share/locale/ja/LC_MESSAGES/gdm.mo
usr/share/locale/ka/LC_MESSAGES/gdm.mo
usr/share/locale/kab/LC_MESSAGES/gdm.mo
usr/share/locale/kk/LC_MESSAGES/gdm.mo
usr/share/locale/km/LC_MESSAGES/gdm.mo
usr/share/locale/kn/LC_MESSAGES/gdm.mo
usr/share/locale/ko/LC_MESSAGES/gdm.mo
usr/share/locale/ku/LC_MESSAGES/gdm.mo
usr/share/locale/kw/LC_MESSAGES/gdm.mo
usr/share/locale/ky/LC_MESSAGES/gdm.mo
usr/share/locale/lo/LC_MESSAGES/gdm.mo
usr/share/locale/lt/LC_MESSAGES/gdm.mo
usr/share/locale/lv/LC_MESSAGES/gdm.mo
usr/share/locale/mai/LC_MESSAGES/gdm.mo
usr/share/locale/mg/LC_MESSAGES/gdm.mo
usr/share/locale/mi/LC_MESSAGES/gdm.mo
usr/share/locale/mjw/LC_MESSAGES/gdm.mo
usr/share/locale/mk/LC_MESSAGES/gdm.mo
usr/share/locale/ml/LC_MESSAGES/gdm.mo
usr/share/locale/mn/LC_MESSAGES/gdm.mo
usr/share/locale/mr/LC_MESSAGES/gdm.mo
usr/share/locale/ms/LC_MESSAGES/gdm.mo
usr/share/locale/nb/LC_MESSAGES/gdm.mo
usr/share/locale/nds/LC_MESSAGES/gdm.mo
usr/share/locale/ne/LC_MESSAGES/gdm.mo
usr/share/locale/nl/LC_MESSAGES/gdm.mo
usr/share/locale/nn/LC_MESSAGES/gdm.mo
usr/share/locale/nso/LC_MESSAGES/gdm.mo
usr/share/locale/oc/LC_MESSAGES/gdm.mo
usr/share/locale/or/LC_MESSAGES/gdm.mo
usr/share/locale/pa/LC_MESSAGES/gdm.mo
usr/share/locale/pl/LC_MESSAGES/gdm.mo
usr/share/locale/ps/LC_MESSAGES/gdm.mo
usr/share/locale/pt/LC_MESSAGES/gdm.mo
usr/share/locale/pt_BR/LC_MESSAGES/gdm.mo
usr/share/locale/ro/LC_MESSAGES/gdm.mo
usr/share/locale/ru/LC_MESSAGES/gdm.mo
usr/share/locale/rw/LC_MESSAGES/gdm.mo
usr/share/locale/sat/LC_MESSAGES/gdm.mo
usr/share/locale/si/LC_MESSAGES/gdm.mo
usr/share/locale/sk/LC_MESSAGES/gdm.mo
usr/share/locale/sl/LC_MESSAGES/gdm.mo
usr/share/locale/sq/LC_MESSAGES/gdm.mo
usr/share/locale/sr/LC_MESSAGES/gdm.mo
usr/share/locale/sr@latin/LC_MESSAGES/gdm.mo
usr/share/locale/sv/LC_MESSAGES/gdm.mo
usr/share/locale/sw/LC_MESSAGES/gdm.mo
usr/share/locale/ta/LC_MESSAGES/gdm.mo
usr/share/locale/te/LC_MESSAGES/gdm.mo
usr/share/locale/tg/LC_MESSAGES/gdm.mo
usr/share/locale/th/LC_MESSAGES/gdm.mo
usr/share/locale/tr/LC_MESSAGES/gdm.mo
usr/share/locale/ug/LC_MESSAGES/gdm.mo
usr/share/locale/uk/LC_MESSAGES/gdm.mo
usr/share/locale/uz/LC_MESSAGES/gdm.mo
usr/share/locale/uz@cyrillic/LC_MESSAGES/gdm.mo
usr/share/locale/vi/LC_MESSAGES/gdm.mo
usr/share/locale/wa/LC_MESSAGES/gdm.mo
usr/share/locale/xh/LC_MESSAGES/gdm.mo
usr/share/locale/zh_CN/LC_MESSAGES/gdm.mo
usr/share/locale/zh_HK/LC_MESSAGES/gdm.mo
usr/share/locale/zh_TW/LC_MESSAGES/gdm.mo
usr/share/locale/zu/LC_MESSAGES/gdm.mo
usr/share/polkit-1/actions/org.gnome.displaymanager.policy
usr/share/polkit-1/rules.d/20-gdm.rules
usr/sbin/gdm
usr/lib/gdm-auth-config-generic
usr/lib/gdm-new-session
usr/lib/gdm-runtime-config
usr/lib/gdm-session-worker
usr/lib/gdm-wayland-session
usr/lib/gdm-x-session
""".splitlines())


def _rc4_rsync(root, source, protected, overlay=False):
    """Filter exact paths before copying. Never import a second ALPM database."""
    import tempfile
    # A single paths file scales linearly, unlike one global rsync pattern
    # per installed file. Preserve directory traversal without following links.
    def fail(error):
        raise error
    # The input is an old development snapshot. Do not forward arbitrary
    # unregistered /usr or /opt files, even if no replacement package exists.
    registered = {} if overlay else _rc4_index(source)[0]
    with tempfile.NamedTemporaryFile(prefix="chl-copy-") as rules:
        for folder, dirs, files in os.walk(source, onerror=fail):
            prefix = Path(folder).relative_to(source)
            if overlay and str(prefix) == "var/lib" and "pacman" in dirs:
                dirs.remove("pacman")
            for name in dirs[:] + files:
                rel = str(prefix / name)
                # The legacy GDM tree turned Arch's usr/sbin link into a
                # directory. Never let rsync import that directory or its tools.
                if not overlay and rel == "usr/sbin":
                    if registered.get(rel) != "filesystem":
                        raise BuildError("Missing filesystem ownership for usr/sbin")
                    item = source / rel
                    if item.is_symlink():
                        if os.readlink(item) != "bin":
                            raise BuildError("Unexpected source usr/sbin link")
                    elif (item.is_dir() and all(
                            child.name in ("gdm", "mkcomposecache") and not child.is_symlink()
                            and child.is_file() and "usr/sbin/" + child.name not in registered
                            for child in item.iterdir())):
                        dirs.remove(name)
                    else:
                        raise BuildError("Review unexpected legacy usr/sbin contents")
                    continue
                if not overlay and rel.startswith(("usr/", "opt/")) and rel not in registered:
                    if name not in dirs or (source / rel).is_symlink():
                        continue
                if not overlay and rel in protected and rel in ("etc/plymouth/plymouthd.conf", "etc/logrotate.d/bootlog"):
                    if protected[rel] != "plymouth":
                        raise BuildError("Unexpected provider for " + rel)
                    continue
                if not overlay and rel in protected and rel in ("etc/pam.d/sddm", "etc/pam.d/sddm-greeter"):
                    if not _rc4_sddm_input(source, rel, protected[rel]):
                        raise BuildError(f"Changed SDDM input during staging: {rel}")
                    continue
                if rel == "etc/X11/xinit/xinitrc" and rel in protected:
                    if not overlay and not _rc4_stock_xinit(source, rel, "xorg-xinit",
                            {"sha256digest": _RC4_XINIT_SHA}):
                        raise BuildError("Unregistered xinitrc changed during staging")
                    continue
                if rel in _RC4_GDM_PATHS or rel in protected and (
                        rel.startswith(("usr/", "opt/")) or overlay and rel.startswith(("etc/pam.d/", "etc/selinux/"))):
                    if name in dirs and not (source / rel).is_symlink():
                        raise BuildError(f"Directory shadows package file {rel}")
                    continue
                if overlay and (rel in {"etc/shells", "etc/pacman.conf", "etc/pacman.d", "usr/share/chl-target"}
                                or rel.startswith(("etc/pacman.d/", "usr/share/chl-target/"))):
                    continue
                if overlay and (rel in ("usr", "opt", "etc/xdg", "etc/skel/.config")
                                or rel.startswith(("usr/", "opt/", "etc/xdg/", "etc/skel/.config/"))
                                or rel in protected):
                    if name in dirs:
                        dirs.remove(name)
                    # No raw application payload, starter defaults or protected config
                    # from a historical overlay, including stale alternate provider paths.
                    continue
                if not overlay and rel in protected and rel in _RC4_DEFAULT_HASHES:
                    continue
                rules.write(os.fsencode(rel) + b"\0")
        rules.flush()
        run(["rsync", "-aHAX", "--numeric-ids", "--from0", "--files-from=" + rules.name,
             *_chl_package_excludes(source, overlay=overlay), f"{source}/", f"{root}/"])


def _rc4_live_check(root):
    _chl_alpm_root(root)
    staged = root / "usr/share/chl-target"
    if staged.resolve() != staged or not staged.is_dir():
        raise BuildError("Missing or redirected native bundle")
    manifest = staged / "SHA256SUMS"
    if manifest.is_symlink() or hashlib.sha256(manifest.read_bytes()).hexdigest() != _NATIVE_PIN:
        raise BuildError("Live installer inventory changed")
    members = {"expected", "SHA256SUMS", "choices.json", "third-party.txt", "installation.txt"}
    for row in manifest.read_text().splitlines():
        digest, name = row.split()
        members.update({name, name + ".sig"})
        if (staged/name).resolve() != staged/name:
            raise BuildError("Redirected package in installer")
        with (staged/name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise BuildError(f"Installer payload changed: {name}")
    if ({p.name for p in staged.iterdir()} != members or
            any(p.is_symlink() or not p.is_file() for p in staged.iterdir())):
        raise BuildError("Unexpected installer bundle content")
    if any(os.path.lexists(root / key) for key in _RC4_GDM_PATHS) or _rc4_index(root)[0].keys() & _RC4_GDM_PATHS:
        raise BuildError("GDM paths present in XFCE live image")
    _rc4_gate(root, _RC4_FIXED, _RC4_DENY, live=True)
    _rc4_shutdown(root)
    _rc4_audio(root)
    base = ["/usr/bin/pacman", "--root", root, "--dbpath", root / "var/lib/pacman"]
    run([*base, "-Dk"])
    run([*base, "-Qk"], capture=True)




def _native_bundle(directory, kver, pin):
    import gzip, re
    manifest = directory / "SHA256SUMS"
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise BuildError("Set CHL_TARGET_MANIFEST_SHA256 after reviewing the signed target inventory")
    if not manifest.is_file() or manifest.resolve() != manifest:
        raise BuildError("Missing or redirected target manifest")
    data = manifest.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin:
        raise BuildError("Changed or redirected native target manifest")
    inventory, files, owners = {}, [manifest], {}
    if not data.endswith(b"\n") or b"\r" in data:
        raise BuildError("Use LF-terminated SHA256SUMS records")
    for line in data.decode("ascii").split("\n")[:-1]:
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-z0-9@_+][A-Za-z0-9@_.+:~-]*\.pkg\.tar\.(?:zst|gz))", line)
        if not match:
            raise BuildError("Unsafe target manifest record")
        digest, filename = match.groups()
        pkg, sig = directory / filename, directory / (filename + ".sig")
        for path in (pkg, sig):
            if not path.is_file() or path.resolve() != path:
                raise BuildError(f"Missing or redirected native input: {path}")
        with pkg.open("rb") as stream:
            magic = b"\x1f\x8b" if filename.endswith(".gz") else b"\x28\xb5\x2f\xfd"
            if stream.read(len(magic)) != magic:
                raise BuildError(f"Package compression and extension disagree: {filename}")
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise BuildError(f"Changed target package: {filename}")
        status = subprocess.check_output(["gpgv", "--status-fd", "1", "--keyring",
                                          "/etc/pacman.d/gnupg/pubring.gpg", sig, pkg])
        name, version = subprocess.check_output(["pacman", "-Qp", pkg], text=True).split()
        _rc4_chl_identity(name, filename, status)
        try:
            _reject_integration(name, filename)
            info = subprocess.check_output(["bsdtar", "-xOf", pkg, ".PKGINFO"], text=True)
            # Refuse the older XFCE package even when a loose minimum version resolves.
            _rc4_check_display_abi(name, info)
            for field in info.splitlines():
                if field.startswith(("depend = ", "provides = ")):
                    _reject_integration(field, filename)
        except ValueError as error:
            raise BuildError(str(error)) from error
        if name in _RC4_GDM_PINS and digest != _RC4_GDM_PINS[name]:
            raise BuildError(f"Unreviewed GDM archive {name}")
        if name in inventory or name == "chl-live-helpers" or name in _RC4_DENY or name.startswith(("chl-private", "chl-diagnostic")):
            raise BuildError(f"Duplicate or forbidden target package: {name}")
        _rc4_release(name, version, digest)
        inventory[name] = version
        files.extend((pkg, sig))
        mtree = gzip.decompress(subprocess.check_output(["bsdtar", "-xOf", pkg, ".MTREE"]))
        for row in mtree.decode().splitlines():
            if row.startswith("./"):
                try:
                    _reject_integration(row, filename)
                except ValueError as error:
                    raise BuildError(str(error)) from error
        for key, attrs in _rc4_mtree(mtree):
            _reject_integration(key, filename)
            _rc4_policy_member(name, key, attrs)
            if name in ('chl-desktop-theme', 'chl-sddm-deep-explorer', 'chl-xfce-defaults'):
                mode = "755" if key.startswith("usr/local/bin/") else "644"
                if (_RC4_DESKTOP_OWNERS.get(key) != name or key not in _RC4_DEFAULT_HASHES or attrs.get("type") != "file"
                        or attrs.get("sha256digest") != _RC4_DEFAULT_HASHES[key]
                        or attrs.get("uid") != "0" or attrs.get("gid") != "0"
                        or attrs.get("mode", "").lstrip("0") != mode):
                    raise BuildError("Unreviewed desktop default " + key)
            if key == "usr/lib/dbus-daemon-launch-helper":
                if (name != "dbus" or attrs.get("type") != "file" or
                        (attrs.get("uid"), attrs.get("gid")) != ("0", "0") or
                        attrs.get("mode") not in ("110", "0110") or
                        attrs.get("sha256digest") != "40558e3f0123174a9a5790bf7dbfab90165c1f36880be934552f6c7d7a48ed35"):
                    raise BuildError("Unreviewed D-Bus helper or permissions")
            if key == "usr/lib/pam.d/systemd-user" and attrs.get("sha256digest") != _PAM_INPUTS["systemd-user"]:
                raise BuildError("Unexpected systemd-user vendor PAM stack")
            if key == "usr/lib/systemd/system-shutdown/chl-mor":
                if (name != "chl-mor-guard" or attrs.get("type") != "file" or
                        (attrs.get("uid"), attrs.get("gid"), attrs.get("mode")) != ("0", "0", "755") or
                        attrs.get("sha256digest") != "e3e070aa5a75e401e1799c8100f6ec404dfb5cd8119997a94a8a3811cc8e647b"):
                    raise BuildError("Unverified shutdown guard")
            if key in _RC4_GDM_PATHS and name not in _RC4_GDM_PINS:
                raise BuildError(f"Unexpected provider of {key}")
            if key in owners or key.startswith(("var/lib/pacman/local/", "etc/pacman.d/gnupg/")):
                raise BuildError(f"Conflicting or preseeded target path: {key}")
            owners[key] = name
            if key in _RC4_GDM_PAM and attrs.get("sha256digest") != _RC4_GDM_PAM[key]:
                raise BuildError(f"GDM PAM pin mismatch: {key}")
            if key in _INSTALLED_PINS and attrs.get("sha256digest") != _INSTALLED_PINS[key]:
                raise BuildError(f"Target PAM pin mismatch: {key}")
    for path in owners:
        parent = path.rpartition("/")[0]
        while parent:
            if parent in owners:
                raise BuildError(f"Package directory conflict: {path} under {parent}")
            parent = parent.rpartition("/")[0]
    for path, pkgname in _RC4_DESKTOP_OWNERS.items():
        if owners.get(path) != pkgname:
            raise BuildError(f"Desktop owner mismatch: {path} requires {pkgname}")
    _rc4_gdm_profile(inventory, owners)
    needed = set(_RC4_MPI_PINS) | _RC4_FIXED | set(_RC4_LOCK) | set(_RC4_NEW_NATIVE) | _RC4_DESKTOP | _RC4_ADDONS | set(DOLPHIN_RUNTIME) | {"pambase", "qt6-base", "coreutils","pacman", "archlinux-keyring", "sudo", "pam", "systemd",
                               "btrfs-progs", "zsh", "sddm", "xfce4-session"}
    if needed - inventory.keys():
        raise BuildError(f"Missing target packages: {sorted(needed - inventory.keys())}")
    for rel, name in {"usr/lib/systemd/system-shutdown/chl-mor": "chl-mor-guard",
                      "usr/bin/magnus": "magnus", "usr/bin/orca": "orca",
                      "usr/bin/kcolorchooser": "kcolorchooser",
                      "usr/lib/libKF6ColorScheme.so.6": "kcolorscheme",
                      f"usr/lib/modules/{kver}/vmlinuz": "linux-chl-xfce",
                      "etc/pam.d/systemd-user": "chl-systemd-user-pam",
                      "usr/lib/pam.d/systemd-user": "systemd",
                      "usr/lib/dbus-daemon-launch-helper": "dbus",
                      "usr/bin/dolphin": "dolphin", "usr/bin/konsole": "konsole",
                      "usr/bin/fish": "fish", "usr/bin/nano": "nano", "usr/bin/zsh": "zsh",
                      "etc/pacman.conf": "pacman", "usr/bin/false": "coreutils",
                      "usr/bin/pacman": "pacman", "usr/lib/security/pam_selinux.so": "pam",
                      "usr/bin/unix_chkpwd": "pam", "etc/selinux/config": "selinux-refpolicy",
                      "etc/pam.d/sudo": "sudo", "etc/pam.d/sudo-i": "sudo",
                      "usr/lib/sudo/sesh": "sudo",
                      **dict.fromkeys(_RC4_POLICY_PINS, "selinux-refpolicy")}.items():
        if owners.get(rel) != name:
            raise BuildError(f"Expected {name} to own {rel}")
    required = set(_INSTALLED_PINS) | {"usr/local/sbin/hardened-update", "etc/selinux/config",
                                      "usr/bin/sudo", "usr/bin/pacman", "etc/sudoers"}
    if required - owners.keys() or not any(k.startswith(f"usr/lib/modules/{kver}/") for k in owners):
        raise BuildError(f"Missing target kernel or protected files: {sorted(required - owners.keys())}")
    for key in ("etc/pam.d/sddm-autologin", "usr/lib/pam.d/sddm-autologin",
                "usr/local/sbin/hardened-install", "etc/sudoers.d/10-hardened-live",
                "etc/sddm.conf.d/10-hardened-live.conf", "etc/sddm.conf.d/30-hardened-xfce-session.conf"):
        if key in owners:
            raise BuildError(f"Live-only target file: {key}")
    return files, _native_inventory(inventory)


def _native_inventory(inventory):
    # Match LC_ALL=C sort and the final LF from both Pacman queries.
    return "".join(f"{key} {inventory[key]}\n" for key in sorted(inventory))


_LOCAL_CONFIG = """[options]
Architecture = auto
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
"""


def _native_plan(files, expected):
    import tempfile
    with tempfile.TemporaryDirectory(prefix="chl-plan-") as scratch:
        root = Path(scratch)
        db = root / "var/lib/pacman"
        db.mkdir(parents=True)
        config = root / "local.conf"
        config.write_text(_LOCAL_CONFIG)
        plan = subprocess.check_output([
            "pacman", "--config", config, "--root", root, "--dbpath", db,
            "--gpgdir", "/etc/pacman.d/gnupg", "--noconfirm", "-Up",
            "--print-format", "%n %v", *files[1::2]], text=True, stdin=subprocess.DEVNULL)
        _rc4_prepare_transaction(root, files[1::2], dict(line.split() for line in expected.splitlines()),
                                 "/etc/pacman.d/gnupg")
        if sorted(plan.splitlines()) != expected.splitlines():
            raise BuildError("Empty target Pacman plan differs from manifest")


# === Immutable installation bundle and notices ===
def _stage_native(root, kver):
    dest = root / "usr/share/chl-target"
    if dest.resolve() != dest:
        raise BuildError("Redirected package destination")
    dest.mkdir()
    for src in _native_bundle(_NATIVE_DIR, kver, _NATIVE_PIN)[0]:
        shutil.copyfile(src, dest / src.name)
    staged, expected = _native_bundle(dest, kver, _NATIVE_PIN)
    write_text(dest / "expected", expected, 0o644)
    archives, docs = _rc4_notice_files(staged, expected)
    for name, text in docs.items():
        write_text(dest/name, text, 0o644)
    return hashlib.sha256(expected.encode()).hexdigest(), (archives, docs)


# === Verified builder inputs and guest payloads ===
# Fix: a separate template narrows the Python builder's responsibilities, but
# it must have the same integrity protection as the former embedded bytes.
# Pin every input in this file so the existing builder digest covers the set.
_SOURCE_SHA256 = {
    "runtime/xfdesktop.css": "486b202c4caa3b4a48ae53cbdffa92c990a2f5d63a051a31fa1b273d5fb20bca",
    "install_cleanup_worker.py": "18d0ae3aa68aac0857b3f91cc93cbf727989ac3b27826fbe282bbf6e73935a3c",
    "diagnostic_dump_worker.py": "5f219ba57bd5b305099477350b3713bd945b663ce069ef7a8d6e863e0803d7f0",
    "selinux_account_validation_worker.py": "47349ac01d5c223fd400a0ea1ba040ae9894b4c8f187c7f3b9c6bbbadcb78f9d",
    "finalization_worker.py": "632289f9b479510793f901b8a171a308fcd0e2043870f92bc054ca77f95d0c11",
    "chl_boot_check.py": "241a4cb5daad3927d9b0e5335bfab248998e2101490c5294b7d367b51ec5fb55",
    "chl_transaction.py": "9e135a189c8e0c4b2894cfd20d83d3a0a0df8122244ffb278402996adb7fe39d",
    "install_target_assist_worker.py": "50bfae16d2b6a5eed6bfaad8c09295312acd76d79c062338547368ac7b797480",
    "python_keyring_worker.py": "e9b710e75a5dfab9ce075fa830e53cbb2fe479bd85386df9779f5c47ca1192d1",
    "selinux_relabeler_worker.py": "d2bbd6cfd4972ff952bdc2d2c9399d2f6091f8d6515b8a293b5928be1037567e",
    "runtime/accounts.py": "b2ad1eb92a6bae7754ea6f462fcad590c7fc239aeffd6434f606d1cdd40343ef",
    "runtime/debug-handoff.sh.in": "382de57a3a5061487e223e957afbdb9a94f0202061e3074e82b89a1596f88e91",
    "runtime/drm-trace.bash": "d003d66cd4c6795575f0fe94a8243fa7fc897609985453069f0f9125e4fa9f30",
    "runtime/enable-blackarch.bash": "466128f3d01bb4e162df1b55d08aaeb7809a55afd495b0608ab284ab7c692a49",
    "runtime/fstab.in": "ad90f27bd5bca41ddbdb080a0235031ec079f7d0b192db0c9aaeaa6e717ed177",
    "runtime/installer.py": "1b7e5c05d6284a8b5327d782b2032a0a908252feb19e131ebdc861b57b41d92b",
    "runtime/limine.conf.in": "b904965814e3fb90c4b6f7403cd333e0839046395a94eecc7147c4c131cb2f9d",
    "runtime/live-init.sh.in": "4a292d872e93c528c08ea99bca0f1020e0b449238e8f754f195551f7c450e0dd",
    "runtime/packages.py": "1c0171201d1e309872f3447a0897e2cfc3f1d3650c16e336b6ef46e5d06c8bd6",
    "runtime/plymouth-quit.sh": "a29b50336e543e801bf8d81f209753ab1efb34641b4ce305e8dccdd9a64f7698",
    "runtime/plymouth-start.sh": "8ef45e48fad7958ae53aa354de5462dbbe208d1d4cdd03d5435ee6d28a683675",
    "runtime/sddm-xsetup.sh": "6a357ee7c05297d58daf8ac550b647461fe09febdc0d8143643be5eea2efd3dd",
    "runtime/session-trace.bash": "1707bea9b5d939191dcdf3a1d0b78912179aabf66dc6deabed4a3ac484ba43d1",
    "runtime/session.py": "e25662ac82ef3c315cb51d04c07c65acda5e0abee37f63574a9779d3b2572e0e",
    "runtime/storage.py": "403118988f2ce773d181ca2105574ba7ba3c266317ef072bc4783c305ee810ab",
    "runtime/update.bash": "d9f903fe9f34c0cd337b54a081824baf53b797b6fe775e01766db9d1a86085a9",
    "runtime/verify.bash": "2a0fd42d56bbbe11bfe13b85795f0b75a2b3d81a34aedd98775d2d3cd7609f1b",
}


def _source(name: str) -> str:
    """Read a pinned sibling exactly once. Reject substituted paths and writable inputs."""
    path = Path(__file__).resolve().parent / name
    if name not in _SOURCE_SHA256 or path.resolve() != path:
        raise BuildError(f"Unknown or redirected builder input: {name}")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
                raise BuildError(f"Unsafe builder input: {name}")
            content = stream.read()
    except OSError as exc:
        raise BuildError(f"Cannot open builder input: {name}") from exc
    if hashlib.sha256(content).hexdigest() != _SOURCE_SHA256[name]:
        raise BuildError(f"Changed builder input: {name}")
    return content.decode("utf-8")


# These files run in the guest. Keep the reviewed terminal/Qt protocol and
# native package checks independent of the host's build-time Python workers.

# Install 08: GTK crashed during desktop icon tooltip lookup. Keep the
# signed skeleton unchanged and pin the single derived per-user preference.
_DESKTOP_XML = "etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml"
_USER_XML_SHA256 = "2488f34dcc8b644ed12f3a6d74f23cca3107156118cda5047d8050b90ae16e1d"
_ICON_CSS = _source("runtime/xfdesktop.css")


def _rc4_user_desktop(home, create=False):
    """Style only XFCE icon labels. Never overwrite custom CSS or follow links."""
    config = home / ".config"
    xml = home / _DESKTOP_XML.removeprefix("etc/skel/")
    gtk = config / "gtk-3.0"
    css = gtk / "gtk.css"
    owner = home.stat()
    ids = (owner.st_uid, owner.st_gid)

    def check(path, directory=False):
        meta = path.lstat()
        kind = stat.S_ISDIR(meta.st_mode) if directory else (
            stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
        if (path.resolve(strict=True) != path or not kind or meta.st_mode & 0o022
                or (meta.st_uid, meta.st_gid) != ids):
            raise ValueError("Unsafe desktop default " + path.name)

    check(home, True)
    check(config, True)
    check(xml)
    if create:
        raw = xml.read_bytes()
        if hashlib.sha256(raw).hexdigest() != _RC4_DEFAULT_HASHES[_DESKTOP_XML]:
            raise ValueError("Unexpected XFCE skeleton copy")
        updated, count = re.subn(rb'(name="show-tooltips" type="bool"\s+value=")true"', rb'\g<1>false"', raw)
        if count != 1 or hashlib.sha256(updated).hexdigest() != _USER_XML_SHA256:
            raise ValueError("Unexpected XFCE tooltip setting")
        if not os.path.lexists(gtk):
            gtk.mkdir(mode=0o700)
            os.chown(gtk, *ids, follow_symlinks=False)
        check(gtk, True)
        with css.open("xb") as stream:
            stream.write(_ICON_CSS.encode())
            os.fchown(stream.fileno(), *ids)
            os.fchmod(stream.fileno(), 0o644)
        with os.fdopen(os.open(xml, os.O_WRONLY | os.O_NOFOLLOW), "wb") as stream:
            stream.write(updated)
            stream.truncate()
    check(gtk, True)
    check(css)
    if css.read_bytes() != _ICON_CSS.encode() or hashlib.sha256(xml.read_bytes()).hexdigest() != _USER_XML_SHA256:
        raise ValueError("XFCE user label or tooltip mismatch")


UPDATE_SCRIPT = _source("runtime/update.bash")


VERIFY_SCRIPT = _source("runtime/verify.bash")


LIVE_INIT = _source("runtime/live-init.sh.in")

DRM_TRACE_SCRIPT = _source("runtime/drm-trace.bash")


SESSION_TRACE_SCRIPT = _source("runtime/session-trace.bash")


def os_release(version: str, repo_url: str) -> str:
    home_url = "https://sourceforge.net/"
    if repo_url.startswith("https://sourceforge.net/projects/"):
        m = re.match(r"https://sourceforge\.net/projects/([^/]+)", repo_url)
        if m:
            home_url = f"https://sourceforge.net/projects/{m.group(1)}/"
    return textwrap.dedent(
        f'''\
        NAME="Corbett's Hardened Linux"
        PRETTY_NAME="Corbett's Hardened Linux {version}"
        ID=chl
        ID_LIKE=arch
        VERSION_ID="{version}"
        VERSION="{version}"
        BUILD_ID="{version}"
        ANSI_COLOR="38;2;180;20;35"
        HOME_URL="{home_url}"
        DOCUMENTATION_URL="{home_url}"
        SUPPORT_URL="{home_url}"
        BUG_REPORT_URL="{home_url}"
        '''
    )


# === Guest service definitions ===
def systemd_units(root: Path) -> None:
    unit_dir = root / "usr/lib/systemd/system"
    installer_service = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Disk Installer
        After=systemd-user-sessions.service
        Conflicts=getty@tty1.service

        [Service]
        Type=idle
        ExecStart=/usr/local/sbin/hardened-install
        StandardInput=tty
        StandardOutput=tty
        StandardError=tty
        TTYPath=/dev/tty1
        TTYReset=yes
        TTYVHangup=yes

        [Install]
        WantedBy=hardened-installer.target
        """
    )
    installer_target = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Installer Mode
        Requires=multi-user.target hardened-installer.service
        After=multi-user.target
        AllowIsolate=yes
        """
    )
    update_service = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Software Update Check
        Wants=network-online.target
        After=network-online.target systemd-user-sessions.service
        Conflicts=getty@tty1.service

        [Service]
        Type=idle
        ExecStart=/usr/local/sbin/hardened-update --interactive
        StandardInput=tty
        StandardOutput=tty
        StandardError=tty
        TTYPath=/dev/tty1
        TTYReset=yes
        TTYVHangup=yes

        [Install]
        WantedBy=hardened-update.target
        """
    )
    update_target = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Update and Recovery Mode
        Requires=multi-user.target hardened-update.service
        After=multi-user.target
        AllowIsolate=yes
        """
    )
    verify_service = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Installation Media Verifier
        After=systemd-user-sessions.service
        Conflicts=getty@tty1.service

        [Service]
        Type=idle
        ExecStart=/usr/local/sbin/hardened-verify
        StandardInput=tty
        StandardOutput=tty
        StandardError=tty
        TTYPath=/dev/tty1
        TTYReset=yes
        TTYVHangup=yes

        [Install]
        WantedBy=hardened-verify.target
        """
    )
    verify_target = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Installation Media Verification Mode
        Requires=multi-user.target hardened-verify.service
        After=multi-user.target
        AllowIsolate=yes
        """
    )
    # UPDATED 2026-08-03 per explicit direction: no password prompt anywhere
    # on the live boot media, TTY or graphical -- physical possession of the
    # media already grants full access, so a console login prompt is exactly
    # as redundant as a graphical one. This supersedes the earlier design
    # note below, which intentionally required a real TTY login for
    # recovery mode. That design is gone; recovery now autologins the same
    # as every other TTY on live media. This is stripped entirely on the
    # installed system, same as SDDM's autologin -- see
    # _strip_live_autologin_for_install / the installer script's shell
    # scrubbing of etc/sddm.conf.d and this override.
    getty_autologin_override = textwrap.dedent(
        """\
        [Unit]
        # tty1 shares its physical console with the Plymouth splash. Without
        # this ordering, agetty's own startup/autologin output can print
        # over or interrupt the splash instead of a clean handoff.
        After=plymouth-quit.service
        Wants=plymouth-quit.service

        [Service]
        ExecStart=
        ExecStart=-/usr/bin/agetty --autologin hardened --noclear %I $TERM
        """
    )
    recovery_target = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux Recovery / Debug Console (autologin, live media only)
        Requires=multi-user.target getty@tty1.service
        After=multi-user.target
        AllowIsolate=yes
        """
    )
    write_text(unit_dir / "hardened-installer.service", installer_service)
    write_text(unit_dir / "hardened-installer.target", installer_target)
    write_text(unit_dir / "hardened-update.service", update_service)
    write_text(unit_dir / "hardened-update.target", update_target)
    write_text(unit_dir / "hardened-verify.service", verify_service)
    write_text(unit_dir / "hardened-verify.target", verify_target)
    write_text(unit_dir / "hardened-recovery.target", recovery_target)

    # Filename deliberately sorts after "hardened.conf" (which
    # install_hardened_qt_security_payload overlays later in the pipeline
    # with plain, non-autologin agetty) so this override always wins
    # regardless of call order, rather than depending on execution order
    # the way the SDDM autologin bug did earlier tonight.
    for tty in ("tty1", "tty2", "tty3", "tty4", "tty5", "tty6"):
        write_text(
            root / f"etc/systemd/system/getty@{tty}.service.d/zz-hardened-live-autologin.conf",
            getty_autologin_override,
        )
    print(
        "XFCE CHECKPOINT: TTY autologin configured for hardened user "
        "(live media only, tty1-tty6)",
        flush=True,
    )

    drm_trace_service = textwrap.dedent(
        """\
        [Unit]
        Description=Corbett's Hardened Linux DRM/display initialization tracer (alpha/beta diagnostic only)
        After=basic.target
        Before=graphical.target sddm.service

        [Service]
        Type=simple
        ExecStart=/usr/local/libexec/hardened-drm-trace
        Restart=no

        [Install]
        WantedBy=graphical.target
        """
    )
    write_text(unit_dir / "hardened-drm-trace.service", drm_trace_service)



def _register_live_shells(root: Path) -> None:
    shells = root / "etc/shells"
    if shells.is_symlink():
        raise BuildError("Unexpected symlink at /etc/shells")
    lines = shells.read_text().splitlines() if shells.exists() else []
    # A stale shell entry must not authorize an optional shell on live media.
    lines = [line for line in lines if line.strip() not in ("/usr/bin/zsh", "/bin/zsh")]
    for shell in ("/usr/bin/fish", "/bin/fish", "/usr/bin/bash", "/bin/bash", "/bin/sh"):
        if shell not in lines and os.access(root / shell.lstrip("/"), os.X_OK):
            lines.append(shell)
    write_text(shells, "\n".join(lines) + "\n")


# Reviewed native inputs. These pins supplement the signed-package and
# complete SHA256SUMS checks for both installations. Qt WebEngine has its
# own version scheme and was built against qt6-base 6.12.1-2.
_RC4_LOCK = {
    # Use the same CHL builds for live and installed roots. The sudo build
    # includes SELinux, Linux audit, PAM login support and OpenSSL 4.
    "sudo": ("1.9.17.p2-6.1", "949bb1e8de02f2e1958973892a9ff10e9e2b94f3ea09e4c0a7ef4369fbd90ec6"),
    "nano": ("9.4-1.1", "5682217e8fa199bc578a5a9352fd54055f0c7a7bf0f333509ef3d1b041e2e9f4"),
    "cjson": ("1.7.19-1", "a6f4cff724d7dfc0661c313680945c17c8416ef1d42c0ecd9c8be5feb7e1e90d"),
    "elementary-icon-theme": ("8.2.0-2.1", "9fe20b1a159f1c47ef209ee005fd7d0620534992a088f1fdee2c42f79726419f"),
    "exo": ("4.21.1-1.1", "bee086f56c50e5c6b6b9ce1bfc4cce2d58946318d73eb98538a055f74c382c33"),
    "ffmpeg": ("2:9.1-4", "17f4149378a59e5d07e1e2f7e52e14c34f42d3769fbd88bbd45be42c0d571b6b"),
    "garcon": ("4.21.1-1.1", "5e9ffb420a2908c8b8162ed16eb2f57e6000698a24a7173b0a4ef4ff2094ea25"),
    "gnome-themes-extra": ("1:3.28-1", "795215054656c20248217f537d25fe4942c9f65058d6cf1cd6ed5e3d4e6b309e"),
    "libatasmart": ("0.19-8", "31e8b419d2ffe2ebb306533af3923b8f1bf75dfd6afa0df2dc861371ec9c50d6"),
    "libblockdev": ("3.6.0-1", "15f008849e681112f132ddea69de46917eafe7c1d96d8dad4bcffdc1163621de"),
    "libblockdev-crypto": ("3.6.0-1", "3949a3286aef43764eb450d68b787060d0dbfc5087833c2f10ce9e122cbbdb76"),
    "libblockdev-fs": ("3.6.0-1", "c2b23c3973754faf2c8c25bb6fd917f76fab400962d6610840809534d64fce3f"),
    "libblockdev-loop": ("3.6.0-1", "5bded110883d41684b57acfa86fedfeb3b07f1e8dd1d4af816693afb6738931b"),
    "libblockdev-mdraid": ("3.6.0-1", "54bf8f915595f9f990260fa251dd0e4b829c2651a6e93d8eec04ea9287882b29"),
    "libblockdev-nvme": ("3.6.0-1", "ad0f7235593cffb3bf92e913a5dae7c65ea916ad71e0cf597ab056394e3d0701"),
    "libblockdev-part": ("3.6.0-1", "a667978c775566bb70fb4390063bb10bea8da5dc1679c0ea32f1ff6f3f83d940"),
    "libblockdev-smart": ("3.6.0-1", "ffc021ef28a2fc128f995439ac54f003663a9ebbd8ac01d1cd23b327d50c16fc"),
    "libblockdev-swap": ("3.6.0-1", "8418662f453a0837b23038bf297fb6b58cc913ea735664c23987b3e505a60a00"),
    "libbytesize": ("2.12-3", "9d83943d26d0574b22398201610431a761a419394a9724fb7ac32bf2b7720a04"),
    "libgtop": ("2.41.5-1", "822e767ab1f9e8157bc6a438e40f37849c6f36f77afae2c89bbc021c12c3841e"),
    "libmicrohttpd": ("1.0.11-1", "cae41921871057d531c957e7080353c3063fdaf78bbf7b7eacd1bd419bb90a97"),
    "libnotify": ("0.8.9-1", "712849867684044e655951aa27f5b1894c6d2b134f2cba1d90b8c57243c344b7"),
    "libnvme": ("1.17-1", "581668d46f0cb5b8fc227f978755cc6865c5864b5801cf1568aae0b27cf8e4f3"),
    "librist": ("0.2.21-1", "e8e29e2123ca967e34fe449e373d7b74d8712188cf19dc322b8ae3ed5d42d9bc"),
    "libutempter": ("1.2.3-1", "e1dd15aed4cd76b42729d5dc58d4db3dd49d6c5fe08b33abee0df3bcfc98fd13"),
    "libxpresent": ("1.0.2-1", "78552cf8ae3218508dfd32317dd0d9bb99376266a372738bb4eaed4d745c41bc"),
    "litehtml": ("0.10-2", "7c08afe384af6459e00faaf6cd92535149f3a083d96862dfe9e8650d471001b2"),
    "mbedtls3": ("3.6.8-1", "bfb22e6d62031e38a0f6ccc8ad11e128edc3601fdbc9513945fcc3b464ee2b14"),
    "mdadm": ("4.6-2", "17b2091ae3c0644e452783ec889d90e0814fd19d17989e184fcad1c73ae1aa76"),
    "media-player-info": ("26-1", "6493bd3752fa01a9a360f0e213b4414c20d6f38c4e9039e047961bf677477549"),
    "parted": ("3.8-1", "082e294123c4b993fa367c32fd5807e0ec9366b2420d17286d64654326a880f3"),
    "polkit-gnome": ("0.105-12", "4413127849dd3b541d8ede73f5ff8d6441037c59a823023e2cddb6da2312a913"),
    "poppler": ("26.11.0-1", "d53419b6eed482cfcbf64f111c548bc0ba47ef4719d299411ea89cec1e2b494e"),
    "poppler-qt6": ("26.11.0-1", "2f1a77257b82afa5c4fbb842ac0dde2268bd886b67947fee5d1e53a2eb271081"),
    "strace": ("7.4-1", "2db9bd06d7bd53a7a975c1d8052ddff0b988118fc1b5dcb6d0ab7742feb08e85"),
    "udisks2": ("2.12.1-1", "7de0537dfc4eda6fbad793c7c0caf21b941633e861cefb01667461d2740c819e"),
    "upower": ("1.91.6-1", "46a8d08108025da2108465efeb0c7261ac06c2187c889804f86f7bc3456f9220"),
    "volume_key": ("0.3.12-12", "8f6528250a09cf4781e2de814a2a4056d05ff5e3df17184aee5a0b59da12a04c"),
    "xdg-desktop-portal": ("1.22.2-1", "2c35fce61bd6c23e2dd6d9511476d9509b28f619f0567f733b2b06edbb825e66"),
    "xdg-desktop-portal-gtk": ("1.15.3-2", "9d42f58def4b36629f18268627f23eaf561facd2dbc114379c782d6a9f96ab49"),
    "xorg-iceauth": ("1.0.11-1", "8375eef66afbb68e01e8a0f04675c73c529820d9fa64082242fc6cdd632f0554"),
    "xorg-xauth": ("1.1.5-1", "df9e0d1f29ae0135a49b17157841a4cc7c97869f9f27fd7480fff64f9afb94b7"),
    "xorg-xinit": ("1.4.4-1", "edf4f98e4c787074b3d182daf9eadfacee3ce14785397ccd63fe11f9ffb1c903"),
    "xorg-xrdb": ("1.2.3-1", "12b984dc4b3bbf7539ed040ddfbfaba4937daf064180b09ec29292aaa6912678"),
    "audit": ("4.2.2-1", "139966b68255f8b47a8b4d6a1c26da8ccae8ad3fc0851ea25c12a93c28fdda51"),
    "checkpolicy": ("3.12-1", "5fccb77872519d65fb91b9462a24b260ac6a7ca3920cfc66e8ece26afd378431"),
    "dbus": ("1.16.99.alpha-1.2", "0319130904d9fa312fd03a02af93368a7d4b92965a303782ec3cfde8c24d60a7"),
    "dbus-broker": ("37-3.1", "b27d83649e2b8a071c3b0ca264a827a3d8904a932e519fe16cc2e327fa1f5dfd"),
    "dbus-broker-units": ("37-3.1", "1c03b7d8ed47ab7eda4cdd827c783ebf71d258985a5bad774e0c1f8778dc1172"),
    "dbus-units": ("37-3.1", "bce3f28d3402f74d805ddb3f9bea4baaf65c7b507fd05e70fef5fb1096c000a1"),
    "glibc": ("2.44+r95+ga19add984c22-1", "be03bd0d30cc6acd155a542bb4f8cf42f095903598ebacf683b0af939df5743e"),
    "libdbusmenu-glib": ("18.10.20180917-2", "cd95a3dd2ab7de4a1f0295bcdbe4db1ae7b35771e195faf2696bc94659c6bd60"),
    "libdbusmenu-gtk3": ("18.10.20180917-2", "4b5ce5d42a2357ddc6924259df2579f4f231813fdf6fe42f00059bfe75d8b10d"),
    "libmakepkg-dropins": ("20-2", "78c4e32d3140d11d2fd7d1bac6bcfdbdd34d3b59b56620f987fd28fd4334648e"),
    "libselinux": ("3.12-1", "9fbf99962ecdb53b001b44c07506327939ced41b0154ad931a21d0d5fee11cc0"),
    "libsemanage": ("3.12-1", "f25c32485d4c5d9a8c29eb9cd6270e9a230bd41c36dd3f4ee5573fdd105d4b17"),
    "libsepol": ("3.12-1", "1f9d912fb552bad373682e213e3586bd08cf8de64795eba21eef436b983f99f9"),
    "libxaw": ("1.0.16-2", "79966ba7df3cf46bbcac4292384247b0070bfd036f3a55dbcd9121cb4ccf8a38"),
    "libxmu": ("1.3.1-1", "31870eb5ad1911880cd7b2f3a59292b644d84b873ed62a1a7c36b9ac26bc08a5"),
    "libxres": ("1.2.3-1", "dab2f5a95d171b7517065d5b35addf1001beb10f52441ef5fb594cfb529a4c74"),
    "openssl": ("4.1.1-1", "bcacca8db9a301e33791efa8405daddec9de78c3b046b9633d5d1516b1aa0dd1"),
    "openssl-3": ("3.5.10-1", "7a8b11b3bebb6ede03ec08b48ea15a954fc46b1f825bba9181adc1f4b82b7ca5"),
    "pacman": ("7.1.0-1.1", "956a747f8ed617da8c6c7a3c461cb4d4c48b751c519e0054707048f3a61f6283"),
    "pam": ("1.7.4-1.2", "f31e8c8555f458accb94ba6986358c01c8cda6d365c34eda6036ff2c30799ca0"),
    "policycoreutils": ("3.12-1", "7eead917a503f36798fdb7338d06786815e5c6ec26bc77cba59d5725061a7e60"),
    "qt6-3d": ("6.12.1-1", "1c4845a9c81e85448becf578745ea6f17976fad7788eea23780b1842b3bf4e21"),
    "qt6-5compat": ("6.12.1-1", "a61535914900a5b353d2f490e2a226ee7a6f8d843c14127c86581eb5728b0a0e"),
    "qt6-base": ("6.12.1-2", "37613eb9ac53b56120da031f1918d73195f2a55f3520301e0b319729328b2eb4"),
    "qt6-canvaspainter": ("6.12.1-1", "9a9fd377317b8150fec258e2c49cdac1b871589aa7e2423b09ee4aa6db35a8da"),
    "qt6-charts": ("6.12.1-1", "44464de4463e74e68eafc6ed25c5eca8b035e1c968f7a9d50cb221022fe79e54"),
    "qt6-connectivity": ("6.12.1-1", "6d8c8f2864f5c183971a85d71cacc131ecce1d7ad549c1af80f1a9204cca1e7d"),
    "qt6-datavis3d": ("6.12.1-1", "a368716958447824853981c253b46813e4247122962edcac1887c77e31d43331"),
    "qt6-declarative": ("6.12.1-1", "381988b21cc4d6fbfb8007a247f19f1b9ab3f17555fb9d43c33739ce25477cc7"),
    "qt6-graphs": ("6.12.1-1", "3f3a7a4ae2504f68c68c6c1197602e99900a3b5db1905cc7c9d847bf8a294384"),
    "qt6-httpserver": ("6.12.1-1", "e700380efc6aa878493cab0c35df97cdc971e2c513547fb41005aea64d080a7c"),
    "qt6-location": ("6.12.1-1", "7bfa24f9fc48cb290f00ef99ab881165dfa126111e41344285108d6091fd2856"),
    "qt6-multimedia": ("6.12.1-1", "80e36912d18b6503b46f76a95c7db96d8cf4a0a363f594cd5c6e692f78fecdf9"),
    "qt6-multimedia-ffmpeg": ("6.12.1-1", "8f39160bf30d46f56caeea3a67eeb61592d7f85e55669d648c751f8c3018b6a7"),
    "qt6-networkauth": ("6.12.1-1", "1d6c08382a372b4daeabdeaca66db9c94fc7fc04f2a1aba1945a569938e72adb"),
    "qt6-positioning": ("6.12.1-1", "e90a3c252c5494745187c69796a7b92858d8b529f5a6cf3a09faff916f12a053"),
    "qt6-quick3d": ("6.12.1-1", "69d709258b244d765a6ef7617fe0277b96312f562d21e966d1c9bd6c17c4a60e"),
    "qt6-quicktimeline": ("6.12.1-1", "d71fc1681c112dfeeaef7626878f6e90acc111b9eaede0a664ac987ec5ac7f8a"),
    "qt6-remoteobjects": ("6.12.1-1", "8da09b6a27bd0d6c2828f12ca5b40d3396221ff5edcc92bbc1411f70687904a8"),
    "qt6-scxml": ("6.12.1-1", "8fb734cddc1b46d567fbd30763a9a1b648964399ca5056252614698eb7cd574c"),
    "qt6-sensors": ("6.12.1-1", "bf27092dc9d416094170fe18331ed8292112fb89878c21fbc8b14ee7cacb2633"),
    "qt6-serialbus": ("6.12.1-1", "fda6b5f9e2ea75ac944783613a9bcd2002558813299e784ad104b737a87ae808"),
    "qt6-serialport": ("6.12.1-1", "fbc76a0982ed659cf3b285411a42cc637188a6bbe064ee7dbf05eae81cc1050e"),
    "qt6-shadertools": ("6.12.1-1", "53960893cfd4e8e73733428cb45cdc850cafcb83b994aaac8cdddf5b7765a8fe"),
    "qt6-speech": ("6.12.1-1", "e210dee7ab0b9d240fa7058ad8a3a10b20ef9a122bfae26bfb9e9dd583235576"),
    "qt6-svg": ("6.12.1-1", "6068f56da2427dbcc77e5f97d3901780df5170c5255ce3af19868b4fa3b75e1d"),
    "qt6-tools": ("6.12.1-1", "d9a12194e06699265d74ef44991a3937cf932af54e82208b620d8978164dcda1"),
    "qt6-translations": ("6.12.1-1", "4478c4aedf0637528e80bb1fd80e3f278e6b1f76a8d3d5cb418c2755426fec67"),
    "qt6-webchannel": ("6.12.1-1", "721b276c0bc1d82eed9fa17920810e9f672086b95e8aa3392662790026ebc929"),
    "qt6-webengine": ("6.140.1-1", "81e17391c414769b5c8ab06f78927c01bbcb3411917e1d57f277d908ac920a9e"),
    "qt6-websockets": ("6.12.1-1", "ec52502be6fec22b3b779564e6dcb581e65c64d99761a83da182b602a8bc8661"),
    "qt6-webview": ("6.12.1-1", "db7c46632c1a82efcd9ee7c59003d92ce7cd7d36fbe3c4c5c564fd098e564807"),
    # RC3 compiled on December 22 and packaged by CHL on December 27.
    "selinux-refpolicy": ("2.20260922-1.1", "d5a08990a3a2402796045db74907f3dbd68fc00b6c507a9183f69d98cefa227e"),
    "xorg-xkbcomp": ("1.5.0-1", "662f4ad50763b9d4192bb4f2bbd81ba3c50630a0ec2a83a13deb8770f785734d"),
    "xorg-xmodmap": ("1.0.12-1", "b040927d0d96084c46d591a16c67e5f456e6d93d7eb6e560191d714a4fe9f577"),
    "zlib": ("1:1.4-1", "a56796509f9b9e953e31b2fbeef5ae6bb61bff7e3e84cde3f4184581e9eb810c"),
    "zlib-ng": ("2.3.3-1", "52971dcf5ca5e763a070518da9d615be52ea8f645fd44ee323211b6251d1cc67"),
}
_CHL_ALPM = {name: _RC4_LOCK[name] for name in (
    "libxmu", "libxaw", "libxres", "xorg-xkbcomp", "xorg-xmodmap", "audit", "zlib", "zlib-ng")}


# Independent digest checks do not replace the required detached signatures.
_RC4_NEW_NATIVE = {
    # Install 08 shipped neither the intended login shell nor a console editor.
    "fish": ("4.10.0-1", "548d4a73f70acf8fe88ee4052dd17fd6cc7694169a6f942b52ab4fdad9e3d229"),
    "systemd-sysvcompat": ("263-1.1", "e3ceeae7079dceddd51db42d11c75e69a7d70643f59ad64f03fde02f93af537f"),
    "pipewire": ("1:1.6.12-1", "46f2f6a21b2ca36d730b8dcd4a1ae7f3a1bc53d82443eb7d96f1833164f845c9"),
    "libpipewire": ("1:1.6.12-1", "5369c9a0421dcb4914efbafd786b02647907ae1a135eb7e0ebc4c2d6d41eb334"),
    "pipewire-audio": ("1:1.6.12-1", "63483ed260d32539795f7d7fd0f5d83427c2ac48e7f01d3fc9751d8e5d35b1f7"),
    "pipewire-pulse": ("1:1.6.12-1", "333cf83f93760ea256b0a97d9a306c02786a2071816c0dabe6653f2efee98abd"),
    "pipewire-alsa": ("1:1.6.12-1", "5d5bcb0a8ed623ec8b03703a2883b8f9381d622295e06070248c0d6a0809fa2f"),
    "pipewire-jack": ("1:1.6.12-1", "6b0676f2c61a55e374aa11555b2bdf4d00fbcdfad29948215277b31028f3dc26"),
    "libwireplumber": ("0.5.21-1", "5811aa6742de0eb9e709794e1cff1ef18b50620ac3f7d04d9804a48348e0913a"),
    "chl-systemd-user-pam": ("263-1.1", "aa3d800a968facd33cd54c4117f093e99d6003c5ddaa024529023705a69e7f2a"),
    "systemd": ("263-1.1", "3d1b80bd711a1f48df8fdabaf79c0f52961c3983f3c6ec7c22c9db71fff81087"),
    "systemd-libs": ("263-1.1", "fd3756d31acbc8105edb400618353d0209877c35820b3640a5518c7b3721aa76"),
    "kio": ("6.29.0-1.2", "913ae1784871ded1ca1a03b6751f746f94a430bf91f7b37630e0a56803210572"),
    "wireplumber": ("0.5.21-1.1", "a925d8c73cbf95653e0705e56c1a48a8fcad365762d5de7379dc45f1f756c60b"),
    "magnus": ("1.0.4-1.1", "db31186af56e2c729aed7fdb7e5d38a9453a34f88a943a7218969b8aa049cf43"),
    "util-linux": ("2.42.4-1.1", "4f21e2c26f3569fa4d3bc0b8d88502b3455ccf164ed124d4fdc7a6f7080b5dfb"),
    "breeze-icons": ("6.29.0-1.1", "4f4cbe6b1f9705b84a7dddb306ad44720eee9f4a2522fcb9f9052fc7cd341c66"),
    "chl-mor-guard": ("1.0-1.1", "c7d3a7d4987ed288987ee0277f74477c279ab24621e7785e36bce224ceaacb93"),
    "chl-updater": ("1.10-1.1", "dfc013a87eb59e09d192102d7f50508495104924022a28d02716a11a6be73618"),
    "karchive": ("6.29.0-1.1", "8e7268e85a15777df3a8b06875ffdaf02fd87008cca441d02cb94a2aa64c001f"),
    "kcolorchooser": ("27.03.70-1.1", "6bf33ae6506daea6dbbfb31df2ed95bcb41003dbae44506a7572e08f45603f93"),
    "kcolorscheme": ("6.29.0-1.2", "beed4dc0b712aa297b37b85b30ae10141d88669bed9376e8adf3cf93b09f666e"),
    "kdoctools": ("6.29.0-1.1", "7690639e05e7278e921654ce2ace99e3ce9213a32298658c0d832dc27c7a81b5"),
    "kglobalaccel": ("6.29.0-1.1", "7c913992efaa3be48da022c5954f211490e27a7cb2a13362dda1200b97dd47c3"),
    "kio-extras": ("26.11.70-1.1", "58a9f9a21b441c06c6db79d9ebfbd9719a0760872ac1c825f7a5c3cdb920ddab"),
    "kirigami": ("6.29.0-1.1", "124b997222a26a9bc155699bb3add86f9cb53c7b5834769301039967f321f786"),
    "knotifyconfig": ("6.29.0-1.1", "aaaf132e5eebcd3103e58970c1b00b3c71fdcbb41073d1bfd8fb03debf9a6006"),
    "kpackage": ("6.29.0-1.1", "e92a562f3c042c2ecb3187431d06f9314acbb3f7d688077667705dcab0d43842"),
    "kwallet": ("6.29.0-1.1", "c25d43d38b2edfdb29485dd3585f8e1bb45e9e9506f7a55a127a68d86eac5347"),
    "libkexiv2": ("5.1.0-1.1", "a79cf475a50926b1d8d2f5b34c28ade1034f54ccd314760e33bee3b51016d750"),
    "linux-chl-xfce": ("7.1.2-1.2", "bc7adcda09f76377691044d89631ee5c4317da6452ca271418f9004e079a7e14"),
    "plasma-activities": ("6.7.80-1.1", "9d863998b36054727dbefa40587638eab6af75ef00d3e2b1b93cb5384aafd5c6"),
    "plasma-activities-stats": ("6.7.80-1.1", "74f79e683634c56c1e30dcee4a31d46d28a47a6ff1e0f83e2bc8a32167277114"),
    "pyside6": ("6.12.1-1.1", "196e5ac9850669a8f75166ad07a6c03d062d511e35b0a8dd3b88956017f1805c"),
    "sddm": ("0.21.0-7.2", "e31ae7fbaad01db6280e24638cdb39efc5e66e6a89780f11dd82c2533948a998"),
    "syndication": ("6.29.0-1.1", "3a9b9dacb876779274be15cc73b881d0b5ee4c77acf325c4d26d7f0ef3d3ac4b"),
    "syntax-highlighting": ("6.29.0-1.1", "3cd30be174a38a5ebb79a5333edc00d2aa1bf45d4d51507d40e59ba7d50c8d39"),
}


def _rc4_check_display_abi(name, info):
    if name == "libxfce4windowing" and "depend = libdisplay-info.so=4-64" not in info.splitlines():
        raise ValueError("libxfce4windowing must be built and packaged for libdisplay-info.so.4")


def _rc4_release(name, version, digest):
    if name in _RC4_MPI_PINS and (version, digest) != _RC4_MPI_PINS[name]:
        raise BuildError(f"Unreviewed MPI package: {name} {version}")
    if name in _RC4_COMMON_VERSIONS and version != _RC4_COMMON_VERSIONS[name]:
        raise BuildError("Desktop version mismatch " + name)
    if name in _RC4_CATALOG and digest != _RC4_CATALOG[name][1]:
        raise BuildError("Desktop archive differs from catalog " + name)
    if name in _RC4_NEW_NATIVE:
        expected, reviewed = _RC4_NEW_NATIVE[name]
        if version != expected or digest and digest != reviewed:
            raise BuildError(f"Unreviewed native package: {name} {version}")
    if name in {"pyside6", "shiboken6"} and version.rsplit("-", 1)[0] != "6.12.1":
        raise BuildError(f"Incompatible Qt for Python package: {name} {version}")
    if name in _RC4_KF and version.rsplit("-", 1)[0] != "6.29.0":
        raise BuildError(f"Expected KDE Frameworks 6.29.0: {name} {version}")
    if name in _RC4_LOCK and (version, digest) != _RC4_LOCK[name]:
        raise BuildError(f"Unreviewed RC4 package: {name} {version}")
    if name.startswith("qt6-") and name != "qt6-webengine" and version.rsplit("-", 1)[0] != "6.12.1":
        raise BuildError(f"Expected Qt 6.12.1: {name} {version}")


def _rc4_jack_source(root, installed, new_version):
    path = root / "etc/jack/example.conf"
    if (installed.get("jack2") != "1.9.22-2" or new_version != "1:1.6.12-1" or
            path.resolve() != path or not path.is_file() or path.stat().st_nlink != 1 or
            hashlib.sha256(path.read_bytes()).hexdigest() !=
            "d6f589611c3644ea92dfec8515fe8dbf91383cda5807a4cf0127eae0c15b43db"):
        raise BuildError("Review changed JACK provider or local configuration")


def _rc4_transfer(key, old, new, selected, candidates):
    # Allow only the reviewed split in the new, archive-pinned audio set.
    if (old, new) in {("pipewire", "libpipewire"), ("pipewire", "pipewire-pulse"),
                      ("jack2", "pipewire-jack")}:
        if new not in selected or key not in candidates[new][2]:
            return False
        if old == "jack2":
            return old not in selected and key.startswith(("usr/include/jack/", "usr/lib/"))
        return old in selected and key not in candidates[old][2]
    # Both owners must be replaced together and the old provider must relinquish the file.
    return (key in {"usr/lib/libcrypto.so.3", "usr/lib/libssl.so.3"}
            and (old, new) == ("openssl", "openssl-3") and {old, new} <= selected
            and key not in candidates[old][2] and key in candidates[new][2])


def _chl_alpm_payloads():
    import gzip
    for name, (version, digest) in _CHL_ALPM.items():
        path = _NATIVE_DIR / f"{name}-{version}-x86_64.pkg.tar.zst"
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise BuildError(f"Missing or unapproved package: {path}")
        subprocess.run(["gpgv", "--keyring", "/etc/pacman.d/gnupg/pubring.gpg",
                        str(path) + ".sig", path], check=True)
        mtree = gzip.decompress(subprocess.check_output(["bsdtar", "-xOf", path, ".MTREE"]))
        yield name, version, path, mtree


def _chl_alpm_root(root):
    root = Path(root).absolute()
    if root == Path("/") or root.resolve() != root:
        raise BuildError(f"Unsafe package target: {root}")
    db = root / "var/lib/pacman/local"
    if not db.is_dir() or db.resolve() != db or db.samefile("/var/lib/pacman/local"):
        raise BuildError(f"Unsafe package database: {db}")
    return db



def _chl_package_excludes(source, *, overlay=False):
    """Only omit exact /usr payload paths supplied by signed package installs."""
    db = source / "var/lib/pacman/local"
    # A historical XFCE overlay ships a v15 pacman and unversioned link.
    # The matching registered toolchain must come from the base transaction.
    args = (["--exclude=/var/lib/pacman/", "--exclude=/usr/bin/pacman",
             "--exclude=/usr/lib/libalpm.so*"] if overlay else
            ["--exclude=/usr/lib/libalpm.so.15", "--exclude=/usr/lib/libalpm.so.15.0.0"])
    link = source / "usr/lib/libalpm.so"
    if not overlay and link.is_symlink() and str(link.readlink()) == "libalpm.so.15":
        args.append("--exclude=/usr/lib/libalpm.so")
    for name, version, _, mtree in _chl_alpm_payloads():
        if not overlay and any(db.glob(f"{name}-[0-9]*")):
            continue
        for line in mtree.decode().splitlines():
            if not line.startswith("./usr/") or "type=dir" in line:
                continue
            rel = line.split()[0][2:]
            if not re.fullmatch(r"usr/[-A-Za-z0-9_+./@]+", rel) or ".." in rel.split("/"):
                raise BuildError(f"Unsupported payload path: {rel}")
            args.append("--exclude=/" + rel)
    return args


# === Isolated native package transactions ===
def _rc4_offline_transaction(root, initrd, command):
    """Keep the network, IPC, PID and mount isolation for both Pacman paths."""
    # Fix: the worker executes only verified Python source. Passing it as an
    # argument avoids importing code from the working directory or consuming
    # stdin, which must remain available for the two reviewed JACK questions.
    parents = [os.readlink(f"/proc/self/ns/{name}") for name in ("mnt", "pid", "net", "ipc")]
    return ["unshare", "--net", "--ipc", "--pid", "--fork", "--mount", "--mount-proc",
            "--propagation", "private", "--", sys.executable, "-IBS", "-c",
            _source("chl_transaction.py"), *parents, root, initrd,
            _source("chl_boot_check.py"), *command]



def _rc4_install_audio_switch(command):
    """Run the single Pacman transaction against the fresh live copy only."""
    import re
    prompts = (
        rb":: pipewire-jack-1:1\.6\.12-1 and jack2-1\.9\.22-2 are in conflict(?: \(jack\))?\. Remove jack2\? \[y/N\] ",
        rb":: Proceed with installation\? \[Y/n\] ",
    )
    answered = 0
    failures = []
    line = bytearray()
    with subprocess.Popen(command, env={**os.environ, "LC_ALL": "C"}, stdin=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        for char in iter(lambda: proc.stderr.read(1), b""):
            if char in (b"\n", b"\r"):
                if line:
                    print(line.decode(errors="replace"), file=sys.stderr)
                    if line.startswith(b"error:"):
                        failures.append(line.decode(errors="replace"))
                line.clear()
                continue
            line.extend(char)
            if line.endswith((b"[y/N] ", b"[Y/n] ")):
                if answered >= len(prompts) or not re.fullmatch(prompts[answered], line):
                    proc.stdin.close()
                    raise BuildError(f"Unexpected Pacman question: {line!r}")
                proc.stdin.write(b"y\n")
                proc.stdin.flush()
                line.clear()
                answered += 1
        status = proc.wait()
        if failures:
            raise BuildError("Pacman hook/transaction errors: " + "; ".join(failures))
        if status or answered != len(prompts):
            raise BuildError(f"JACK transition failed after {answered} confirmations: {line!r}")


def _chl_alpm_install(root, common, initrd):
    """Install before overlay, into the disposable live root only."""
    import tempfile
    db = _chl_alpm_root(root)
    if (root / "var/log").resolve() != root / "var/log" or (root / "var/log/pacman.log").is_symlink():
        raise BuildError("Unsafe Pacman log path")
    (root / "var/log").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="chl-pacman-") as tmp:
        config = Path(tmp) / "pacman.conf"
        config.write_text("[options]\nArchitecture = auto\nSigLevel = Required TrustedOnly\n"
                          "LocalFileSigLevel = Required TrustedOnly\n"
                          "NoUpgrade = etc/audit/audit-stop.rules etc/audit/auditd.conf etc/libaudit.conf\n"
                          "NoUpgrade = etc/pacman.conf etc/makepkg.conf etc/makepkg.conf.d/*\n")
        base = ["/usr/bin/pacman", "--config", config, "--root", root,
                "--dbpath", db.parent, "--logfile", root / "var/log/pacman.log",
                "--gpgdir", "/etc/pacman.d/gnupg", "--noconfirm"]
        # No sync DB, network, --overwrite or --dbonly. Reinstall even when the
        # version matches to recover damaged group/mode and obsolete payloads.
        before = _rc4_index(root)[1]
        expected = dict(before)
        planned = {}
        for archive in common:
            name, version = subprocess.check_output(["pacman", "-Qp", archive], text=True).split()
            if name in planned:
                raise BuildError(f"Duplicate live input: {name}")
            if name in _CHL_ARCH:
                # Recheck the live input immediately before the Pacman preview.
                _rc4_release(name, version, hashlib.sha256(archive.read_bytes()).hexdigest())
            planned[name] = version
        if set(_RC4_LOCK) - planned.keys():
            raise BuildError("Incomplete RC4 core transaction")
        expected.update(planned)
        preview = subprocess.check_output([*base, "-Up", "--print-format", "%n %v", *common], text=True)
        if sorted(preview.splitlines()) != sorted(
                f"{name} {version}" for name, version in planned.items()):
            raise BuildError("Unexpected live transaction plan")
        offset = (root / "var/log/pacman.log").stat().st_size if (root / "var/log/pacman.log").exists() else 0
        if "jack2" in before:
            _rc4_jack_source(root, before, planned.get("pipewire-jack"))
            expected.pop("jack2")
            interactive = [arg for arg in base if arg != "--noconfirm"]
            _rc4_install_audio_switch(_rc4_offline_transaction(
                root, initrd, [*interactive, "--color", "never", "-U", *common]))
        else:
            result = subprocess.run(_rc4_offline_transaction(root, initrd, [*base, "-U", *common]),
                                    check=True, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
            sys.stderr.buffer.write(result.stderr)
            if any(line.startswith(b"error:") for line in result.stderr.splitlines()):
                raise BuildError("Pacman hook/transaction errors")
        with (root / "var/log/pacman.log").open("rb") as log:
            log.seek(offset)
            if any(b"[ALPM-SCRIPTLET]" in line and any(s in line for s in (
                    b"symbol lookup error", b"==> ERROR:", b"Failed to update catalog",
                    b"Failed to write database", b"/proc/ is not mounted", b"install: cannot stat"))
                   for line in log):
                raise BuildError("Live Pacman hook verification failed")
        if _rc4_index(root)[1] != expected:
            raise BuildError("Unexpected live package removal or substitution")
        _check_pacman_runtime(root)


def _chl_alpm_gate(root):
    """Require the exact signed payload, its local mtree and unique ownership."""
    import gzip
    db = _chl_alpm_root(root)
    expected = {}
    payloads = tuple(_chl_alpm_payloads())
    for name, version, _, mtree in payloads:
        record = db / f"{name}-{version}"
        if not record.is_dir() or record.resolve() != record:
            raise BuildError(f"Missing package registration: {record.name}")
        if gzip.decompress((record / "mtree").read_bytes()) != mtree:
            raise BuildError(f"Package mtree mismatch: {record.name}")
        for line in mtree.decode().splitlines():
            if not line.startswith(("./usr/", "./etc/")) or "type=dir" in line:
                continue
            key, *fields = line.split()
            rel = key[2:]
            path = root / rel
            attrs = dict(x.split("=", 1) for x in fields if "=" in x)
            if path.parent.resolve() != path.parent or rel in expected:
                raise BuildError(f"Unsafe or duplicate package path: {rel}")
            expected[rel] = record.name
            if rel in ("etc/audit/audit-stop.rules", "etc/audit/auditd.conf", "etc/libaudit.conf"):
                # Local policy is authoritative for configuration contents.
                ok = path.is_file() and not path.is_symlink()
            elif "link" in attrs:
                ok = path.is_symlink() and os.readlink(path) == attrs["link"]
            else:
                ok = (path.is_file() and not path.is_symlink()
                      and hashlib.sha256(path.read_bytes()).hexdigest() == attrs.get("sha256digest"))
            if not ok:
                raise BuildError(f"Package payload mismatch: {name} {rel}")
    for pattern in ("usr/lib/libz.so*", "usr/lib/libz-ng.so*", "usr/lib/libaudit.so*",
                    "usr/lib/libauparse.so*", "usr/lib/libauplugin.so*"):
        for path in root.glob(pattern):
            if str(path.relative_to(root)) not in expected:
                raise BuildError(f"Unexpected library: {path}")
    owners = {}
    for entry in db.glob("*/files"):
        for rel in entry.read_text(errors="surrogateescape").splitlines():
            if rel in expected:
                if rel in owners:
                    raise BuildError(f"Duplicate owner: {rel}")
                owners[rel] = entry.parent.name
    if not expected or "usr/lib/libz-ng.so" not in expected:
        raise BuildError("Incomplete zlib-ng manifest")
    if owners != expected:
        raise BuildError(f"Pacman ownership mismatch: {sorted(set(expected.items()) - set(owners.items()))[:5]}")
    subprocess.run(["/usr/bin/pacman", "--root", root, "--dbpath", db.parent, "-Dk"], check=True)
    # Resolve the exact reviewed sibling even with python -I and no cwd imports.
    worker_path = Path(__file__).resolve().with_name("chl_metadata_worker.py")
    if worker_path.resolve() != worker_path or not worker_path.is_file():
        raise BuildError("Missing or redirected CHL metadata worker")
    source = worker_path.read_bytes()
    if hashlib.sha256(source).hexdigest() != "77bc4164d47b80af2deb4534b963b05d4d6ea7ad82272d8e216a9f28b7a22fb9":
        raise BuildError("CHL metadata worker changed")
    import types
    worker = types.ModuleType("chl_metadata_worker")
    exec(compile(source, str(worker_path), "exec"), worker.__dict__)
    try:
        worker.validate_package_metadata(root=root, payloads=payloads, workers=2,
                                         include_directories=False)
    except worker.MetadataValidationError as error:
        raise BuildError(f"ALPM metadata gate failed: {error}") from error
    print(f"Pacman ownership verified for {len(expected)} paths", flush=True)


def _check_pacman_runtime(root: Path, excluded=()) -> None:
    """Reject a staged pacman toolchain that differs from its installed package."""
    import gzip
    records = [path for path in (root / "var/lib/pacman/local").glob("pacman-[0-9]*/mtree")
               if str(path.parent.relative_to(root)) not in excluded]
    if len(records) != 1:
        raise BuildError(f"Expected one pacman package record, found {len(records)}")
    versions = _rc4_index(root)[1]
    for name in _RC4_ADDONS:
        if name in _RC4_NEW_NATIVE and versions.get(name) != _RC4_NEW_NATIVE[name][0]:
            raise BuildError(f"Stale or missing RC4 component: {name}")
    if _RC4_ADDONS - versions.keys():
        raise BuildError("Missing required KDE runtime providers")
    for name in _RC4_KF:
        _rc4_release(name, versions.get(name, ""), "")
    for name, (version, _) in _RC4_LOCK.items():
        if versions.get(name) != version:
            raise BuildError(f"Stale or missing live package: {name} (expected {version})")
    if any((root / "usr/lib").glob("libalpm.so.15*")):
        raise BuildError("Unexpected legacy libalpm 15 alongside the Pacman 7.1 runtime")
    checked = set()
    with gzip.open(records[0], "rt") as mtree:
        for line in mtree:
            fields = line.split()
            if not fields or not fields[0].startswith(("./usr/bin/", "./usr/lib/libalpm.so")):
                continue
            rel = fields[0][2:]
            path = root / rel
            attrs = dict(token.split("=", 1) for token in fields[1:] if "=" in token)
            if "link" in attrs:
                valid = path.is_symlink() and str(path.readlink()) == attrs["link"]
            else:
                valid = (path.is_file() and not path.is_symlink()
                         and hashlib.sha256(path.read_bytes()).hexdigest() == attrs.get("sha256digest"))
            if not valid:
                raise BuildError(f"pacman package mismatch: {rel}")
            checked.add(rel)
    if not {"usr/bin/pacman", "usr/lib/libalpm.so", "usr/lib/libalpm.so.16"} <= checked:
        raise BuildError("Expected pacman with libalpm 16 for XFCE 1.10")


def _check_dolphin_runtime(root: Path) -> None:
    for package, paths in DOLPHIN_RUNTIME.items():
        for rel in paths:
            path = root / rel
            if not path.is_file() or not path.stat().st_size:
                raise BuildError(f"Missing {package} component: {rel}")
    portal = root / "usr/share/xdg-desktop-portal/portals/gtk.portal"
    if "org.freedesktop.impl.portal.Settings;" not in portal.read_text():
        raise BuildError("GTK portal lacks Settings support")


def _mask_xfce_kde_prefix(root: Path) -> None:
    """Do not let inherited KDE tmpfiles take ownership of a real login home."""
    directory = root / "etc/tmpfiles.d"
    if directory.resolve() != root.resolve() / "etc/tmpfiles.d":
        raise RuntimeError("Unsafe tmpfiles directory in XFCE target")
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    mask = directory / "hardened-kde-prefix.conf"
    if mask.is_symlink() and str(mask.readlink()) == "/dev/null":
        return
    if mask.is_symlink() or mask.exists():
        raise RuntimeError(f"Preserve and review existing override at {mask}")
    mask.symlink_to("/dev/null")


def _check_live_login(root: Path) -> None:
    users = [line.split(":") for line in (root / "etc/passwd").read_text().splitlines()
             if line.startswith("hardened:")]
    if len(users) != 1 or len(users[0]) != 7 or users[0][-1] != "/usr/bin/fish":
        raise BuildError("Expected a single hardened account using /usr/bin/fish")
    allowed = (root / "etc/shells").read_text().splitlines()
    for shell in (users[0][-1], "/bin/bash", "/usr/bin/bash"):
        if shell not in allowed or not os.access(root / shell.lstrip("/"), os.X_OK):
            raise BuildError(f"Missing or unlisted login shell: {shell}")


# Arch pambase 20260616-1 and CHL sudo 1.9.17.p2-6.1. RC3 SDDM rules with
# GJFr SELinux session boundaries. Review pins on package or policy updates.
_PAM_PINS = {
    "etc/pam.d/chpasswd": "a955ecbd82a801102fad756bb98dca778c1eba14a3367c601d6237b75642c36b",
    "etc/sddm.conf.d/30-hardened-xfce-session.conf": "ac36a2148369741c2bbd76be33e07c3ddd9f533783529d68ad49997cde834323",
    "etc/pam.d/system-auth": "2bb19ead55a7b9014d107eec63cc015426c39d93ddc8af3322649ff5f8b45d5b",
    "etc/pam.d/system-login": "7272120f0ee937cbe6ba0a6e748ea234ab6799e1e2966c83ee85f97d9f254fd9",
    "etc/pam.d/system-local-login": "005736b9bd650ff5e5d82a7e288853776d5bb8c90185d5774c07231c1e1c64a9",
    "etc/pam.d/other": "d5ed59ec2157c19c87964a162f7ca84d53c19fb2bd68d3fbc1671ba8d906346f",
    "etc/pam.d/passwd": "fd4cf683fb7c88bc4fbc4193d9e0b53a981512ed89a05ad3e0854611f3bec018",
    "etc/pam.d/sddm": "33a93eae1c77ec6a33da4f14cbbe0a492c272e275bb24872937d501926920978",
    "etc/pam.d/sddm-autologin": "67e97de00e672ac2591df8d1c28018f3c13e1ae59ddc2be644ff98658e6ef971",
    "etc/pam.d/sddm-greeter": "3406bce46be8450e28ddbccfbcd0e1f8fa585d57da8833ff7294cf3aee84bb46",
    "etc/pam.d/login": "8fa4fe9aa665872e52a644a3ffc625a51d1647a61fdb6244a0f8781b61e1654f",
    "etc/pam.d/systemd-user": "1ad4ab35ab01a5c5f04d3d6e3ff4b00c8fe52f74bcdc318faac43d205888a7fc",
    # --with-pam-login uses a separate service. Keep both stacks identical.
    "etc/pam.d/sudo-i": "7ec1c668c10e0f83d00e25f336872212fe04ce2c2563e1d661d34d28852f4649",
    "usr/lib/sudo/sesh": "e0737805f97c0f55978bbada6221af48959a7fb544d9b2eee2a4daf06a37d9c0",
    "etc/pam.d/sudo": "7ec1c668c10e0f83d00e25f336872212fe04ce2c2563e1d661d34d28852f4649",
    "usr/bin/sudo": "8f53ec71ca33b9c1bb8174fb0aa44f3d3c7f2b73ac14392504d3f1432cb5f54a",
    "usr/lib/sudo/sudoers.so": "76dc30c2f0498fc28e6f99046928e7433ec9f2eb95e647e2c82a64c701d7e793",
    "usr/lib/sudo/libsudo_util.so.0.0.0": "3fc06b940ab6686b3d544da883557ac9f45b9105694e7065ece20b6be8a6ffcc",
}
_PAM_INPUTS = {
    "login": "ee917d55042f78b8bb03f5467e5233e3e2ddc2fe01e302bc53b218003fe22275",
    "sddm": "d7394292a65ae463926c2c3d2cb4e67bbfeb20995450c8e4c92fe5a28e7c4254",
    "sddm-autologin": "8444655e7cb722a11d2e989ea08e710ae177cca0dfbce6c7623e1fcfff0255ad",
    "systemd-user": "4cfa4fc03f5911ec32d1aca4bfb998a06870dc38b152b4eb27283997b813118b",
}
_PAM_PAYLOADS = {
    "login": b'#%PAM-1.0\n\nauth       requisite    pam_nologin.so\nauth       include      system-local-login\naccount    include      system-local-login\nsession    required     pam_selinux.so close\nsession    include      system-local-login\nsession    required     pam_selinux.so open\npassword   include      system-local-login\n',
    "sddm": b'#%PAM-1.0\n\nauth        include     system-login\n-auth       optional    pam_gnome_keyring.so\n-auth       optional    pam_kwallet5.so\n\naccount     include     system-login\n\npassword    include     system-login\n-password   optional    pam_gnome_keyring.so    use_authtok\n\nsession required pam_selinux.so close\nsession     optional    pam_keyinit.so          force revoke\nsession     include     system-login\n-session    optional    pam_gnome_keyring.so    auto_start\n-session    optional    pam_kwallet5.so         auto_start\nsession required pam_selinux.so open\n',
    "sddm-autologin": b'#%PAM-1.0\nauth requisite pam_nologin.so\nauth requisite pam_succeed_if.so user = hardened\nauth required pam_shells.so\naccount include system-login\npassword include system-login\nsession required pam_selinux.so close\nsession include system-login\nsession optional pam_keyinit.so force revoke\nsession required pam_selinux.so open\n',
    "systemd-user": b'# Used by systemd --user instances.\n\naccount    include    system-login\n\n# https://github.com/systemd/systemd/commit/34e5f14c3496097c4157a5ed8a13ed4c4b1c48a9\nauth       required   pam_rootok.so\n\nsession    required   pam_selinux.so close\nsession    required   pam_selinux.so nottys open\nsession    required   pam_loginuid.so\nsession    optional   pam_keyinit.so       force revoke\nsession    include    system-auth\nsession    optional   pam_umask.so\nsession    optional   pam_systemd.so\nsession    required   pam_env.so\n',
    "sudo": b'#%PAM-1.0\nauth\t\tinclude\t\tsystem-auth\naccount\t\tinclude\t\tsystem-auth\nsession\t\tinclude\t\tsystem-auth\nsession\t\toptional\tpam_systemd.so class=none\n',
}


# Embed the same reviewed pins for the installer. Exclude live-only files.
_INSTALLED_PINS = {k: v for k, v in _PAM_PINS.items()
                   if k != "etc/pam.d/sddm-autologin" and not k.startswith("etc/sddm.conf.d/")}
# Reuse the live policy pins before labeling and during account validation.
_INSTALLED_PINS.update(_RC4_POLICY_PINS)
# === Standalone installer generation ===
# Share reviewed policy functions with the live installer. No shell quoting,
# heredocs, blind token replacement or imports from a writable guest path.
# The live installer is a single isolated program. Embed the reviewed classes
# explicitly so stale host modules or guest site-packages cannot supply workers.
_INSTALLER_WORKERS = (
    ('install_target_assist_worker.py', ('InstallStage', 'InstallTargetAssistWorker')),
    ('selinux_relabeler_worker.py', ('SELinuxRelabelerWorker',)),
    ('python_keyring_worker.py', ('KeyringWorker',)),
    ('install_cleanup_worker.py', ('InstallCleanupError', 'CleanupResult', 'InstallCleanupWorker')),
    ('diagnostic_dump_worker.py', ('DiagnosticDumpError', 'DiagnosticResult', 'DiagnosticDumpWorker')),
    ('selinux_account_validation_worker.py', ('AccountPolicyValidationError', 'SELinuxAccountValidationWorker')),
    ('finalization_worker.py', ('FinalizationError', 'FinalizationState', 'FinalizationResult', 'FinalizationWorker')),
)


def _installer_tail():
    import ast

    # Keep imports in the pinned session prelude. Worker imports cannot
    # rebind prior classes or introduce a second module resolution path.
    imports = {ast.unparse(node) for node in ast.parse(_source("runtime/session.py")).body
               if isinstance(node, (ast.Import, ast.ImportFrom))}
    parts = []
    for filename, names in _INSTALLER_WORKERS:
        text = _source(filename)
        tree = ast.parse(text, filename=filename)
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        if tuple(node.name for node in classes) != names:
            raise BuildError(f"Unexpected installer classes in {filename}")
        lines = text.splitlines()
        for node in tree.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if ast.unparse(node) not in imports | {"from __future__ import annotations"}:
                    raise BuildError(f"Unreviewed worker import in {filename}")
                continue
            if not isinstance(node, ast.ClassDef):
                raise BuildError(f"Unexpected module-level statement in {filename}: {type(node).__name__}")
            # Include @dataclass on the new result types in the single-file installer.
            start = min([node.lineno] + [item.lineno for item in node.decorator_list])
            parts.append("\n".join(lines[start - 1:node.end_lineno]))
    parts.extend(_source("runtime/" + name) for name in
                 ("storage.py", "packages.py", "accounts.py", "installer.py"))
    return "\n\n".join(parts)


def _render_installer(kver, expected_pin, archives, docs, key_data):
    import ast
    import inspect

    if (not all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (_NATIVE_PIN, expected_pin))
            or hashlib.sha256(key_data).hexdigest() != "5639e5897e659ea3606f57401d8d9049ecd164c94ae1014f5ccf92282b6877a2"):
        raise BuildError("Unverified install inputs")
    worker = _source("chl_transaction.py")
    boot = []
    for node in ast.parse(worker).body:
        if isinstance(node, ast.Assign) and node.targets[0].id in ("KVER", "KERNEL_SHA256", "INITRD_SHA256", "HOOK"):
            if node.targets[0].id == "KVER" and ast.literal_eval(node.value) != kver:
                raise BuildError("Unexpected CHL kernel version")
        elif not isinstance(node, ast.FunctionDef) or node.name not in ("verify_image", "stage_hook", "require_hook"):
            continue
        boot.append(ast.get_source_segment(worker, node))
    if len(boot) != 7:
        raise BuildError("Incomplete shared boot checks")
    data = {
        "_DESKTOP_XML": _DESKTOP_XML, "_USER_XML_SHA256": _USER_XML_SHA256, "_ICON_CSS": _ICON_CSS,
        "ARCHIVES": dict(sorted(archives.items())), "NATIVE_PIN": _NATIVE_PIN, "EXPECTED_PIN": expected_pin,
        "DOCUMENTS": {name: hashlib.sha256(docs[name].encode()).hexdigest()
                      for name in ("installation.txt", "third-party.txt", "choices.json")},
        "_RC4_POLICY_PINS": _RC4_POLICY_PINS, "_RC4_POLICY": _RC4_POLICY,
        "_PAM_PINS": _PAM_PINS, "LOCAL_CONFIG": _LOCAL_CONFIG, "AUTH_PINS": _INSTALLED_PINS, "PUBLIC_KEY": key_data,
        "_RC4_DESKTOP_OWNERS": _RC4_DESKTOP_OWNERS, "_RC4_COMMON_VERSIONS": _RC4_COMMON_VERSIONS,
        "_RC4_DEFAULT_HASHES": _RC4_DEFAULT_HASHES, "_RC4_DESKTOP": sorted(_RC4_FIXED),
        "_RC4_DENY": sorted(_RC4_DENY), "CHECK_SOURCE": _source("chl_boot_check.py"),
        "FSTAB": _source("runtime/fstab.in"), "BOOT_MENU": _source("runtime/limine.conf.in"),
    }
    policy = (_rc4_policy_tree, _rc4_user_desktop, _rc4_select, _rc4_prepare_transaction, _reject_integration, _check_distribution,
              _rc4_index, _rc4_mtree, _rc4_pam_guard, _rc4_desktop_files, _rc1_generated, _rc1_metadata,
              _rc4_gate, _rc4_audio, _rc4_shutdown, _rc4_gdm_config)
    parts = [_source("runtime/session.py"), *boot,
             *(f"{key} = {value!r}" for key, value in data.items()),
             *(inspect.getsource(function) for function in policy),
             _installer_tail()]
    source = "\n\n".join(parts)
    _validate_installer(source)
    return source


def _validate_installer(source):
    if not source.startswith("#!/usr/bin/python3.14 -IBS\n") or _NATIVE_QT.decode() not in source:
        raise BuildError("Unexpected CHL installer entry point")
    import ast

    # Reject legacy code even if the old entry point and success token match.
    if not source.startswith(_source("runtime/session.py") + "\n\n") or not source.endswith(_installer_tail()):
        raise BuildError("Stale installer runtime or workers")
    names = [node.name for node in ast.parse(source).body if isinstance(node, ast.ClassDef)]
    for name in ("Session", "Storage", "Packages", "Installer",
                 *(name for _, classes in _INSTALLER_WORKERS for name in classes)):
        if names.count(name) != 1:
            raise BuildError(f"Missing or duplicate installer definition: {name}")
    compile(source, "hardened-install", "exec")


def _check_installer_copy(root, expected, packed=None):
    """Keep the exact render across overlays and compression, including its embedded data."""
    relative = "usr/local/sbin/hardened-install"
    if packed is None:
        path = root / relative
        if path.resolve() != path or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o755:
            raise BuildError("Unsafe staged installer")
        actual = path.read_bytes()
    else:
        actual = subprocess.check_output(["unsquashfs", "-processors", "1", "-cat", packed, relative])
    if actual != expected:
        raise BuildError("Installer changed after rendering")


def _pam_file(root, key):
    path = root / key
    if path.resolve() != path.absolute() or not path.is_file():
        raise BuildError(f"Missing or redirected PAM component: {key}")
    st = path.stat()
    if st.st_uid or st.st_gid or st.st_mode & 0o022:
        raise BuildError(f"Unsafe PAM component ownership or mode: {key}")
    if key == "usr/bin/sudo" and stat.S_IMODE(st.st_mode) != 0o4755:
        raise BuildError("Expected root-owned mode 4755 for sudo")
    return path


_SETFILES_SHA256 = "a338787c675c957b438c842e0bb2371c4e77d40ad8f5f23269c6f6b4aec3bbef"


def _pam_gate(paths, phase, squashfs=None):
    root = paths.live_root
    report = {"phase": phase, "accepted": False, "sha256": {}}
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    dest = paths.output.with_name(f"{paths.output.name}.pam-{phase}-{stamp}.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        directory = root / "etc/pam.d"
        if directory.resolve() != directory.absolute() or not directory.is_dir():
            raise BuildError("Invalid target PAM directory")
        for parent in (root / "etc", directory):
            st = parent.stat()
            if st.st_uid or st.st_mode & 0o022:
                raise BuildError(f"Unsafe directory: {parent}")
        context = os.getxattr(_pam_file(root, "etc/pam.d/system-auth"), "security.selinux")
        if context.rstrip(b"\0").split(b":")[2:3] != [b"etc_t"]:
            raise BuildError("Unexpected system-auth SELinux context")
        if phase == "stage":
            for name, payload in _PAM_PAYLOADS.items():
                path = directory / name
                if path.is_symlink():
                    raise BuildError(f"Refusing PAM symlink: {name}")
                if path.exists():
                    source = _pam_file(root, "etc/pam.d/" + name)
                    if source.read_bytes() == payload:
                        continue
                    if source.stat().st_nlink != 1 or hashlib.sha256(source.read_bytes()).hexdigest() != _PAM_INPUTS.get(name):
                        raise BuildError(f"Unrecognized existing PAM configuration: {name}")
                elif name == "systemd-user":
                    vendor = _pam_file(root, "usr/lib/pam.d/systemd-user")
                    if hashlib.sha256(vendor.read_bytes()).hexdigest() != _PAM_INPUTS[name]:
                        raise BuildError("Unexpected vendor systemd-user PAM stack")
                elif name != "sudo":
                    raise BuildError(f"Missing PAM input: {name}")
                with path.open("wb" if path.exists() else "xb") as out:
                    out.write(payload)
                path.chmod(0o644)
                os.setxattr(path, "security.selinux", context)
        # Exact stack pins cover include order, control flags and module arguments.
        keys = dict(_PAM_PINS)
        for link in ("usr/lib/libpam.so.0", "usr/lib/sudo/libsudo_util.so.0"):
            target = (root / link).resolve()
            if target.parent != (root / link).absolute().parent or not target.name.startswith(Path(link).name + "."):
                raise BuildError(f"Missing or redirected runtime library: {link}")
            if "sudo" in link and str(target.relative_to(root.absolute())) not in _PAM_PINS:
                raise BuildError(f"Unexpected sudo runtime library: {link}")
            keys[str(target.relative_to(root.absolute()))] = None
        # policycoreutils 3.12-1 ships restorecon as an applet of setfiles.
        link = root / "usr/bin/restorecon"
        binary = _pam_file(root, "usr/bin/setfiles")
        if (not link.is_symlink() or os.readlink(link) != "setfiles"
                or (link.lstat().st_uid, link.lstat().st_gid) != (0, 0)
                or link.resolve(strict=True) != binary
                or stat.S_IMODE(binary.stat().st_mode) != 0o755
                or hashlib.sha256(binary.read_bytes()).hexdigest() != _SETFILES_SHA256):
            raise BuildError("Unverified policycoreutils restorecon applet")
        report["restorecon_link"] = "setfiles"
        if squashfs is not None:
            listing = subprocess.check_output(
                ["unsquashfs", "-processors", "1", "-lln", str(squashfs), "usr/bin/restorecon"],
                text=True)
            if sum(row.startswith("l") and row.split()[1:2] == ["0/0"]
                   and row.endswith(" squashfs-root/usr/bin/restorecon -> setfiles")
                   for row in listing.splitlines()) != 1:
                raise BuildError("Unexpected restorecon link in SquashFS")

        for tool in ("sha256sum", "useradd", "userdel", "chpasswd", "setpriv", "findmnt",
                     "setfiles", "matchpathcon", "getenforce", "python3.14", "env", "id"):
            key = "usr/bin/" + tool
            if not _pam_file(root, key).stat().st_mode & stat.S_IXUSR:
                raise BuildError(f"Installer tool is not executable: {key}")
            keys[key] = None
        for key, expected in _PAM_PINS.items():
            path = _pam_file(root, key)
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise BuildError(f"Unapproved PAM or sudo content: {key}")
            if key.startswith("etc/pam.d/"):
                if os.getxattr(path, "security.selinux") != context:
                    raise BuildError(f"Unexpected PAM label: {key}")
                for line in path.read_text().splitlines():
                    match = re.match(r"^\s*(-?\w+)\s+(\[[^]]+\]|\w+)\s+(pam_\w+\.so)\b", line)
                    if match:
                        group, control, module = match.groups()
                        if module != "pam_systemd.so" and (group.startswith("-") or control == "optional"):
                            continue
                        keys["usr/lib/security/" + module] = None
        for key in keys:
            raw = _pam_file(root, key).read_bytes()
            if key.startswith("usr/") and not raw.startswith(b"\x7fELF"):
                raise BuildError(f"Invalid executable or module: {key}")
            report["sha256"][key] = hashlib.sha256(raw).hexdigest()
            if squashfs is not None:
                result = subprocess.run(["unsquashfs", "-processors", "1", "-cat", str(squashfs), key],
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if result.returncode or result.stdout != raw:
                    raise BuildError(f"Packaged PAM component mismatch: {key}")
        report["accepted"] = True
    except (OSError, RuntimeError, ValueError) as exc:
        report["error"] = str(exc)
        raise BuildError(f"PAM rejected ({phase}): {exc}. Report: {dest}") from exc
    finally:
        with dest.open("x") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)


def _restore_pam_helper(root: Path) -> None:
    # CHL pam 1.7.4-1.2 x86_64 from the pinned SELinux-enabled package.
    helper = root / "usr/bin/unix_chkpwd"
    if (helper.resolve() != root.resolve() / "usr/bin/unix_chkpwd"
            or not helper.is_file() or helper.stat().st_nlink != 1):
        raise BuildError("Expected a regular, unlinked unix_chkpwd in the image")
    if hashlib.sha256(helper.read_bytes()).hexdigest() != (
        "39fa7d3a1629961101aba02c0e3c8133fa1adf2c1549b5852e9fb4f289f2bfdf"
    ):
        raise BuildError("Verify unix_chkpwd hash and mode against the new signed PAM package")
    if (helper.stat().st_uid, helper.stat().st_gid) != (0, 0):
        raise BuildError("Expected root:root ownership for unix_chkpwd")
    helper.chmod(0o6755)
    if stat.S_IMODE(helper.stat().st_mode) != 0o6755:
        raise BuildError("Failed to restore unix_chkpwd package mode")


def _label_live_root(root: Path, *, final: bool) -> None:
    """Use the pinned, offline refpolicy and setfiles inside the fresh live root only."""
    if (root.name != "live-root" or root.resolve() != root or
            root.parent == Path("/") or not root.is_dir() or root.stat().st_uid):
        raise BuildError("Unsafe live labeling root")
    for row in Path("/proc/self/mountinfo").read_text().splitlines():
        point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), row.split()[4]))
        if root in point.parents:
            raise BuildError(f"Unexpected mount in live root: {point}")
    policy = _RC4_POLICY
    fc = _RC4_FC
    _rc4_policy_tree(root)
    for key, digest in {"usr/bin/setfiles": _SETFILES_SHA256, **_RC4_POLICY_PINS}.items():
        if hashlib.sha256(_pam_file(root, key).read_bytes()).hexdigest() != digest:
            raise BuildError(f"Unreviewed SELinux input: {key}")
    inputs = {fc, fc + ".homedirs", fc + ".subs_dist"}
    if final:
        local = _pam_file(root, fc + ".local")
        if local.read_text().splitlines() != [
            "/usr/lib/upowerd\t--\tsystem_u:object_r:devicekit_power_exec_t",
            "/usr/lib/dconf-service\t--\tsystem_u:object_r:bin_t",
        ]:
            raise BuildError("Unexpected live context override")
        inputs.add(fc + ".local")
    if {str(x.relative_to(root)) for x in (root / fc).parent.glob("file_contexts*")} != inputs:
        raise BuildError("Unreviewed live context database or cache")
    # Do not consult the build host's policy or label any host mounts.
    cmd = ["chroot", str(root), "/usr/bin/setfiles", "-m", "-E", "-T", "1"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    subprocess.run([*cmd, "-c", "/" + policy, "/" + fc], env=env, check=True)
    targets = ["/"] if final else ["/" + fc, "/etc/pam.d", "/usr/lib/systemd/user"]
    for target in targets:
        path = root / target.lstrip("/")
        if path.resolve() != path or not path.exists():
            raise BuildError(f"Invalid live label target: {target}")
    subprocess.run([*cmd, "/" + fc, *targets], env=env, check=True)
    changes = subprocess.check_output([*cmd, "-n", "-v", "/" + fc, *targets], env=env)
    if changes.strip():
        raise BuildError(f"Live SELinux verification found changes: {changes[:512]!r}")
    expected = {
        fc: "file_context_t", "etc/pam.d/system-auth": "etc_t",
        "usr/lib/systemd/user/gpg-agent.socket": "systemd_user_unit_t",
    }
    if final:
        expected.update({"usr/bin/sudo": "sudo_exec_t", "usr/lib/upowerd": "devicekit_power_exec_t",
                         "usr/lib/dconf-service": "bin_t"})
    for key, kind in expected.items():
        if os.getxattr(_pam_file(root, key), "security.selinux").rstrip(b"\0") != (
                "system_u:object_r:" + kind).encode():
            raise BuildError(f"Live SELinux label mismatch: {key}")
    print("Live SELinux labels verified:", "final" if final else "service and PAM inputs")



def apply_xfce_services(root: Path, *, base: Path | None = None) -> None:
    """Finalize the SELinux-enabled XFCE tree, or a fresh delta over a read-only base."""
    base = root if base is None else base
    user = "usr/lib/systemd/user/"
    def source(key):
        f = root / key
        if not f.exists():
            f = base / key
        if not f.is_file() or f.resolve() != f.absolute():
            raise BuildError(f"Missing or indirect service input: {f}")
        return f

    def emit(key, text, reference, mode=0o644):
        dest = root / key
        if dest.resolve() != dest.absolute():
            raise BuildError(f"Refusing redirected service output: {dest}")
        context = os.getxattr(reference, "security.selinux")
        write_text(dest, text, mode)
        os.setxattr(dest, "security.selinux", context)
        if key.startswith(user) and dest.parent.name.endswith(".socket.d"):
            os.setxattr(dest.parent, "security.selinux", context)

    config = source("etc/selinux/config").read_text().splitlines()
    if not {"SELINUX=enforcing", "SELINUXTYPE=refpolicy"}.issubset(config):
        raise BuildError("XFCE requires enforcing refpolicy in the staged root")
    source("etc/selinux/refpolicy/policy/policy.35")
    fc = "etc/selinux/refpolicy/contexts/files/file_contexts"
    ref = source(fc)
    local = fc + ".local"
    text = source(local).read_text() if (root/local).exists() or (base/local).exists() else ""
    for key, policy_path, kind in (
        ("usr/lib/upowerd", "/usr/lib/upower/upowerd", "devicekit_power_exec_t"),
        ("usr/lib/dconf-service", "/usr/lib/dconf/dconf-service", "bin_t"),
    ):
        context = "system_u:object_r:" + kind
        if not any(row.split() == [policy_path, "--", context] for row in ref.read_text().splitlines()):
            raise BuildError(f"Reference policy no longer matches {policy_path}")
        entry = f"/{key}\t--\t{context}"
        for row in text.splitlines():
            if row.split()[:1] == ["/" + key] and row.split() != entry.split():
                raise BuildError(f"Conflicting SELinux mapping for {key}")
        if not any(row.split() == entry.split() for row in text.splitlines()):
            text = text.rstrip("\n") + ("\n" if text else "") + entry + "\n"
        exe = source(key)
        if exe != root/key:
            (root/key).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(exe, root/key)
        os.setxattr(root/key, "security.selinux", context.encode() + b"\0")
    emit(local, text, ref)
    unit = "chl-gnupg-runtime.service"
    emit(user + unit, """[Unit]
Description=Prepare private GnuPG runtime directory before socket activation
DefaultDependencies=no
Conflicts=shutdown.target
Before=shutdown.target

[Service]
Type=oneshot
RuntimeDirectory=gnupg
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
RemainAfterExit=yes
ExecStart=/usr/bin/true
""", source(user + "gpg-agent.socket"))
    for name in ("gpg-agent", "gpg-agent-browser", "gpg-agent-extra", "gpg-agent-ssh", "dirmngr", "keyboxd"):
        key = user + name + ".socket"
        sock = source(key)
        if "ListenStream=%t/gnupg/" not in sock.read_text() or "SocketMode=0600" not in sock.read_text():
            raise BuildError(f"Unexpected GnuPG socket configuration: {name}")
        emit(key + ".d/10-chl-runtime.conf", f"[Unit]\nRequires={unit}\nAfter={unit}\n", sock)
    helper = "usr/local/bin/hardened-xfce-first-login"
    if hashlib.sha256(source(helper).read_bytes()).hexdigest() != _RC4_DEFAULT_HASHES[helper]:
        raise BuildError("Unverified accessibility startup helper")



# === Live desktop provisioning (never applied to the installed account) ===
def _configure_live_account(root: Path) -> None:
    """Configure only the staged live account, without starting a login shell."""
    if not root.is_absolute() or root == Path("/") or root.resolve(strict=True) != root:
        raise BuildError(f"Unsafe live account root: {root}")

    # Fix: a login shell evaluates profile scripts before any account checks.
    # Preserve the original account/group policy with literal chroot arguments.
    def target(*args: str, probe: bool = False):
        return run(["chroot", root, "/usr/bin/env", "-i", "PATH=/usr/bin:/usr/sbin",
                    "HOME=/root", "LC_ALL=C", *args], capture=probe, check=not probe)

    def exists(database: str, name: str) -> bool:
        status = target("/usr/bin/getent", database, name, probe=True).returncode
        if status not in (0, 2):
            raise BuildError(f"Failed live {database} lookup for {name}: {status}")
        return status == 0

    target("/usr/bin/test", "-x", "/usr/bin/fish")
    target("/usr/bin/test", "-x", "/usr/bin/nano")
    if not exists("passwd", "hardened"):
        target("/usr/bin/useradd", "-m", "-U", "-u", "1000", "-c",
               "Corbett's Hardened Linux Live User", "hardened")
    target("/usr/bin/usermod", "-s", "/usr/bin/fish", "hardened")
    for group in ("wheel", "video", "audio", "input", "storage", "network", "lp", "optical"):
        if exists("group", group):
            target("/usr/bin/usermod", "-a", "-G", group, "hardened")



def _configure_hardened_live_desktop(root: Path, public_build: bool = False) -> None:
    # Both public and local builds use the same password-free live account.
    _register_live_shells(root)
    _configure_live_account(root)

    write_text(
        root / "etc/sddm.conf.d/10-hardened-live.conf",
        "[General]\n"
        "InputMethod=qtvirtualkeyboard\n"
        "GreeterEnvironment="
        "QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1,QT_ACCESSIBILITY=1\n"
        "\n"
        # Theme selection belongs to the signed vendor theme drop-in, not live authentication.
        "[Users]\n"
        "MinimumUid=1000\n"
        "MaximumUid=60000\n"
        "RememberLastUser=false\n"
        "RememberLastSession=true\n"
        "HideShells=/sbin/nologin,/usr/sbin/nologin,"
        "/bin/false,/usr/bin/false\n"
        "\n"
        # NOTE: no [Autologin] block here on purpose. This file previously
        # set Relogin=false / Session= / User= with explicitly EMPTY
        # values, while 30-hardened-xfce-session.conf sets the real ones.
        # SDDM loads etc/sddm.conf.d/*.conf alphabetically so 30- should
        # win, but SDDM's merge behavior with explicitly-empty values is
        # genuinely unreliable across versions -- an empty User= can end
        # up clobbering the real one rather than being overridden by it.
        # Removed 2026-08-08 to eliminate the conflict entirely rather
        # than depending on merge-order behavior.
        "[X11]\n"
        "DisplayCommand=/usr/local/libexec/hardened-sddm-xsetup\n",
    )

    write_text(
        root / "usr/local/libexec/hardened-sddm-xsetup",
        _source("runtime/sddm-xsetup.sh"),
        0o755,
    )

    # Shared accessibility settings are part of the signed defaults package.
    home = root / "home/hardened"
    config = home / ".config"
    config.mkdir(parents=True, exist_ok=True)

    # Ensure new users get diagnostic log files in their home by default.
    # These are intentionally small/empty markers that session helpers append to
    # when panel crashes or when first-login tasks run.
    write_text(root / "etc/skel/.config/hardened/panel-crash.log", "# Corbett's Hardened Linux panel crash log\n", 0o644)
    write_text(root / "etc/skel/.config/hardened/first-login.log", "# Corbett's Hardened Linux first-login log\n", 0o644)

    # Fresh user defaults, Sticky Keys and first-login checks have one native owner.
    run(["chroot", root, "/bin/cp", "-a", "/etc/skel/.config/.", "/home/hardened/.config/"])
    run([
        "chroot",
        root,
        "/bin/chown",
        "-R",
        "hardened:hardened",
        "/home/hardened",
    ])

    _rc4_user_desktop(home, create=True)
    print("LIVE LOGIN READY: hardened autologin, no live passwords")

    print("Accessibility startup requires independent live and installed session tests.")


def _configure_hardened_pacman_repos(root: Path) -> None:
    # Added 2026-08-03 at direct request before public release. Nothing had
    # ever configured pacman.conf/mirrorlist at all since pacman was staged
    # -- whatever was present was just whatever happened to be in the
    # runtime_root snapshot's own config, unaudited.
    print("\n== Configuring pacman repositories and mirrors ==", flush=True)

    mirrorlist_content = (
        "# Corbett's Hardened Linux default mirrorlist -- curated official Arch\n"
        "# mirrors, HTTPS only, geographically diverse. Generated as a\n"
        "# static starting list; users should run reflector post-install\n"
        "# for mirrors ranked by their own actual location/speed.\n"
        "\n"
        "Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n"
        "Server = https://america.mirror.pkgbuild.com/$repo/os/$arch\n"
        "Server = https://europe.mirror.pkgbuild.com/$repo/os/$arch\n"
        "Server = https://asia.mirror.pkgbuild.com/$repo/os/$arch\n"
        "Server = https://mirrors.kernel.org/archlinux/$repo/os/$arch\n"
    )
    write_text(root / "etc/pacman.d/mirrorlist", mirrorlist_content)

    blackarch_mirrorlist_content = (
        "# BlackArch -- penetration testing / security research tools.\n"
        "# https://blackarch.org -- legitimate, well-established Arch-based\n"
        "# security repository, not affiliated with this project.\n"
        "Server = https://www.blackarch.org/blackarch/$repo/os/$arch\n"
        "Server = https://mirror.cyberbits.eu/blackarch/$repo/os/$arch\n"
    )
    write_text(
        root / "etc/pacman.d/blackarch-mirrorlist",
        blackarch_mirrorlist_content,
    )

    pacman_conf_content = (
        "[options]\n"
        "HoldPkg     = pacman glibc\n"
        "Architecture = auto\n"
        "CheckSpace\n"
        "SigLevel    = Required DatabaseOptional\n"
        "LocalFileSigLevel = Optional\n"
        "ParallelDownloads = 5\n"
        "\n"
        "[core]\n"
        "Include = /etc/pacman.d/mirrorlist\n"
        "\n"
        "[extra]\n"
        "Include = /etc/pacman.d/mirrorlist\n"
        "\n"
        "[multilib]\n"
        "Include = /etc/pacman.d/mirrorlist\n"
        "\n"
        "# BlackArch -- security/pentesting tools, added 2026-08-03.\n"
        "# Verify the signing key before first use:\n"
        "#   curl -O https://blackarch.org/keyring/blackarch-keyring.pkg.tar.xz\n"
        "#   pacman-key --lsign-key <official BlackArch key, verify on blackarch.org>\n"
        "[blackarch]\n"
        "Include = /etc/pacman.d/blackarch-mirrorlist\n"
    )
    write_text(root / "etc/pacman.conf", pacman_conf_content)

    # Write a helper that attempts to enable BlackArch non-interactively.
    # This is best-effort — key verification is a security-sensitive manual
    # step and may require network access/chroot privileges when invoked.
    write_text(
        root / "usr/local/bin/hardened-enable-blackarch",
        _source("runtime/enable-blackarch.bash"),
        0o755,
    )

    print(
        "PACMAN CHECKPOINT: wrote pacman.conf with core/extra/multilib + "
        "BlackArch, and a curated default mirrorlist",
        flush=True,
    )


def _install_live_packages(root: Path, packages: Sequence[str]) -> None:
    owners, versions = _rc4_index(root)
    for pkg in packages:
        if pkg not in versions:
            raise BuildError(f"Missing native live package: {pkg}")
        for rel in LIVE_PACKAGE_BINARIES.get(pkg, ()):
            if owners.get(rel) != pkg or not (root / rel).is_file():
                raise BuildError(f"Missing or misowned {rel}, expected {pkg}")


def _configure_hardened_plymouth(root: Path, artwork_dir: Path) -> None:
    artwork = Path(os.environ.get("HARDENED_PLYMOUTH_ARTWORK", artwork_dir / "boot_logo2.png"))
    if not artwork.is_file():
        raise BuildError(f"Missing CHL Plymouth artwork: {artwork}")
    # SourceForge's full-size screenshot and local PNG have identical decoded pixels.
    if artwork.is_symlink() or hashlib.sha256(artwork.read_bytes()).hexdigest() not in {
            "995515a59df38b3bed330f5fde5e4242a1503f093e6a4035559dd3cd7b8a1eae",
            "c8c7e74e3c7c8781c335b1b71d81db5363290956999db912182004e9a4ced6bb"}:
        raise BuildError("Review changed RC4 Plymouth artwork before building")
    theme = root / "usr/share/plymouth/themes/hardened-arch"
    theme.mkdir(parents=True, exist_ok=True)
    copy_file(artwork, theme / "boot_logo2.png")

    write_text(
        theme / "hardened-arch.plymouth",
        "[Plymouth Theme]\n"
        "Name=Corbett's Hardened Linux\n"
        "Description=Corbett's Hardened Linux custom boot splash\n"
        "ModuleName=script\n"
        "\n"
        "[script]\n"
        "ImageDir=/usr/share/plymouth/themes/hardened-arch\n"
        "ScriptFile=/usr/share/plymouth/themes/"
        "hardened-arch/hardened-arch.script\n",
    )

    write_text(
        theme / "hardened-arch.script",
        "Window.SetBackgroundTopColor(0.0, 0.0, 0.0);\n"
        "Window.SetBackgroundBottomColor(0.0, 0.0, 0.0);\n"
        "\n"
        "logo.image = Image(\"boot_logo2.png\");\n"
        "scale = Math.Min(Window.GetWidth() / logo.image.GetWidth(), Window.GetHeight() / logo.image.GetHeight());\n"
        "logo.image = logo.image.Scale(Math.Int(logo.image.GetWidth() * scale), Math.Int(logo.image.GetHeight() * scale));\n"
        "logo.sprite = Sprite(logo.image);\n"
        "logo.sprite.SetX((Window.GetWidth() - logo.image.GetWidth()) / 2);\n"
        "logo.sprite.SetY((Window.GetHeight() - logo.image.GetHeight()) / 2);\n"
        "progress_bar.original_width = Math.Min(360, Window.GetWidth() * 0.75);\n"
        "progress_bar.height = 6;\n"
        "progress_bar.x = (Window.GetWidth() - progress_bar.original_width) / 2;\n"
        "progress_bar.y = Window.GetHeight() * 0.88;\n"
        "progress_bar.track = Image.Text(\"█\", 0.25, 0.25, 0.25, 1);\n"
        "progress_bar.track_sprite = Sprite(progress_bar.track.Scale(progress_bar.original_width, progress_bar.height));\n"
        "progress_bar.track_sprite.SetX(progress_bar.x);\n"
        "progress_bar.track_sprite.SetY(progress_bar.y);\n"
        "progress_bar.fill = Image.Text(\"█\", 0.9, 0.16, 0.23, 1);\n"
        "progress_bar.fill_sprite = Sprite(progress_bar.fill.Scale(1, progress_bar.height));\n"
        "progress_bar.fill_sprite.SetX(progress_bar.x);\n"
        "progress_bar.fill_sprite.SetY(progress_bar.y);\n"
        "status_text.sprite = Sprite();\n"
        "status_text.sprite.SetX(progress_bar.x);\n"
        "status_text.sprite.SetY(progress_bar.y + progress_bar.height + 10);\n"
        "\n"
        "fun refresh_status_text(message) {\n"
        "    status_text.image = Image.Text("
        "message, 0.7, 0.7, 0.7, 1, \"Sans 9\");\n"
        "    status_text.sprite.SetImage(status_text.image);\n"
        "}\n"
        "\n"
        "fun boot_progress_callback(duration, progress) {\n"
        "    width = progress_bar.original_width * progress;\n"
        "    if (width < 1) {\n"
        "        width = 1;\n"
        "    }\n"
        "    progress_bar.fill_sprite.SetImage(progress_bar.fill.Scale(Math.Int(width), progress_bar.height));\n"
        "    refresh_status_text("
        "\"Starting Corbett's Hardened Linux -- \" "
        "+ Math.Int(progress * 100) + \"%\");\n"
        "}\n"
        "Plymouth.SetBootProgressFunction(boot_progress_callback);\n"
        "\n"
        "fun display_normal_callback() {\n"
        "    refresh_status_text(\"Starting Corbett's Hardened Linux\");\n"
        "}\n"
        "Plymouth.SetDisplayNormalFunction(display_normal_callback);\n"
        "\n"
        "fun quit_callback() {\n"
        "    refresh_status_text(\"Ready\");\n"
        "}\n"
        "Plymouth.SetQuitFunction(quit_callback);\n",
    )

    write_text(
        root / "etc/plymouth/plymouthd.conf",
        "[Daemon]\n"
        "Theme=hardened-arch\n"
        "ShowDelay=0\n"
        "DeviceTimeout=8\n",
    )

    write_text(
        root
        / "usr/local/libexec/hardened-plymouth-start",
        _source("runtime/plymouth-start.sh"),
        0o755,
    )

    write_text(
        root
        / "usr/local/libexec/hardened-plymouth-quit",
        _source("runtime/plymouth-quit.sh"),
        0o755,
    )

    unit_dir = root / "usr/lib/systemd/system"

    write_text(
        unit_dir
        / "hardened-plymouth-start.service",
        "[Unit]\n"
        "Description=Start Corbett's Hardened Linux boot splash\n"
        "DefaultDependencies=no\n"
        "ConditionKernelCommandLine=splash\n"
        "After=systemd-udev-trigger.service\n"
        "Before=basic.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/libexec/"
        "hardened-plymouth-start\n"
        "RemainAfterExit=yes\n"
        "\n"
        "[Install]\n"
        "WantedBy=sysinit.target\n",
    )

    write_text(
        unit_dir
        / "hardened-plymouth-quit.service",
        "[Unit]\n"
        "Description=Quit Corbett's Hardened Linux boot splash "
        "before user interface\n"
        "ConditionKernelCommandLine=splash\n"
        "After=basic.target\n"
        "Before=sddm.service "
        "hardened-installer.service "
        "hardened-update.service "
        "hardened-verify.service "
        "getty@tty1.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/libexec/"
        "hardened-plymouth-quit\n"
        "\n"
        "[Install]\n"
        "WantedBy=graphical.target "
        "hardened-installer.target "
        "hardened-update.target "
        "hardened-verify.target "
        "hardened-recovery.target\n",
    )

    run(
        [
            "systemctl",
            f"--root={root}",
            "enable",
            "hardened-plymouth-start.service",
        ],
        check=False,
    )

    run(
        [
            "systemctl",
            f"--root={root}",
            "enable",
            "hardened-plymouth-quit.service",
        ],
        check=False,
    )


def _stage_hardened_plymouth(
    live_root: Path,
    initramfs_root: Path,
) -> None:
    for tool in ("plymouthd", "plymouth"):
        host_tool = shutil.which(tool)

        if host_tool:
            stage_host_tool(initramfs_root, tool)
            resolved_host_tool = Path(host_tool).resolve()
            if resolved_host_tool.parts[-2] in {"sbin", "bin"}:
                initramfs_compat_path = initramfs_root / "usr/bin" / tool
                if not initramfs_compat_path.exists() and not initramfs_compat_path.is_symlink():
                    copy_file(resolved_host_tool, initramfs_compat_path, 0o755)
            continue

        source_tool = command_in_root(
            live_root,
            tool,
        )

        if source_tool is None:
            raise BuildError(
                "Plymouth tool is missing from host "
                f"and live root: {tool}"
            )

        destination = (
            initramfs_root
            / source_tool.relative_to(live_root)
        )

        copy_file(
            source_tool,
            destination,
            0o755,
        )

        for dependency in ldd_dependencies(
            source_tool
        ):
            copy_path_preserving_links(
                dependency,
                initramfs_root,
            )

    plugin_sources: list[Path] = []

    for relative in (
        Path("usr/lib/plymouth"),
        Path("usr/lib64/plymouth"),
        Path("usr/share/plymouth"),
        Path("etc/plymouth"),
    ):
        source_path = live_root / relative

        if not source_path.exists():
            continue

        if (
            relative.name == "plymouth"
            and "lib" in relative.parts
        ):
            plugin_sources.append(source_path)

        destination = initramfs_root / relative

        if (
            destination.is_symlink()
            or destination.is_file()
        ):
            destination.unlink()

        elif destination.is_dir():
            shutil.rmtree(destination)

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        shutil.copytree(
            source_path,
            destination,
            symlinks=True,
        )

    for plugin_root in plugin_sources:
        for plugin in plugin_root.rglob("*.so"):
            for dependency in ldd_dependencies(
                plugin
            ):
                copy_path_preserving_links(
                    dependency,
                    initramfs_root,
                )

    for required in (
        initramfs_root
        / "usr/bin/plymouthd",

        initramfs_root
        / "usr/bin/plymouth",

        initramfs_root
        / "usr/share/plymouth/themes/"
        "hardened-arch/hardened-arch.plymouth",

        initramfs_root
        / "usr/share/plymouth/themes/"
        "hardened-arch/hardened-arch.script",

        initramfs_root
        / "usr/share/plymouth/themes/"
        "hardened-arch/boot_logo2.png",
    ):
        if not required.exists():
            raise BuildError(
                "live initramfs Plymouth payload "
                f"is missing: {required}"
            )



def _configure_live_sudo(root: Path) -> None:
    """Write only into the disposable merged live root, never the source stage."""
    if root.resolve() != root or root == Path("/"):
        raise BuildError("Invalid live sudo destination")
    sudo_binary = root / "usr/bin/sudo"
    for path in (sudo_binary, root / "etc/sudoers", root / "etc/sudoers.d"):
        if path.resolve() != path or (path.is_file() and path.stat().st_nlink != 1):
            raise BuildError(f"Redirected or multiply linked live sudo path: {path}")
    if not sudo_binary.is_file() or hashlib.sha256(sudo_binary.read_bytes()).hexdigest() != _PAM_PINS["usr/bin/sudo"]:
        raise BuildError("Unrecognized live sudo executable")
    os.chown(sudo_binary, 0, 0)
    sudo_binary.chmod(0o4755)
    _pam_file(root, "usr/bin/sudo")

    sudoers_content = _live_sudoers_text()
    sudoers_path = root / "etc/sudoers"
    write_text(sudoers_path, sudoers_content, 0o440)
    os.chown(sudoers_path, 0, 0)
    sudoers_dir = root / "etc/sudoers.d"
    sudoers_dir.mkdir(parents=True, exist_ok=True)
    os.chown(sudoers_dir, 0, 0)
    sudoers_dir.chmod(0o750)


def _live_sudoers_text() -> str:
    return (
        "## /etc/sudoers -- generated by the Corbett's Hardened Linux build.\n"
        "## Do not edit directly on an installed system; use visudo.\n"
        "Defaults env_reset\n"
        "Defaults mail_badpass\n"
        'Defaults secure_path="/usr/local/sbin:/usr/local/bin:'
        '/usr/sbin:/usr/bin:/sbin:/bin"\n'
        "\n"
        "root ALL=(ALL:ALL) ALL\n"
        "\n"
        "%wheel ALL=(ALL:ALL) ALL\n"
        "\n"
        "#includedir /etc/sudoers.d\n"
    )


def _validate_live_sudoers(root: Path) -> None:
    # Check the final generated policy after the live-only drop-in is removed.
    # The check must never load includes from the build host.
    import re
    sudoers_path = root / "etc/sudoers"
    sudoers_dir = root / "etc/sudoers.d"
    if (root == Path("/") or sudoers_path.resolve() != sudoers_path
            or sudoers_dir.resolve() != sudoers_dir or any(sudoers_dir.iterdir())
            or not re.fullmatch(r"[a-zA-Z0-9/_+.:-]+", str(sudoers_dir))):
        raise BuildError("Unexpected live sudoers path or override")
    if sudoers_path.read_bytes() != _live_sudoers_text().encode():
        raise BuildError("Live sudoers policy changed during staging")
    syntax = _live_sudoers_text().replace("#includedir /etc/sudoers.d",
                                          f"#includedir {sudoers_dir}")
    subprocess.run(["/usr/bin/visudo", "-c", "-f", "-"], text=True, input=syntax, check=True)


def _rc1_package_dirs(root):
    db = root / "var/lib/pacman/local"
    if db.resolve() != db or db.samefile("/var/lib/pacman/local"):
        raise BuildError("Unsafe ALPM directory index")
    result = set()
    for record in db.glob("*/files"):
        if record.resolve() != record or not record.is_file():
            raise BuildError("Redirected ALPM directory list")
        result.update(row[:-1] for row in record.read_text().splitlines()
                      if row.startswith("usr/") and row.endswith("/"))
    if "usr/bin" not in result:
        raise BuildError("Missing ALPM directory inventory")
    return result


def _configure_hardened_wayland_login(root: Path) -> None:
    # Replace the Plasma live session with the audited Xfce stage.
    #
    # The disposable live-root may contain stripped or otherwise transformed
    # KDE files whose bytes differ from the saved KDE install prefix. The
    # saved prefix is therefore used as an explicit path allow-list. Every
    # existing destination is archived and verified before it is removed.
    import filecmp
    import hashlib
    import os
    from pathlib import Path
    import shutil

    print("\n== Preparing clean Xfce live desktop ==", flush=True)

    xfce_stage = Path(
        os.environ.get(
            "HARDENED_XFCE_STAGE",
            "/home/corbett/xfce-source-stage/rootfs",
        )
    ).resolve()

    kde_prefix = Path(
        os.environ.get(
            "HARDENED_KDE_PREFIX",
            "/home/corbett/kde/usr",
        )
    )

    print("XFCE CHECKPOINT: validating source stages", flush=True)

    if not xfce_stage.is_dir():
        raise BuildError(f"Audited Xfce stage is missing: {xfce_stage}")

    if kde_prefix.is_symlink() or not kde_prefix.is_dir():
        raise BuildError(
            "KDE source-install prefix must be a real directory so its exact "
            f"path manifest can be excluded safely: {kde_prefix}"
        )

    resolved_kde_prefix = kde_prefix.resolve()
    if resolved_kde_prefix == Path("/usr") or not str(resolved_kde_prefix).startswith(
        "/home/corbett/kde/"
    ):
        raise BuildError(
            f"Refusing unsafe KDE exclusion prefix: {resolved_kde_prefix}"
        )

    # Check actual provisioned files rather than using old unmanaged payloads as proof.
    for relative in (*_RC4_DESKTOP_OWNERS, "usr/bin/xfconf-query", "usr/bin/xfce4-session",
                     "usr/bin/xfce4-settings-manager", "usr/bin/xfdesktop", "usr/bin/xfwm4",
                     "usr/bin/upower", "usr/share/xsessions/xfce.desktop", "usr/lib/libgtk-layer-shell.so.0",
                     "usr/lib/libwnck-3.so.0", "usr/bin/sudo", "usr/bin/fish", "usr/bin/nano", "usr/lib/libutempter.so.0",
                     "usr/bin/pacman", "usr/lib/libnotify.so.4", "usr/lib/ld-linux-x86-64.so.2",
                     "usr/lib/libz.so.1"):
        if not (root / relative).is_file():
            raise BuildError(f"Required provisioned XFCE component is missing: /{relative}")

    staged_la = list(xfce_stage.rglob("*.la"))
    if staged_la:
        raise BuildError(
            "Audited Xfce stage unexpectedly contains libtool archives: "
            + ", ".join(str(item) for item in staged_la[:10])
        )

    print("XFCE CHECKPOINT: enumerating KDE path allow-list", flush=True)

    source_objects = sorted(
        (
            item
            for item in resolved_kde_prefix.rglob("*")
            if item.is_file() or item.is_symlink()
        ),
        key=lambda item: len(item.parts),
        reverse=True,
    )

    # Preflight the complete mutation set before creating or deleting anything.
    removals: dict[Path, tuple[Path | None, str]] = {}
    matching_files = 0
    transformed_files = 0

    for source in source_objects:
        relative = source.relative_to(resolved_kde_prefix)
        destination = root / "usr" / relative

        if not os.path.lexists(destination):
            continue

        if destination.is_dir() and not destination.is_symlink():
            raise BuildError(
                "KDE path allow-list resolves to a directory where a file or "
                f"symlink was expected: {destination}"
            )

        if not destination.is_file() and not destination.is_symlink():
            raise BuildError(
                f"Refusing to remove unsupported filesystem object: {destination}"
            )

        identical = False
        if source.is_symlink() and destination.is_symlink():
            identical = os.readlink(source) == os.readlink(destination)
        elif (
            source.is_file()
            and not source.is_symlink()
            and destination.is_file()
            and not destination.is_symlink()
        ):
            identical = filecmp.cmp(source, destination, shallow=False)

        if identical:
            matching_files += 1
            reason = "byte-identical-or-same-link"
        else:
            transformed_files += 1
            reason = "path-allowlisted-transformed-copy"

        removals[destination] = (source, reason)

    stale_files = (
        "usr/bin/startplasma-wayland",
        "usr/bin/startplasma-x11",
        "usr/bin/plasmashell",
        "usr/bin/kwin_wayland",
        "usr/bin/kwin_x11",
        "usr/share/wayland-sessions/plasma.desktop",
        "usr/share/xsessions/plasma.desktop",
        "usr/share/xsessions/plasmax11.desktop",
        # 10-hardened-live.conf is intentionally kept: it configures
        # accessibility/theme settings for SDDM itself, not Plasma, and SDDM
        # remains the active display manager for this build.
        "etc/sddm.conf.d/20-hardened-wayland.conf",
        "etc/sddm.conf.d/20-plasma-x11.conf",
        "var/lib/sddm/state.conf",
        "home/hardened/.config/kwinrc",
        "home/hardened/.config/plasmashellrc",
        "home/hardened/.config/plasma-org.kde.plasma.desktop-appletsrc",
        "home/hardened/.config/kdeglobals",
        "home/hardened/.config/kscreenlockerrc",
        "home/hardened/.config/ksmserverrc",
        "home/hardened/.config/startkderc",
        # Found via manual inspection on 2026-07-31: home-directory KDE config
        # files are only ever removed if explicitly listed here -- the
        # automatic byte-comparison exclusion above only scans paths under
        # /usr, never /home. These two were missing entirely.
        "home/hardened/.config/kaccessrc",
        "home/hardened/.config/kglobalshortcutsrc",
        "home/hardened/.config/kglobalshortcutsrc.notify",
        "home/hardened/.config/kcminputrc",
        "home/hardened/.config/kxkbrc",
    )

    for relative in stale_files:
        destination = root / relative
        if not os.path.lexists(destination):
            continue
        if destination.is_dir() and not destination.is_symlink():
            raise BuildError(
                f"Refusing to remove unexpected directory at stale Plasma path: {destination}"
            )
        if not destination.is_file() and not destination.is_symlink():
            raise BuildError(
                f"Refusing to remove unsupported stale Plasma object: {destination}"
            )
        removals.setdefault(destination, (None, "explicit-stale-plasma-path"))

    compatibility = root / "home/corbett/kde/usr"
    if compatibility.is_symlink():
        removals.setdefault(
            compatibility,
            (None, "explicit-kde-prefix-compatibility-link"),
        )
    elif compatibility.exists():
        raise BuildError(
            "KDE compatibility path exists but is not a symlink: "
            f"{compatibility}"
        )

    # Protect deliberately-added standalone applications and their runtime
    # dependencies from this exclusion pass. These were pulled in on purpose
    # via pacman/system-stage as standalone components, not inherited from
    # the archived KDE prefix -- but several (Kate, KMag, Dolphin, pacman,
    # the KF6/Qt6 libraries, Breeze icons/theme) may exist at the same
    # relative path in that prefix too, since the original KDE build had its
    # own copies. Without this filter the path-overlap comparison above
    # would remove them as if they were leftover KDE cruft. This filter was
    # present in an earlier build script lineage and is being restored here
    # after being found missing on 2026-08-02.
    protected_prefixes = (
        "usr/bin/kate",
        "usr/bin/kwrite",
        "usr/bin/kmag",
        "usr/bin/dolphin",
        "usr/bin/magnus",
        "usr/bin/pacman",
        "usr/bin/firefox",
        "usr/bin/chromium",
        "usr/bin/konsole",
        "usr/bin/fish",
        "usr/bin/nano",
        "usr/bin/zsh",
        "usr/bin/snapper",
        "usr/bin/snapperd",
        "usr/lib/libKF6",
        "usr/lib/libdolphin",
        "usr/lib/libkateprivate",
        "usr/lib/libalpm",
        "usr/lib/libsnapper",
        "usr/lib/libvte",
        "usr/lib/libutempter",
        "usr/lib/firefox",
        "usr/lib/chromium",
        "usr/lib/qt6",
        "usr/lib/libQt6",
        "usr/lib/systemd/system/snapper-",
        "usr/share/kf6",
        "usr/share/kxmlgui6",
        "usr/share/icons/breeze",
        "usr/share/themes/Breeze",
        "usr/share/applications/firefox.desktop",
        "usr/share/applications/chromium.desktop",
        "usr/share/applications/org.kde.konsole.desktop",
        "usr/share/backgrounds/hardened",
        "usr/share/pixmaps/hardened-start.png",
        "usr/share/icons/hicolor/48x48/apps/hardened-start.png",
        "usr/share/icons/hicolor/64x64/apps/hardened-start.png",
        "usr/share/icons/hicolor/128x128/apps/hardened-start.png",
        "usr/share/icons/hicolor/256x256/apps/hardened-start.png",
        "etc/skel",
        "etc/fish",
        "etc/zsh",
        "etc/shells",
    )
    registered, _ = _rc4_index(root)
    protected_hits = [
        dest for dest in removals
        if str(dest.relative_to(root)) in registered or any(str(dest.relative_to(root)).startswith(p) for p in protected_prefixes)
    ]
    for dest in protected_hits:
        del removals[dest]
    if protected_hits:
        print(
            f"XFCE CHECKPOINT: protected {len(protected_hits)} paths from "
            "KDE exclusion (standalone apps, browsers, shell tooling, "
            "desktop layout)",
            flush=True,
        )

    print(
        "XFCE CHECKPOINT: preflight complete "
        f"allowlisted={len(removals)} "
        f"identical={matching_files} transformed={transformed_files}",
        flush=True,
    )

    backup_root = root.parent / "xfce-kde-exclusion-backup"
    if backup_root.exists() or backup_root.is_symlink():
        raise BuildError(
            f"Refusing to overwrite an existing KDE exclusion backup: {backup_root}"
        )

    backup_root.mkdir(parents=True, mode=0o700)
    manifest_lines = [
        "# Corbett's Hardened Linux Xfce candidate KDE/Plasma exclusion backup",
        f"# live_root={root}",
        f"# kde_prefix={resolved_kde_prefix}",
        f"# entries={len(removals)}",
    ]

    print(
        f"XFCE CHECKPOINT: archiving {len(removals)} candidate paths",
        flush=True,
    )

    for destination, (source, reason) in sorted(
        removals.items(),
        key=lambda item: str(item[0]),
    ):
        relative = destination.relative_to(root)
        backup = backup_root / relative
        backup.parent.mkdir(parents=True, exist_ok=True)

        if destination.is_symlink():
            link_target = os.readlink(destination)
            os.symlink(link_target, backup)
            if not backup.is_symlink() or os.readlink(backup) != link_target:
                raise BuildError(f"Failed to verify archived symlink: {backup}")
            descriptor = f"symlink={link_target}"
        else:
            shutil.copy2(destination, backup, follow_symlinks=False)
            if not filecmp.cmp(destination, backup, shallow=False):
                raise BuildError(f"Failed to verify archived file: {backup}")
            digest = hashlib.sha512()
            with backup.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            descriptor = f"sha512={digest.hexdigest()}"

        source_text = str(source) if source is not None else "-"
        manifest_lines.append(
            f"{relative}\t{reason}\t{descriptor}\tsource={source_text}"
        )

    write_text(
        backup_root / "EXCLUSION-MANIFEST.txt",
        "\n".join(manifest_lines) + "\n",
        0o600,
    )

    print("XFCE CHECKPOINT: backup verified; removing candidate paths", flush=True)

    for destination in sorted(
        removals,
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        destination.unlink()

    remaining_removed_paths = [
        str(destination)
        for destination in removals
        if os.path.lexists(destination)
    ]
    if remaining_removed_paths:
        raise BuildError(
            "KDE/Plasma candidate paths remained after exclusion:\n  "
            + "\n  ".join(remaining_removed_paths[:40])
        )

    source_directories = sorted(
        (
            item
            for item in resolved_kde_prefix.rglob("*")
            if item.is_dir() and not item.is_symlink()
        ),
        key=lambda item: len(item.parts),
        reverse=True,
    )

    # _rc4_index indexes non-directories only. Protect empty ALPM
    # directories independently so KDE exclusions cannot break pacman -Qk.
    package_dirs = _rc1_package_dirs(root)
    for source_dir in source_directories:
        destination_dir = root / "usr" / source_dir.relative_to(resolved_kde_prefix)
        if str(destination_dir.relative_to(root)) in package_dirs or destination_dir.resolve() != destination_dir:
            continue
        try:
            destination_dir.rmdir()
        except (FileNotFoundError, OSError):
            pass

    print("XFCE CHECKPOINT: overlaying audited Xfce stage", flush=True)

    _rc4_rsync(root, xfce_stage, registered, overlay=True)

    _configure_live_sudo(root)

    wayland_session = root / "usr/share/wayland-sessions/xfce-wayland.desktop"
    if "usr/share/wayland-sessions/xfce-wayland.desktop" in registered:
        raise BuildError("Provide an X11 XFCE package without the Wayland session")
    if wayland_session.is_file() or wayland_session.is_symlink():
        wayland_session.unlink()

    write_text(
        root / "etc/sddm.conf.d/30-hardened-xfce-session.conf",
        "[Autologin]\n"
        "User=hardened\n"
        "Session=xfce\n"
        "Relogin=false\n",
    )

    # Only the designated live user can use SDDM autologin. Retain shell,
    # account and session checks without requesting a live password.
    write_text(
        root / "etc/pam.d/sddm-autologin",
        "#%PAM-1.0\n"
        "auth requisite pam_nologin.so\n"
        "auth requisite pam_succeed_if.so user = hardened\n"
        "auth required pam_shells.so\n"
        "account include system-login\n"
        "password include system-login\n"
        "session include system-login\n"
        "session optional pam_keyinit.so force revoke\n",
    )

    write_text(
        root / "var/lib/AccountsService/users/hardened",
        "[User]\n"
        "Session=xfce\n"
        "XSession=xfce\n"
        "SystemAccount=false\n",
        0o644,
    )

    write_text(
        root / "home/hardened/.dmrc",
        "[Desktop]\n"
        "Session=xfce\n",
        0o644,
    )

    print(f"KDE/PLASMA CANDIDATE PATHS EXCLUDED: {len(removals)}", flush=True)
    print(f"KDE/PLASMA EXCLUSION BACKUP: {backup_root}", flush=True)
    print(f"XFCE STAGE OVERLAY: {xfce_stage}", flush=True)
    print("XFCE SESSION: X11 (xfce.desktop)", flush=True)




def _repair_hardened_wayland_runtime(root: Path) -> None:
    # Finalize and verify the Xfce/SDDM runtime after live-root assembly.
    # SDDM is the active display manager for XFCE.
    import os

    print("\n== Finalizing Xfce/SDDM runtime ==", flush=True)

    required = (
        root / "usr/bin/startxfce4",
        root / "usr/bin/xfce4-session",
        root / "usr/bin/xfce4-panel",
        root / "usr/bin/xfdesktop",
        root / "usr/bin/xfwm4",
        root / "usr/share/xsessions/xfce.desktop",
        root / "usr/lib/systemd/system/sddm.service",
    )

    for item in required:
        if not item.exists():
            raise BuildError(f"Required Xfce/SDDM runtime file is missing: {item}")

    forbidden_exact = (
        root / "usr/bin/startplasma-wayland",
        root / "usr/bin/startplasma-x11",
        root / "usr/bin/plasmashell",
        root / "usr/bin/kwin_wayland",
        root / "usr/bin/kwin_x11",
        root / "usr/share/wayland-sessions/plasma.desktop",
        root / "usr/share/xsessions/plasma.desktop",
        root / "usr/share/xsessions/plasmax11.desktop",
    )

    remaining = [str(item) for item in forbidden_exact if os.path.lexists(item)]
    if remaining:
        raise BuildError(
            "Plasma runtime paths remain in the Xfce candidate:\n  "
            + "\n  ".join(remaining)
        )

    dm_link = root / "etc/systemd/system/display-manager.service"
    dm_link.parent.mkdir(parents=True, exist_ok=True)

    if dm_link.is_symlink() or dm_link.is_file():
        dm_link.unlink()
    elif dm_link.exists():
        raise BuildError(
            f"Display-manager alias exists but is not a file/symlink: {dm_link}"
        )

    dm_link.symlink_to("/usr/lib/systemd/system/sddm.service")

    # Remove a stale GDM enablement link only in the disposable live root.
    gdm_symlink = root / "etc/systemd/system/multi-user.target.wants/gdm.service"
    if gdm_symlink.is_symlink() or gdm_symlink.is_file():
        gdm_symlink.unlink()

    write_text(
        root / "var/lib/AccountsService/users/hardened",
        "[User]\n"
        "Session=xfce\n"
        "XSession=xfce\n"
        "SystemAccount=false\n",
        0o644,
    )

    write_text(
        root / "home/hardened/.dmrc",
        "[Desktop]\n"
        "Session=xfce\n",
        0o644,
    )

    # Regenerate every merged/compiled metadata cache now that KDE files have
    # been excluded. These caches (glib schemas, desktop database, mime
    # database, icon theme cache) are single compiled blobs built by scanning
    # whatever source files were present at generation time; removing the
    # source .xml/.desktop files afterward does not retroactively purge
    # already-baked entries from the compiled cache. Left stale, they can
    # carry KDE-era GSettings/session metadata forward into an XFCE-only
    # build silently. Failures here are non-fatal (some caches may not exist
    # in a minimal build) but every attempt is logged.
    print("XFCE CHECKPOINT: regenerating metadata caches post-KDE-exclusion", flush=True)
    cache_regen_commands = (
        ["find", "/usr/share/glib-2.0/schemas", "-name", "gschemas.compiled", "-delete"],
        ["glib-compile-schemas", "/usr/share/glib-2.0/schemas"],
        ["update-desktop-database", "/usr/share/applications"],
        ["update-mime-database", "/usr/share/mime"],
        ["gtk-update-icon-cache", "-f", "/usr/share/icons/hicolor"],
    )
    for command in cache_regen_commands:
        run(["chroot", str(root), *command], check=False)

    print("DISPLAY MANAGER: SDDM (alpha)", flush=True)
    print("DISPLAY MANAGER: SDDM selected for XFCE", flush=True)
    print("DEFAULT LIVE SESSION: Xfce X11", flush=True)
    print("PLASMA RUNTIME AUDIT: ABSENT", flush=True)



def _configure_hardened_drm_trace(root: Path, release_channel: str) -> None:
    if release_channel == "stable":
        print(
            f"DRM/SESSION TRACE: skipped (release_channel={release_channel!r}, "
            "diagnostic tooling is alpha/beta only)",
            flush=True,
        )
        return

    write_text(
        root / "usr/local/libexec/hardened-drm-trace",
        DRM_TRACE_SCRIPT,
        0o755,
    )

    print("DRM trace enabled. XFCE session executable remains package-owned.", flush=True)


def _strip_stray_developer_content(paths: BuildPaths) -> None:
    # Extracted 2026-08-03 into its own function so it can be called
    # BOTH right after the base runtime_root copy AND again after the
    # XFCE stage overlay. Found via a real report: xfce-source-stage
    # itself was found to contain stray /home/corbett/kde/... content
    # from earlier in this project's staging history, which the
    # overlay rsync re-introduces AFTER the first cleanup pass already
    # ran -- so a single early-only cleanup was insufficient.
    live_home = paths.live_root / "home"
    if live_home.is_dir():
        allowed_home_dirs = {"hardened"}
        stray_dirs = [
            entry for entry in live_home.iterdir()
            if entry.is_dir() and entry.name not in allowed_home_dirs
        ]
        for stray in stray_dirs:
            print(
                f"XFCE CHECKPOINT: removing stray developer home directory "
                f"inherited from runtime_root snapshot: {stray}",
                flush=True,
            )
            if stray.is_symlink():
                stray.unlink()
            else:
                shutil.rmtree(stray)

        remaining = sorted(p.name for p in live_home.iterdir() if p.is_dir())
        if remaining and remaining != ["hardened"]:
            raise BuildError(
                "Live root /home still contains unexpected entries after "
                f"stray-home cleanup: {remaining}. This build must only "
                "ever ship the hardened account's home directory."
            )
        print(
            f"XFCE CHECKPOINT: /home verified clean, contains only: {remaining}",
            flush=True,
        )

    # Found via a real question on 2026-08-03: the stray-home cleanup above
    # only ever removed the directory. The actual account definitions
    # (/etc/passwd, /etc/shadow, /etc/group) for the real developer's
    # username were never touched -- the same runtime_root snapshot that
    # contained the stray home directory also contains a real user/group
    # entry for it (uid/gid 1000 in this case), and that carries through
    # into every build. This shows up anywhere the system displays account
    # info: `id`, file ownership listings, user-switcher prompts, etc.
    # Confirmed via the live system's own account listing showing a real
    # developer username as both a UID and GID entry alongside "hardened".
    print("\n== Removing stray developer account entries ==", flush=True)

    expected_accounts = {"root", "hardened"}
    system_service_prefixes = (
        "systemd-", "dbus", "polkitd", "colord", "geoclue", "tss",
        "saned", "utmp", "nobody", "sync", "shutdown", "halt", "mail",
        "ftp", "http", "uuidd", "dhcpcd", "avahi", "rtkit", "pipewire",
        "sddm",
    )

    def _is_expected_account(name: str) -> bool:
        if name in expected_accounts:
            return True
        return any(name.startswith(prefix) for prefix in system_service_prefixes)

    passwd_file = paths.live_root / "etc/passwd"
    group_file = paths.live_root / "etc/group"
    shadow_file = paths.live_root / "etc/shadow"

    stray_usernames: set[str] = set()

    if passwd_file.exists():
        lines = passwd_file.read_text().splitlines()
        kept_lines = []
        for line in lines:
            if not line.strip():
                continue
            name = line.split(":", 1)[0]
            uid_field = line.split(":")[2] if line.count(":") >= 2 else ""
            try:
                uid = int(uid_field)
            except ValueError:
                uid = None
            # Only ever consider real human-range accounts (uid >= 1000,
            # matching standard Arch convention) for removal. System/
            # service accounts below that range are never touched here.
            # Found via a real build failure on 2026-08-03: "nobody" (a
            # legitimate, universal system account) traditionally sits at
            # UID 65534, specifically chosen to be outside the normal
            # human account range -- but this check originally had no
            # upper bound, so uid >= 1000 incorrectly caught it as if it
            # were a real developer account. Bounded to the standard
            # human-account range (1000-59999) to fix this correctly,
            # plus "nobody" is now also explicitly allow-listed as
            # defense in depth.
            if (
                uid is not None
                and 1000 <= uid < 60000
                and not _is_expected_account(name)
            ):
                stray_usernames.add(name)
                print(f"XFCE CHECKPOINT: removing stray account: {name} (uid {uid})", flush=True)
                continue
            kept_lines.append(line)
        passwd_file.write_text("\n".join(kept_lines) + "\n")

    if shadow_file.exists() and stray_usernames:
        lines = shadow_file.read_text().splitlines()
        kept_lines = [
            line for line in lines
            if line.strip() and line.split(":", 1)[0] not in stray_usernames
        ]
        shadow_file.write_text("\n".join(kept_lines) + "\n")

    if group_file.exists() and stray_usernames:
        lines = group_file.read_text().splitlines()
        kept_lines = [
            line for line in lines
            if not (line.strip() and line.split(":", 1)[0] in stray_usernames)
        ]
        group_file.write_text("\n".join(kept_lines) + "\n")

    if passwd_file.exists():
        remaining_human = {
            line.split(":", 1)[0]
            for line in passwd_file.read_text().splitlines()
            if line.strip() and line.count(":") >= 2
            and line.split(":")[2].isdigit()
            and 1000 <= int(line.split(":")[2]) < 60000
        }
        unexpected_human = {
            name for name in remaining_human
            if not _is_expected_account(name)
        }
        if unexpected_human:
            raise BuildError(
                "Unexpected non-service accounts remain in /etc/passwd "
                f"after stray-account cleanup: {unexpected_human}. This "
                "build must never ship a real developer's account."
            )
        print(
            f"XFCE CHECKPOINT: account list verified clean, human-range "
            f"accounts present: {sorted(remaining_human)}",
            flush=True,
        )


def _rc1_sbin(root, files):
    """Restore only the registered link from the already authenticated native archive."""
    import gzip
    name = "filesystem-2025.10.12-1"
    packages = [p for p in files if p.name == name + "-any.pkg.tar.zst"]
    link = root / "usr/sbin"
    rec = root / "var/lib/pacman/local" / name
    if (len(packages) != 1 or rec.resolve() != rec or link.parent.resolve() != link.parent
            or (root / "usr/bin").resolve() != root / "usr/bin" or not (root / "usr/bin").is_dir()
            or os.path.lexists(link) or not (rec / "mtree").is_file() or (rec / "mtree").is_symlink()):
        raise BuildError("Unsafe filesystem link input")
    archive = packages[0]
    if (archive.resolve() != archive or hashlib.sha256(archive.read_bytes()).hexdigest() !=
            "6b6c3fee7432204840d3b6afc9bc1a68c28f591a47fb220071715c40cca956df"):
        raise BuildError("Unexpected filesystem package")
    data = gzip.decompress(subprocess.check_output(["bsdtar", "-xOf", archive, ".MTREE"]))
    if (gzip.decompress((rec / "mtree").read_bytes()) != data or
            dict(_rc4_mtree(data))["usr/sbin"].get("link") != "bin"):
        raise BuildError("Mismatch between filesystem package and registered link")
    run(["bsdtar", "-xkpf", archive, "-C", root, "usr/sbin"])
    if not link.is_symlink() or os.readlink(link) != "bin" or (link.lstat().st_uid, link.lstat().st_gid) != (0, 0):
        raise BuildError("Invalid filesystem usr/sbin link")


# === Live root assembly, validation and overlays ===
def prepare_live_root(paths: BuildPaths, cfg: BuildConfig, kver: str) -> bytes:



    print("\n== Preparing live root ==")
    paths.live_root.mkdir(parents=True, exist_ok=True)
    if paths.live_root.resolve() != paths.live_root or any(paths.live_root.iterdir()):
        raise BuildError("RC4 requires a fresh empty live root")
    xfce = Path(os.environ.get("HARDENED_XFCE_STAGE", "/home/corbett/xfce-source-stage/rootfs")).resolve()
    files, _ = _native_bundle(_NATIVE_DIR, kver, _NATIVE_PIN)
    common, owned = _rc4_live_plan(paths.runtime_root, xfce, files)
    _rc4_rsync(paths.live_root, paths.runtime_root, owned)
    _rc1_sbin(paths.live_root, files)
    _chl_alpm_install(paths.live_root, common, paths.kernel_artifacts / f"initramfs-{kver}.img.zst")
    _rc1_restrict_shadow(paths.live_root)

    # Found via a real question on 2026-08-03: runtime_root is a snapshot of
    # an actual live development system, not a blank template. That means
    # the real developer's home directory -- complete with whatever build
    # staging trees happened to be sitting in it at snapshot time -- comes
    # along for the ride on every single build, unless it is explicitly
    # stripped out. Only one narrow symlink under home/corbett/kde/usr was
    # ever being checked; the rest of home/corbett (including entire
    # xfce-source-stage copies) was never touched at all. This build must
    # never ship a real developer's username or their build artifacts.
    _strip_stray_developer_content(paths)

    print("\n== Staging universal GPU modules and firmware ==")

    # Do not overlay host firmware or raw modules over ALPM-owned payloads.
    modules_dst = paths.live_root / "usr/lib/modules" / kver
    if not modules_dst.is_dir() or not (paths.live_root / "usr/lib/firmware").is_dir():
        raise BuildError("Signed matching modules and firmware packages required")

    depmod = shutil.which("depmod")
    if not depmod:
        raise BuildError("depmod is required to index the staged GPU modules")
    run([depmod, "-b", paths.live_root, kver])

    config_repo = cfg.repo_url or "__REPO_PLACEHOLDER__"
    write_text(
        paths.live_root / "etc/hardened-arch/update.conf",
        f"MANIFEST_URL={shlex.quote(config_repo)}\n",
        0o600,
    )
    expected_pin, optional = _stage_native(paths.live_root, kver)
    archives, docs = optional
    dev_key = Path(__file__).resolve().parents[2] / "keys/chl-development.asc"
    if dev_key.resolve() != dev_key or not dev_key.is_file():
        raise BuildError("Missing or redirected CHL development public key")
    key_data = dev_key.read_bytes()
    if hashlib.sha256(key_data).hexdigest() != "5639e5897e659ea3606f57401d8d9049ecd164c94ae1014f5ccf92282b6877a2":
        raise BuildError("Unreviewed CHL development public key")
    installer = _render_installer(kver, expected_pin, archives, docs, key_data)
    updater = UPDATE_SCRIPT
    write_text(paths.live_root / "usr/local/sbin/hardened-install", installer, 0o755)
    write_text(paths.live_root / "usr/local/sbin/hardened-update", updater, 0o755)
    write_text(paths.live_root / "usr/local/sbin/hardened-verify", VERIFY_SCRIPT, 0o755)
    systemd_units(paths.live_root)

    # Live systems must not attempt to mount a previously configured physical root.
    write_text(paths.live_root / "etc/fstab", "# Populated by the disk installer.\n")
    machine_id = paths.live_root / "etc/machine-id"
    if machine_id.exists() or machine_id.is_symlink():
        machine_id.unlink()
    machine_id.touch(mode=0o444)

    for name in LIVE_TOOLS:
        if not command_in_root(paths.live_root, name):
            raise BuildError(f"Missing package provider for installer utility {name}")
    if not (paths.live_root / "etc/ssl/certs/ca-certificates.crt").is_file():
        raise BuildError("Missing native CA trust bundle")

    _configure_hardened_wayland_login(paths.live_root)

    # Second pass, after the XFCE stage overlay: xfce-source-stage itself
    # was found to contain stray developer content from earlier in this
    # project's staging history, which the overlay reintroduces after the
    # first cleanup pass already ran. See _strip_stray_developer_content.
    _strip_stray_developer_content(paths)

    # Require signed-package privilege metadata. Never add privilege to an
    # arbitrary file by name. The native transaction supplies these binaries.
    setuid_required_binaries = (
        "usr/bin/sudo",
        "usr/bin/chsh",
        "usr/bin/mount",
        "usr/bin/passwd",
        "usr/bin/su",
        "usr/bin/umount",
        "usr/bin/chfn",
        "usr/bin/newgrp",
        "usr/bin/gpasswd",
    )
    owners, versions = _rc4_index(paths.live_root)
    for relative in setuid_required_binaries:
        candidate = paths.live_root / relative
        provider = ("sudo" if relative == "usr/bin/sudo" else "shadow" if
                    relative in ("usr/bin/passwd", "usr/bin/gpasswd") else "util-linux")
        if owners.get(relative) != provider or candidate.resolve() != candidate or not candidate.is_file():
            raise BuildError("Missing authorized live helper: " + relative)
        meta = candidate.lstat()
        if (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (0, 0, 0o4755):
            raise BuildError("Missing package-provided privilege: " + relative)
    print("Verified privileged live helpers without adding privilege", flush=True)

    _repair_hardened_wayland_runtime(paths.live_root)
    _configure_hardened_drm_trace(paths.live_root, cfg.release_channel)

    drm_trace_script_path = paths.live_root / "usr/local/libexec/hardened-drm-trace"
    if cfg.release_channel == "stable":
        if drm_trace_script_path.exists():
            raise BuildError(
                "DRM trace script exists on a stable-channel build; it should "
                "have been skipped entirely. _configure_hardened_drm_trace "
                "wrote something it should not have for this release channel."
            )
    else:
        if not drm_trace_script_path.exists():
            raise BuildError(
                "hardened-drm-trace script is missing after "
                "_configure_hardened_drm_trace ran for a non-stable release "
                "channel. It should always be written for alpha/beta builds; "
                "something is silently failing before or during that write."
            )

    _configure_hardened_pacman_repos(paths.live_root)
    _check_pacman_runtime(paths.live_root)
    _install_live_packages(paths.live_root, LIVE_PACKAGES)
    _rc4_pam_guard(paths.live_root, create=True)
    # Set the live shell only after the signed Fish package is present.
    _configure_hardened_live_desktop(paths.live_root, cfg.public_build)
    release = os_release(cfg.version, cfg.repo_url)
    write_text(paths.live_root / "usr/lib/os-release", release)
    etc_release = paths.live_root / "etc/os-release"
    if etc_release.exists() or etc_release.is_symlink():
        etc_release.unlink()
    etc_release.parent.mkdir(parents=True, exist_ok=True)
    os.symlink("../usr/lib/os-release", etc_release)
    write_text(paths.live_root / "etc/hardened-arch-release", cfg.version + "\n")


    for required_pacman_file in (
        "etc/pacman.conf",
        "etc/pacman.d/mirrorlist",
        "etc/pacman.d/blackarch-mirrorlist",
    ):
        candidate = paths.live_root / required_pacman_file
        if not candidate.exists():
            raise BuildError(
                f"Required pacman repo config is missing after "
                f"_configure_hardened_pacman_repos ran: {candidate}"
            )

    _configure_hardened_plymouth(paths.live_root, paths.home / "CHL_Boot_Assets")

    # Prepare graphical live boot and networking. Failures are non-fatal because
    # some custom roots use alternate unit names.
    run(["systemctl", f"--root={paths.live_root}", "set-default", "graphical.target"], check=False)
    run(
        ["systemctl", f"--root={paths.live_root}", "enable", "sddm.service"],
        check=False,
    )
    if (paths.live_root / "usr/local/libexec/hardened-drm-trace").exists():
        # systemctl --root= enable proved unreliable here for reasons not yet
        # understood (unit and script both exist, but no wants symlink was
        # ever created). Creating the symlink directly is deterministic and
        # matches the same approach already used for display-manager.service
        # in _repair_hardened_wayland_runtime, rather than trusting a
        # subprocess call's side effect in an offline --root context.
        wants_dir = paths.live_root / "usr/lib/systemd/system/graphical.target.wants"
        wants_dir.mkdir(parents=True, exist_ok=True)
        drm_trace_link = wants_dir / "hardened-drm-trace.service"
        if drm_trace_link.is_symlink() or drm_trace_link.exists():
            drm_trace_link.unlink()
        drm_trace_link.symlink_to("../hardened-drm-trace.service")
        if not drm_trace_link.is_symlink():
            raise BuildError(
                f"Failed to create hardened-drm-trace.service wants symlink: {drm_trace_link}"
            )
        target = paths.live_root / "usr/lib/systemd/system/hardened-drm-trace.service"
        if not target.exists():
            raise BuildError(
                f"hardened-drm-trace.service wants symlink points at a missing unit: {target}"
            )
    for unit in (
        "systemd-networkd.service",
        "systemd-resolved.service",
    ):
        run(
            ["systemctl", f"--root={paths.live_root}", "enable", unit],
            check=True,
        )
        run(["systemctl", f"--root={paths.live_root}", "is-enabled", "--quiet", unit], check=True)
    if (paths.live_root / "usr/lib/systemd/system/systemd-resolved.service").exists():
        resolv = paths.live_root / "etc/resolv.conf"
        if resolv.exists() or resolv.is_symlink():
            resolv.unlink()
        os.symlink("../run/systemd/resolve/stub-resolv.conf", resolv)

    # Syntax-check scripts before packing them.
    # Parse target scripts without running them. No shell interprets host build commands.
    _validate_installer((paths.live_root / "usr/local/sbin/hardened-install").read_text())
    run(["/usr/bin/bash", "-n", paths.live_root / "usr/local/sbin/hardened-update"], env={"PATH": "/usr/bin:/bin"})
    run(["/usr/bin/bash", "-n", paths.live_root / "usr/local/sbin/hardened-verify"], env={"PATH": "/usr/bin:/bin"})
    if (paths.live_root / "usr/local/libexec/hardened-drm-trace").exists():
        run(["/usr/bin/bash", "-n", paths.live_root / "usr/local/libexec/hardened-drm-trace"], env={"PATH": "/usr/bin:/bin"})
    if os.path.lexists(paths.live_root / "usr/bin/startxfce4.real"):
        raise BuildError("Unreviewed XFCE session wrapper")
    expected = installer.encode("utf-8")
    _check_installer_copy(paths.live_root, expected)
    return expected


# === Early boot image assembly ===
def _pack_live_initramfs(root: Path, output: Path) -> None:
    """Stream NUL-delimited names into newc and zstd without a shell or staging archive."""
    # Fix: preserve pipefail for every producer. Close each parent copy of a
    # pipe immediately so a downstream error cannot leave a producer blocked.
    commands = (["find", ".", "-print0"],
                ["cpio", "--null", "-o", "--format=newc", "--owner=0:0"],
                ["zstd", "-T2", "-19", "-c"])
    with output.open("xb") as archive:
        with subprocess.Popen(commands[0], cwd=root, stdout=subprocess.PIPE) as names:
            try:
                writer = subprocess.Popen(commands[1], cwd=root, stdin=names.stdout,
                                          stdout=subprocess.PIPE)
            finally:
                names.stdout.close()
            with writer:
                try:
                    packed = subprocess.run(commands[2], cwd=root, stdin=writer.stdout,
                                            stdout=archive, check=False)
                finally:
                    writer.stdout.close()
    statuses = (names.returncode, writer.returncode, packed.returncode)
    errors = [f"{cmd[0]} exited {code}" for cmd, code in zip(commands, statuses) if code]
    if errors:
        raise BuildError("Initramfs pipeline failed: " + ", ".join(errors))




def _live_init(volume_label: str, channel: str) -> str:
    """Render the Toybox-only first boot stage. Python is unavailable before switch_root."""
    # Fix: keep stable release rescue behavior independent of changes to
    # indentation or quoting in the guest shell template.
    stable = channel == "stable"
    handoff = ("# Pre-handoff rescue shell is disabled for stable releases."
               if stable else _source("runtime/debug-handoff.sh.in").removesuffix("\n"))
    init = (LIVE_INIT.replace("__ISO_LABEL__", volume_label)
            .replace("__DEBUG_ENABLED__", "0" if stable else "1")
            .replace("__DEBUG_HANDOFF__", handoff))
    if stable and ("exec sh" in init or "DEBUG_SHELL=1" in init):
        raise BuildError("Stable live initramfs still contains a rescue shell path")
    return init


def prepare_live_initramfs(paths: BuildPaths, cfg: BuildConfig) -> None:
    print("\n== Building live initramfs ==")
    base = paths.initramfs_stage / "initramfs"
    if not base.is_dir():
        raise BuildError(f"Initramfs source tree not found: {base}")
    run(["rsync", "-aHAX", "--delete", f"{base}/", f"{paths.initramfs_root}/"])
    _stage_hardened_plymouth(paths.live_root, paths.initramfs_root)
    ensure_toybox_applets(paths.initramfs_root)
    init_script = _live_init(cfg.volume_label, cfg.release_channel)
    write_text(paths.initramfs_root / "init", init_script, 0o755)
    run(["/usr/bin/sh", "-n", paths.initramfs_root / "init"], env={"PATH": "/usr/bin:/bin"})

    _pack_live_initramfs(paths.initramfs_root, paths.live_initrd)
    run(["zstd", "-t", paths.live_initrd])


def copy_theme(theme_src: Path, dst: Path) -> None:
    if not theme_src.is_dir():
        raise BuildError(f"Theme directory not found: {theme_src}")
    shutil.copytree(theme_src, dst, symlinks=True, dirs_exist_ok=True)



def limine_config(kver: str, label: str) -> str:
    kernel_path = f"boot():/EFI/Linux/vmlinuz-{kver}.efi"
    initrd_path = f"boot():/EFI/Linux/initramfs-live-{kver}.img.zst"
    common = f"iso_label={label} rootfstype=btrfs rd.shell=0 spec_store_bypass_disable=on"
    return f"""timeout: 8
editor_enabled: no
graphics: yes
interface_branding: Corbett's Hardened Linux
wallpaper: boot():/EFI/BOOT/limine-bg.png

/Corbett's Hardened Linux
    protocol: linux
    path: {kernel_path}
    module_path: {initrd_path}
    cmdline: {common} hardened.mode=live systemd.mask=getty@tty2.service systemd.unit=graphical.target quiet splash rd.plymouth=1 loglevel=3 systemd.show_status=false

/Install Corbett's Hardened Linux (Qt)
    protocol: linux
    path: {kernel_path}
    module_path: {initrd_path}
    cmdline: {common} hardened.mode=install systemd.unit=hardened-installer.target quiet splash rd.plymouth=1 loglevel=3 systemd.show_status=false

/Software Update Fetcher (Qt)
    protocol: linux
    path: {kernel_path}
    module_path: {initrd_path}
    cmdline: {common} hardened.mode=update systemd.unit=hardened-update.target quiet splash rd.plymouth=1 loglevel=3 systemd.show_status=false

/Verify Installation Media (SHA-512)
    protocol: linux
    path: {kernel_path}
    module_path: {initrd_path}
    cmdline: {common} hardened.mode=verify systemd.unit=hardened-verify.target loglevel=4 systemd.show_status=yes

/Recovery / Debug Console (live user)
    protocol: linux
    path: {kernel_path}
    module_path: {initrd_path}
    cmdline: {common} hardened.mode=recovery systemd.unit=hardened-recovery.target loglevel=7 systemd.log_level=debug systemd.show_status=yes
"""


def find_limine_efi(limine_dir: Path) -> Path:
    candidates = (
        limine_dir / "BOOTX64.EFI",
        limine_dir / "bootx64.efi",
        limine_dir / "limine_x64.efi",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise BuildError(
        "Source-built Limine UEFI binary was not found. Expected one of:\n  "
        + "\n  ".join(str(path) for path in candidates)
    )


def find_limine_background(theme_dir: Path) -> Path:
    candidates = (
        theme_dir / "limine-bg.png",
        theme_dir / "refind_bg.png",
        theme_dir / "background.png",
        theme_dir / "refind_bg_png",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise BuildError(
        "No Corbett's Hardened Linux boot background was found. Expected limine-bg.png "
        "or refind_bg.png in " + str(theme_dir)
    )


# === EFI payload staging and boot configuration ===
def prepare_esp(paths: BuildPaths, cfg: BuildConfig, kver: str, kernel: Path, installed_initrd: Path) -> None:
    print("\n== Preparing source-built Limine ESP ==")
    efi_boot = paths.esp_root / "EFI/BOOT"
    efi_linux = paths.esp_root / "EFI/Linux"
    for directory in (efi_boot, efi_linux):
        directory.mkdir(parents=True, exist_ok=True)

    limine_efi = find_limine_efi(paths.limine_dir)
    background = find_limine_background(paths.theme_dir)

    copy_file(limine_efi, efi_boot / "BOOTX64.EFI")
    copy_file(background, efi_boot / "limine-bg.png")
    write_text(efi_boot / "limine.conf", limine_config(kver, cfg.volume_label))

    source_record = paths.limine_dir / "source-build.txt"
    if source_record.is_file():
        copy_file(source_record, efi_boot / "limine-source-build.txt")

    copy_file(kernel, efi_linux / f"vmlinuz-{kver}.efi")
    _rc4_image(paths.kernel_build, kver, efi_linux / f"vmlinuz-{kver}.efi")
    copy_file(paths.live_initrd, efi_linux / f"initramfs-live-{kver}.img.zst")
    copy_file(installed_initrd, efi_linux / f"initramfs-{kver}.img.zst")
    if hashlib.sha256((efi_linux / f"initramfs-{kver}.img.zst").read_bytes()).hexdigest() != "4ec643d5897e655848be41c784eb0a1d1e8aa2cc76e17020bd7945c3bb61d066":
        raise BuildError("CHL installed initramfs changed during staging")

    # Put the exact installable ESP tree in the live root.
    live_efi = paths.live_root / "boot/EFI"
    if live_efi.exists():
        shutil.rmtree(live_efi)
    shutil.copytree(paths.esp_root / "EFI", live_efi, symlinks=True)


# === SquashFS and optical media creation ===
def build_squashfs(paths: BuildPaths, cfg: BuildConfig) -> Path:
    # Leave ALPM package groups, permissions and file capabilities intact.
    # Live-home ownership is the sole recursive exception.
    home = paths.live_root / "home/hardened"
    if not home.is_dir() or home.resolve() != home:
        raise BuildError("Invalid live home")
    run(["chown", "-hR", "1000:1000", home])
    _check_pacman_runtime(paths.live_root)
    _check_dolphin_runtime(paths.live_root)
    _mask_xfce_kde_prefix(paths.live_root)
    _check_live_login(paths.live_root)
    for name in ("shadow", "gshadow"):
        records = (paths.live_root / "etc" / name).read_text().splitlines()
        if not records or any(row.split(":")[1:2] != ["!"] for row in records):
            raise BuildError(f"Unexpected live password field in {name}")
    _restore_pam_helper(paths.live_root)
    _label_live_root(paths.live_root, final=True)
    _pam_gate(paths, "final")
    _chl_alpm_gate(paths.live_root)
    _distribution_gate(paths.live_root)
    _rc4_live_check(paths.live_root)
    print("\n== Building SquashFS live root ==")
    out = paths.iso_root / "hardened/rootfs.sfs"
    out.parent.mkdir(parents=True, exist_ok=True)
    run(
        [
            "mksquashfs",
            paths.live_root,
            out,
            "-noappend",
            "-comp",
            "zstd",
            "-Xcompression-level",
            "15",
            "-b",
            "1M",
            "-processors",
            str(cfg.jobs),
        ]
    )
    _pam_gate(paths, "packed", out)
    return out


def make_esp_image(paths: BuildPaths) -> None:
    print("\n== Building FAT32 EFI System Partition image ==")
    size_bytes = sum(p.stat().st_size for p in paths.esp_root.rglob("*") if p.is_file())
    # Leave ample room for firmware FAT implementations and future additions.
    size_mib = max(128, ((size_bytes * 3 + (1024**2 - 1)) // 1024**2 + 31) // 32 * 32)
    run(["truncate", "-s", f"{size_mib}M", paths.esp_image])
    run(["mkfs.fat", "-F", "32", "-n", "HARDENEFI", paths.esp_image])
    run(["mcopy", "-i", paths.esp_image, "-s", paths.esp_root / "EFI", "::/"])


def build_iso(paths: BuildPaths, cfg: BuildConfig, kver: str, rootfs_sfs: Path) -> None:
    print("\n== Building hybrid UEFI ISO ==")
    # A visible mirror is useful to the installer and for manual inspection.
    iso_efi = paths.iso_root / "EFI"
    if iso_efi.exists():
        shutil.rmtree(iso_efi)
    shutil.copytree(paths.esp_root / "EFI", iso_efi, symlinks=True)

    # Store the ESP as a normal ISO file for reliable El Torito UEFI
    # optical booting in QEMU, VirtualBox, and physical firmware.
    iso_boot = paths.iso_root / "boot"
    iso_boot.mkdir(parents=True, exist_ok=True)
    iso_esp_image = iso_boot / "efiboot.img"
    shutil.copy2(paths.esp_image, iso_esp_image)

    manifest = {
        "schema": 1,
        "name": "Corbett's Hardened Linux",
        "version": cfg.version,
        "architecture": "x86_64",
        "kernel": kver,
        "release_channel": cfg.release_channel,
        "initramfs_debug_shell": False,
        "volume_label": cfg.volume_label,
        "built_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "rootfs_sha512": sha512_file(rootfs_sfs),
        "update_manifest_url": cfg.repo_url or None,
    }
    write_text(paths.iso_root / "hardened/build-manifest.json", json.dumps(manifest, indent=2) + "\n")

    paths.output.parent.mkdir(parents=True, exist_ok=True)
    if paths.output.exists():
        if not cfg.force:
            raise BuildError(f"Output already exists (use --force): {paths.output}")
        paths.output.unlink()

    run(
        [
            "xorriso",
            "-as",
            "mkisofs",
            "-iso-level",
            "3",
            "-full-iso9660-filenames",
            "-volid",
            cfg.volume_label,
            "-output",
            paths.output,
            "-e",
            "boot/efiboot.img",
            "-no-emul-boot",
            # Keep the optical and GPT EFI start offsets identical for Limine.
            "-efi-boot-part",
            "--efi-boot-image",
            paths.iso_root,
        ]
    )

    run(
        [
            "xorriso",
            "-indev",
            paths.output,
            "-report_el_torito",
            "plain",
            "-report_system_area",
            "plain",
        ]
    )
    checksum = sha512_file(paths.output)
    write_text(paths.output.with_suffix(paths.output.suffix + ".sha512"), f"{checksum}  {paths.output.name}\n")


def sourceforge_manifest_example(paths: BuildPaths, cfg: BuildConfig) -> Path:
    example = paths.output.with_name("sourceforge-manifest.example.json")
    data = {
        "schema": 1,
        "channel": cfg.release_channel,
        "initramfs_debug_shell": False,
        "version": cfg.version,
        "published": dt.datetime.now(dt.timezone.utc).isoformat(),
        "notes_url": "https://sourceforge.net/projects/YOUR-PROJECT/files/",
        "iso": {
            "filename": paths.output.name,
            "url": f"https://sourceforge.net/projects/YOUR-PROJECT/files/releases/{cfg.version}/{paths.output.name}/download",
            "sha512": sha512_file(paths.output),
            "size": paths.output.stat().st_size,
        },
    }
    write_text(example, json.dumps(data, indent=2) + "\n")
    return example


def chown_artifacts(paths: Iterable[Path], home: Path) -> None:
    try:
        st = home.stat()
    except OSError:
        return
    for path in paths:
        try:
            os.chown(path, st.st_uid, st.st_gid)
            path.chmod(0o644)
        except OSError:
            pass


def parse_args() -> argparse.Namespace:
    home = original_user_home()
    parser = argparse.ArgumentParser(
        description="Build the Corbett's Hardened Linux UEFI live/install/update ISO.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--home", type=Path, default=home)
    parser.add_argument("--runtime-root", type=Path)
    parser.add_argument("--kernel-source", type=Path)
    parser.add_argument("--kernel-build", type=Path)
    parser.add_argument("--kernel-artifacts", type=Path)
    parser.add_argument("--initramfs-stage", type=Path)
    parser.add_argument("--theme-dir", type=Path)
    parser.add_argument("--limine-dir", type=Path)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--version", default="1.10-alpha-rc1")
    parser.add_argument(
        "--release-channel",
        choices=("alpha", "beta", "stable"),
        default="alpha",
        help="alpha/beta keep the pre-handoff rescue shell; stable disables it",
    )
    parser.add_argument(
        "--repo-url",
        default="https://sourceforge.net/projects/hardened-linux-updater/files/updates/update-xfce.json/download",
        help="HTTPS URL of the SourceForge update-xfce.json download endpoint. "
        "The build refuses to proceed with the placeholder or an empty value.",
    )
    parser.add_argument("--volume-label", default="HARDENED_ARCH")
    parser.add_argument("--jobs", type=int, default=max(1, min(4, os.cpu_count() or 1)))
    parser.add_argument("--install-tools", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--public-build",
        action="store_true",
        help="Compatibility flag. All live builds use autologin without passwords.",
    )
    parser.add_argument("--keep-work", action="store_true")
    return parser.parse_args()


def build_paths(args: argparse.Namespace) -> BuildPaths:
    home = args.home.resolve()
    runtime_root = (args.runtime_root or Path('/home/corbett/xorg-source-stage/rootfs')).resolve()
    kernel_src = (args.kernel_source or home / "linux-7.1.2").resolve()
    kernel_build = (args.kernel_build or kernel_src).resolve()
    kernel_artifacts = (args.kernel_artifacts or home / "linux-7.1.2-artifacts").resolve()
    initramfs_stage = (args.initramfs_stage or home / "linux-7.1.2-stage").resolve()
    theme_dir = (args.theme_dir or home / "CHL_Boot_Assets").resolve()
    limine_dir = (args.limine_dir or Path('/home/corbett/bootloader-build/limine')).resolve()
    work = (args.work_dir or home / "hardened-arch-iso-build").resolve()
    output = (args.output or home / f"chl-{args.version}-x86_64.iso").resolve()
    return BuildPaths(
        home=home,
        runtime_root=runtime_root,
        kernel_src=kernel_src,
        kernel_build=kernel_build,
        kernel_artifacts=kernel_artifacts,
        initramfs_stage=initramfs_stage,
        theme_dir=theme_dir,
        limine_dir=limine_dir,
        work=work,
        output=output,
    )


# === Input verification before privileged build stages ===
def validate_inputs(paths: BuildPaths, cfg: BuildConfig, kver: str) -> tuple[Path, Path]:
    try:
        for package in LIVE_PACKAGES:
            _reject_integration(package, "LIVE_PACKAGES")
    except ValueError as error:
        raise BuildError(str(error)) from error
    for stage in (paths.runtime_root, Path(os.environ.get("HARDENED_XFCE_STAGE",
                  "/home/corbett/xfce-source-stage/rootfs")).resolve(), HARDENED_QT_PAYLOAD_ROOT):
        _distribution_gate(stage)
    # The old runtime has Qt 6.11. Validate against the selected signed
    # Qt payload below and again against the assembled live filesystem.
    digest = _rc4_image(paths.kernel_build, kver, paths.kernel_build / "arch/x86/boot/bzImage")
    if cfg.public_build and "Draft " in _RC4_NOTICE:
        raise BuildError("Public image blocked pending legal review of the installation notice")
    installer_qt = HARDENED_QT_PAYLOAD_ROOT / "usr/local/bin/hardened-live-qt"
    files, expected = _native_bundle(_NATIVE_DIR, kver, _NATIVE_PIN)
    kernel_pkgs = [p for p in files[1::2] if p.name.startswith("linux-chl-xfce-")]
    if len(kernel_pkgs) != 1 or hashlib.sha256(subprocess.check_output(
            ["bsdtar", "-xOf", kernel_pkgs[0], f"usr/lib/modules/{kver}/vmlinuz"])).hexdigest() != digest:
        raise BuildError("Native package and live boot kernel differ")
    _rc4_menu(files, expected)
    common, _ = _rc4_live_plan(paths.runtime_root, Path(os.environ.get("HARDENED_XFCE_STAGE",
                   "/home/corbett/xfce-source-stage/rootfs")).resolve(), files)
    _rc4_qt_preflight(installer_qt, common)
    required_dirs = [
        paths.runtime_root,
        paths.kernel_src,
        paths.kernel_build,
        paths.kernel_artifacts,
        paths.initramfs_stage,
        paths.theme_dir,
        paths.limine_dir,
    ]
    missing_dirs = [str(p) for p in required_dirs if not p.is_dir()]
    if missing_dirs:
        raise BuildError("Missing required directories:\n  " + "\n  ".join(missing_dirs))
    if not re.fullmatch(r"[A-Z0-9_]{1,32}", cfg.volume_label):
        raise BuildError("--volume-label must use only A-Z, 0-9, underscore, maximum 32 characters.")
    if not cfg.repo_url or "CHANGE-ME" in cfg.repo_url:
        raise BuildError(
            "--repo-url is not configured (still the placeholder or empty). "
            "Set the real SourceForge update-xfce.json URL, either by editing the "
            "default in parse_args() or passing --repo-url explicitly."
        )
    if not cfg.repo_url.startswith("https://"):
        raise BuildError("--repo-url must be HTTPS.")

    kernel = paths.kernel_build / "arch/x86/boot/bzImage"
    installed_initrd = paths.kernel_artifacts / f"initramfs-{kver}.img.zst"
    if not kernel.is_file():
        raise BuildError(f"Bootable kernel not found: {kernel}")
    if not installed_initrd.is_file():
        raise BuildError(f"Installed-system initramfs not found: {installed_initrd}")
    check_kernel_config(paths.kernel_build / ".config")
    # Check the generated Kbuild settings too, before reusing a kernel image.
    check_kernel_config(paths.kernel_build / "include/config/auto.conf")
    return kernel, installed_initrd




HARDENED_QT_PAYLOAD_ROOT = Path("/home/corbett/hardened-qt-live/install")


def _stage_tray_dependencies(root: Path) -> None:
    """The native transaction must have installed both complete packages."""
    owners, _ = _rc4_index(root)
    for stem in ("libdbusmenu-glib", "libdbusmenu-gtk3"):
        link = "usr/lib/" + stem + ".so.4"
        real = link + ".0.12"
        if (owners.get(link) != stem or owners.get(real) != stem or not (root/real).is_file()
                or str((root/link).readlink()) != Path(real).name):
            raise BuildError(f"Invalid tray package or link: {stem}")


def _configure_upower(root: Path) -> None:
    # The hardened guest refuses namespace setup before upowerd starts
    # (217/USER). Scope the approved exception to this one service.
    unit = root / "usr/lib/systemd/system/upower.service"
    policy = unit.read_text().splitlines()
    for setting in ("PrivateUsers=yes", "RestrictNamespaces=yes", "NoNewPrivileges=true",
                    "CapabilityBoundingSet=", "ProtectSystem=strict", "PrivateTmp=true"):
        if setting not in policy:
            raise BuildError(f"Review changed UPower policy before applying override: {setting}")
    override = root / "etc/systemd/system/upower.service.d/90-hardened-userns.conf"
    if override.exists() or override.is_symlink():
        raise BuildError(f"Refusing to overwrite existing UPower override: {override}")
    write_text(override, "[Service]\nPrivateUsers=no\n")


def _clear_live_passwords(root: Path) -> None:
    # Strip inherited hashes, including locked hashes and account backups.
    for name in ("shadow", "gshadow", "passwd"):
        path = root / "etc" / name
        if path.is_symlink() or not path.is_file():
            raise BuildError(f"Missing or unsafe account file: {path}")
        lines = []
        seen = set()
        for line in path.read_text().splitlines():
            fields = line.split(":")
            if len(fields) != {"shadow": 9, "gshadow": 4, "passwd": 7}[name]:
                raise BuildError(f"Invalid entry in {path}")
            seen.add(fields[0])
            fields[1] = "x" if name == "passwd" else "!"
            if name == "shadow" and fields[0] == "hardened":
                fields[2:] = ["", "", "", "", "", "", ""]
            lines.append(":".join(fields))
        if name != "gshadow" and not {"root", "hardened"} <= seen:
            raise BuildError(f"Missing live accounts in {path}")
        write_text(path, "\n".join(lines) + "\n", 0o644 if name == "passwd" else 0o600)
        path.with_name(name + "-").unlink(missing_ok=True)
    (root / "etc/sudoers.d/10-hardened-live").unlink(missing_ok=True)

    systemd_dir = root / "etc/systemd/system"
    if systemd_dir.exists():
        for path in systemd_dir.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            data = path.read_text(encoding="utf-8", errors="ignore")
            # Fixed 2026-08-03: this previously matched the bare substring
            # "agetty --autologin" with no username check at all, meaning
            # it would silently delete ANY autologin config -- including
            # the legitimate hardened-user TTY autologin added this same
            # session -- not just root autologin, which is what this
            # function is actually supposed to be hardening against. Now
            # scoped specifically to root.
            if "--autologin root" in data:
                path.unlink()


def _patch_hardened_live_backends(root: Path) -> None:
    update = root / "usr/local/sbin/hardened-update"
    if update.is_file():
        data = update.read_text(encoding="utf-8", errors="surrogateescape")
        for old, new in (
            ("sha256sum", "sha512sum"),
            ("sha256_file", "sha512_file"),
            ("sha256", "sha512"),
            ("SHA-256", "SHA-512"),
            ("SHA256", "SHA512"),
            (".sha256", ".sha512"),
        ):
            data = data.replace(old, new)
        update.write_text(data, encoding="utf-8", errors="surrogateescape")
        update.chmod(0o755)

    _validate_installer((root / "usr/local/sbin/hardened-install").read_text())


def install_hardened_qt_security_payload(live_root: Path, cfg: BuildConfig) -> None:
    payload = HARDENED_QT_PAYLOAD_ROOT
    if not (payload / "usr/local/bin/hardened-live-qt").is_file():
        raise BuildError(f"missing prebuilt Qt payload: {payload}")

    # Make repeated --keep-work ISO builds idempotent. shutil.copytree cannot
    # replace an existing symlink even with dirs_exist_ok=True.
    for relative in (
        "usr/local/bin/hardened-installer-qt",
        "usr/local/bin/hardened-update-qt",
    ):
        destination = live_root / relative
        if destination.is_symlink() or destination.is_file():
            destination.unlink()

    for top in ("usr", "etc"):
        source = payload / top
        if source.exists():
            def keep_owned(folder, names):
                managed = {
                    "usr/local/sbin": {"hardened-qt-launch", "hardened-recovery-console", "hardened-verify-media"},
                    "usr/lib/systemd/system": {"hardened-installer-qt.service", "hardened-update-qt.service",
                                               "hardened-recovery.service"},
                }
                subdir = Path(folder).relative_to(payload).as_posix()
                skip = managed.get(subdir, set()).intersection(names)
                for name in skip:
                    dst = live_root / subdir / name
                    src = Path(folder) / name
                    if (dst.resolve() != dst or src.resolve() != src or not dst.is_file()
                            or src.read_bytes() != dst.read_bytes()):
                        raise BuildError(f"Qt overlay differs from signed helper: {dst}")
                # The Qt payload owns the frontend only. Never copy a bundled
                # installer over the freshly rendered, pinned Python backend.
                if subdir == "usr/local/sbin" and "hardened-install" in names:
                    skip.add("hardened-install")
                return skip
            shutil.copytree(source, live_root / top, dirs_exist_ok=True, symlinks=True, ignore=keep_owned)

    update_url = cfg.repo_url or ""
    if update_url and not update_url.lower().startswith("https://"):
        raise BuildError("the update manifest URL must use HTTPS")
    write_text(
        live_root / "etc/hardened-arch/update.conf",
        f"MANIFEST_URL={shlex.quote(update_url)}\n",
        mode=0o600,
    )
    _stage_tray_dependencies(live_root)
    _configure_upower(live_root)
    _clear_live_passwords(live_root)
    _validate_live_sudoers(live_root)
    _patch_hardened_live_backends(live_root)


def verify_iso_sha512(output: Path) -> None:
    sidecar = output.with_suffix(output.suffix + ".sha512")
    if not sidecar.is_file():
        raise BuildError(f"missing SHA-512 sidecar: {sidecar}")
    fields = sidecar.read_text(encoding="utf-8").strip().split()
    if not fields or len(fields[0]) != 128:
        raise BuildError(f"invalid SHA-512 sidecar: {sidecar}")
    expected = fields[0].lower()
    actual = sha512_file(output).lower()
    if expected != actual:
        raise BuildError(
            f"ISO SHA-512 verification failed: expected {expected}, got {actual}"
        )
    print(f"ISO SHA-512 VERIFIED: {output}")


# === Build entry point and reporting ===
def main() -> int:
    args = parse_args()
    paths = build_paths(args)
    cfg = BuildConfig(
        version=args.version,
        release_channel=args.release_channel,
        repo_url=args.repo_url,
        volume_label=args.volume_label,
        jobs=max(1, args.jobs),
        force=args.force,
        keep_work=args.keep_work,
        public_build=args.public_build,
    )
    try:
        require_root()
        if args.install_tools:
            install_host_tools()
        check_host_tools()
        kver = kernel_release(paths.kernel_src, paths.kernel_build)
        kernel, installed_initrd = validate_inputs(paths, cfg, kver)

        print("\nCorbett's Hardened Linux ISO build")
        print(f"  Home:          {paths.home}")
        print(f"  Runtime root:  {paths.runtime_root}")
        print(f"  Kernel:        {kernel}")
        print(f"  Kernel release:{kver}")
        print(f"  Channel:       {cfg.release_channel}")
        print("  Debug shell:   disabled")
        print(f"  Work:          {paths.work}")
        print(f"  Output:        {paths.output}")
        print(f"  Update repo:   {cfg.repo_url or '(not configured yet)'}")

        safe_remove_tree(paths.work, paths.home)
        paths.work.mkdir(parents=True)
        paths.iso_root.mkdir(parents=True)
        paths.esp_root.mkdir(parents=True)

        installer = prepare_live_root(paths, cfg, kver)
        install_hardened_qt_security_payload(paths.live_root, cfg)
        _check_installer_copy(paths.live_root, installer)
        _label_live_root(paths.live_root, final=False)
        apply_xfce_services(paths.live_root)
        _pam_gate(paths, "stage")
        _chl_alpm_gate(paths.live_root)
        prepare_live_initramfs(paths, cfg)
        prepare_esp(paths, cfg, kver, kernel, installed_initrd)
        _check_qt_abi(paths.live_root / "usr/local/bin/hardened-live-qt", paths.live_root)
        _check_installer_copy(paths.live_root, installer)
        rootfs_sfs = build_squashfs(paths, cfg)
        _check_installer_copy(paths.live_root, installer, packed=rootfs_sfs)
        make_esp_image(paths)
        build_iso(paths, cfg, kver, rootfs_sfs)
        verify_iso_sha512(paths.output)
        manifest_example = sourceforge_manifest_example(paths, cfg)
        chown_artifacts(
            [paths.output, paths.output.with_suffix(paths.output.suffix + ".sha512"), manifest_example],
            paths.home,
        )

        iso_size = paths.output.stat().st_size
        print("\nBUILD COMPLETE")
        print(f"ISO:             {paths.output}")
        print(f"ISO size:        {iso_size / (1024**3):.2f} GiB")
        print(f"SHA-512 file:    {paths.output}.sha512")
        print(f"Manifest sample: {manifest_example}")
        print("\nWrite the ISO to the whole USB device, not a partition.")
        print("Example: sudo dd if=IMAGE.iso of=/dev/sdX bs=16M status=progress oflag=sync")
        print("Secure Boot must remain disabled until the EFI binaries are signed and trusted.")

        if not cfg.keep_work:
            safe_remove_tree(paths.work, paths.home)
        return 0
    except (BuildError, subprocess.CalledProcessError, OSError) as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        print(f"Work directory retained for inspection: {paths.work}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
