#!/usr/bin/python3.14 -IBS
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""CHL live installer runtime.

Only the verified builder assembles the standalone program.

Provides:
    - Shared installer runtime namespace.
    - Structured failure reporting.
    - Protected diagnostic records.
    - Target filesystem boundary enforcement.
    - Isolated target command execution.
    - Mount and subvolume verification.
    - Controlled credential input.
"""

import datetime
import fcntl
import getpass
import hashlib
import json
import os
import re
import resource
import secrets
import select
import time
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import traceback
import warnings

from enum import Enum
from pathlib import Path
from dataclasses import dataclass, field


SOURCE = Path(
    "/run/hardened-live/lower"
)

BUNDLE = SOURCE / "usr/share/chl-target"

ROOT = Path(
    "/mnt/hardened-target"
)

TOP = Path(
    "/mnt/hardened-target-top"
)

SUBVOLUMES = {
    "": "@",
    "home": "@home",
    "var/log": "@var_log",
    ".snapshots": "@snapshots",
}

SIGNALS = (
    signal.SIGINT,
    signal.SIGHUP,
    signal.SIGTERM,
)

DIAGNOSTIC_VM_IDS = ()


# ============================================================
# Structured installer failures
# ============================================================


class Failure(Exception):

    def __init__(self, reason, status=1):

        self.reason = reason

        self.status = (
            status
            if status > 0
            else 128 - status
        )

        super().__init__(self.reason)


def require(ok, reason, status=1):

    if not ok:

        raise Failure(
            reason,
            status,
        )


def failure_identifier(
    reason,
    fallback="installer-failure",
):

    if not isinstance(reason, str):

        return fallback

    if re.fullmatch(
        r"[a-zA-Z0-9_.-]{1,128}",
        reason,
    ):

        return reason

    return fallback


# ============================================================
# Protected filesystem operations
# ============================================================


def safe(path):

    require(
        path.resolve(strict=True) == path,
        "redirected-path",
    )

    return path


def write_config(path, text):

    safe(path.parent)

    fd = os.open(
        path,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_NOFOLLOW
        | os.O_NONBLOCK,
        0o644,
    )

    with os.fdopen(
        fd,
        "w",
        encoding="utf-8",
    ) as out:

        meta = os.fstat(
            out.fileno()
        )

        require(
            stat.S_ISREG(meta.st_mode)
            and meta.st_nlink == 1,
            "unsafe-config",
        )

        out.truncate(0)

        out.write(text)


# ============================================================
# Controlled installer input
# ============================================================


def ask(prompt, secret=False):

    if secret and sys.stdin.isatty():

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                getpass.GetPassWarning,
            )

            return getpass.getpass(
                prompt
            )

    # Preserve the existing Qt installer input
    # protocol when stdin is not a terminal.

    print(
        prompt,
        end="",
        flush=True,
    )

    value = sys.stdin.readline()

    require(
        value.endswith("\n")
        and "\0" not in value,
        "incomplete-input",
    )

    return value[:-1]


# ============================================================
# Diagnostic output filtering
# ============================================================


def diagnostic_lines(data):

    for raw in data.decode(
        "utf-8",
        "replace",
    ).splitlines()[:120]:

        text = re.sub(
            r"\x1b\[[0-9;]*m",
            "",
            raw,
        )

        if re.search(
            r"(?i)"
            r"pass(word|phrase)\s*[:=]"
            r"|secret\s*="
            r"|token\s*="
            r"|PRIVATE KEY"
            r"|\$[a-z0-9]+\$",
            text,
        ):

            yield "[redacted]"

            continue

        text = re.sub(
            r"<[^<>]*@[^<>]*>",
            "<redacted>",
            text,
        )

        yield "".join(
            character
            if character.isprintable()
            else "?"
            for character in text[:512]
        )


# ============================================================
# Authoritative installer diagnostic record
# ============================================================


class Record:

    def __init__(self):

        self.live = self.create(
            "/run"
        )

        self.target = None
        self.serial = False
        self.failed = False

        # Serial output remains restricted to explicitly
        # authorized diagnostic virtual machines.

        if DIAGNOSTIC_VM_IDS:

            try:

                uuid = Path(
                    "/sys/class/dmi/id/product_uuid"
                ).read_text().strip().lower()

                if (
                    uuid in DIAGNOSTIC_VM_IDS
                    and Path(
                        "/dev/ttyS0"
                    ).is_char_device()
                ):

                    command = [
                        "stty",
                        "-F",
                        "/dev/ttyS0",
                        "115200",
                        "raw",
                        "-echo",
                        "-crtscts",
                        "clocal",
                    ]

                    self.serial = (
                        subprocess.run(
                            command,
                            timeout=2,
                            stderr=subprocess.DEVNULL,
                        ).returncode == 0
                    )

            except (
                OSError,
                subprocess.TimeoutExpired,
            ):

                self.serial = False

    @staticmethod
    def create(parent):

        path = (
            Path(parent)
            / f"chl-install-{secrets.token_hex(4)}.log"
        )

        fd = os.open(
            path,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW,
            0o600,
        )

        os.close(fd)

        return path

    def mirror(self):

        self.target = self.create(
            safe(ROOT / "var/log")
        )

        self.append(
            self.target,
            self.live.read_bytes(),
        )

    @staticmethod
    def append(path, data):

        safe(path.parent)

        fd = os.open(
            path,
            os.O_WRONLY
            | os.O_APPEND
            | os.O_NOFOLLOW
            | os.O_NONBLOCK,
        )

        with os.fdopen(
            fd,
            "ab",
        ) as stream:

            info = os.fstat(
                stream.fileno()
            )

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
            ):

                raise OSError(
                    "Unsafe diagnostic file"
                )

            stream.write(data)

    def emit(
        self,
        phase,
        message,
        private=False,
    ):

        stamp = datetime.datetime.now(
            datetime.timezone.utc
        ).strftime(
            "%FT%T%z"
        )

        data = (
            f"CHL {stamp} "
            f"{self.live.name} "
            f"{phase} {message}\n"
        ).encode()

        for path in (
            self.live,
            self.target,
        ):

            if path:

                try:

                    self.append(
                        path,
                        data,
                    )

                except (
                    OSError,
                    Failure,
                ):

                    self.failed = True

        # Private diagnostic output is never forwarded
        # to the serial interface.

        if self.serial and not private:

            try:

                fd = os.open(
                    "/dev/ttyS0",
                    os.O_WRONLY
                    | os.O_NOCTTY
                    | os.O_NONBLOCK
                    | os.O_NOFOLLOW,
                )

                try:

                    if os.write(
                        fd,
                        data,
                    ) != len(data):

                        self.serial = False

                finally:

                    os.close(fd)

            except OSError:

                self.serial = False


# ============================================================
# Shared installer session
# ============================================================


class Session:

    target_root = ROOT

    def __init__(self, log):

        self.log = log

        self.phase = "installer-start"

        self.qt = False

        self.disk = None
        self.identity = None

        self.owned = {}

        self.cleanup_started = False
        self.wrote_disk = False
        self.keyring_started = False

    # --------------------------------------------------------
    # Installation stage reporting
    # --------------------------------------------------------

    def stage(self, name):

        self.phase = name

        self.log.emit(
            name,
            "START",
        )

        require(
            not self.log.failed,
            "record-failed",
        )

        if (
            self.qt
            and name != "disk-confirmation"
        ):

            print(
                f"\nCHL_STEP {name}",
                flush=True,
            )

    # --------------------------------------------------------
    # Controlled command execution
    # --------------------------------------------------------

    def run(
        self,
        *args,
        data=None,
        allowed=(0,),
        cwd=None,
        capture_keyring=False,
        capture_stderr=False,
    ):

        try:

            result = subprocess.run(
                args,
                cwd=cwd,
                input=data,
                capture_output=True,
                stdin=(
                    subprocess.DEVNULL
                    if data is None
                    else None
                ),
            )

        except FileNotFoundError:

            self.log.emit(
                self.phase,
                "RETURN exit=127 reason=missing-command",
            )

            raise Failure(
                "missing-command",
                127,
            ) from None

        except PermissionError:

            self.log.emit(
                self.phase,
                "RETURN exit=126 reason=permission-denied",
            )

            raise Failure(
                "permission-denied",
                126,
            ) from None

        except OSError:

            self.log.emit(
                self.phase,
                "RETURN exit=1 reason=command-execution-error",
            )

            raise Failure(
                "command-execution-error",
                1,
            ) from None

        if capture_keyring or capture_stderr:

            channels = (
                ("stderr",)
                if (
                    capture_stderr
                    or capture_keyring == "stderr"
                )
                else (
                    "stderr",
                    "stdout",
                )
            )

            for channel in channels:

                for line in diagnostic_lines(
                    getattr(
                        result,
                        channel,
                    )
                ):

                    self.log.emit(
                        self.phase,
                        f"{channel} {line}",
                        private=True,
                    )

            self.log.emit(
                self.phase,
                f"RETURN exit={result.returncode}",
            )

        # Preserve the existing Pacman transaction
        # and package-hook failure detection.

        if self.phase == "pacman-transaction":

            report = (
                result.stdout
                + b"\n"
                + result.stderr
            )

            if re.search(
                rb"^(error:|==> ERROR:)"
                rb"|symbol lookup error",
                report,
                re.M,
            ):

                self.log.emit(
                    self.phase,
                    "FAIL reason=transaction-or-hook-error",
                )

                raise Failure(
                    "transaction-or-hook-error",
                    result.returncode or 1,
                )

        if result.returncode not in allowed:

            reason = "command-failed"

            patterns = (
                (
                    b"Permission denied",
                    "permission-denied",
                ),
                (
                    b"No space left",
                    "no-space",
                ),
                (
                    b"resource busy",
                    "busy",
                ),
                (
                    b"signature",
                    "signature-message",
                ),
                (
                    b"No such file",
                    "missing-file",
                ),
            )

            for pattern, hint in patterns:

                if pattern in result.stderr:

                    reason = hint

                    break

            # Emit only the exit status and structured
            # failure reason. Never emit command input,
            # credentials, or unrestricted arguments.

            self.log.emit(
                self.phase,
                f"COMMAND-FAILURE "
                f"exit={result.returncode} "
                f"reason={reason}",
            )

            raise Failure(
                reason,
                result.returncode,
            )

        return result

    def output(self, *args):

        return self.run(
            *args
        ).stdout.decode().rstrip("\n")

    # --------------------------------------------------------
    # Required target filesystem mounts
    # --------------------------------------------------------

    def require_mounts(self):

        require(
            ROOT == Path(
                "/mnt/hardened-target"
            )
            and self.root_part.is_block_device()
            and self.root_uuid
            and self.uuid(
                self.root_part
            ) == self.root_uuid,
            "root-device",
        )

        for name, subvol in SUBVOLUMES.items():

            path = safe(
                ROOT / name
            )

            result = self.output(
                "findmnt",
                "-rn",
                "-M",
                path,
                "-o",
                "FSTYPE,UUID,FSROOT",
            )

            require(
                result
                == f"btrfs {self.root_uuid} /{subvol}",
                "wrong-subvolume",
            )

        require(
            not ROOT.samefile("/")
            and not ROOT.samefile(SOURCE),
            "live-root",
        )

        excluded = tuple(
            ROOT / name
            for name in (
                "dev",
                "proc",
                "sys",
                "run",
            )
        )

        for ident, path in mount_table().items():

            if not any(
                path.is_relative_to(parent)
                for parent in excluded
            ):

                require(
                    self.owned.get(ident) == path,
                    "unexpected-target-mount",
                )

    # --------------------------------------------------------
    # Installed target boundary
    # --------------------------------------------------------

    def require_target(self):

        self.require_mounts()

        for item in (
            "etc",
            "etc/passwd",
            "etc/group",
            "etc/shadow",
            "etc/gshadow",
            "etc/pam.d",
            "usr/bin",
        ):

            self.on_root(
                ROOT / item
            )

    def on_root(self, path):

        require(
            self.output(
                "findmnt",
                "-rn",
                "-T",
                safe(path),
                "-o",
                "TARGET",
            ) == str(ROOT),
            "wrong-target",
        )

    def on_target(self, path):

        relative = safe(
            path
        ).relative_to(ROOT)

        mount = next(
            (
                ROOT / name
                for name in SUBVOLUMES
                if name
                and relative.is_relative_to(name)
            ),
            ROOT,
        )

        require(
            self.output(
                "findmnt",
                "-rn",
                "-T",
                path,
                "-o",
                "TARGET",
            ) == str(mount),
            "wrong-target-mount",
        )

    # --------------------------------------------------------
    # Filesystem identity
    # --------------------------------------------------------

    def uuid(self, path):

        value = self.output(
            "blkid",
            "-s",
            "UUID",
            "-o",
            "value",
            path,
        )

        require(
            re.fullmatch(
                "[a-fA-F0-9-]+",
                value,
            ),
            "missing-uuid",
        )

        return value

    # --------------------------------------------------------
    # Isolated installed-target command execution
    # --------------------------------------------------------

    def target(self, *args, **options):

        self.require_target()

        return self.run(
            "chroot",
            ROOT,
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/usr/sbin",
            "HOME=/root",
            "LC_ALL=C",
            *args,
            **options,
        )
