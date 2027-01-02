
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""CHL centralized installation diagnostic worker.

Responsibilities:
    - Maintain structured installation diagnostics.
    - Integrate with the existing CHL diagnostic record.
    - Respect session-authorized serial transport.
    - Capture installer failure reasons.
    - Capture traceback locations without local variables.
    - Collect bounded system and target diagnostics.
    - Preserve the original installation failure.
    - Report diagnostic collection failures.

This worker must never modify the installed target,
change SELinux enforcement, or perform disk cleanup.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import traceback
import select
import time

from pathlib import Path
from dataclasses import dataclass, field


class DiagnosticDumpError(RuntimeError):
    """Diagnostic collection or initialization failure."""


@dataclass
class DiagnosticResult:

    records_written: int = 0
    records_dropped: int = 0

    serial_available: bool = False
    local_log_available: bool = False

    collection_errors: list[str] = field(
        default_factory=list
    )

    failure_captured: bool = False
    target_inspected: bool = False
    completed: bool = False


class DiagnosticDumpWorker:

    TARGET_ROOT = Path("/mnt/hardened-target")

    MAX_RECORD_LENGTH = 4096
    MAX_COMMAND_OUTPUT = 65536
    MAX_COMMAND_LINES = 256
    MAX_TRACEBACK_FRAMES = 64

    SENSITIVE_PATTERNS = (
        re.compile(
            r"(?i)\b(password|passwd|passphrase|"
            r"secret|token|authorization|"
            r"api[_-]?key|private[_-]?key)"
            r"\s*[:=]\s*.*"
        ),
        re.compile(
            r"\$(?:1|2a|2b|2y|5|6|y|gy|7)"
            r"\$[^\s:]+"
        ),
        re.compile(
            r"-----BEGIN .*PRIVATE KEY-----"
        ),
        re.compile(
            r"(?i)\bBearer\s+\S+"
        ),
    )

    SAFE_FAILURE_REASON = re.compile(
        r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"
    )

    SYSTEM_COMMANDS = (
        (
            "kernel-version",
            ("uname", "-r"),
        ),
        (
            "block-devices",
            (
                "lsblk",
                "-o",
                "NAME,TYPE,SIZE,FSTYPE,RO",
            ),
        ),
        (
            "filesystem-capacity",
            (
                "df",
                "-hT",
                "-l",
            ),
        ),
        (
            "memory-status",
            ("free", "-m"),
        ),
        (
            "selinux-enforcement",
            ("getenforce",),
        ),
        (
            "selinux-status",
            ("sestatus",),
        ),
    )

    TARGET_METADATA_PATHS = (
        "etc/passwd",
        "etc/shadow",
        "etc/group",
        "etc/gshadow",
        "etc/pam.d",
        "etc/pam.d/login",
        "etc/pam.d/system-auth",
        "etc/pam.d/chpasswd",
        "etc/pam.d/sudo",
        "etc/pam.d/sddm",
        "etc/sudoers",
        "etc/sudoers.d",
        "etc/selinux",
        "etc/selinux/config",
        "etc/selinux/refpolicy/policy",
        "etc/selinux/refpolicy/seusers",
        "etc/selinux/refpolicy/contexts/files/file_contexts",
        "etc/fstab",
        "etc/machine-id",
        "etc/pacman.conf",
        "etc/pacman.d",
        "etc/pacman.d/gnupg",
        "var/lib/pacman/local",
        "usr/bin/sudo",
        "usr/bin/bash",
        "usr/bin/fish",
        "usr/bin/nano",
        "usr/bin/zsh",
        "usr/lib/security/pam_selinux.so",
        "usr/lib/security/pam_unix.so",
        "boot",
        "home",
        "root",
    )

    def __init__(
        self,
        session,
        command_timeout=10,
        collection_timeout=60,
    ):

        self.session = session
        self.log = session.log

        self.command_timeout = float(
            command_timeout
        )

        self.collection_timeout = float(
            collection_timeout
        )

        self.result = DiagnosticResult()

        self.closed = False
        self.dump_started = False
        self.deadline = None

        if self.command_timeout <= 0:
            raise DiagnosticDumpError(
                "Invalid diagnostic command timeout"
            )

        if self.collection_timeout <= 0:
            raise DiagnosticDumpError(
                "Invalid diagnostic collection timeout"
            )

        if not callable(
            getattr(self.log, "emit", None)
        ):
            raise DiagnosticDumpError(
                "CHL diagnostic record unavailable"
            )

        self.refresh_transport_status()

        self.emit(
            "diagnostic-worker",
            "START",
            "Centralized diagnostics initialized",
        )

    def refresh_transport_status(self):

        self.result.serial_available = bool(
            getattr(self.log, "serial", False)
        )

        self.result.local_log_available = (
            getattr(self.log, "live", None)
            is not None
            and not getattr(
                self.log,
                "failed",
                False,
            )
        )

    @classmethod
    def sanitize(cls, value):

        value = str(value)

        value = "".join(
            character
            if character.isprintable()
            else "?"
            for character in value
        )

        for pattern in cls.SENSITIVE_PATTERNS:

            value = pattern.sub(
                "[REDACTED]",
                value,
            )

        if len(value) > cls.MAX_RECORD_LENGTH:

            value = (
                value[:cls.MAX_RECORD_LENGTH]
                + " [TRUNCATED]"
            )

        return value

    @classmethod
    def safe_reason(cls, reason):

        if (
            isinstance(reason, str)
            and cls.SAFE_FAILURE_REASON.fullmatch(
                reason
            )
        ):
            return reason

        return "unclassified-failure"

    def emit(
        self,
        stage,
        event,
        message="",
        *,
        severity="INFO",
        private=False,
    ):

        if self.closed:
            return False

        try:

            stage = self.sanitize(stage)
            event = self.sanitize(event)
            severity = self.sanitize(severity)
            message = self.sanitize(message)

            record = (
                f"CHL-DIAG "
                f"severity={severity} "
                f"event={event}"
            )

            if message:
                record += f" {message}"

            self.log.emit(
                stage,
                record,
                private=private,
            )

            self.refresh_transport_status()

            if getattr(
                self.log,
                "failed",
                False,
            ):

                self.result.records_dropped += 1

                return False

            self.result.records_written += 1

            return True

        except Exception:

            # Diagnostic failure must never replace
            # the original installation exception.
            self.result.records_dropped += 1

            self.result.collection_errors.append(
                "diagnostic-record-write-failed"
            )

            return False

    def reporter(self, message):

        """Adapter for CHL installer workers."""

        return self.emit(
            getattr(
                self.session,
                "phase",
                "installer-worker",
            ),
            "WORKER",
            message,
        )

    def collection_failure(
        self,
        name,
        reason,
    ):

        name = self.safe_reason(name)
        reason = self.safe_reason(reason)

        self.result.collection_errors.append(
            f"{name}:{reason}"
        )

        self.emit(
            name,
            "COLLECTION-FAILED",
            f"reason={reason}",
            severity="WARNING",
        )

    def stage_start(self, stage):

        return self.emit(
            stage,
            "START",
        )

    def stage_complete(self, stage):

        return self.emit(
            stage,
            "COMPLETE",
            "exit=0",
        )

    def stage_failure(
        self,
        stage,
        reason,
        exit_code=1,
    ):

        reason = self.safe_reason(reason)

        if type(exit_code) is not int:
            exit_code = 1

        self.emit(
            stage,
            "FAIL",
            f"exit={exit_code} reason={reason}",
            severity="ERROR",
        )

    def capture_exception(
        self,
        stage,
        exception,
    ):

        self.emit(
            stage,
            "EXCEPTION",
            f"type={type(exception).__name__}",
            severity="ERROR",
        )

        reason = getattr(
            exception,
            "reason",
            None,
        )

        status = getattr(
            exception,
            "status",
            None,
        )

        if isinstance(reason, str):

            self.emit(
                stage,
                "FAILURE-REASON",
                f"reason={self.safe_reason(reason)}",
                severity="ERROR",
            )

        if type(status) is int:

            self.emit(
                stage,
                "FAILURE-STATUS",
                f"exit={status}",
                severity="ERROR",
            )

        if isinstance(exception, SystemExit):

            code = exception.code

            if type(code) is int:

                self.emit(
                    stage,
                    "SYSTEM-EXIT",
                    f"exit={code}",
                    severity="ERROR",
                )

            elif isinstance(code, str):

                # Recover only the known legacy CHL
                # validation failure format.
                prefix = "Target verification failed: "

                if code.startswith(prefix):

                    reason = code[len(prefix):]

                    self.emit(
                        stage,
                        "ACCOUNT-VALIDATION-FAILURE",
                        f"reason={self.safe_reason(reason)}",
                        severity="ERROR",
                    )

                else:

                    self.emit(
                        stage,
                        "SYSTEM-EXIT",
                        "exit=1 reason=unclassified",
                        severity="ERROR",
                    )

        frames = traceback.walk_tb(
            exception.__traceback__
        )

        for index, (frame, location) in enumerate(
            frames
        ):

            if index >= self.MAX_TRACEBACK_FRAMES:

                self.emit(
                    stage,
                    "TRACEBACK-TRUNCATED",
                    severity="WARNING",
                )

                break

            filename = Path(
                frame.f_code.co_filename
            ).name

            function = frame.f_code.co_name

            self.emit(
                stage,
                "TRACEBACK",
                f"file={filename} "
                f"line={location} "
                f"function={function}",
                severity="ERROR",
            )

        # Never record exception locals, source lines,
        # arbitrary exception strings or command input.

        self.result.failure_captured = True

    def remaining_time(self):

        if self.deadline is None:
            return self.command_timeout

        return max(
            0.0,
            self.deadline - time.monotonic(),
        )

    def collect_command(
        self,
        name,
        arguments,
    ):

        arguments = tuple(arguments)

        # Restrict execution to explicitly approved
        # read-only diagnostic commands.
        if (
            name,
            arguments,
        ) not in self.SYSTEM_COMMANDS:

            self.collection_failure(
                name,
                "command-not-approved",
            )

            return False

        timeout = min(
            self.command_timeout,
            self.remaining_time(),
        )

        if timeout <= 0:

            self.collection_failure(
                name,
                "collection-timeout",
            )

            return False

        self.emit(
            name,
            "COLLECTION-START",
        )

        process = None
        output = bytearray()
        truncated = False

        deadline = (
            time.monotonic() + timeout
        )

        try:

            process = subprocess.Popen(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                close_fds=True,
                env={
                    "PATH": (
                        "/usr/sbin:/usr/bin:"
                        "/sbin:/bin"
                    ),
                    "LANG": "C",
                    "LC_ALL": "C",
                },
            )

            fd = process.stdout.fileno()

            while True:

                remaining = (
                    deadline - time.monotonic()
                )

                if remaining <= 0:

                    raise TimeoutError(
                        "Diagnostic command timeout"
                    )

                readable, _, _ = select.select(
                    [fd],
                    [],
                    [],
                    remaining,
                )

                if not readable:

                    raise TimeoutError(
                        "Diagnostic command timeout"
                    )

                chunk = os.read(
                    fd,
                    4096,
                )

                if not chunk:
                    break

                available = (
                    self.MAX_COMMAND_OUTPUT
                    - len(output)
                )

                output.extend(
                    chunk[:available]
                )

                if len(chunk) > available:

                    truncated = True

                    process.kill()

                    break

            process.wait(
                timeout=max(
                    0.1,
                    deadline - time.monotonic(),
                )
            )

            if truncated:

                self.emit(
                    name,
                    "OUTPUT-TRUNCATED",
                    severity="WARNING",
                )

            decoded = output.decode(
                "utf-8",
                errors="replace",
            )

            lines = decoded.splitlines()

            for line in lines[
                :self.MAX_COMMAND_LINES
            ]:

                if self.remaining_time() <= 0:

                    self.collection_failure(
                        name,
                        "collection-timeout",
                    )

                    return False

                self.emit(
                    name,
                    "OUTPUT",
                    line,
                    private=True,
                )

            if len(lines) > self.MAX_COMMAND_LINES:

                self.emit(
                    name,
                    "LINE-LIMIT-REACHED",
                    severity="WARNING",
                )

            self.emit(
                name,
                "COLLECTION-RETURN",
                f"exit={process.returncode} "
                f"lines={min(len(lines), self.MAX_COMMAND_LINES)}",
            )

            if process.returncode != 0:

                self.collection_failure(
                    name,
                    "nonzero-command-exit",
                )

                return False

            return True

        except (
            OSError,
            TimeoutError,
            subprocess.TimeoutExpired,
        ) as exc:

            self.collection_failure(
                name,
                type(exc).__name__,
            )

            return False

        finally:

            if process is not None:

                if process.poll() is None:

                    try:

                        process.kill()

                        process.wait(
                            timeout=2
                        )

                    except (
                        OSError,
                        subprocess.TimeoutExpired,
                    ):

                        self.collection_failure(
                            name,
                            "process-release-failed",
                        )

                if process.stdout is not None:

                    process.stdout.close()

    def collect_system_diagnostics(self):

        self.emit(
            "system-diagnostics",
            "DUMP-BEGIN",
        )

        for name, arguments in self.SYSTEM_COMMANDS:

            if self.remaining_time() <= 0:

                self.collection_failure(
                    "system-diagnostics",
                    "collection-timeout",
                )

                break

            self.collect_command(
                name,
                arguments,
            )

        self.emit(
            "system-diagnostics",
            "DUMP-END",
        )

    def verify_target_boundary(self):

        root = Path(
            self.session.target_root
        )

        if root != self.TARGET_ROOT:

            raise DiagnosticDumpError(
                "Unexpected target root"
            )

        if root.resolve(strict=True) != root:

            raise DiagnosticDumpError(
                "Redirected target root"
            )

        if not root.is_mount():

            raise DiagnosticDumpError(
                "Target root is not mounted"
            )

        # Existing CHL checks verify device identity,
        # Btrfs subvolumes and mount ownership.
        self.session.require_mounts()

        return root

    def collect_target_metadata(
        self,
        root,
        relative,
    ):

        path = root / relative

        try:

            resolved = path.resolve(
                strict=True
            )

            if resolved != path:

                raise DiagnosticDumpError(
                    "Redirected target path"
                )

            if not resolved.is_relative_to(root):

                raise DiagnosticDumpError(
                    "Target path escaped boundary"
                )

            # The existing session validates ROOT
            # and its separate Btrfs subvolumes.
            # EFI files require the existing boot
            # verification mechanism instead.
            if relative != "boot":

                self.session.on_target(
                    resolved
                )

            else:

                if resolved not in (
                    self.session.owned.values()
                ):

                    raise DiagnosticDumpError(
                        "Unregistered boot mount"
                    )

            metadata = resolved.lstat()

            if not (
                stat.S_ISREG(metadata.st_mode)
                or stat.S_ISDIR(metadata.st_mode)
            ):

                raise DiagnosticDumpError(
                    "Unexpected target object type"
                )

            try:

                context = os.getxattr(
                    resolved,
                    "security.selinux",
                    follow_symlinks=False,
                ).rstrip(
                    b"\x00"
                ).decode(
                    "ascii",
                    errors="replace",
                )

            except OSError as exc:

                context = (
                    f"unavailable-errno-{exc.errno}"
                )

            self.emit(
                "target-metadata",
                "PATH",
                f"path=/{relative} "
                f"uid={metadata.st_uid} "
                f"gid={metadata.st_gid} "
                f"mode={stat.S_IMODE(metadata.st_mode):04o} "
                f"context={context}",
            )

            return True

        except Exception as exc:

            self.emit(
                "target-metadata",
                "UNAVAILABLE",
                f"path=/{relative} "
                f"error={type(exc).__name__}",
                severity="WARNING",
            )

            return False

    def collect_target_diagnostics(self):

        try:

            root = self.verify_target_boundary()

        except Exception as exc:

            self.collection_failure(
                "target-diagnostics",
                type(exc).__name__,
            )

            return False

        self.emit(
            "target-diagnostics",
            "DUMP-BEGIN",
        )

        for relative in self.TARGET_METADATA_PATHS:

            if self.remaining_time() <= 0:

                self.collection_failure(
                    "target-diagnostics",
                    "collection-timeout",
                )

                return False

            self.collect_target_metadata(
                root,
                relative,
            )

        self.result.target_inspected = True

        self.emit(
            "target-diagnostics",
            "DUMP-END",
        )

        return True

    def dump_failure(
        self,
        stage,
        exception,
        *,
        inspect_target=True,
    ):

        if self.dump_started:

            self.emit(
                stage,
                "DUPLICATE-DUMP-SUPPRESSED",
                severity="WARNING",
            )

            return self.result

        self.dump_started = True

        self.deadline = (
            time.monotonic()
            + self.collection_timeout
        )

        self.emit(
            stage,
            "FAILURE-DUMP-BEGIN",
            severity="ERROR",
        )

        # Capture the primary failure before running
        # any optional diagnostic collectors.
        try:

            self.capture_exception(
                stage,
                exception,
            )

        except Exception as exc:

            self.collection_failure(
                "exception-capture",
                type(exc).__name__,
            )

        # Prioritize installed-target metadata.
        # It becomes unavailable after cleanup.
        if inspect_target:

            try:

                self.collect_target_diagnostics()

            except Exception as exc:

                self.collection_failure(
                    "target-diagnostics",
                    type(exc).__name__,
                )

        try:

            self.collect_system_diagnostics()

        except Exception as exc:

            self.collection_failure(
                "system-diagnostics",
                type(exc).__name__,
            )

        self.emit(
            stage,
            "FAILURE-DUMP-END",
            f"collection-errors="
            f"{len(self.result.collection_errors)}",
            severity="ERROR",
        )

        self.result.completed = True

        self.flush()

        return self.result

    def flush(self):

        paths = (
            getattr(
                self.log,
                "live",
                None,
            ),
            getattr(
                self.log,
                "target",
                None,
            ),
        )

        for filename in paths:

            if filename is None:
                continue

            fd = None

            try:

                path = Path(filename)

                if (
                    path.resolve(strict=True)
                    != path
                ):

                    raise DiagnosticDumpError(
                        "Redirected diagnostic record"
                    )

                if path.parent not in (
                    Path("/run"),
                    self.TARGET_ROOT / "var/log",
                ):

                    raise DiagnosticDumpError(
                        "Unexpected diagnostic boundary"
                    )

                if (
                    not path.name.startswith(
                        "chl-install-"
                    )
                    or path.suffix != ".log"
                ):

                    raise DiagnosticDumpError(
                        "Unexpected diagnostic filename"
                    )

                if (
                    path.parent
                    == self.TARGET_ROOT / "var/log"
                ):

                    self.session.on_target(
                        path
                    )

                fd = os.open(
                    path,
                    os.O_RDONLY
                    | os.O_NOFOLLOW
                    | os.O_NONBLOCK
                    | os.O_CLOEXEC,
                )

                metadata = os.fstat(fd)

                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != os.geteuid()
                    or metadata.st_nlink != 1
                    or stat.S_IMODE(
                        metadata.st_mode
                    ) != 0o600
                ):

                    raise DiagnosticDumpError(
                        "Unsafe diagnostic record"
                    )

                os.fsync(fd)

            except Exception as exc:

                self.collection_failure(
                    "diagnostic-sync",
                    type(exc).__name__,
                )

            finally:

                if fd is not None:
                    os.close(fd)

    def close(self):

        if self.closed:
            return self.result

        self.refresh_transport_status()

        self.emit(
            "diagnostic-worker",
            "SUMMARY",
            f"records={self.result.records_written} "
            f"dropped={self.result.records_dropped} "
            f"serial-available="
            f"{self.result.serial_available} "
            f"local-log-available="
            f"{self.result.local_log_available} "
            f"failure-captured="
            f"{self.result.failure_captured} "
            f"target-inspected="
            f"{self.result.target_inspected} "
            f"collection-errors="
            f"{len(self.result.collection_errors)}",
        )

        self.flush()

        self.closed = True

        return self.result
