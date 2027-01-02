
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""CHL installed-target cleanup and failure recovery.

Responsibilities:
    - Preserve installation diagnostic evidence.
    - Coordinate installer-owned target release.
    - Synchronize pending filesystem writes.
    - Verify installation mount release.
    - Preserve the original installation failure.
    - Report cleanup and retry eligibility.

The existing Storage.release() implementation remains
the authoritative target-release mechanism.

This worker must never format, repartition, erase,
force-unmount or lazily unmount a filesystem.
"""

from __future__ import annotations

import os
import stat

from dataclasses import dataclass, field
from pathlib import Path


class InstallCleanupError(RuntimeError):
    """Installation cleanup could not safely complete."""


@dataclass
class CleanupResult:

    success: bool = False
    retry_ready: bool = False
    disk_reset_required: bool = False
    evidence_preserved: bool = False

    release_attempted: bool = False
    target_released: bool = False
    release_status: int = 1

    unmounted: list[int] = field(default_factory=list)
    remaining: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class InstallCleanupWorker:

    TARGET_ROOT = Path("/mnt/hardened-target")
    TARGET_TOP = Path("/mnt/hardened-target-top")

    MAX_EVIDENCE_SIZE = 64 * 1024 * 1024
    COPY_BLOCK_SIZE = 1024 * 1024

    def __init__(
        self,
        session,
        evidence_directory,
        mount_table_reader,
        reporter=None,
    ):

        self.session = session

        self.target_root = Path(
            session.target_root
        )

        self.evidence_directory = Path(
            evidence_directory
        )

        self.mount_table_reader = mount_table_reader
        self.reporter = reporter or self.default_reporter

        self.result = CleanupResult()

        self.executed = False
        self.report_failed = False

        self.validate_boundary()

    def default_reporter(self, message):

        self.session.log.emit(
            "cleanup",
            message,
        )

    def emit(self, message):

        try:
            self.reporter(
                f"INSTALL-CLEANUP {message}"
            )

        except Exception:
            self.report_failed = True

    def fail(self, reason):

        self.result.errors.append(reason)

        self.emit(
            f"FAIL reason={reason}"
        )

    def validate_boundary(self):

        if self.target_root != self.TARGET_ROOT:
            raise InstallCleanupError(
                "Unexpected installation target"
            )

        if not callable(self.mount_table_reader):
            raise InstallCleanupError(
                "Mount table reader unavailable"
            )

        if not callable(
            getattr(self.session, "release", None)
        ):
            raise InstallCleanupError(
                "Authoritative release unavailable"
            )

        if not isinstance(
            self.session.owned,
            dict,
        ):
            raise InstallCleanupError(
                "Invalid mount ownership registry"
            )

    def validate_evidence_directory(self):
        self.validate_boundary()
        if not self.evidence_directory.is_absolute():
            raise InstallCleanupError(
                "Evidence path must be absolute"
            )

        resolved = self.evidence_directory.resolve(
            strict=False
        )

        if resolved != self.evidence_directory:
            raise InstallCleanupError(
                "Redirected evidence directory"
            )

        for boundary in (
            self.TARGET_ROOT,
            self.TARGET_TOP,
        ):

            if resolved.is_relative_to(boundary):
                raise InstallCleanupError(
                    "Evidence directory inside target"
                )

        if not resolved.is_relative_to(
            Path("/run")
        ):
            raise InstallCleanupError(
                "Unexpected evidence storage boundary"
            )

        if resolved == Path("/run"):
            raise InstallCleanupError(
                "Evidence directory cannot be /run"
            )

    def read_target_mounts(self):

        records = self.mount_table_reader()

        if not isinstance(records, dict):
            raise InstallCleanupError(
                "Invalid mount table"
            )

        result = {}

        for ident, path in records.items():

            if type(ident) is not int or ident <= 0:
                raise InstallCleanupError(
                    "Invalid mount identifier"
                )

            path = Path(path)

            if any(
                path.is_relative_to(boundary)
                for boundary in (
                    self.TARGET_ROOT,
                    self.TARGET_TOP,
                )
            ):
                result[ident] = path

        return result

    def verify_mount_ownership(self, records):

        for ident, path in records.items():

            expected = self.session.owned.get(
                ident
            )

            if expected != path:
                raise InstallCleanupError(
                    "Unregistered or changed mount"
                )

        if len(set(records.values())) != len(records):
            raise InstallCleanupError(
                "Stacked target mounts detected"
            )

    def prepare_evidence_directory(self):

        self.validate_evidence_directory()

        # Require an existing canonical parent.
        parent = self.evidence_directory.parent

        if parent.resolve(strict=True) != parent:
            raise InstallCleanupError(
                "Redirected evidence parent"
            )

        # Create a new private directory. Never reuse
        # an existing evidence directory.
        self.evidence_directory.mkdir(
            mode=0o700,
            exist_ok=False,
        )

        fd = os.open(
            self.evidence_directory,
            os.O_RDONLY
            | os.O_DIRECTORY
            | os.O_NOFOLLOW
            | os.O_CLOEXEC,
        )

        try:
            metadata = os.fstat(fd)

            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(
                    metadata.st_mode
                ) != 0o700
            ):
                raise InstallCleanupError(
                    "Unsafe evidence directory metadata"
                )

        except BaseException:
            os.close(fd)
            raise

        return fd

    def approved_evidence_sources(self):

        # Only installer-owned diagnostic records.
        # Never accept arbitrary target files.
        sources = []

        live = getattr(
            self.session.log,
            "live",
            None,
        )

        target = getattr(
            self.session.log,
            "target",
            None,
        )

        if live is not None:
            sources.append(Path(live))

        if target is not None:
            sources.append(Path(target))

        return tuple(sources)

    def validate_evidence_source(self, source):

        if not source.is_absolute():
            raise InstallCleanupError(
                "Relative evidence source"
            )

        if source.resolve(strict=True) != source:
            raise InstallCleanupError(
                "Redirected evidence source"
            )

        allowed_parents = (
            Path("/run"),
            self.TARGET_ROOT / "var/log",
        )

        if source.parent not in allowed_parents:
            raise InstallCleanupError(
                "Unapproved evidence source"
            )

        if (
            not source.name.startswith("chl-install-")
            or source.suffix != ".log"
        ):
            raise InstallCleanupError(
                "Unapproved diagnostic filename"
            )

        if source.parent == self.TARGET_ROOT / "var/log":
            self.session.on_target(source)

    def copy_evidence(
        self,
        source,
        directory_fd,
        index,
    ):

        self.validate_evidence_source(source)

        source_fd = os.open(
            source,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
        )

        destination = (
            f"{index:03d}-{source.name}"
        )

        try:

            with os.fdopen(source_fd, "rb") as reader:

                metadata = os.fstat(
                    reader.fileno()
                )

                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != os.geteuid()
                    or metadata.st_nlink != 1
                    or stat.S_IMODE(
                        metadata.st_mode
                    ) != 0o600
                ):
                    raise InstallCleanupError(
                        "Unsafe diagnostic source metadata"
                    )

                if (
                    metadata.st_size
                    > self.MAX_EVIDENCE_SIZE
                ):
                    raise InstallCleanupError(
                        "Diagnostic evidence exceeds limit"
                    )

                output_fd = os.open(
                    destination,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                    0o600,
                    dir_fd=directory_fd,
                )


                with os.fdopen(
                    output_fd,
                    "wb",
                ) as writer:

                    copied = 0

                    while True:

                        block = reader.read(
                            self.COPY_BLOCK_SIZE
                        )

                        if not block:
                            break

                        copied += len(block)

                        if (
                            copied
                            > self.MAX_EVIDENCE_SIZE
                        ):
                            raise InstallCleanupError(
                                "Evidence size limit exceeded"
                            )

                        writer.write(block)

                    writer.flush()

                    os.fsync(
                        writer.fileno()
                    )

            self.emit(
                f"EVIDENCE preserved={destination}"
            )

        except BaseException:
            # Retain incomplete evidence under the unique run directory.
            # Never count a partial copy as preserved.
            self.emit("EVIDENCE copy-incomplete")
            raise

    def preserve_evidence(self):

        self.emit("START preserve-evidence")

        sources = self.approved_evidence_sources()

        if not sources:
            self.fail("diagnostic-evidence-unavailable")
            return False

        directory_fd = None
        copied = 0

        try:

            directory_fd = (
                self.prepare_evidence_directory()
            )

            for index, source in enumerate(sources):

                try:

                    self.copy_evidence(
                        source,
                        directory_fd,
                        index,
                    )

                    copied += 1

                except Exception as exc:

                    self.fail(
                        "evidence-copy-"
                        + type(exc).__name__
                    )

            os.fsync(directory_fd)

            self.result.evidence_preserved = (
                copied == len(sources)
            )

        except Exception as exc:

            self.fail(
                "evidence-preservation-"
                + type(exc).__name__
            )

        finally:

            if directory_fd is not None:
                os.close(directory_fd)

        self.emit(
            f"RETURN preserve-evidence "
            f"copied={copied} "
            f"expected={len(sources)}"
        )

        return self.result.evidence_preserved

    def synchronize(self):

        self.emit("START filesystem-sync")

        try:
            os.sync()

        except OSError:

            self.fail("filesystem-sync-failed")

            return False

        self.emit(
            "RETURN filesystem-sync exit=0"
        )

        return True

    def release_target(self):

        if self.result.release_attempted:
            raise InstallCleanupError(
                "Duplicate target release attempt"
            )

        self.result.release_attempted = True

        self.emit("START authoritative-target-release")

        try:

            # Storage.release() owns:
            #
            # - Target GPG agent shutdown.
            # - Diagnostic mirror detachment.
            # - Mount ID and path verification.
            # - Child-before-parent unmounting.
            # - ROOT and TOP release.
            # - Remaining mount detection.
            # - Active process reference checks.
            # - Selected disk identity verification.

            status = self.session.release()

            if type(status) is not int or status < 0:

                self.fail(
                    "invalid-release-status"
                )

                return False

            self.result.release_status = status

            if status != 0:

                self.fail(
                    "authoritative-release-failed"
                )

                return False

            self.emit(
                "RETURN authoritative-target-release exit=0"
            )

            return True

        except Exception as exc:

            self.fail(
                "target-release-"
                + type(exc).__name__
            )

            return False

    def verify_cleanup(self, original_mounts):

        self.emit("START cleanup-verification")

        try:

            remaining = self.read_target_mounts()

            self.result.remaining = sorted(
                remaining
            )

            self.result.unmounted = sorted(
                set(original_mounts)
                - set(remaining)
            )

            if remaining:

                self.fail(
                    "target-mounts-remain"
                )

            self.result.target_released = (
                not remaining
                and self.result.release_attempted
                and self.result.release_status == 0
            )

        except Exception as exc:

            self.result.target_released = False

            self.fail(
                "cleanup-verification-"
                + type(exc).__name__
            )

        if self.report_failed:

            self.result.errors.append(
                "cleanup-reporting-failed"
            )

        if getattr(
            self.session.log,
            "failed",
            False,
        ):

            self.result.errors.append(
                "diagnostic-record-failed"
            )

        self.result.success = (
            self.result.target_released
            and not self.result.errors
        )

    def cleanup(
        self,
        *,
        installation_failed=True,
        failure_phase="",
        failure_reason="",
    ):

        if self.executed:
            raise InstallCleanupError(
                "Cleanup worker already executed"
            )

        # A second instance must not run the release path again either.
        if getattr(self.session, "cleanup_started", False) is not False:
            raise InstallCleanupError("Cleanup already started for this installation")
        self.session.cleanup_started = True
        self.executed = True

        self.result.disk_reset_required = bool(
            installation_failed
            and self.session.wrote_disk
        )

        self.emit("START installation-cleanup")

        original_mounts = {}
        ownership_verified = False

        try:

            self.validate_boundary()

            original_mounts = (
                self.read_target_mounts()
            )

            self.verify_mount_ownership(
                original_mounts
            )

            ownership_verified = True

        except Exception as exc:

            self.fail(
                "cleanup-boundary-"
                + type(exc).__name__
            )

        if ownership_verified:

            # Evidence collection failure must not
            # prevent an otherwise safe target release.
            if installation_failed:
                try:
                    self.preserve_evidence()
                except Exception as exc:
                    self.fail("evidence-preservation-" + type(exc).__name__)

            self.synchronize()

            # Recheck ownership immediately before
            # handing control to Storage.release().
            try:

                self.verify_mount_ownership(
                    self.read_target_mounts()
                )

            except Exception as exc:

                ownership_verified = False

                self.fail(
                    "release-boundary-"
                    + type(exc).__name__
                )

            if ownership_verified:

                self.release_target()

                self.synchronize()

        self.verify_cleanup(
            original_mounts
        )

        blocked_phases = {
            "format-efi",
            "format-btrfs",
            "partition-discovery",
            "preformat-efi",
            "preformat-btrfs",
        }

        blocked_reasons = {
            "busy",
            "device-unavailable",
        }

        self.result.retry_ready = bool(
            installation_failed
            and self.result.success
            and self.result.evidence_preserved
            and not self.result.disk_reset_required
            and self.session.disk
            and failure_phase not in blocked_phases
            and failure_reason not in blocked_reasons
        )

        self.emit(
            f"RESULT "
            f"success={self.result.success} "
            f"target-released={self.result.target_released} "
            f"retry-ready={self.result.retry_ready} "
            f"disk-reset-required="
            f"{self.result.disk_reset_required} "
            f"evidence-preserved="
            f"{self.result.evidence_preserved} "
            f"remaining-mounts="
            f"{len(self.result.remaining)} "
            f"errors={len(self.result.errors)}"
        )

        if (
            self.report_failed
            or getattr(
                self.session.log,
                "failed",
                False,
            )
        ):

            self.result.success = False
            self.result.retry_ready = False

        return self.result
