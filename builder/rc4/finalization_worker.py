
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""CHL installed-target finalization worker.

Verify mandatory installation stages, installed-target
integrity, authentication, SELinux policy completion,
filesystem synchronization and authoritative cleanup.

The runtime installer retains exclusive ownership of
target release and final installation outcome reporting.

This worker never formats devices, releases mounts,
changes account credentials, modifies SELinux policy,
or independently reboots the system.
"""

import os
import re

from enum import Enum
from pathlib import Path
from dataclasses import dataclass, field


class FinalizationError(RuntimeError):

    def __init__(self, reason, status=1):

        self.reason = reason
        self.status = status

        super().__init__(reason)


class FinalizationState(str, Enum):

    PENDING = "pending"
    VALIDATING = "validating"
    VERIFIED = "verified"
    SYNCHRONIZING = "synchronizing"
    PREPARED = "prepared"
    VERIFYING_RELEASE = "verifying-release"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class FinalizationResult:

    state: FinalizationState = (
        FinalizationState.PENDING
    )

    success: bool = False
    reboot_ready: bool = False

    stages_verified: bool = False
    target_verified: bool = False

    package_integrity_verified: bool = False
    machine_identity_verified: bool = False

    authentication_verified: bool = False
    selinux_verified: bool = False

    synchronized: bool = False
    prepared: bool = False

    release_attempted: bool = False
    target_released: bool = False
    cleanup_verified: bool = False

    completed: list[str] = field(
        default_factory=list
    )

    failures: list[str] = field(
        default_factory=list
    )

    cleanup_result: object = None


class FinalizationWorker:

    TARGET_ROOT = Path(
        "/mnt/hardened-target"
    )

    TARGET_TOP = Path(
        "/mnt/hardened-target-top"
    )

    REQUIRED_STAGES = (
        "target-ready",
        "bootstrapped",
        "packages-installed",
        "system-verified",
        "initial-labeling",
        "keyring-ready",
        "accounts-configured",
        "accounts-labeled",
        "system-finalized",
        "final-relabel",
        "verified",
    )

    def __init__(
        self,
        session,
        stage_worker,
        reporter=None,
    ):

        self.session = session

        self.root = Path(
            session.target_root
        )

        self.stage_worker = stage_worker

        self.reporter = (
            reporter
            or self.default_reporter
        )

        self.result = FinalizationResult()

        self.prepare_started = False
        self.finish_started = False
        self.reporting_failed = False

        self.validate_configuration()

    # ========================================================
    # Diagnostic reporting
    # ========================================================

    def default_reporter(self, message):

        self.session.log.emit(
            "finalization",
            message,
        )

    def emit(self, message):

        try:

            self.reporter(
                f"FINALIZATION {message}"
            )

        except Exception:

            self.reporting_failed = True

    @staticmethod
    def safe_reason(
        exception,
        fallback,
    ):

        reason = getattr(
            exception,
            "reason",
            None,
        )

        if (
            isinstance(reason, str)
            and re.fullmatch(
                r"[a-zA-Z0-9_.-]{1,128}",
                reason,
            )
        ):

            return reason

        return fallback

    def fail(self, reason):

        if reason not in self.result.failures:

            self.result.failures.append(
                reason
            )

        self.result.state = (
            FinalizationState.FAILED
        )

        self.result.success = False
        self.result.reboot_ready = False

        self.emit(
            f"FAIL reason={reason}"
        )

    def require(self, condition, reason):

        if not condition:

            self.fail(reason)

            raise FinalizationError(
                reason
            )

    def verify_reporting(self):

        self.require(
            not self.reporting_failed,
            "finalization-reporting-failed",
        )

        self.require(
            not getattr(
                self.session.log,
                "failed",
                False,
            ),
            "diagnostic-record-failed",
        )

    # ========================================================
    # Finalization state control
    # ========================================================

    def transition(self, state):

        allowed = {

            FinalizationState.PENDING: {
                FinalizationState.VALIDATING,
            },

            FinalizationState.VALIDATING: {
                FinalizationState.VERIFIED,
            },

            FinalizationState.VERIFIED: {
                FinalizationState.SYNCHRONIZING,
            },

            FinalizationState.SYNCHRONIZING: {
                FinalizationState.PREPARED,
            },

            FinalizationState.PREPARED: {
                FinalizationState.VERIFYING_RELEASE,
            },

            FinalizationState.VERIFYING_RELEASE: {
                FinalizationState.COMPLETE,
            },

            FinalizationState.COMPLETE: set(),

            FinalizationState.FAILED: set(),
        }

        previous = self.result.state

        self.require(
            state in allowed[previous],
            "invalid-finalization-transition",
        )

        self.result.state = state

        self.emit(
            f"STATE previous={previous.value} "
            f"current={state.value}"
        )

    def complete_check(self, name):

        self.require(
            name not in self.result.completed,
            "duplicate-finalization-check",
        )

        self.result.completed.append(
            name
        )

        self.emit(
            f"PASS check={name}"
        )

    # ========================================================
    # Worker configuration validation
    # ========================================================

    def validate_configuration(self):

        self.require(
            self.root == self.TARGET_ROOT,
            "unexpected-finalization-target",
        )

        self.require(
            getattr(
                self.stage_worker,
                "session",
                None,
            ) is self.session,
            "stage-worker-session-mismatch",
        )

        self.require(
            Path(
                self.stage_worker.root
            ) == self.root,
            "stage-worker-target-mismatch",
        )

        for method in (
            "require_target",
            "verify_native",
            "verify_machine_id",
        ):

            self.require(
                callable(
                    getattr(
                        self.session,
                        method,
                        None,
                    )
                ),
                f"missing-runtime-{method}",
            )

        self.require(
            callable(
                getattr(
                    self.stage_worker,
                    "status",
                    None,
                )
            ),
            "stage-status-unavailable",
        )

    # ========================================================
    # Installed-target boundary verification
    # ========================================================

    def verify_target_boundary(self):

        self.require(
            self.root == self.TARGET_ROOT,
            "unexpected-target-root",
        )

        self.require(
            self.root.resolve(strict=True)
            == self.root,
            "redirected-target-root",
        )

        self.require(
            self.root.is_mount(),
            "target-root-not-mounted",
        )

        # Preserve authoritative device, filesystem,
        # subvolume and mount ownership checks.

        self.session.require_target()

    # ========================================================
    # Mandatory installation stage verification
    # ========================================================

    def verify_stage_completion(self):

        self.emit(
            "START mandatory-stage-verification"
        )

        status = self.stage_worker.status()

        self.require(
            isinstance(status, dict),
            "invalid-stage-status",
        )

        self.require(
            status.get("state") == "complete",
            "installation-stages-incomplete",
        )

        self.require(
            not status.get("failed_stage"),
            "installation-stage-failed",
        )

        completed = status.get(
            "completed"
        )

        self.require(
            isinstance(
                completed,
                (list, tuple),
            ),
            "invalid-completed-stage-list",
        )

        completed = tuple(
            completed
        )

        self.require(
            completed == self.REQUIRED_STAGES,
            "mandatory-stage-order-mismatch",
        )

        for name in completed:

            self.emit(
                f"STAGE-VERIFIED name={name}"
            )

        self.result.stages_verified = True

        self.complete_check(
            "mandatory-installation-stages"
        )

        # system-finalized includes the negative sudo
        # test and positive password authentication.
        #
        # accounts-labeled includes structural account
        # validation and SELinux account verification.
        #
        # These checks establish completed runtime
        # operations, not independent desktop login tests.

        self.require(
            "accounts-configured" in completed
            and "accounts-labeled" in completed
            and "system-finalized" in completed,
            "authentication-stages-incomplete",
        )

        self.result.authentication_verified = True

        self.complete_check(
            "authentication-stages"
        )

        self.require(
            "initial-labeling" in completed
            and "accounts-labeled" in completed
            and "final-relabel" in completed
            and "verified" in completed,
            "selinux-stages-incomplete",
        )

        self.result.selinux_verified = True

        self.complete_check(
            "selinux-stages"
        )

    # ========================================================
    # Final installed package verification
    # ========================================================

    def verify_packages(self):

        self.emit(
            "START final-package-integrity"
        )

        self.verify_target_boundary()

        result = self.session.verify_native()

        # Existing runtime verification methods
        # return None on success and raise on failure.

        self.require(
            result is not False,
            "final-package-integrity-failed",
        )

        self.verify_target_boundary()

        self.result.package_integrity_verified = True

        self.complete_check(
            "final-package-integrity"
        )

    # ========================================================
    # Final installed machine identity
    # ========================================================

    def verify_machine_identity(self):

        self.emit(
            "START final-machine-identity"
        )

        self.verify_target_boundary()

        # Reuse the authoritative runtime check.
        #
        # Preserve machine-id ownership, permissions,
        # regular-file requirements, link validation,
        # nonzero identity, live-system separation,
        # and SELinux context verification.
        #
        # Never emit machine identity bytes.

        result = self.session.verify_machine_id()

        self.require(
            result is not False,
            "final-machine-identity-failed",
        )

        self.verify_target_boundary()

        self.result.machine_identity_verified = True

        self.complete_check(
            "final-machine-identity"
        )

    # ========================================================
    # Filesystem synchronization
    # ========================================================

    def synchronize(self):

        self.emit(
            "START final-filesystem-sync"
        )

        self.verify_target_boundary()

        try:

            os.sync()

        except OSError:

            raise FinalizationError(
                "final-filesystem-sync-failed"
            ) from None

        self.result.synchronized = True

        self.complete_check(
            "filesystem-synchronized"
        )

    # ========================================================
    # Pre-release finalization
    # ========================================================

    def prepare(self):

        if self.prepare_started:

            raise FinalizationError(
                "finalization-prepare-already-executed"
            )

        self.prepare_started = True

        self.emit(
            "START finalization-prepare"
        )

        try:

            self.session.stage(
                "finalization-prepare"
            )

            self.transition(
                FinalizationState.VALIDATING
            )

            self.validate_configuration()

            self.verify_reporting()

            self.verify_target_boundary()

            self.verify_stage_completion()

            self.verify_packages()

            self.verify_machine_identity()

            self.require(
                all(
                    (
                        self.result.stages_verified,
                        self.result.authentication_verified,
                        self.result.selinux_verified,
                        self.result.package_integrity_verified,
                        self.result.machine_identity_verified,
                    )
                ),
                "mandatory-finalization-checks-incomplete",
            )

            self.verify_target_boundary()

            self.result.target_verified = True

            self.transition(
                FinalizationState.VERIFIED
            )

            self.session.stage(
                "finalization-sync"
            )

            self.transition(
                FinalizationState.SYNCHRONIZING
            )

            self.synchronize()

            self.verify_reporting()

            self.transition(
                FinalizationState.PREPARED
            )

            self.result.prepared = True

            self.emit(
                "PREPARED target-release-authorized"
            )

            self.verify_reporting()

            # Installation is not complete.
            # Runtime cleanup must execute next.

            return self.result

        except BaseException as exc:

            reason = self.safe_reason(
                exc,
                "finalization-prepare-failed",
            )

            self.fail(reason)

            # Preserve the original exception and
            # status for runtime diagnostics.

            raise

    # ========================================================
    # Authoritative cleanup result verification
    # ========================================================

    def verify_cleanup_result(
        self,
        cleanup_result,
    ):

        self.emit(
            "START cleanup-result-verification"
        )

        self.require(
            cleanup_result is not None,
            "cleanup-result-missing",
        )

        self.require(getattr(cleanup_result, "disk_reset_required", True) is False
                     and getattr(cleanup_result, "retry_ready", True) is False,
                     "cleanup-result-contradiction")
        self.result.cleanup_result = (
            cleanup_result
        )

        self.result.release_attempted = (
            getattr(
                cleanup_result,
                "release_attempted",
                False,
            ) is True
        )

        self.result.target_released = (
            getattr(
                cleanup_result,
                "target_released",
                False,
            ) is True
        )

        self.require(
            self.result.release_attempted,
            "authoritative-release-not-attempted",
        )

        self.require(
            self.result.target_released,
            "authoritative-release-failed",
        )

        self.require(
            getattr(
                cleanup_result,
                "release_status",
                1,
            ) == 0,
            "cleanup-release-status-failed",
        )

        self.require(
            getattr(
                cleanup_result,
                "success",
                False,
            ) is True,
            "cleanup-worker-failed",
        )

        self.require(
            getattr(
                cleanup_result,
                "remaining",
                None,
            ) == [],
            "cleanup-mounts-remain",
        )

        self.require(
            getattr(
                cleanup_result,
                "errors",
                None,
            ) == [],
            "cleanup-errors-present",
        )

        self.result.cleanup_verified = True

        self.complete_check(
            "authoritative-cleanup-result"
        )

    # ========================================================
    # Independent released-target verification
    # ========================================================

    def verify_released_target(self):

        self.emit(
            "START released-target-verification"
        )

        # mount_table is provided by runtime/storage.py
        # in the assembled installer shared namespace.
        #
        # It reports mounts beneath both target boundaries.

        # Importing this module in isolation must not require an ambient
        # global. Use the same authoritative reader as the runtime cleanup.
        remaining = self.session.target_mount_table()

        self.require(
            isinstance(remaining, dict),
            "invalid-final-mount-table",
        )

        self.require(
            not remaining,
            "installation-mounts-remain",
        )

        self.require(
            not self.TARGET_ROOT.is_mount(),
            "installed-root-still-mounted",
        )

        self.require(
            not self.TARGET_TOP.is_mount(),
            "temporary-btrfs-root-still-mounted",
        )

        self.require(
            getattr(
                self.session.log,
                "target",
                None,
            ) is None,
            "diagnostic-target-mirror-active",
        )

        self.complete_check(
            "released-target-verified"
        )

    # ========================================================
    # Final reboot readiness
    # ========================================================

    def verify_reboot_readiness(self):

        self.require(
            self.result.state
            == FinalizationState.VERIFYING_RELEASE,
            "invalid-reboot-readiness-state",
        )

        self.require(
            all(
                (
                    self.result.prepared,
                    self.result.stages_verified,
                    self.result.target_verified,
                    self.result.package_integrity_verified,
                    self.result.machine_identity_verified,
                    self.result.authentication_verified,
                    self.result.selinux_verified,
                    self.result.synchronized,
                    self.result.release_attempted,
                    self.result.target_released,
                    self.result.cleanup_verified,
                )
            ),
            "reboot-readiness-verification-failed",
        )

        self.require(
            not self.result.failures,
            "finalization-failures-present",
        )

        self.verify_reporting()

        self.complete_check(
            "reboot-readiness"
        )

    # ========================================================
    # Post-release finalization
    # ========================================================

    def finish(self, cleanup_result):

        if self.finish_started:

            raise FinalizationError(
                "finalization-finish-already-executed"
            )

        self.finish_started = True

        self.emit(
            "START finalization-finish"
        )

        try:

            self.require(
                self.prepare_started
                and self.result.prepared,
                "finalization-not-prepared",
            )

            self.require(
                self.result.state
                == FinalizationState.PREPARED,
                "invalid-finalization-finish-state",
            )

            self.session.stage(
                "finalization-release-verification"
            )

            self.transition(
                FinalizationState.VERIFYING_RELEASE
            )

            self.verify_cleanup_result(
                cleanup_result
            )

            self.verify_released_target()

            self.verify_reboot_readiness()

            self.transition(
                FinalizationState.COMPLETE
            )

            self.emit(
                "RESULT "
                "state=complete "
                "success=True "
                "reboot-ready=True "
                "target-released=True "
                "cleanup-verified=True"
            )

            self.verify_reporting()

            self.result.success = True

            self.result.reboot_ready = True

            return self.result

        except BaseException as exc:

            reason = self.safe_reason(
                exc,
                "finalization-finish-failed",
            )

            self.fail(reason)

            # Never repeat cleanup or unmount operations.
            # Runtime retains the authoritative result.

            raise
