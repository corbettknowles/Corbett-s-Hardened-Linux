## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git


"""Coordinate installed-target provisioning without replacing storage, Pacman,
account policy, or the installer's independent cleanup and exit status.
"""

from enum import Enum
from pathlib import Path


class InstallStage(Enum):
    PENDING = "pending"
    TARGET_READY = "target-ready"
    BOOTSTRAPPED = "bootstrapped"
    PACKAGES_INSTALLED = "packages-installed"
    SYSTEM_VERIFIED = "system-verified"
    INITIAL_LABELING = "initial-labeling"
    KEYRING_READY = "keyring-ready"
    ACCOUNTS_CONFIGURED = "accounts-configured"
    ACCOUNTS_LABELED = "accounts-labeled"
    SYSTEM_FINALIZED = "system-finalized"
    FINAL_RELABEL = "final-relabel"
    VERIFIED = "verified"
    COMPLETE = "complete"
    FAILED = "failed"


class InstallTargetAssistWorker:
    """Enforce one ordered pass. A failed stage cannot be resumed in place."""

    # CHL's signed offline transaction uses the preflight keyring. It installs
    # the target pacman-conf, policy and trust files required by KeyringWorker.
    ORDER = tuple(stage for stage in InstallStage if stage not in (
        InstallStage.PENDING, InstallStage.COMPLETE, InstallStage.FAILED))

    def __init__(self, session, root):
        self.session = session
        self.root = Path(root)
        self.state = InstallStage.PENDING
        self.completed = []
        self.failed_stage = None
        if self.root != session.target_root or not self.root.is_absolute() or self.root == Path("/"):
            raise ValueError("Invalid target root")
        session.on_root(self.root)

    def require(self, expected):
        if self.state is not expected:
            raise RuntimeError(f"Expected {expected.value}, got {self.state.value}")

    def execute(self, stage, operation, *args):
        """Retain the failing subphase and propagate the original exception."""
        index = len(self.completed)
        if (index >= len(self.ORDER) or stage is not self.ORDER[index]
                or tuple(self.completed) != self.ORDER[:index]):
            raise RuntimeError("Invalid installation order")
        self.require(self.ORDER[index - 1] if index else InstallStage.PENDING)
        try:
            self.session.stage(stage.value)
            self.session.on_root(self.root)
            result = operation(*args)
            if result is False:
                raise RuntimeError(f"Operation rejected: {stage.value}")
            self.session.on_root(self.root)
            self.session.log.emit(stage.value, "stage-complete")
        except BaseException:
            # Do not log exception values. Account operations can handle secrets.
            self.failed_stage = stage
            self.state = InstallStage.FAILED
            raise
        self.completed.append(stage)
        self.state = stage
        return result

    def prepare_target(self, operation):
        return self.execute(InstallStage.TARGET_READY, operation)

    def bootstrap(self, operation):
        return self.execute(InstallStage.BOOTSTRAPPED, operation)

    def install_packages(self, operation, hook):
        return self.execute(InstallStage.PACKAGES_INSTALLED, operation, hook)

    def verify_system(self, operation):
        return self.execute(InstallStage.SYSTEM_VERIFIED, operation)

    def label_initial(self, operation, labels):
        return self.execute(InstallStage.INITIAL_LABELING, operation, labels)

    def provision_keyring(self, worker, labels):
        if any(w.root != self.root or w.session is not self.session for w in (worker, labels)):
            raise ValueError("Target worker boundary mismatch")
        return self.execute(InstallStage.KEYRING_READY, worker.provision, labels)

    def require_account_ready(self):
        self.require(InstallStage.KEYRING_READY)
        end = self.ORDER.index(InstallStage.KEYRING_READY) + 1
        if tuple(self.completed) != self.ORDER[:end]:
            raise RuntimeError("Account configuration prerequisites incomplete")

    def configure_accounts(self, operation):
        self.require_account_ready()
        return self.execute(InstallStage.ACCOUNTS_CONFIGURED, operation)

    def label_accounts(self, operation, *args):
        return self.execute(InstallStage.ACCOUNTS_LABELED, operation, *args)

    def finalize_system(self, operation, *args):
        return self.execute(InstallStage.SYSTEM_FINALIZED, operation, *args)

    def relabel_final(self, operation):
        return self.execute(InstallStage.FINAL_RELABEL, operation)

    def verify_final(self, operation, *args):
        return self.execute(InstallStage.VERIFIED, operation, *args)

    def complete(self):
        """Complete provisioning only. Session cleanup still gates Qt success."""
        self.require(InstallStage.VERIFIED)
        if tuple(self.completed) != self.ORDER:
            raise RuntimeError("Installation stage verification incomplete")
        self.session.require_target()
        self.session.log.emit("target-provisioning", "mandatory-stages-verified")
        self.state = InstallStage.COMPLETE
        return True

    def status(self):
        return {
            "state": self.state.value,
            "completed": [stage.value for stage in self.completed],
            "failed_stage": self.failed_stage.value if self.failed_stage else None,
        }
