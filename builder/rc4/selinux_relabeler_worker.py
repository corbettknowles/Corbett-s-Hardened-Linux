## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""Apply and verify installed-target SELinux contexts under enforcement."""

import os
from pathlib import Path
import stat


class SELinuxRelabelerWorker:
    """Use only the installed policy and the installer's checked chroot."""

    KEYRING_DIRECTORY = "/etc/pacman.d/gnupg"
    ACCOUNT_PATHS = (
        "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
        "/etc/hostname", "/root", "/home",
    )
    # CHL has separate Btrfs subvolumes. -x confines each traversal, so list
    # each one explicitly. Never traverse the live binds, tmpfs or FAT ESP.
    EXCLUDED_PATHS = ("/dev", "/proc", "/sys", "/run", "/boot")
    FILESYSTEMS = ("/", "/home", "/var/log", "/.snapshots")

    def __init__(self, session, root, policy_type):
        self.session = session
        self.root = Path(root)
        if self.root != session.target_root or not self.root.is_absolute() or self.root == Path("/"):
            raise ValueError("Invalid relabel target")
        if policy_type != "refpolicy":
            raise ValueError("Unexpected CHL policy type")
        self.policy_type = policy_type
        self.initial_complete = False
        self.keyring_complete = False
        self.accounts_complete = False
        self.final_complete = False
        session.on_root(self.root)

    def target_path(self, path):
        relative = Path(path)
        if (relative.anchor != "/" or ".." in relative.parts
                or any(relative.is_relative_to(base) for base in self.EXCLUDED_PATHS)):
            raise ValueError("Unsafe relabel path")
        target = self.root / relative.relative_to("/")
        # /home and /var/log are distinct mounts. Do not weaken on_root()
        # just to accept them. Validate their actual mount and subvolume.
        self.session.on_target(target)
        return target

    @staticmethod
    def protected_file(path):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or path.resolve(strict=True) != path
                or info.st_uid or info.st_gid or info.st_mode & 0o022 or not info.st_size):
            raise ValueError("Unsafe SELinux policy configuration")

    def check_policy(self):
        """The signed CHL package set pins refpolicy and policy.35."""
        self.session.require_target()
        config = self.target_path("/etc/selinux/config")
        self.protected_file(config)
        for key in ("contexts/files/file_contexts", "policy/policy.35"):
            self.protected_file(self.target_path(f"/etc/selinux/{self.policy_type}/{key}"))
        expected = {"SELINUX": "enforcing", "SELINUXTYPE": self.policy_type}
        settings = {}
        for line in config.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.strip().partition("=")
            key = key.strip()
            if key in expected:
                if not sep or key in settings:
                    raise ValueError("Duplicate or malformed SELinux setting")
                settings[key] = value.strip()
        if settings != expected:
            raise ValueError("Unexpected installed SELinux policy")
        mode = self.session.target("/usr/bin/getenforce", capture_stderr=True)
        if mode.stdout.strip() != b"Enforcing":
            raise RuntimeError("SELinux enforcement required")

    def check_filesystem(self, path="/"):
        os.listxattr(self.target_path(path), follow_symlinks=False)

    def check_label(self, path):
        target = self.target_path(path)
        label = os.getxattr(target, "security.selinux", follow_symlinks=False)
        if not label.rstrip(b"\x00"):
            raise ValueError("Empty SELinux context")

    def _restore_all(self, verify=False):
        # Retain the restorecon invocation tested on install-06. A successful
        # dry run can still report pending changes, which must block success.
        args = ["-R", "-x"]
        for path in self.EXCLUDED_PATHS:
            args.extend(("-e", path))
        for path in self.FILESYSTEMS:
            self.check_filesystem(path)
        if verify:
            args[:0] = ["-n", "-v"]
        result = self.session.target("/usr/bin/restorecon", *args, *self.FILESYSTEMS,
                                     capture_stderr=True)
        if verify and result.stdout.strip():
            raise RuntimeError("Pending SELinux label changes")

    def verify_contexts(self, required_paths):
        paths = tuple(required_paths)
        if not paths:
            raise ValueError("Missing required contexts")
        for path in paths:
            self.check_label(path)
        self.session.target("/usr/bin/matchpathcon", "-V", *paths, capture_stderr=True)

    def label_initial(self):
        if self.initial_complete:
            raise RuntimeError("Initial labeling already completed")
        self.session.stage("initial-label-enforcement")
        self.check_policy()
        self.session.stage("initial-label-restore")
        self._restore_all()
        self.initial_complete = True

    def label_keyring(self):
        """The GPG directory did not exist at the initial label pass."""
        if not self.initial_complete or self.keyring_complete:
            raise RuntimeError("Unexpected keyring labeling stage")
        self.session.stage("target-selinux-keyring")
        self.check_policy()
        target = self.target_path(self.KEYRING_DIRECTORY)
        info = target.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_gid
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("Unsafe target GPG directory")
        self.session.target("/usr/bin/restorecon", "-F", self.KEYRING_DIRECTORY,
                            capture_stderr=True)
        self.verify_contexts((self.KEYRING_DIRECTORY,))
        self.keyring_complete = True

    def label_accounts(self, required_paths):
        if not self.initial_complete or not self.keyring_complete or self.accounts_complete:
            raise RuntimeError("Unexpected account labeling stage")
        self.session.stage("selinux-target-labels")
        self.check_policy()
        self._restore_all()
        self._verify_system(required_paths)
        self.accounts_complete = True

    def relabel_final(self):
        if not self.accounts_complete or self.final_complete:
            raise RuntimeError("Unexpected final labeling stage")
        self.session.stage("target-selinux-final")
        self.check_policy()
        self._restore_all()
        self.final_complete = True

    def _verify_system(self, required_paths):
        if not required_paths:
            raise ValueError("Missing system label checks")
        self._restore_all(verify=True)
        self.verify_contexts(("/", *self.ACCOUNT_PATHS, self.KEYRING_DIRECTORY, *required_paths))

    def verify_final(self, required_paths):
        if not all((self.initial_complete, self.keyring_complete,
                    self.accounts_complete, self.final_complete)):
            raise RuntimeError("Mandatory SELinux labeling stages incomplete")
        self.session.stage("final-label-verification")
        self.check_policy()
        self._verify_system(required_paths)
        return True

    def status(self):
        return {
            "policy_type": self.policy_type,
            "initial_complete": self.initial_complete,
            "keyring_complete": self.keyring_complete,
            "accounts_complete": self.accounts_complete,
            "final_complete": self.final_complete,
        }
