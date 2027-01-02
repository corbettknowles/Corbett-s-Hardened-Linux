
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""CHL installed-target SELinux account validation.

Responsibilities:
    - Verify the installed-target boundary.
    - Validate SELinux policy configuration.
    - Validate administrator and root identities.
    - Validate account database permissions.
    - Validate SELinux login mappings.
    - Validate required PAM components.
    - Verify installed account security contexts.
    - Report precise validation failure identifiers.

This worker supplements the existing CHL structural
account validator.

Account creation and relabeling must complete before
this worker performs its final context validation.

This worker must never:
    - Modify account credentials.
    - Modify PAM configuration.
    - Disable SELinux enforcement.
    - Modify SELinux policy.
    - Perform filesystem relabeling.
    - Expose password hashes or credentials.
"""

from __future__ import annotations

import os
import re
import stat

from pathlib import Path


class AccountPolicyValidationError(RuntimeError):

    def __init__(self, reason, status=1):

        self.reason = reason
        self.status = status

        super().__init__(reason)


class SELinuxAccountValidationWorker:

    TARGET_ROOT = Path("/mnt/hardened-target")

    ACCOUNT_DATABASES = {
        "passwd": 7,
        "shadow": 9,
        "group": 4,
        "gshadow": 4,
    }

    REQUIRED_PAM_FILES = (
        "login",
        "system-auth",
        "passwd",
        "chpasswd",
        "sudo",
        "sddm",
    )

    REQUIRED_PAM_MODULES = (
        "pam_unix.so",
        "pam_selinux.so",
    )

    REQUIRED_ACCOUNT_CONTEXTS = (
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/pam.d",
        "/etc/pam.d/login",
        "/etc/pam.d/system-auth",
        "/etc/pam.d/passwd",
        "/etc/pam.d/chpasswd",
        "/etc/pam.d/sudo",
        "/etc/pam.d/sddm",
        "/etc/sudoers",
        "/usr/bin/sudo",
        "/root",
    )

    MAX_DATABASE_SIZE = 8 * 1024 * 1024
    MAX_CONFIGURATION_SIZE = 1024 * 1024

    def __init__(
        self,
        session,
        administrator,
        policy_type="refpolicy",
        reporter=None,
    ):

        self.session = session

        self.root = Path(
            session.target_root
        )

        self.administrator = administrator
        self.policy_type = policy_type

        self.reporter = (
            reporter
            or self.default_reporter
        )

        self.failures = []
        self.completed = []

        self.uid = None
        self.gid = None

        self.policy_file = None

        self.executed = False
        self.reporting_failed = False

        self.require(
            isinstance(administrator, str)
            and re.fullmatch(
                r"[a-z_][a-z0-9_-]{0,31}",
                administrator,
            )
            and administrator not in (
                "root",
                "hardened",
            ),
            "invalid-administrator-name",
        )

        self.require(
            isinstance(policy_type, str)
            and re.fullmatch(
                r"[a-zA-Z0-9_-]+",
                policy_type,
            ),
            "invalid-policy-type",
        )

        self.verify_boundary()

    def default_reporter(self, message):

        self.session.log.emit(
            "account-and-policy-validation",
            message,
        )

    def emit(self, message):

        try:

            self.reporter(
                f"SELINUX-ACCOUNT-VALIDATION {message}"
            )

        except Exception:

            self.reporting_failed = True

    def require(self, condition, reason):

        if not condition:

            self.failures.append(reason)

            self.emit(
                f"FAIL reason={reason}"
            )

            raise AccountPolicyValidationError(
                reason
            )

    def complete(self, name):

        self.completed.append(name)

        self.emit(
            f"PASS check={name}"
        )

    def verify_boundary(self):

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

        self.session.require_target()

        self.complete(
            "target-boundary"
        )

    def target_path(
        self,
        relative,
        *,
        expected_type=None,
    ):

        relative = Path(relative)

        self.require(
            not relative.is_absolute()
            and ".." not in relative.parts,
            "invalid-relative-target-path",
        )

        path = self.root / relative

        try:

            resolved = path.resolve(
                strict=True
            )

        except OSError:

            raise AccountPolicyValidationError(
                "required-target-path-missing"
            ) from None

        self.require(
            resolved == path,
            "redirected-target-path",
        )

        self.require(
            resolved.is_relative_to(
                self.root
            ),
            "target-path-escaped-boundary",
        )

        self.session.on_target(path)

        metadata = path.lstat()

        if expected_type == "file":

            self.require(
                stat.S_ISREG(
                    metadata.st_mode
                ),
                "unexpected-target-file-type",
            )

        elif expected_type == "directory":

            self.require(
                stat.S_ISDIR(
                    metadata.st_mode
                ),
                "unexpected-target-directory-type",
            )

        return path

    def read_protected_file(
        self,
        relative,
        *,
        maximum_size=None,
        private=False,
    ):

        path = self.target_path(
            relative,
            expected_type="file",
        )

        if maximum_size is None:

            maximum_size = (
                self.MAX_CONFIGURATION_SIZE
            )

        fd = os.open(
            path,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
        )

        with os.fdopen(
            fd,
            "rb",
        ) as stream:

            metadata = os.fstat(
                stream.fileno()
            )

            self.require(
                stat.S_ISREG(
                    metadata.st_mode
                ),
                "protected-file-not-regular",
            )

            self.require(
                metadata.st_uid == 0,
                "protected-file-owner",
            )

            self.require(
                metadata.st_nlink == 1,
                "protected-file-hardlink",
            )

            self.require(
                not metadata.st_mode & 0o022,
                "protected-file-writable",
            )

            if private:

                self.require(
                    not metadata.st_mode & 0o077,
                    "private-account-file-permissions",
                )

            self.require(
                metadata.st_size <= maximum_size,
                "protected-file-size-limit",
            )

            content = stream.read(
                maximum_size + 1
            )

            self.require(
                len(content) <= maximum_size,
                "protected-file-size-limit",
            )

        try:

            return content.decode(
                "utf-8",
                errors="strict",
            )

        except UnicodeError:

            raise AccountPolicyValidationError(
                "protected-file-encoding"
            ) from None

    def read_database(self, name):

        self.require(
            name in self.ACCOUNT_DATABASES,
            "unapproved-account-database",
        )

        content = self.read_protected_file(
            f"etc/{name}",
            maximum_size=self.MAX_DATABASE_SIZE,
            private=name in (
                "shadow",
                "gshadow",
            ),
        )

        records = {}

        expected_fields = (
            self.ACCOUNT_DATABASES[name]
        )

        for line in content.splitlines():

            self.require(
                bool(line),
                f"{name}-empty-record",
            )

            fields = line.split(":")

            self.require(
                len(fields) == expected_fields,
                f"{name}-invalid-field-count",
            )

            account = fields[0]

            self.require(
                bool(account),
                f"{name}-empty-account-name",
            )

            self.require(
                account not in records,
                f"{name}-duplicate-account",
            )

            records[account] = fields

        self.require(
            bool(records),
            f"{name}-empty-database",
        )

        self.complete(
            f"{name}-database"
        )

        return records

    def validate_password_state(
        self,
        shadow,
        account,
        reason,
    ):

        self.require(
            account in shadow,
            f"{reason}-shadow-entry-missing",
        )

        password_hash = shadow[account][1]

        self.require(
            bool(password_hash)
            and not password_hash.startswith(
                ("!", "*")
            ),
            f"{reason}-password-locked",
        )

        # Preserve CHL's supported password
        # hashing formats.
        self.require(
            password_hash.startswith(
                ("$y$", "$6$")
            ),
            f"{reason}-password-hash-format",
        )

        # Never emit or return password hashes.
        del password_hash

    def validate_accounts(self):

        self.emit(
            "START account-databases"
        )

        passwd = self.read_database(
            "passwd"
        )

        shadow = self.read_database(
            "shadow"
        )

        groups = self.read_database(
            "group"
        )

        gshadow = self.read_database(
            "gshadow"
        )

        self.require(
            set(passwd) == set(shadow),
            "passwd-shadow-inventory-mismatch",
        )

        self.require(
            set(groups) == set(gshadow),
            "group-gshadow-inventory-mismatch",
        )

        self.require(
            "root" in passwd,
            "root-account-missing",
        )

        self.require(
            self.administrator in passwd,
            "administrator-account-missing",
        )

        self.require(
            "hardened" not in passwd,
            "live-account-present",
        )

        root = passwd["root"]

        self.require(
            root[1] == "x"
            and root[2] == "0"
            and root[3] == "0"
            and root[5] == "/root"
            and root[6] == "/usr/bin/bash",
            "root-account-identity",
        )

        self.validate_password_state(
            shadow,
            "root",
            "root",
        )

        admin = passwd[
            self.administrator
        ]

        self.require(
            admin[1] == "x",
            "administrator-shadow-reference",
        )

        try:

            self.uid = int(admin[2])
            self.gid = int(admin[3])

        except ValueError:

            raise AccountPolicyValidationError(
                "administrator-numeric-identity"
            ) from None

        self.require(
            1000 <= self.uid <= 65533,
            "administrator-uid-range",
        )

        self.require(
            1000 <= self.gid <= 65533,
            "administrator-gid-range",
        )

        self.require(
            admin[5]
            == f"/home/{self.administrator}",
            "administrator-home-path",
        )

        self.require(
            admin[6] == "/usr/bin/fish",
            "administrator-login-shell",
        )

        self.validate_password_state(
            shadow,
            self.administrator,
            "administrator",
        )

        self.require(
            self.administrator in groups,
            "administrator-primary-group-missing",
        )

        self.require(
            groups[self.administrator][2]
            == str(self.gid),
            "administrator-primary-group",
        )

        self.require(
            "wheel" in groups
            and "wheel" in gshadow,
            "wheel-group-missing",
        )

        wheel_members = (
            groups["wheel"][3].split(",")
        )

        secure_wheel_members = (
            gshadow["wheel"][3].split(",")
        )

        self.require(
            wheel_members
            == [self.administrator],
            "wheel-membership",
        )

        self.require(
            secure_wheel_members
            == [self.administrator],
            "wheel-gshadow-membership",
        )

        self.require(
            not gshadow["wheel"][2],
            "wheel-group-administrators",
        )

        del shadow
        del gshadow

        self.complete(
            "root-account"
        )

        self.complete(
            "administrator-account"
        )

        self.complete(
            "administrator-wheel-membership"
        )

    def validate_home_directories(self):

        self.emit(
            "START home-directories"
        )

        root_home = self.target_path(
            "root",
            expected_type="directory",
        )

        metadata = root_home.lstat()

        self.require(
            metadata.st_uid == 0
            and metadata.st_gid == 0,
            "root-home-ownership",
        )

        self.require(
            stat.S_IMODE(metadata.st_mode) == 0o700,
            "root-home-permissions",
        )

        admin_home = self.target_path(
            f"home/{self.administrator}",
            expected_type="directory",
        )

        metadata = admin_home.lstat()

        self.require(
            metadata.st_uid == self.uid
            and metadata.st_gid == self.gid,
            "administrator-home-ownership",
        )

        self.require(
            stat.S_IMODE(
                metadata.st_mode
            ) == 0o700,
            "administrator-home-permissions",
        )

        self.complete(
            "home-directories"
        )

    def validate_policy_configuration(self):

        self.emit(
            "START selinux-policy-configuration"
        )

        content = self.read_protected_file(
            "etc/selinux/config"
        )

        settings = {}

        for raw in content.splitlines():

            line = raw.strip()

            if not line or line.startswith("#"):
                continue

            key, separator, value = (
                line.partition("=")
            )

            if not separator:
                continue

            key = key.strip()

            value = (
                value.split("#", 1)[0]
                .strip()
                .strip("\"'")
            )

            if key not in (
                "SELINUX",
                "SELINUXTYPE",
            ):
                continue

            self.require(
                key not in settings,
                "duplicate-selinux-setting",
            )

            settings[key] = value

        self.require(
            settings.get("SELINUX")
            == "enforcing",
            "selinux-not-configured-enforcing",
        )

        self.require(
            settings.get("SELINUXTYPE")
            == self.policy_type,
            "selinux-policy-type-mismatch",
        )

        self.complete(
            "selinux-policy-configuration"
        )

    def validate_compiled_policy(self):

        self.emit(
            "START compiled-selinux-policy"
        )

        directory = self.target_path(
            f"etc/selinux/{self.policy_type}/policy",
            expected_type="directory",
        )

        candidates = []

        for entry in directory.iterdir():

            match = re.fullmatch(
                r"policy\.(\d+)",
                entry.name,
            )

            if not match:
                continue

            relative = entry.relative_to(
                self.root
            )

            path = self.target_path(
                relative,
                expected_type="file",
            )

            metadata = path.lstat()

            self.require(
                metadata.st_uid == 0
                and not metadata.st_mode & 0o022,
                "compiled-policy-permissions",
            )

            self.require(
                metadata.st_size > 0,
                "compiled-policy-empty",
            )

            candidates.append(
                (
                    int(match.group(1)),
                    path,
                )
            )

        self.require(
            bool(candidates),
            "compiled-policy-missing",
        )

        # The authenticated CHL refpolicy supplies exactly policy.35.
        self.require([version for version, _ in candidates] == [35], "compiled-policy-version")
        version, self.policy_file = max(
            candidates,
            key=lambda item: item[0],
        )

        contexts = self.target_path(
            f"etc/selinux/{self.policy_type}/"
            "contexts/files/file_contexts",
            expected_type="file",
        )

        metadata = contexts.lstat()

        self.require(
            metadata.st_uid == 0
            and not metadata.st_mode & 0o022
            and metadata.st_size > 0,
            "file-contexts-invalid",
        )

        self.emit(
            f"POLICY version={version}"
        )

        self.complete(
            "compiled-selinux-policy"
        )

    def validate_login_mappings(self):

        self.emit(
            "START selinux-login-mappings"
        )

        content = self.read_protected_file(
            f"etc/selinux/{self.policy_type}/seusers"
        )

        mappings = {}

        for raw in content.splitlines():

            line = raw.strip()

            if not line or line.startswith("#"):
                continue

            fields = line.split(":", 2)

            self.require(
                len(fields) >= 2,
                "selinux-login-mapping-format",
            )

            login = fields[0].strip()
            selinux_user = fields[1].strip()

            self.require(
                bool(login)
                and bool(selinux_user),
                "selinux-login-mapping-empty",
            )

            self.require(
                login not in mappings,
                "selinux-login-mapping-duplicate",
            )

            self.require(
                re.fullmatch(
                    r"[a-zA-Z0-9_]+",
                    selinux_user,
                ),
                "selinux-user-mapping-format",
            )

            mappings[login] = selinux_user

        # Match the mappings supplied by the pinned CHL refpolicy package.
        self.require(mappings == {"root": "root", "__default__": "user_u"},
                     "selinux-login-mapping-mismatch")
        for account, role in (
            ("root", "root"),
            (
                self.administrator,
                "administrator",
            ),
        ):

            mapping = mappings.get(
                account,
                mappings.get("__default__"),
            )

            self.require(
                bool(mapping),
                f"{role}-selinux-mapping-missing",
            )

            self.emit(
                f"MAPPING account-role={role} "
                f"selinux-user={mapping}"
            )

        self.complete(
            "selinux-login-mappings"
        )

    def validate_pam_components(self):

        self.emit(
            "START pam-components"
        )

        for name in self.REQUIRED_PAM_FILES:

            path = self.target_path(
                f"etc/pam.d/{name}",
                expected_type="file",
            )

            metadata = path.lstat()

            self.require(
                metadata.st_uid == 0
                and not metadata.st_mode & 0o022
                and metadata.st_size > 0,
                f"pam-config-{name}-invalid",
            )

            self.emit(
                f"PASS pam-config={name}"
            )

        for name in self.REQUIRED_PAM_MODULES:

            path = self.target_path(
                f"usr/lib/security/{name}",
                expected_type="file",
            )

            metadata = path.lstat()

            self.require(
                metadata.st_uid == 0
                and not metadata.st_mode & 0o022
                and metadata.st_size > 0,
                f"pam-module-{name}-invalid",
            )

            self.emit(
                f"PASS pam-module={name}"
            )

        # Exact PAM configuration hashes remain
        # enforced by the existing CHL AUTH_PINS
        # verification in the installer.

        self.complete(
            "pam-components"
        )

    def validate_context(self, absolute_path):

        self.require(
            isinstance(absolute_path, str)
            and absolute_path.startswith("/")
            and absolute_path != "/",
            "invalid-context-path",
        )

        relative = absolute_path.lstrip("/")

        path = self.target_path(
            relative
        )

        try:

            raw_context = os.getxattr(
                path,
                "security.selinux",
                follow_symlinks=False,
            )

            context = raw_context.rstrip(
                b"\x00"
            ).decode(
                "ascii",
                errors="strict",
            )

        except OSError as exc:

            self.emit(
                f"CONTEXT-UNAVAILABLE "
                f"path={absolute_path} "
                f"errno={exc.errno}"
            )

            raise AccountPolicyValidationError(
                "selinux-context-unavailable"
            ) from None

        except UnicodeError:

            raise AccountPolicyValidationError(
                "selinux-context-encoding"
            ) from None

        fields = context.split(":", 3)

        self.require(
            len(fields) >= 3
            and all(fields[:3]),
            "selinux-context-format",
        )

        self.require(
            fields[2] != "unlabeled_t",
            "selinux-unlabeled-object",
        )

        self.emit(
            f"CONTEXT path={absolute_path} "
            f"context={context}"
        )

        # Use the installed target's own policy
        # lookup utility through Session.target().
        #
        # Do not infer success or failure from
        # verbose setfiles output.

        try:

            self.session.target(
                "/usr/bin/matchpathcon",
                "-V",
                absolute_path,
                capture_stderr=True,
            )

        except Exception as exc:

            reason = getattr(
                exc,
                "reason",
                "context-verification-failed",
            )

            self.emit(
                f"CONTEXT-MISMATCH "
                f"path={absolute_path} "
                f"reason={reason}"
            )

            raise AccountPolicyValidationError(
                "selinux-context-verification-failed"
            ) from exc

        self.emit(
            f"PASS context={absolute_path}"
        )

    def validate_account_contexts(self):

        self.emit(
            "START account-security-contexts"
        )

        paths = (
            *self.REQUIRED_ACCOUNT_CONTEXTS,
            f"/home/{self.administrator}",
        )

        for path in paths:

            self.session.require_target()

            self.validate_context(
                path
            )

        self.complete(
            "account-security-contexts"
        )

    def validate(self):

        if self.executed:

            raise AccountPolicyValidationError(
                "account-validation-already-executed"
            )

        self.executed = True

        self.emit(
            "START account-and-policy-validation"
        )

        try:

            self.verify_boundary()

            self.validate_accounts()

            self.validate_home_directories()

            self.validate_policy_configuration()

            self.validate_compiled_policy()

            self.validate_login_mappings()

            self.validate_pam_components()

            self.validate_account_contexts()

            self.session.require_target()

            self.require(
                not self.reporting_failed
                and not getattr(
                    self.session.log,
                    "failed",
                    False,
                ),
                "account-validation-record-failed",
            )

        except AccountPolicyValidationError as exc:

            if exc.reason not in self.failures:

                self.failures.append(
                    exc.reason
                )

            self.emit(
                f"RESULT exit=1 "
                f"reason={exc.reason} "
                f"checks-completed="
                f"{len(self.completed)}"
            )

            raise

        except Exception as exc:

            reason = getattr(
                exc,
                "reason",
                "account-policy-validation-error",
            )

            if (
                not isinstance(reason, str)
                or not re.fullmatch(
                    r"[a-zA-Z0-9_.-]{1,128}",
                    reason,
                )
            ):

                reason = (
                    "account-policy-validation-error"
                )

            self.failures.append(reason)

            self.emit(
                f"RESULT exit=1 "
                f"reason={reason} "
                f"exception={type(exc).__name__}"
            )

            raise AccountPolicyValidationError(
                reason
            ) from exc

        self.emit(
            f"RESULT exit=0 "
            f"checks-completed={len(self.completed)} "
            f"account-policy-verified=yes"
        )

        if (
            self.reporting_failed
            or getattr(
                self.session.log,
                "failed",
                False,
            )
        ):

            raise AccountPolicyValidationError(
                "account-validation-record-failed"
            )

        return True
