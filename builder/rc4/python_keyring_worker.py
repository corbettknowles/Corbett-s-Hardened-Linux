## CHL Development 
## SPX IMDENTIFER:3.0 
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git


"""Provision only the installed system's Pacman keyring.

Included by the builder in the isolated Python installer.
The caller supplies its already-validated target boundary,
never a user-selected GPG home.
"""

import os
from pathlib import Path
import re
import stat


class KeyringWorker:
    DIRECTORY = "/etc/pacman.d/gnupg"

    INPUTS = (
        "archlinux.gpg",
        "archlinux-trusted",
        "archlinux-revoked",
    )

    def __init__(self, session, root):
        self.session = session
        self.root = Path(root)
        if self.root != session.target_root or not self.root.is_absolute() or self.root == Path("/"):
            raise ValueError("Invalid keyring target")
        self.home = self.root / self.DIRECTORY[1:]

    @staticmethod
    def protected(path, directory=False):
        """Validate ownership, path integrity and permissions."""

        info = path.lstat()
        valid = stat.S_ISDIR if directory else stat.S_ISREG

        if (
            path.resolve(strict=True) != path
            or not valid(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or (
                not directory
                and (
                    info.st_nlink != 1
                    or not info.st_size
                )
            )
        ):
            raise ValueError("Unsafe target keyring input")

    def check_source(self):
        """Verify authenticated public keyring source material."""

        self.session.on_root(self.home.parent)
        self.protected(self.home.parent, directory=True)

        # A fresh target must not contain an existing keyring.
        if os.path.lexists(self.home):
            raise ValueError(
                "Unexpected pre-existing target keyring"
            )

        source = self.root / "usr/share/pacman/keyrings"

        for name in self.INPUTS:
            item = source / name

            self.session.on_root(item)
            self.protected(item)

            verified = self.session.work / "keyrings" / name

            if item.read_bytes() != verified.read_bytes():
                raise ValueError(
                    "Target keyring differs from the signed archive"
                )

        trusted = (
            source / "archlinux-trusted"
        ).read_text(encoding="ascii")

        keys = [
            line.split(":")[0]
            for line in trusted.splitlines()
            if line and not line.startswith("#")
        ]

        if not keys or not all(
            re.fullmatch("[A-F0-9]{40}", key)
            for key in keys
        ):
            raise ValueError("Invalid Arch trust manifest")

        return keys

    def check_directory(self):
        """Keep the newly created keyring private through init and populate."""
        self.session.on_root(self.home)
        self.protected(self.home, directory=True)
        info = self.home.lstat()
        if info.st_gid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Unsafe target GPGDir ownership or permissions")

    def create(self):
        """Install-06: pacman-conf resolves GPGDir before pacman-key runs."""
        self.session.require_target()
        parent = self.home.parent
        self.session.on_root(parent)
        self.protected(parent, directory=True)
        # Anchor exclusive mkdir to the checked target parent. Never adopt,
        # delete or chmod a pre-existing keyring, including a dangling link.
        before = parent.lstat()
        fd = os.open(parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not os.path.samestat(before, os.fstat(fd)):
                raise ValueError("Target Pacman directory changed")
            os.mkdir(self.home.name, mode=0o700, dir_fd=fd)
            created = os.stat(self.home.name, dir_fd=fd, follow_symlinks=False)
        finally:
            os.close(fd)
        self.check_directory()
        if not os.path.samestat(created, self.home.lstat()):
            raise ValueError("Target GPGDir changed")
        self.session.log.emit("target-keyring-create", "target-gpgdir-created")

    def check_config(self):
        """Validate Pacman configuration after GPGDir creation."""

        self.check_directory()
        config = self.root / "etc/pacman.conf"
        self.session.on_root(config)
        self.protected(config)

        # Preserve the Install04 safeguard:
        # fail closed if pacman-conf returns an empty or
        # unexpected GPGDir, even with a successful exit.
        result = self.session.target(
            "/usr/bin/pacman-conf",
            "--config=/etc/pacman.conf",
            "gpgdir",
            capture_keyring=True,
        )

        expected = self.DIRECTORY.encode()

        if result.stdout.removesuffix(b"\n") not in (
            expected,
            expected + b"/",
        ):
            self.session.log.emit(
                "target-keyring-config",
                "invalid-gpgdir",
            )

            raise ValueError("Unexpected GPGDir")

    def initialize(self):
        """Initialize only the installed target keyring."""

        self.check_directory()
        self.session.keyring_started = True

        self.session.target(
            "/usr/bin/pacman-key",
            "--gpgdir",
            self.DIRECTORY,
            "--init",
            capture_keyring=True,
        )

    def check_home(self):
        """Validate the initialized target keyring."""

        self.check_directory()
        for name in ("pubring.gpg", "trustdb.gpg"):
            item = self.home / name

            self.session.on_root(item)
            self.protected(item)

    def populate(self):
        """Populate the initialized target with Arch public keys."""

        self.check_home()

        self.session.target(
            "/usr/bin/pacman-key",
            "--gpgdir",
            self.DIRECTORY,
            "--populate",
            "archlinux",
            capture_keyring=True,
        )

    def verify(self, keys):
        """Verify every required trusted primary fingerprint."""

        self.check_home()

        result = self.session.target(
            "/usr/bin/gpg",
            "--homedir",
            self.DIRECTORY,
            "--batch",
            "--no-auto-check-trustdb",
            "--with-colons",
            "--list-keys",
            *keys,
            capture_keyring="stderr",
        )

        seen = set()
        primary = False

        for line in result.stdout.splitlines():
            fields = line.split(b":")

            if fields[0] in (b"pub", b"sub"):
                if len(fields) < 2:
                    raise ValueError(
                        "Malformed target keyring record"
                    )

                primary = (
                    fields[0] == b"pub"
                    and fields[1] not in (
                        b"r",
                        b"e",
                        b"d",
                        b"i",
                    )
                )

            elif fields[0] == b"fpr" and primary:
                if len(fields) < 10:
                    raise ValueError(
                        "Malformed target fingerprint record"
                    )

                fingerprint = fields[9].decode("ascii")

                if not re.fullmatch(
                    "[A-F0-9]{40}",
                    fingerprint,
                ):
                    raise ValueError(
                        "Invalid target keyring fingerprint"
                    )

                seen.add(fingerprint)
                primary = False

        if not set(keys) <= seen:
            raise ValueError(
                "Incomplete installed Arch keyring"
            )

        self.session.log.emit(
            self.session.phase,
            f"verified-primary-keys={len(keys)}",
        )

    def provision(self, labels):
        """Provision the target keyring in mandatory order."""

        session = self.session

        if (labels.session is not session or labels.root != self.root
                or labels.KEYRING_DIRECTORY != self.DIRECTORY or not labels.initial_complete):
            raise ValueError("Invalid target labeling boundary")
        session.require_target()

        # Stage 1: Verify authenticated source material.
        session.stage("target-keyring")
        keys = self.check_source()

        # Stage 2: Establish the missing GPG directory.
        session.stage("target-keyring-create")
        self.create()
        labels.label_keyring()

        # Stage 3: Validate Pacman configuration.
        session.stage("target-keyring-config")
        self.check_config()

        # Stage 4: Initialize the target keyring.
        session.stage("target-keyring-init")
        self.initialize()

        # Stage 5: Import trusted public keyring material.
        session.stage("target-keyring-populate")
        self.populate()

        # Stage 6: Verify the completed keyring.
        session.stage("target-keyring-verify")
        self.verify(keys)

    def stop_agent(self):
        """Stop only the installed target's GPG agent."""

        if (
            not self.session.keyring_started
            or not os.path.lexists(self.home)
        ):
            return

        self.session.on_root(self.home)
        self.protected(self.home, directory=True)

        self.session.target(
            "/usr/bin/gpgconf",
            "--homedir",
            self.DIRECTORY,
            "--kill",
            "gpg-agent",
            capture_keyring="stderr",
        )
