
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""Target-only account database and login policy checks.

Preserves CHL structural account validation and authentication
policy requirements.

Reports structured failure identifiers through the existing
installer Failure interface.

Never exposes account records, password hashes, or credentials
to diagnostic sinks.
"""


# Install-07 used an inventory from a different Pacman build. These are
# the exact users in the pinned CHL sysusers declarations for all profiles.
# Reserve alpm even though this build has no DownloadUser or alpm.conf.
SERVICE_ACCOUNTS = frozenset(
    "root bin daemon mail ftp http nobody dbus systemd-coredump systemd-imds "
    "systemd-network systemd-oom systemd-journal-remote systemd-resolve "
    "systemd-timesync tss uuidd avahi polkitd pcscd sddm brltty".split()
)
RESERVED_ACCOUNTS = SERVICE_ACCOUNTS | {"alpm", "hardened", "gdm"}
GUARDED_PACMAN_SHA256 = "771c8819ec2aa8cc6e399b572f20f1af7711f6630482c42366b8261d1c39c3be"
SUDO_CONF_SHA256 = "f688ac6620d09e5bf2a2adf0654cae38f3330a9220a25a529fb0eacd8d8f22f0"
VENDOR_SUDOERS_SHA256 = "367f88ea6741558538ed9e60ce0515d85d650f6e127a788c1f47d0a09508fcbe"
INSTALLED_SUDOERS = (
    "Defaults env_reset\n"
    "Defaults mail_badpass\n"
    'Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
    "root ALL=(ALL:ALL) ALL\n"
    "%wheel ALL=(ALL:ALL) ALL\n"
    "#includedir /etc/sudoers.d\n"
)


def check_service_inventory(users, shadow, admin):
    # No optional services. Refuse unexpected accounts as well as missing ones.
    require(admin not in RESERVED_ACCOUNTS, "reserved-administrator")
    expected = SERVICE_ACCOUNTS | {admin}
    require(set(users) == expected, "account-inventory")
    require(set(shadow) == expected, "shadow-inventory")


def prepare_account_policy(session):
    """Apply the existing installed CHL policy only to a verified fresh target."""
    session.require_target()
    root = session.target_root
    require(root == ROOT and root != Path("/") and root.is_mount(), "account-target-boundary")

    # Check the exact guarded configuration and the inert, comment-only
    # vendor sudo.conf before touching either target inode.
    for name, digest in (("etc/pacman.conf", GUARDED_PACMAN_SHA256),
                         ("etc/sudo.conf", SUDO_CONF_SHA256)):
        path = root / name
        session.on_root(path)
        meta = path.lstat()
        require(stat.S_ISREG(meta.st_mode) and (meta.st_uid, meta.st_gid, meta.st_nlink) == (0, 0, 1)
                and not meta.st_mode & 0o022 and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
                "unreviewed-account-policy-input")
    overrides = root / "etc/sudoers.d"
    session.on_root(overrides)
    require(not any(overrides.iterdir()), "unexpected-sudo-override")

    # The filesystem package supplies /root as 0750. Tighten just this
    # directory to the account worker's required owner-only access.
    home = root / "root"
    session.on_root(home)
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        meta = os.fstat(fd)
        require((meta.st_uid, meta.st_gid) == (0, 0) and stat.S_IMODE(meta.st_mode) in (0o750, 0o700),
                "root-home-package-metadata")
        os.fchmod(fd, 0o700)
        require(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700, "root-home-permissions")
    finally:
        os.close(fd)

    # Only the signed stock input is eligible. Keep its inode, label, mode
    # and owner. Never copy the live policy or allow passwordless sudo.
    path = root / "etc/sudoers"
    session.on_root(path)
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "r+b") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and (meta.st_uid, meta.st_gid, meta.st_nlink) == (0, 0, 1)
                and stat.S_IMODE(meta.st_mode) == 0o440 and meta.st_size == 5031,
                "sudoers-package-metadata")
        require(hashlib.sha256(stream.read()).hexdigest() == VENDOR_SUDOERS_SHA256, "sudoers-package-input")
        stream.seek(0)
        stream.write(INSTALLED_SUDOERS.encode("ascii"))
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    session.target("/usr/bin/visudo", "-c", "-f", "/etc/sudoers", capture_stderr=True)


def validate_accounts(root, source, admin):

    # Preserve the original checks. Return only numeric IDs.
    # Never propagate account records or exception values
    # to the diagnostic sinks.

    pins = AUTH_PINS

    def require(ok, reason):

        if not ok:

            # Convert existing validation descriptions into
            # structured diagnostic-compatible identifiers.
            # Never include account database contents.

            identifier = re.sub(
                r"[^a-zA-Z0-9_.-]+",
                "-",
                reason,
            ).strip("-").lower()

            identifier = identifier[:128].rstrip("-")

            raise Failure(
                identifier or "account-validation-failed",
                1,
            )

    def protected(key, directory=False):

        p = root / key

        require(
            p.resolve(strict=True) == p,
            "redirected path " + key,
        )

        st = p.stat()

        require(
            st.st_uid == 0
            and not st.st_mode & 0o022
            and (
                stat.S_ISDIR(st.st_mode)
                if directory
                else stat.S_ISREG(st.st_mode)
            ),
            "ownership or mode " + key,
        )

        return p

    def database(name, fields):

        p = protected("etc/" + name)

        if name.endswith("shadow"):

            require(
                not p.stat().st_mode & 0o077,
                "private database mode",
            )

        result = {}

        for line in p.read_text().splitlines():

            row = line.split(":")

            require(
                len(row) == fields
                and row[0]
                and row[0] not in result,
                name + " record",
            )

            result[row[0]] = row

        return result

    def check():

        config = protected(
            "etc/selinux/config"
        ).read_text().splitlines()

        for setting in (
            "SELINUX=enforcing",
            "SELINUXTYPE=refpolicy",
        ):

            require(
                [
                    line.strip()
                    for line in config
                    if line.strip().startswith(
                        setting.split("=")[0] + "="
                    )
                ] == [setting],
                "installed SELinux configuration",
            )

        for key in (
            "etc",
            "home",
            "etc/pam.d",
            "etc/sudoers.d",
        ):

            protected(key, True)

        for key, digest in pins.items():

            require(
                hashlib.sha256(
                    protected(key).read_bytes()
                ).hexdigest() == digest,
                key,
            )

        # No extra identities, even locked,
        # from a diagnostic image.

        users = database("passwd", 7)
        shadow = database("shadow", 9)
        groups = database("group", 4)
        private = database("gshadow", 4)

        # GDM 51.2 ships a group-only sysusers
        # declaration, no login user.

        if (root / "usr/bin/gdm").exists():

            require(
                "gdm" in groups
                and groups["gdm"][2] == "120"
                and not groups["gdm"][3],
                "GDM service group",
            )

        check_service_inventory(users, shadow, admin)
        require(hashlib.sha256(protected("etc/pacman.conf").read_bytes()).hexdigest()
                == GUARDED_PACMAN_SHA256, "pacman-account-policy")
        require(
            set(groups) == set(private)
            and "hardened" not in groups,
            "group inventory",
        )

        require(
            len({
                int(row[2])
                for row in users.values()
            }) == len(users)
            and len({
                int(row[2])
                for row in groups.values()
            }) == len(groups),
            "duplicate numeric ID",
        )

        for name, row in users.items():

            require(
                row[1] == "x"
                and row[3] in {
                    entry[2]
                    for entry in groups.values()
                },
                "account linkage",
            )

            if name in (admin, "root"):

                # Arch yescrypt or SHA-512 crypt only.
                # Syntax is not a login test.

                require(
                    re.fullmatch(
                        r"\$(?:"
                        r"y\$[./0-9A-Za-z]+"
                        r"\$[./0-9A-Za-z]+"
                        r"\$[./0-9A-Za-z]{43}"
                        r"|"
                        r"6\$(?:rounds=[0-9]+\$)?"
                        r"[./0-9A-Za-z]{1,16}"
                        r"\$[./0-9A-Za-z]{86}"
                        r")",
                        shadow[name][1],
                    ),
                    "password storage",
                )

            else:

                require(
                    shadow[name][1].startswith(
                        ("!", "*")
                    )
                    and row[6].endswith(
                        ("/nologin", "/false")
                    ),
                    "unapproved interactive account",
                )

        require(
            users["root"][2:4] == ["0", "0"]
            and users["root"][5:] == [
                "/root",
                "/usr/bin/bash",
            ],
            "root identity",
        )

        uid, gid = map(
            int,
            users[admin][2:4],
        )

        require(
            1000 <= uid < 65534
            and gid >= 1000
            and groups[admin][2] == str(gid)
            and groups["wheel"][3]
            == private["wheel"][3]
            == admin
            and not private["wheel"][2],
            "administrator group membership",
        )

        for name, row in groups.items():

            for member_field in (
                row[3],
                private[name][2],
                private[name][3],
            ):

                require(
                    not member_field
                    or set(
                        member_field.split(",")
                    ) <= set(users),
                    "stale group member",
                )

        home = root / "home" / admin

        require(
            users[admin][5:] == [
                "/home/" + admin,
                "/usr/bin/fish",
            ]
            and home.is_dir()
            and home.resolve() == home
            and not os.path.lexists(
                root / "home/hardened"
            ),
            "home path",
        )

        st = home.stat()

        require(
            (
                st.st_uid,
                st.st_gid,
                stat.S_IMODE(st.st_mode),
            ) == (
                uid,
                gid,
                0o700,
            ),
            "home owner or permissions",
        )

        _rc4_user_desktop(home)
        for key, digest in _RC4_DEFAULT_HASHES.items():

            if not key.startswith(
                "etc/skel/.config/"
            ):

                continue

            f = home / key.removeprefix(
                "etc/skel/"
            )

            require(
                f.resolve() == f
                and f.is_file()
                and (
                    f.stat().st_uid,
                    f.stat().st_gid,
                ) == (uid, gid)
                and hashlib.sha256(
                    f.read_bytes()
                ).hexdigest() == (_USER_XML_SHA256 if key == _DESKTOP_XML else digest),
                "desktop defaults or owner " + key,
            )

        allowed = protected("etc/shells").read_text().splitlines()
        require("/bin/bash" in allowed and (root / "bin/bash").resolve(strict=True)
                == protected("usr/bin/bash"), "bash alias")
        for shell in (
            "/usr/bin/fish",
            "/usr/bin/bash",
        ):

            require(
                shell in allowed
                and protected(
                    shell[1:]
                ).stat().st_mode & 0o111,
                "login shell",
            )

        require(
            not any(
                protected(
                    "etc/sudoers.d",
                    True,
                ).iterdir()
            ),
            "unexpected sudo override",
        )

        sudoers = protected(
            "etc/sudoers"
        )

        require(stat.S_IMODE(sudoers.stat().st_mode) == 0o440
                and sudoers.read_bytes() == INSTALLED_SUDOERS.encode("ascii"), "sudo policy")
        # The signed package owns this comment-only file. Reject any
        # local plugin override, even if an attacker preserves its mode.
        require(hashlib.sha256(protected("etc/sudo.conf").read_bytes()).hexdigest()
                == SUDO_CONF_SHA256, "sudo configuration")
        require(
            stat.S_IMODE(
                protected(
                    "usr/bin/sudo"
                ).stat().st_mode
            ) == 0o4755,
            "sudo mode",
        )

        for key in (
            "etc/pam.d/sddm-autologin",
            "etc/sddm.conf",
            "usr/lib/pam.d/sddm-autologin",
            "usr/local/sbin/hardened-recovery-console",
            "etc/sddm.conf.d/30-hardened-xfce-session.conf",
            "etc/sddm.conf.d/10-hardened-live.conf",
        ):

            require(
                not os.path.lexists(root / key),
                "live or unexpected override " + key,
            )

        # Only the signed vendor defaults and a
        # theme-only drop-in. No login overrides.

        vendor_pins = {
            "usr/lib/sddm/sddm.conf.d/default.conf":
                "33f8cedbcaa4f1843714c8c4c7b7499d9c427abc39dcc848aac3d8c5da4588d8",

            "usr/lib/sddm/sddm.conf.d/zz-chl-deep-explorer.conf":
                "002490c6c8fdda94cc395cc034c652f082f1ad7aad042b5ff8f97abbf30ac1aa",
        }

        folder = protected(
            "usr/lib/sddm/sddm.conf.d",
            True,
        )

        require(
            {
                str(f.relative_to(root))
                for f in folder.iterdir()
            } == set(vendor_pins),
            "unexpected SDDM vendor file",
        )

        for key, digest in vendor_pins.items():

            require(
                hashlib.sha256(
                    protected(key).read_bytes()
                ).hexdigest() == digest,
                "altered SDDM vendor file " + key,
            )

        for key in (
            "etc/sddm.conf.d",
            "etc/polkit-1/rules.d",
        ):

            if os.path.lexists(root / key):

                require(
                    not any(
                        protected(
                            key,
                            True,
                        ).iterdir()
                    ),
                    "unexpected override " + key,
                )

        for base in (
            "etc/systemd/system",
            "usr/lib/systemd/system",
        ):

            for p in protected(
                base,
                True,
            ).rglob("*"):

                if p.suffix not in (
                    ".service",
                    ".conf",
                ):

                    continue

                require(
                    not re.search(
                        r"private[-_]?(?:admin|console)"
                        r"|chl[-_](?:diag|private)"
                        r"|live-autologin",
                        p.name,
                        re.I,
                    ),
                    "diagnostic unit",
                )

                if p.is_symlink():

                    require(
                        not re.search(
                            r"chl[-_](?:diag|private)"
                            r"|live-autologin"
                            r"|hardened-recovery",
                            os.readlink(p),
                            re.I,
                        ),
                        "live or diagnostic unit link",
                    )

                    continue

                if p.is_file():

                    for line in p.read_text(
                        errors="replace"
                    ).splitlines():

                        if line.lstrip().startswith(
                            "ExecStart"
                        ):

                            require(
                                not re.search(
                                    r"--autologin"
                                    r"|--skip-login"
                                    r"|agetty\b.*\s-a\b"
                                    r"|hardened-recovery-console",
                                    line,
                                ),
                                "console autologin",
                            )

        for key in (
            "etc/doas.conf",
            "etc/sudoers.d/10-hardened-live",
        ):

            require(
                not os.path.lexists(root / key),
                "unexpected privilege or console override " + key,
            )

        require(
            os.readlink(
                root / "etc/systemd/system/display-manager.service"
            ) == "/usr/lib/systemd/system/sddm.service",
            "SDDM selection",
        )

        require(
            os.readlink(
                root / "etc/systemd/system/default.target"
            ) == "/usr/lib/systemd/system/graphical.target",
            "graphical target",
        )

        return uid, gid

    try:

        return check()

    except Failure:

        # Preserve the exact structured validation
        # failure for the installer diagnostic worker.

        raise

    except FileNotFoundError:

        raise Failure(
            "account-validation-required-file-missing",
            1,
        ) from None

    except PermissionError:

        raise Failure(
            "account-validation-permission-denied",
            1,
        ) from None

    except UnicodeError:

        raise Failure(
            "account-validation-invalid-encoding",
            1,
        ) from None

    except KeyError:

        raise Failure(
            "account-validation-required-record-missing",
            1,
        ) from None

    except ValueError:

        raise Failure(
            "account-validation-invalid-record-value",
            1,
        ) from None

    except OSError:

        raise Failure(
            "account-validation-filesystem-error",
            1,
        ) from None
