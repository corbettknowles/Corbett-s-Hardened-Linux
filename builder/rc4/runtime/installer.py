
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""Target identity, authentication, verification and final outcome."""


class Installer(Packages):

    @staticmethod
    def target_mount_table():
        return mount_table()

    def verify_system(self):
        self.stage("verify-native-target")
        self.verify_native()
        self.write_boot()
        self.configure_wired_network()
        self.prepare_identity()

    def configure_wired_network(self):
        # Install 08 enabled networkd but left the VirtualBox NIC unmanaged.
        # Match only the tested wired adapter. Never replace an existing profile.
        self.stage("wired-network")
        self.require_target()
        directory = ROOT / "etc/systemd/network"
        self.on_root(directory)
        meta = directory.stat()
        require(directory.is_dir() and meta.st_uid == 0 and not meta.st_mode & 0o022,
                "unsafe-network-directory")
        profile = directory / "20-chl-virtualbox.network"
        require(not os.path.lexists(profile), "existing-network-profile")
        data = ("[Match]\nVirtualization=oracle\nName=enp0s3\nDriver=e1000\n\n"
                "[Network]\nDHCP=ipv4\n")
        with profile.open("x", encoding="ascii") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), 0o644)
        require(safe(profile).read_text() == data, "wired-network-config")

    def prepare_identity(self):
        self.stage("hostname")
        name = ask("\nHostname [chl]: ") or "chl"

        require(
            re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,63}", name),
            "hostname",
        )

        write_config(ROOT / "etc/hostname", name + "\n")

        self.require_target()
        self.stage("verify-authentication-inputs")

        for name in ("passwd", "group", "shadow", "gshadow"):
            require(
                safe(ROOT / "etc" / name).is_file(),
                "account-database",
            )

        for name in (
            "etc/pam.d",
            "etc/sudoers.d",
            "dev",
            "proc",
            "sys",
            "run",
        ):
            safe(ROOT / name)

        check_sudo(ROOT)

        for name, digest in AUTH_PINS.items():
            verify_image(ROOT / name, digest)

        self.stage("reject-live-state")

        for key in (
            "etc/pam.d/sddm-autologin",
            "etc/sudoers.d/10-hardened-live",
            "usr/local/sbin/hardened-install",
            "usr/local/bin/hardened-installer-qt",
            "usr/share/chl-target",
            "home/hardened",
        ):
            require(
                not os.path.lexists(ROOT / key),
                "live-state",
            )

        require(
            all(
                line.split(":")[0] != "hardened"
                for line in (
                    ROOT / "etc/passwd"
                ).read_text().splitlines()
            ),
            "live-user",
        )

    def prepare_labels(self, labels):

        # The failed install-04 target was still unlabeled
        # at the keyring step.
        #
        # Apply the same enforced policy before provisioning
        # identities. Keep the full relabel and verification
        # after account creation too.

        self.stage("initial-target-labels")
        labels.label_initial()

        self.stage("initial-label-check")

        library = (
            ROOT / "usr/lib/libsystemd.so.0"
        ).resolve(strict=True)

        require(
            library.parent == ROOT / "usr/lib"
            and library.is_file(),
            "library-path",
        )

        self.target(
            "/usr/bin/matchpathcon",
            "-V",
            "/usr/bin/agetty",
            "/usr/lib/libsystemd.so.0",
            "/" + str(library.relative_to(ROOT)),
            "/usr/bin/pacman-key",
            "/usr/bin/pacman-conf",
            "/etc/pacman.d",
            capture_stderr=True,
        )

        self.verify_machine_id()

    def verify_machine_id(self):

        # Fix for install-05.
        #
        # The signed systemd post-install script has already
        # initialized this fresh target.
        #
        # Never delete or regenerate its identity in a later,
        # differently labeled chroot.

        self.stage("target-machine-id")

        path = ROOT / "etc/machine-id"

        self.require_target()
        self.on_root(path)

        info = path.lstat()

        require(
            stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o444
            and (
                info.st_uid,
                info.st_gid,
                info.st_nlink,
                info.st_size,
            ) == (0, 0, 1, 33),
            "unsafe-machine-id",
        )

        fd = os.open(
            path,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK,
        )

        with os.fdopen(fd, "rb") as stream:

            require(
                os.path.samestat(
                    info,
                    os.fstat(stream.fileno()),
                ),
                "changed-machine-id",
            )

            data = stream.read(34)

        require(
            re.fullmatch(rb"[0-9a-f]{32}\n", data)
            and data != b"0" * 32 + b"\n",
            "invalid-machine-id",
        )

        for live in (
            Path("/etc/machine-id"),
            SOURCE / "etc/machine-id",
        ):

            if os.path.lexists(live):

                require(
                    not path.samefile(live)
                    and data.strip()
                    != live.read_bytes().strip(),
                    "live-machine-id",
                )

        # No identity bytes or derivatives go to the
        # console or diagnostic records.

        self.stage("machine-id-label")

        self.target(
            "/usr/bin/matchpathcon",
            "-V",
            "/etc/machine-id",
            capture_stderr=True,
        )

    def accounts(self):

        self.stage("prepare-account-policy")
        prepare_account_policy(self)
        self.stage("administrator-name")
        self.require_target()

        require(
            safe(ROOT / "etc/shadow").is_file(),
            "shadow",
        )

        admin = (
            ask("\nAdministrator username [corbett]: ")
            or "corbett"
        )

        require(
            re.fullmatch(
                "[a-z_][a-z0-9_-]{0,31}",
                admin,
            )
            and admin not in RESERVED_ACCOUNTS,
            "administrator-name",
        )

        # A package scriptlet may fail even when Pacman returns zero.
        # Refuse an unregistered shell before creating the account.
        allowed = safe(ROOT / "etc/shells").read_text().splitlines()
        for name in ("fish", "zsh"):
            shell = "/usr/bin/" + name
            binary = ROOT / shell[1:]
            if name in self.expected:
                require(shell in allowed and safe(binary).is_file()
                        and os.access(binary, os.X_OK), "unregistered-" + name)
            else:
                require(not os.path.lexists(binary) and shell not in allowed
                        and "/bin/" + name not in allowed, "unexpected-" + name)
        self.stage("create-administrator")

        require(
            not os.path.lexists(
                ROOT / "home" / admin
            ),
            "existing-home",
        )

        self.target(
            "/usr/bin/useradd",
            "-U",
            "-m",
            "-d",
            "/home/" + admin,
            "-G",
            "wheel",
            "-s",
            "/usr/bin/fish",
            admin,
        )

        self.stage("desktop-preferences")
        home = ROOT / "home" / admin
        self.on_target(home / ".config")
        _rc4_user_desktop(home, create=True)

        for account in (admin, "root"):

            self.stage(
                "root-password"
                if account == "root"
                else "administrator-password"
            )

            while True:

                first = ask(
                    f"\nPassword for installed {account}: ",
                    True,
                )

                second = ask(
                    "\nRepeat password: ",
                    True,
                )

                if (
                    first
                    and first == second
                    and "\n" not in first
                    and "\0" not in first
                ):

                    break

                print(
                    "\nPasswords must match "
                    "and cannot be empty."
                )

            self.target(
                "/usr/bin/chpasswd",
                data=f"{account}:{first}\n".encode(),
            )

            del first, second

        self.stage("installed-display-manager")
        self.require_target()

        systemctl = (
            "systemctl",
            f"--root={ROOT}",
        )

        if (
            ROOT
            / "usr/lib/systemd/system/gdm.service"
        ).exists():

            self.run(
                *systemctl,
                "disable",
                "gdm.service",
            )

        self.run(
            *systemctl,
            "set-default",
            "graphical.target",
        )

        self.run(
            *systemctl,
            "enable",
            "sddm.service",
        )

        for unit in (
            "systemd-networkd.service",
            "systemd-resolved.service",
        ):

            self.run(
                *systemctl,
                "enable",
                unit,
            )

            self.run(
                *systemctl,
                "is-enabled",
                "--quiet",
                unit,
            )

        if (
            ROOT
            / "usr/lib/systemd/system/systemd-resolved.service"
        ).exists():

            resolv = ROOT / "etc/resolv.conf"

            resolv.unlink(missing_ok=True)

            resolv.symlink_to(
                "../run/systemd/resolve/stub-resolv.conf"
            )

        return admin

    @staticmethod
    def required_contexts(admin):

        return (
            "/etc/pam.d/sudo",
            "/etc/pam.d/sddm",
            "/etc/pam.d/system-auth",
            "/etc/pam.d/chpasswd",
            "/etc/sudoers",
            "/usr/bin/sudo",
            "/home/" + admin,
        )

    def validate_and_label_accounts(
        self,
        labels,
        admin,
    ):

        # Preserve the original structural account checks.
        # Failures now propagate through the structured
        # CHL Failure interface.

        self.stage("account-and-policy-validation")
        self.require_target()

        uid, gid = validate_accounts(
            ROOT,
            SOURCE,
            admin,
        )

        require(
            isinstance(uid, int)
            and isinstance(gid, int)
            and uid > 0
            and gid > 0,
            "identity",
        )

        # Account creation and password provisioning may
        # introduce new filesystem objects requiring labels.

        self.stage("account-relabel")

        labels.label_accounts(
            self.required_contexts(admin)
        )

        # Validate actual SELinux contexts only after
        # account relabeling has completed.

        self.stage("account-selinux-validation")

        worker = SELinuxAccountValidationWorker(
            self,
            admin,
            "refpolicy",
        )

        require(
            worker.validate() is True,
            "account-selinux-validation-failed",
        )

        require(
            (worker.uid, worker.gid) == (uid, gid),
            "account-identity-mismatch",
        )

        return uid, gid

    def authenticate(self, admin, uid, gid):

        self.stage("sudo-negative-check")

        user = (
            "/usr/bin/setpriv",
            f"--reuid={uid}",
            f"--regid={gid}",
            "--init-groups",
            "/usr/bin/env",
            "-i",
            "HOME=/home/" + admin,
            "USER=" + admin,
            "LOGNAME=" + admin,
            "PATH=/usr/bin",
            "LC_ALL=C",
        )

        require(
            self.target(
                *user,
                "/usr/bin/id",
                "-u",
            ).stdout.strip()
            == str(uid).encode(),
            "uid",
        )

        # Passwordless privilege escalation must fail.

        self.target(
            *user,
            "/usr/bin/sudo",
            "-k",
            "-n",
            "/usr/bin/id",
            "-u",
            allowed=(1,),
        )

        self.stage("sudo-authentication")

        password = ask(
            f"\nPassword for installed {admin} "
            "(verify sudo): ",
            True,
        )

        require(
            password and "\n" not in password,
            "empty-password",
        )

        result = self.target(
            *user,
            "/usr/bin/sudo",
            "-k",
            "-S",
            "-p",
            "",
            "/usr/bin/id",
            "-u",
            data=(password + "\n").encode(),
        )

        del password

        require(
            result.stdout.strip() == b"0",
            "sudo-uid",
        )

        self.stage("final-package-verification")

        self.verify_native()

    def install(self, args):

        self.stage("installer-start")

        print(
            f"Live diagnostic record: {self.log.live}",
            flush=True,
        )

        self.notice(args)
        self.preflight()
        self.choose()
        self.partition()

        # Storage retains partitioning and mount ownership.
        # The stage coordinator takes over only after the
        # fresh Btrfs subvolumes have been mounted.

        stages = InstallTargetAssistWorker(
            self,
            ROOT,
        )

        stages.prepare_target(
            self.require_mounts
        )

        hook = stages.bootstrap(
            self.stage_boot_hook
        )

        stages.install_packages(
            self.provision,
            hook,
        )

        stages.verify_system(
            self.verify_system
        )

        labels = SELinuxRelabelerWorker(
            self,
            ROOT,
            "refpolicy",
        )

        stages.label_initial(
            self.prepare_labels,
            labels,
        )

        stages.provision_keyring(
            KeyringWorker(self, ROOT),
            labels,
        )

        admin = stages.configure_accounts(
            self.accounts
        )

        uid, gid = stages.label_accounts(
            self.validate_and_label_accounts,
            labels,
            admin,
        )

        stages.finalize_system(
            self.authenticate,
            admin,
            uid,
            gid,
        )

        stages.relabel_final(
            labels.relabel_final
        )

        stages.verify_final(
            labels.verify_final,
            self.required_contexts(admin),
        )

        stages.complete()

        self.stage("authentication-verified")

        # Return the verified stage coordinator to the
        # authoritative finalization worker.

        return stages

    def execute(self, args):

        status = 0
        line = 0
        reason = "ok"

        cleanup = 1
        ready = "no"

        diagnostics = None
        finalizer = None
        cleanup_result = None

        phase = self.phase

        try:

            diagnostics = DiagnosticDumpWorker(
                self
            )

            stages = self.install(args)

            finalizer = FinalizationWorker(
                self,
                stages,
            )

            # Complete all mandatory pre-release checks.
            # This must not independently release mounts.

            finalizer.prepare()

        except BaseException as exc:

            # Preserve the original failure even when
            # diagnostic collection or cleanup also fails.

            status = getattr(
                exc,
                "status",
                1,
            )

            if (
                type(status) is not int
                or not 1 <= status <= 255
            ):

                status = 1

            reason = failure_identifier(
                getattr(exc, "reason", None),
                type(exc).__name__,
            )

            if (
                self.phase == "target-keyring-config"
                and isinstance(exc, ValueError)
            ):

                reason = "unexpected-gpgdir"

            if (
                isinstance(exc, ValueError)
                and exc.args == (
                    "Review non-default ALPM hook directories",
                )
            ):

                reason = "nondefault-alpm-hookdir"

            for frame, location in traceback.walk_tb(
                exc.__traceback__
            ):

                if (
                    frame.f_code.co_filename == __file__
                    and frame.f_code.co_name
                    not in ("run", "require")
                ):

                    line = location

            phase = self.phase

            # Capture failure evidence while the installed
            # target is still available for inspection.

            if diagnostics is not None:

                try:

                    diagnostics.dump_failure(
                        phase,
                        exc,
                        inspect_target=bool(self.owned),
                    )

                except BaseException:

                    self.log.emit(
                        "diagnostics",
                        "failure-capture-incomplete",
                    )

        finally:

            # Prevent a second interrupt from abandoning
            # an active target cleanup operation.

            for sig in SIGNALS:

                signal.signal(
                    sig,
                    signal.SIG_IGN,
                )

            if not status:

                phase = self.phase

            self.log.emit(
                phase,
                f"install-exit={status} "
                f"line={line} "
                f"reason={reason} "
                "cleanup=pending",
            )

            try:

                evidence = (
                    Path("/run")
                    / (
                        self.log.live.stem
                        + "-evidence"
                    )
                )

                worker = InstallCleanupWorker(
                    self,
                    evidence,
                    self.target_mount_table,
                )

                # This is the single authoritative cleanup
                # invocation. The cleanup worker delegates
                # actual unmount operations to Storage.release.

                cleanup_result = worker.cleanup(
                    installation_failed=bool(status),
                    failure_phase=phase,
                    failure_reason=reason,
                )

                cleanup = int(
                    not cleanup_result.success
                )

                if (
                    status
                    and cleanup_result.retry_ready
                ):

                    ready = "yes"

                elif (
                    not status
                    and not cleanup
                ):

                    ready = "not-applicable"

            except BaseException:

                self.log.emit(
                    "cleanup",
                    "verification=unknown",
                )

        # Finalization cannot report success until the
        # authoritative cleanup operation has succeeded.

        if not status and not cleanup:

            try:

                require(
                    finalizer is not None,
                    "finalizer-missing",
                )

                result = finalizer.finish(
                    cleanup_result
                )

                require(
                    result.success
                    and result.reboot_ready,
                    "finalization-incomplete",
                )

            except BaseException as exc:

                status = 1
                phase = self.phase
                if diagnostics is not None:
                    try:
                        diagnostics.dump_failure(phase, exc, inspect_target=False)
                    except BaseException:
                        self.log.emit("diagnostics", "post-release-capture-incomplete")
                self.log.emit(phase, "post-release-verification-failed")

                reason = failure_identifier(
                    getattr(exc, "reason", None),
                    "finalization-failed",
                )

                ready = "no"

        # Close the diagnostic worker before emitting
        # the authoritative installation outcome.

        if diagnostics is not None:

            try:

                summary = diagnostics.close()
                if summary.records_dropped or any(
                    item.startswith("diagnostic-sync:") for item in summary.collection_errors
                ):
                    self.log.failed = True

            except BaseException:

                self.log.failed = True

        if self.log.failed:

            ready = "no"

        if cleanup or status:
            # A written disk must be reconfirmed for a fresh install.
            # Do not advertise a retry after a partial destructive operation.
            reset = bool(self.wrote_disk)
            if reset:
                ready = "no"
            self.log.emit("cleanup", f"disk-reset-required={'yes' if reset else 'no'}")
        self.log.emit(
            "cleanup",
            f"exit={cleanup} "
            f"retry-ready={ready}",
        )

        if self.log.failed:
            ready = "no"

        code = (
            status
            or cleanup
            or int(self.log.failed)
        )

        self.log.emit(
            "result",
            f"exit={code} "
            f"install={status} "
            f"cleanup={cleanup} "
            f"retry-ready={ready}",
        )

        code = (
            code
            or int(self.log.failed)
        )

        if code:

            if not status:

                phase, reason = (
                    ("cleanup", "release-failed")
                    if cleanup
                    else (
                        "diagnostics",
                        "record-failed",
                    )
                )

            print(
                f"\nInstallation failed at {phase} "
                f"(exit {code}, "
                f"installer line {line} "
                f"reason={reason} "
                f"cleanup={cleanup} "
                f"retry-ready={ready}).",
                file=sys.stderr,
            )

            print(
                f"Live record: {self.log.live}",
                file=sys.stderr,
            )

        else:

            print(
                "\nInstallation complete.\n"
                "Remove the installation media "
                "and reboot when ready."
            )

            # Preserve the exact Qt installer success token.
            # No worker may independently emit this token.

            print(
                "CHL_NATIVE_TARGET_VERIFIED_V1",
                flush=True,
            )

        return code


def interrupted(sig, frame):

    raise Failure(
        "signal",
        128 + sig,
    )


def main():

    resource.setrlimit(
        resource.RLIMIT_CORE,
        (0, 0),
    )

    os.environ.clear()

    os.environ.update(
        PATH=(
            "/usr/local/sbin:"
            "/usr/local/bin:"
            "/usr/sbin:"
            "/usr/bin:"
            "/sbin:"
            "/bin"
        ),
        HOME="/root",
        LC_ALL="C",
    )

    require(
        os.geteuid() == 0,
        "installer-privileges",
    )

    # Serialize against other installer instances,
    # including during final target release.

    with open(
        "/run/chl-install.lock",
        "a",
        opener=lambda p, f: os.open(
            p,
            f | os.O_NOFOLLOW,
            0o600,
        ),
    ) as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX
            | fcntl.LOCK_NB,
        )

        for sig in SIGNALS:

            signal.signal(
                sig,
                interrupted,
            )

        return Installer(
            Record()
        ).execute(
            sys.argv[1:]
        )


if __name__ == "__main__":

    sys.exit(main())
