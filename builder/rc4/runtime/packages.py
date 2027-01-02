"""Immutable media preflight and the native Pacman installation."""


def check_sudo(root):
    verify_image(root / "etc/pam.d/sudo", "7ec1c668c10e0f83d00e25f336872212fe04ce2c2563e1d661d34d28852f4649")


class Packages(Storage):
    def notice(self, args):
        self.stage("installation-notice")
        safe(BUNDLE)
        for name, digest in DOCUMENTS.items():
            verify_image(BUNDLE / name, digest)
        if not args:
            require(sys.stdin.isatty(), "interactive-acknowledgment-required", 2)
            print((BUNDLE / "installation.txt").read_text())
            print(f"Third-party notices available at {BUNDLE}/third-party.txt")
            require(ask("Type ACCEPT to acknowledge installation risks or anything else to cancel: ")
                    == "ACCEPT", "notice-declined", 2)
            print("Recommended package set with SDDM. Customize in the Qt installer.")
            self.profile = "11"
        else:
            require(len(args) == 2 and args[0] == "--accept-installation-risk=" + DOCUMENTS["installation.txt"]
                    and re.fullmatch("--profile=[01][01]m?z?", args[1]), "unapproved-profile", 2)
            self.qt = True
            self.profile = args[1].removeprefix("--profile=")

    def boot_inputs(self, root):
        directory = root / "boot/EFI/Linux"
        verify_image(directory / f"vmlinuz-{KVER}.efi", KERNEL_SHA256)
        initrd = directory / f"initramfs-{KVER}.img.zst"
        verify_image(initrd, INITRD_SHA256)
        self.run("zstd", "-qt", initrd)
        return initrd

    def pacman(self, root, *args):
        return self.run("/usr/bin/pacman", "--config", self.work / "local.conf", "--root", root,
                        "--dbpath", root / "var/lib/pacman", "--cachedir", root / "var/cache/pacman/pkg",
                        "--logfile", root / "var/log/pacman.log", "--gpgdir", self.work / "gnupg",
                        "--noconfirm", *args).stdout

    def compare_plan(self, data):
        expected = b"".join(f"{n} {self.expected[n]}\n".encode() for n in sorted(self.expected))
        require(b"".join(sorted(data.splitlines(keepends=True))) == expected, "package-list-mismatch")

    def preflight(self):
        self.stage("live-source")
        check_sudo(SOURCE)
        require(safe(SOURCE / "usr").is_dir(), "live-source")
        self.stage("verify-boot-inputs")
        self.initrd = self.boot_inputs(SOURCE)
        self.stage("signed-package-preflight")
        require(self.output("findmnt", "-rn", "-M", safe(SOURCE), "-o", "FSTYPE") == "squashfs", "live-media")
        self.work = work = Path(tempfile.mkdtemp(prefix="chl-native.", dir="/run"))
        plan = work / "plan"
        for name in ("var/log", "var/lib/pacman", "var/cache/pacman/pkg"):
            (plan / name).mkdir(parents=True)
        (work / "local.conf").write_text(LOCAL_CONFIG)
        verify_image(BUNDLE / "SHA256SUMS", NATIVE_PIN)
        verify_image(BUNDLE / "expected", EXPECTED_PIN)
        self.run("sha256sum", "--strict", "--quiet", "-c", "SHA256SUMS", cwd=BUNDLE)
        self.stage("package-selection")
        require(json.loads((BUNDLE / "choices.json").read_text()).get(self.profile) == "", "not-approved")
        available = dict(line.split() for line in (BUNDLE / "expected").read_text().splitlines())
        self.expected = _rc4_select(self.profile, available, ARCHIVES, _RC4_DESKTOP, _RC4_DENY)
        names = {ARCHIVES[n] for n in self.expected}
        order = [line.split()[1] for line in (BUNDLE / "SHA256SUMS").read_text().splitlines()]
        self.packages = [str(safe(BUNDLE / name)) for name in order if name in names]
        require(names and len(self.packages) == len(names) and set(order) >= names
                and all(Path(name).name == name for name in names), "package-coverage")
        self.stage("verify-keyring")
        self.bootstrap()
        self.stage("verify-package-signatures")
        for count, package in enumerate(self.packages, 1):
            self.run("pacman-key", "--gpgdir", work / "gnupg", "--verify", package + ".sig", package)
            if self.qt and count % 10 == 0:
                print(f"\nCHL_COUNT {count} {len(self.packages)}", flush=True)
        self.stage("verify-package-plan")
        self.compare_plan(self.pacman(plan, "-Up", "--print-format", "%n %v", *self.packages))
        self.stage("alpm-prepare")
        _rc4_prepare_transaction(plan, self.packages, self.expected, work / "gnupg")

    def bootstrap(self):
        # Public trust inputs only. Never copy the live signing identity to the target.
        for name in ("bootstrap", "keyrings", "gnupg"):
            (self.work / name).mkdir(mode=0o700)
        for name in ("pubring.gpg", "trustdb.gpg"):
            shutil.copyfile(safe(SOURCE / "etc/pacman.d/gnupg" / name), self.work / "bootstrap" / name)
        pkg = BUNDLE / ARCHIVES["archlinux-keyring"]
        self.run("pacman-key", "--gpgdir", self.work / "bootstrap", "--verify", str(pkg) + ".sig", pkg)
        for name in ("archlinux.gpg", "archlinux-trusted", "archlinux-revoked"):
            data = self.run("bsdtar", "-xOf", pkg, "usr/share/pacman/keyrings/" + name).stdout
            require(data, "empty-keyring-input")
            (self.work / "keyrings" / name).write_bytes(data)
        public = self.work / "chl-development.asc"
        public.write_bytes(PUBLIC_KEY)
        key = ("pacman-key", "--gpgdir", self.work / "gnupg")
        self.run(*key, "--init")
        self.run(*key, "--populate-from", self.work / "keyrings", "--populate", "archlinux")
        self.run(*key, "--add", public)
        self.run(*key, "--lsign-key", "0E5194BE7FA32170FF43B481DE49BCEA33F64DB6")

    def stage_boot_hook(self):
        self.stage("stage-boot-hook")
        return stage_hook(ROOT, self.initrd, CHECK_SOURCE)

    def provision(self, directory):
        self.stage("pacman-transaction")
        self.pacman(ROOT, "--hookdir", directory, "-U", *self.packages)
        self.stage("verify-boot-hook")
        require_hook(ROOT, directory)
        self.stage("protect-pam-transactions")
        _rc4_pam_guard(str(ROOT), create=True)

    def verify_native(self):
        self.require_target()
        db = ROOT / "var/lib/pacman/local"
        self.on_root(db)
        require(not db.samefile("/var/lib/pacman/local"), "live-database")
        _check_distribution(str(ROOT))
        _rc4_gate(str(ROOT), _RC4_DESKTOP, _RC4_DENY)
        _rc4_shutdown(str(ROOT))
        _rc4_audio(str(ROOT))
        self.pacman(ROOT, "-Dk")
        self.compare_plan(self.pacman(ROOT, "-Q"))
        self.pacman(ROOT, "-Qk")
        self.pacman(ROOT, "-Qo", ROOT / "etc/pam.d/sudo", ROOT / "usr/bin/sudo",
                    ROOT / "usr/bin/pacman", ROOT / "usr/local/sbin/hardened-update")

    def write_boot(self):
        self.stage("install-efi-files")
        require(self.uuid(self.esp) == self.esp_uuid and
                self.output("findmnt", "-rn", "-M", safe(ROOT / "boot"), "-o", "UUID")
                == self.esp_uuid, "esp-changed")
        for name in ("BOOT/BOOTX64.EFI", "BOOT/limine-bg.png", f"Linux/vmlinuz-{KVER}.efi",
                     f"Linux/initramfs-{KVER}.img.zst"):
            src = safe(SOURCE / "boot/EFI" / name)
            dst = ROOT / "boot/EFI" / name
            self.run("install", "-D", "-m", "0644", src, dst)
            with src.open("rb") as stream:
                verify_image(dst, hashlib.file_digest(stream, "sha256").hexdigest())
        self.boot_inputs(ROOT)
        self.stage("write-fstab")
        values = dict(ROOT_UUID=self.root_uuid, ESP_UUID=self.esp_uuid, KVER=KVER)
        write_config(ROOT / "etc/fstab", FSTAB.format(**values))
        (ROOT / "etc/kernel").mkdir(exist_ok=True)
        write_config(ROOT / "etc/kernel/cmdline", f"root=UUID={self.root_uuid} rootfstype=btrfs "
                     "rootflags=subvol=@ rw spec_store_bypass_disable=on quiet splash\n")
        self.stage("write-boot-menu")
        write_config(ROOT / "boot/EFI/BOOT/limine.conf", BOOT_MENU.format(**values))
