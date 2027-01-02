"""Offline CHL regression tests. No privileged calls, actual disks or guest programs."""

import contextlib
import hashlib
import io
import os
from pathlib import Path
import runpy
import signal
import subprocess
import stat
import tempfile
import sys
import unittest
from unittest.mock import patch, Mock

if os.geteuid() == 0:
    raise SystemExit("Run these simulations as an ordinary user")

ROOT_DIR = Path(__file__).resolve().parents[1]
BUILDER = ROOT_DIR / "builder/rc4/build_hardened_arch_xfce_iso.py"
with patch.dict(os.environ, CHL_TARGET_MANIFEST_SHA256="1" * 64):
    builder = runpy.run_path(str(BUILDER), run_name="source_check")
key = (ROOT_DIR / "keys/chl-development.asc").read_bytes()
docs = {name: "" for name in ("installation.txt", "choices.json", "third-party.txt")}
source = builder["_render_installer"]("7.1.2-corbett-hardened-7.1.2-xfce", "2" * 64, {}, docs, key)
guest = {"__name__": "simulated_chl", "__file__": "hardened-install"}
exec(compile(source, "hardened-install", "exec"), guest)
Installer = guest["Installer"]
Worker = guest["KeyringWorker"]
Labels = guest["SELinuxRelabelerWorker"]
Assist = guest["InstallTargetAssistWorker"]
Failure = guest["Failure"]
ROOT = guest["ROOT"]
KEY = "A" * 40


def completed(status=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess([], status, stdout, stderr)


class Simulation(unittest.TestCase):
    def test_fish_nano_and_explicit_zsh_profiles(self):
        # Install 08 selected Zsh even in the recommended profile.
        required = set(guest["_RC4_DESKTOP"])
        self.assertTrue({"fish", "nano"} <= required)
        self.assertNotIn("zsh", required)
        self.assertNotIn("zsh", builder["LIVE_PACKAGES"])
        mpi = set(builder["_RC4_MPI_PINS"])
        all_names = required | mpi | {"zsh", "kcolorchooser", "pyside6", "shiboken6"}
        files = {name: name + ".pkg.tar.zst" for name in all_names}
        def choose(code):
            return set(guest["_rc4_select"](code, files, files, required, guest["_RC4_DENY"]))
        for base in ("11", "10", "01", "00"):
            for extra in ("", "m", "z", "mz"):
                selected = choose(base + extra)
                self.assertTrue(required <= selected)
                self.assertEqual("zsh" in selected, "z" in extra)
                self.assertEqual(selected & mpi, mpi if "m" in extra else set())
                self.assertEqual("kcolorchooser" in selected, base[0] == "1")
                self.assertEqual("pyside6" in selected, base[1] == "1")
                self.assertEqual("shiboken6" in selected, base[1] == "1")
        for code in ("", "11zz", "00zm", "1z", "XX"):
            with self.assertRaises(ValueError):
                choose(code)
        del files["fish"]
        with self.assertRaises(ValueError):
            choose("11")

    def test_live_fish_registration_and_shell_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "etc").mkdir()
            (root / "usr/bin").mkdir(parents=True)
            (root / "bin").symlink_to("usr/bin")
            for name in ("bash", "fish", "sh"):
                (root / "usr/bin" / name).touch(mode=0o755)
            (root / "etc/shells").write_text("/bin/zsh\n/usr/bin/zsh\n")
            record = "hardened:x:1000:1000::/home/hardened:/usr/bin/fish\n"
            (root / "etc/passwd").write_text(record)
            builder["_register_live_shells"](root)
            builder["_check_live_login"](root)
            self.assertNotIn("zsh", (root / "etc/shells").read_text())
            (root / "etc/passwd").write_text(record.replace("fish", "zsh"))
            with self.assertRaises(builder["BuildError"]):
                builder["_check_live_login"](root)

    def test_desktop_defaults_derive_only_from_signed_xml(self):
        # Keep upstream package hashes authoritative. Exercise both the live
        # builder and the code that will actually run in the installer.
        name = guest["_DESKTOP_XML"]
        original = (ROOT_DIR / "Packaging/rc4/chl-xfce-defaults/files" / name).read_bytes()
        for api in (builder, guest):
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp).resolve()
                xml = home / name.removeprefix("etc/skel/")
                css = home / ".config/gtk-3.0/gtk.css"
                xml.parent.mkdir(parents=True)
                xml.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    api["_rc4_user_desktop"](home, create=True)
                self.assertFalse(css.exists())
                xml.write_bytes(original)
                api["_rc4_user_desktop"](home, create=True)
                api["_rc4_user_desktop"](home)
                self.assertIn(b'name="show-tooltips" type="bool"\n              value="false"', xml.read_bytes())
                self.assertEqual(css.read_bytes(), (BUILDER.parent / "runtime/xfdesktop.css").read_bytes())
                css.write_text("custom")
                with self.assertRaises(ValueError):
                    api["_rc4_user_desktop"](home)
                xml.write_bytes(original)
                with self.assertRaises(FileExistsError):
                    api["_rc4_user_desktop"](home, create=True)
                self.assertEqual(css.read_text(), "custom")
                self.assertEqual(xml.read_bytes(), original)

    def test_zero_status_pacman_child_error_remains_fatal(self):
        self.session.phase = "pacman-transaction"
        self.calls.side_effect = [completed(0, stderr=b"error: command terminated by signal 11: Segmentation fault\n")]
        with self.assertRaises(Failure):
            self.session.run("pacman", "-U", "test.pkg.tar.zst")

    def test_virtualbox_network_is_target_only_and_never_replaced(self):
        # Simulate a root-owned target directory. Never touch host networking.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            directory = root / "etc/systemd/network"
            directory.mkdir(parents=True, mode=0o755)
            profile = directory / "20-chl-virtualbox.network"
            s = self.session
            s.require_target = Mock()
            s.on_root = Mock()
            original = Path.stat

            def target_stat(path, **kwargs):
                metadata = original(path, **kwargs)
                if path == directory:
                    fields = list(metadata)
                    fields[stat.ST_UID] = 0
                    return os.stat_result(fields)
                return metadata

            with patch.dict(guest, ROOT=root), patch.object(Path, "stat", target_stat):
                s.configure_wired_network()
                s.require_target.assert_called_once()
                s.on_root.assert_called_once_with(directory)
                text = profile.read_text()
                self.assertEqual(text.splitlines(), [
                    "[Match]", "Virtualization=oracle", "Name=enp0s3", "Driver=e1000",
                    "", "[Network]", "DHCP=ipv4",
                ])
                with self.assertRaises(Failure):
                    s.configure_wired_network()
                self.assertEqual(profile.read_text(), text)

    def setUp(self):
        self.log = Mock(live=Path("/run/chl-install-12345678.log"), failed=False,
                        target=None, serial=False)
        self.enterContext(patch.object(os, "sync"))
        self.enterContext(patch.object(guest["DiagnosticDumpWorker"], "flush"))
        self.enterContext(patch.object(guest["DiagnosticDumpWorker"], "collect_system_diagnostics"))
        self.enterContext(patch.object(guest["InstallCleanupWorker"], "prepare_evidence_directory",
                                       side_effect=AssertionError("real evidence directory")))
        def preserve(worker):
            worker.result.evidence_preserved = True
            return True
        self.enterContext(patch.object(guest["InstallCleanupWorker"], "preserve_evidence", preserve))
        self.session = Installer(self.log)
        self.calls = self.enterContext(patch.object(subprocess, "run", side_effect=AssertionError("real command")))
        self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError("real child")))
        self.enterContext(patch.object(signal, "signal"))
        self.stdout = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.stderr = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def worker(self, replies):
        worker = Worker(self.session, ROOT)
        worker.check_source = Mock(return_value=[KEY])
        worker.check_home = Mock()
        worker.create = Mock()
        worker.check_directory = Mock()
        worker.protected = Mock()
        self.session.require_target = Mock()
        self.session.on_root = Mock()
        self.labels = Mock(root=ROOT, session=self.session, KEYRING_DIRECTORY=Worker.DIRECTORY,
                           initial_complete=True)
        self.calls.side_effect = replies
        return worker

    def test_keyring_uses_explicit_directory_and_checks_fingerprint(self):
        worker = self.worker([completed(stdout=b"/etc/pacman.d/gnupg/\n"), completed(), completed(),
                              completed(stdout=f"pub:u:\nfpr:::::::::{KEY}:\n".encode())])
        worker.provision(self.labels)
        argv = [c.args[0] for c in self.calls.call_args_list]
        self.assertEqual(argv[0][-3:], ("/usr/bin/pacman-conf", "--config=/etc/pacman.conf", "gpgdir"))
        for cmd in argv:
            self.assertEqual(cmd[:4], ("chroot", ROOT, "/usr/bin/env", "-i"))
        self.assertEqual(argv[1][-3:], ("--gpgdir", Worker.DIRECTORY, "--init"))
        self.assertEqual(argv[2][-4:], ("--gpgdir", Worker.DIRECTORY, "--populate", "archlinux"))
        worker.create.assert_called_once_with()
        self.labels.label_keyring.assert_called_once_with()
        self.assertEqual(worker.check_home.call_count, 2)
        self.assertNotIn(KEY, str(self.log.emit.mock_calls))

    def test_missing_and_redirected_config_never_initialize(self):
        for path in (b"", b"\n", b"/", b"/etc/pacman.d/gnupg\n\n", b"/run/live", b"/etc/pacman.d/../"):
            self.calls.reset_mock()
            worker = self.worker([completed(stdout=path)])
            with self.assertRaises(ValueError):
                worker.provision(self.labels)
            self.assertEqual(self.calls.call_count, 1)
            self.assertFalse(self.session.keyring_started)

    def test_failure_retains_phase_exit_and_private_stderr(self):
        for i, stage in enumerate(("config", "init", "populate", "verify")):
            self.log.reset_mock()
            self.calls.reset_mock()
            ok = [completed(stdout=b"/etc/pacman.d/gnupg\n"), completed(), completed()]
            worker = self.worker(ok[:i] + [completed(17, stderr=b"Permission denied\npassword=discard-me\n")])
            with self.assertRaises(Failure) as exc:
                worker.provision(self.labels)
            self.assertEqual(exc.exception.status, 17)
            self.assertEqual(self.session.phase, "target-keyring-" + stage)
            self.assertEqual(self.calls.call_count, i + 1)
            self.log.emit.assert_any_call(self.session.phase, "stderr Permission denied", private=True)
            self.assertNotIn("discard-me", str(self.log.emit.mock_calls))
            self.assertNotIn("Permission denied", self.stdout.getvalue() + self.stderr.getvalue())

    def test_zero_exit_missing_revoked_or_subkey_only_is_rejected(self):
        for prefix in ("", "pub:r:", "sub:u:", "pub:e:"):
            worker = self.worker([completed(stdout=b"/etc/pacman.d/gnupg\n"), completed(), completed(),
                                  completed(stdout=f"{prefix}\nfpr:::::::::{KEY}:\n".encode())])
            with self.assertRaises(ValueError):
                worker.provision(self.labels)

    def test_source_rejects_redirected_and_user_owned_inputs(self):
        with self.assertRaises(ValueError):
            Worker.protected(BUILDER)
        with self.assertRaises(ValueError):
            Worker.protected(Path("/proc/self"))

    def test_fresh_gpgdir_exists_and_is_labeled_before_config(self):
        # Exercise real exclusive creation in a private scratch tree. Only
        # root ownership and the guest tools are simulated on this host.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            parent = root / "etc/pacman.d"
            parent.mkdir(parents=True)
            config = root / "etc/pacman.conf"
            config.write_text("[options]\n")
            s = self.session
            s.target_root = root
            s.require_target = Mock()
            s.on_root = lambda path: self.assertTrue(path.resolve(strict=True).is_relative_to(root))
            worker = Worker(s, root)
            worker.check_source = Mock(return_value=[KEY])
            worker.protected = Mock()
            worker.check_home = Mock()
            worker.check_directory = Mock()
            labels = Mock(root=root, session=s, KEYRING_DIRECTORY=Worker.DIRECTORY, initial_complete=True)
            events = []

            def label():
                self.assertTrue(worker.home.is_dir())
                self.assertEqual(stat.S_IMODE(worker.home.lstat().st_mode), 0o700)
                events.append("labeled")

            def command(tool, *args, **kw):
                if tool == "/usr/bin/pacman-conf":
                    self.assertEqual(events, ["labeled"])
                    self.assertTrue(worker.home.is_dir())
                    events.append("config")
                    return completed(stdout=b"/etc/pacman.d/gnupg/\n")
                if tool == "/usr/bin/pacman-key":
                    events.append(args[2])
                    return completed()
                self.assertEqual(tool, "/usr/bin/gpg")
                events.append("verify")
                return completed(stdout=f"pub:u:\nfpr:::::::::{KEY}:\n".encode())

            labels.label_keyring.side_effect = label
            s.target = command
            worker.provision(labels)
            self.assertEqual(events, ["labeled", "config", "--init", "--populate", "verify"])
            with self.assertRaises(FileExistsError):
                worker.create()

    def test_existing_dangling_or_redirected_keyring_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            parent = root / "etc/pacman.d"
            parent.mkdir(parents=True)
            s = self.session
            s.target_root = root
            s.require_target = Mock()
            s.on_root = Mock()
            worker = Worker(s, root)
            worker.protected = Mock()
            worker.home.symlink_to(root / "missing")
            with self.assertRaises(ValueError):
                worker.check_source()
            with self.assertRaises(FileExistsError):
                worker.create()
            self.assertTrue(worker.home.is_symlink())
            self.assertFalse((root / "missing").exists())
            self.calls.assert_not_called()

    def test_keyring_directory_rejects_bad_mode_and_group(self):
        worker = Worker(self.session, ROOT)
        self.session.on_root = Mock()
        worker.protected = Mock()
        for mode, gid in ((0o755, 0), (0o700, 1), (0o770, 0)):
            with patch.object(Path, "lstat", return_value=Mock(st_mode=stat.S_IFDIR | mode, st_gid=gid)):
                with self.assertRaises(ValueError):
                    worker.check_directory()

    def test_keyring_label_failure_never_runs_config(self):
        worker = self.worker([])
        self.labels.label_keyring.side_effect = Failure("denied", 13)
        with self.assertRaises(Failure):
            worker.provision(self.labels)
        worker.create.assert_called_once_with()
        self.calls.assert_not_called()
        self.assertFalse(self.session.keyring_started)

    def test_relabel_boundaries_and_policy(self):
        s = self.session
        s.on_root = Mock()
        s.on_target = Mock()
        s.require_target = Mock()
        with self.assertRaises(ValueError):
            Labels(s, Path("/"), "refpolicy")
        with self.assertRaises(ValueError):
            Labels(s, ROOT, "../other")
        labels = Labels(s, ROOT, "refpolicy")
        for path in ("relative", "//other", "/etc/../run", "/proc", "/sys/fs", "/boot/EFI",
                     "/run/", "/dev/pts"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                labels.target_path(path)
        s.target = Mock(return_value=completed(stdout=b"Permissive\n"))
        labels.protected_file = Mock()
        valid = "SELINUX=enforcing\nSELINUXTYPE=refpolicy\n"
        for config in ("", valid + "SELINUX=permissive\n", valid.replace("refpolicy", "other")):
            with patch.object(Path, "read_text", return_value=config), self.assertRaises(ValueError):
                labels.label_initial()
        s.target.assert_not_called()
        with patch.object(Path, "read_text", return_value=valid), self.assertRaises(RuntimeError):
            labels.label_initial()
        s.target.assert_called_once_with("/usr/bin/getenforce", capture_stderr=True)
        self.assertFalse(labels.initial_complete)

    def test_labels_verify_keyring_before_pacman_and_all_subvolumes(self):
        s = self.session
        s.on_root = Mock()
        s.on_target = Mock()
        s.target = Mock(return_value=completed())
        labels = Labels(s, ROOT, "refpolicy")
        labels.check_policy = Mock()
        labels.check_label = Mock()
        labels.check_filesystem = Mock()
        with self.assertRaises(RuntimeError):
            labels.label_keyring()
        with self.assertRaises(RuntimeError):
            labels.verify_final(("/etc/sudoers",))
        labels.label_initial()
        args = s.target.call_args.args
        self.assertEqual(args[:3], ("/usr/bin/restorecon", "-R", "-x"))
        self.assertEqual(args[-4:], ("/", "/home", "/var/log", "/.snapshots"))
        self.assertEqual(args[3:-4], ("-e", "/dev", "-e", "/proc", "-e", "/sys",
                                      "-e", "/run", "-e", "/boot"))
        with self.assertRaises(RuntimeError):
            labels.label_accounts(("/etc/sudoers",))
        owner = Mock(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
        with patch.object(Path, "lstat", return_value=owner):
            labels.label_keyring()
        self.assertEqual(s.target.call_args_list[-2].args, ("/usr/bin/restorecon", "-F", Worker.DIRECTORY))
        self.assertEqual(s.target.call_args.args, ("/usr/bin/matchpathcon", "-V", Worker.DIRECTORY))
        required = Installer.required_contexts("test")
        labels.label_accounts(required)
        labels.relabel_final()
        s.target.return_value = completed(stdout=b"would relabel\n")
        with self.assertRaises(RuntimeError):
            labels.verify_final(required)
        self.assertIn("-n", s.target.call_args.args)
        s.target.return_value = completed()
        self.assertTrue(labels.verify_final(required))
        for path in ("/etc/shadow", "/home/test", "/etc/pam.d/sudo", Worker.DIRECTORY):
            self.assertIn(path, s.target.call_args.args)

    def test_target_subvolumes_cannot_be_substituted(self):
        s = self.session
        with patch.dict(guest, safe=lambda path: path):
            for relative, name in (("home/test", "home"), ("var/log", "var/log"),
                                   (".snapshots", ".snapshots"), ("etc/hostname", "")):
                s.output = Mock(return_value=str(ROOT / name))
                s.on_target(ROOT / relative)
                s.output.return_value = "/mnt/foreign"
                with self.assertRaises(Failure):
                    s.on_target(ROOT / relative)
            with self.assertRaises(ValueError):
                s.on_target(Path("/etc"))

    def test_coordinator_blocks_order_mismatch_and_failed_stage(self):
        s = self.session
        s.on_root = Mock()
        stages = Assist(s, ROOT)
        with self.assertRaises(RuntimeError):
            stages.configure_accounts(Mock())
        with self.assertRaises(RuntimeError):
            stages.complete()
        with self.assertRaises(ValueError):
            stages.provision_keyring(Worker(s, ROOT), Mock(root=ROOT, session=Mock()))
        stages.prepare_target(Mock())
        with self.assertRaises(Failure) as err:
            stages.bootstrap(Mock(side_effect=Failure("hook", 17)))
        self.assertEqual(err.exception.status, 17)
        self.assertEqual(stages.status(), {"state": "failed", "completed": ["target-ready"],
                                           "failed_stage": "bootstrapped"})
        with self.assertRaises(RuntimeError):
            stages.bootstrap(Mock())

    def test_rendered_installer_dispatches_mandatory_stages(self):
        s = self.session
        flow = Mock()
        for method in ("notice", "preflight", "choose", "partition", "require_mounts", "stage_boot_hook",
                       "provision", "verify_system", "prepare_labels", "accounts",
                       "validate_and_label_accounts", "authenticate"):
            setattr(s, method, getattr(flow, method))
        s.on_root = Mock()
        s.require_target = Mock()
        flow.accounts.return_value = "test"
        flow.validate_and_label_accounts.return_value = (1000, 1000)
        flow.stage_boot_hook.return_value = "boot-hook"
        labels = Labels(s, ROOT, "refpolicy")
        labels.relabel_final = flow.final_relabel
        labels.verify_final = flow.verify_labels
        keyring = Worker(s, ROOT)
        keyring.provision = flow.keyring
        with patch.dict(guest, SELinuxRelabelerWorker=Mock(return_value=labels),
                        KeyringWorker=Mock(return_value=keyring)), patch.object(os, "sync"):
            s.install([])
            self.assertEqual([c[0] for c in flow.mock_calls], [
                "notice", "preflight", "choose", "partition", "require_mounts", "stage_boot_hook",
                "provision", "verify_system", "prepare_labels", "keyring", "accounts",
                "validate_and_label_accounts", "authenticate", "final_relabel", "verify_labels"])
            flow.provision.assert_called_once_with("boot-hook")
            flow.keyring.assert_called_once_with(labels)
            flow.authenticate.assert_called_once_with("test", 1000, 1000)
            self.assertEqual(s.phase, "authentication-verified")
            flow.reset_mock()

            def fail_config(*args):
                s.stage("target-keyring-config")
                raise Failure("missing-file", 1)

            keyring.provision.side_effect = fail_config
            s.release = Mock(return_value=0)
            self.assertEqual(s.execute([]), 1)
            s.release.assert_called_once()
            flow.accounts.assert_not_called()
            self.assertIn("target-keyring-config", self.stderr.getvalue())
            self.assertNotIn("CHL_NATIVE_TARGET_VERIFIED_V1", self.stdout.getvalue())

    def test_stale_worker_or_duplicate_definition_is_rejected(self):
        validate = builder["_validate_installer"]
        error = builder["BuildError"]
        validate(source)
        for cls in (name for _, classes in builder["_INSTALLER_WORKERS"] for name in classes):
            self.assertEqual(source.count("class " + cls + "(") + source.count("class " + cls + ":"), 1)
            with self.assertRaises(error):
                validate(source.replace("class " + cls, "class Old" + cls))
        with self.assertRaises(error):
            validate(source.replace("\n\nKVER = ", "\n\nclass KeyringWorker: pass\n\nKVER = ", 1))
        with self.assertRaises(error):
            validate(source + "\nKeyringWorker = object\n")
        with self.assertRaises(error):
            validate(source.replace("        self.create()\n", "", 1))

    def test_staged_and_packed_backend_must_match_the_render(self):
        check = builder["_check_installer_copy"]
        error = builder["BuildError"]
        data = source.encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = root / "usr/local/sbin/hardened-install"
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            path.chmod(0o755)
            check(root, data)
            with self.assertRaises(error):
                check(root, data + b"\n")
            with patch.object(subprocess, "check_output", return_value=data) as packed:
                check(root, data, packed="test.sfs")
                self.assertEqual(packed.call_args.args[0][-1], "usr/local/sbin/hardened-install")
                packed.return_value = b"stale"
                with self.assertRaises(error):
                    check(root, data, packed="test.sfs")


    def test_each_worker_pin_is_enforced(self):
        render = builder["_render_installer"]
        pins = render.__globals__["_SOURCE_SHA256"]
        for file, _ in builder["_INSTALLER_WORKERS"]:
            with self.subTest(file=file), patch.dict(pins, {file: "0" * 64}):
                with self.assertRaisesRegex(builder["BuildError"], "Changed builder input"):
                    render("7.1.2-corbett-hardened-7.1.2-xfce", "2" * 64, {}, docs, key)

    def test_qt_payload_cannot_replace_the_generated_backend(self):
        overlay = builder["install_hardened_qt_security_payload"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            live, payload = root / "live", root / "payload"
            rel = "usr/local/sbin/hardened-install"
            for folder, data in ((live, source), (payload, "stale installer")):
                target = folder / rel
                target.parent.mkdir(parents=True)
                target.write_text(data)
            frontend = payload / "usr/local/bin/hardened-live-qt"
            frontend.parent.mkdir()
            frontend.write_bytes(b"synthetic Qt frontend")
            with patch.dict(overlay.__globals__, HARDENED_QT_PAYLOAD_ROOT=payload,
                            _stage_tray_dependencies=Mock(), _configure_upower=Mock(),
                            _clear_live_passwords=Mock(), _validate_live_sudoers=Mock()):
                overlay(live, Mock(repo_url=""))
            self.assertEqual((live / rel).read_text(), source)
            self.assertEqual((live / "usr/local/bin/hardened-live-qt").read_bytes(), frontend.read_bytes())

    def test_raw_policy_contexts_and_mount_probes_fail_closed(self):
        s = self.session
        s.on_root = Mock()
        s.on_target = Mock()
        labels = Labels(s, ROOT, "refpolicy")
        with patch.object(os, "getxattr", return_value=b"\x00"), self.assertRaises(ValueError):
            labels.check_label("/etc/hostname")
        with patch.object(os, "listxattr", side_effect=PermissionError), self.assertRaises(PermissionError):
            labels.check_filesystem()
        s.target = Mock()
        with self.assertRaises(ValueError):
            labels.verify_contexts(())
        s.target.assert_not_called()


    def test_qt_requires_exact_selection_and_rechecks_before_write(self):
        s = self.session
        s.qt = True
        s.live_devices = Mock(return_value=set())
        s.disks = Mock(return_value={Path("/dev/sda"): dict(model=None, tran=None, size="48G")})
        s.check_disk = Mock()
        with patch.object(sys, "stdin", io.StringIO("1\nERASE /dev/sda\n")):
            s.choose()
        self.assertEqual(s.check_disk.call_count, 2)
        self.assertIn("\nSelected: /dev/sda\n\nEVERYTHING on /dev/sda will be destroyed.\n"
                      "Type exactly: ERASE /dev/sda\n> ", self.stdout.getvalue())
        for answer in ("", "yes", "ERASE /dev/sdb", "ERASE /dev/sda "):
            with patch.object(sys, "stdin", io.StringIO(f"1\n{answer}\n")), self.assertRaises(Failure):
                s.choose()
        self.assertFalse(s.wrote_disk)

    def test_disk_guard_rejects_direct_and_descendant_mounts_and_probe_errors(self):
        s = self.session
        s.disk = Path("/dev/sda")
        for status, mounts in ((0, b""), (1, b"/mnt/other\n"), (2, b"")):
            self.calls.side_effect = [completed(status), completed(stdout=mounts)]
            with self.assertRaises(Failure):
                s.disk_idle()
        self.assertFalse(s.wrote_disk)

    def test_no_unmount_of_preexisting_or_replaced_mount(self):
        self.session.owned = {12: ROOT}
        with patch.dict(guest, mount_table=lambda: {13: ROOT}, active_references=lambda: []):
            self.assertEqual(self.session.release(), 1)
        self.calls.assert_not_called()

    def test_recursive_bind_order_and_busy_child(self):
        for busy in (False, True):
            table = {1: ROOT, 2: ROOT / "dev", 3: ROOT / "dev/pts", 4: ROOT / "home"}
            self.session.owned = dict(table)
            attempts = []

            def unmount(*args):
                self.assertEqual(args[:2], ("umount", "--"))
                path = args[2]
                attempts.append(path)
                if busy and path == ROOT / "dev/pts":
                    raise Failure("busy", 32)
                del table[next(i for i, p in table.items() if p == path)]

            self.session.run = unmount
            with patch.dict(guest, safe=lambda p: p, mount_table=lambda: table.copy(),
                            active_references=lambda: [("123", "root")]):
                self.assertEqual(self.session.release(), int(busy))
            self.assertEqual(attempts[0], ROOT / "dev/pts")
            self.assertIn(ROOT / "home", attempts)
            if busy:
                self.assertNotIn(ROOT / "dev", attempts)
                self.assertNotIn(ROOT, attempts)
                self.log.emit.assert_any_call("cleanup", "pid=123 reference=root")
            else:
                self.assertFalse(table)
                self.assertEqual(attempts[-1], ROOT)

    def test_mount_probe_failure_is_not_success(self):
        with patch.dict(guest, mount_table=Mock(side_effect=OSError)):
            self.assertEqual(self.session.release(), 1)

    @staticmethod
    def complete_stages(session):
        session.on_root = Mock()
        session.require_target = Mock()
        stages = Assist(session, ROOT)
        stages.completed = list(stages.ORDER)
        stages.state = stages.ORDER[-1]
        stages.complete()
        return stages

    def test_inventory_requires_exact_chl_services(self):
        services = set(guest["SERVICE_ACCOUNTS"])
        self.assertNotIn("alpm", services)
        want = services | {"test"}
        check = guest["check_service_inventory"]
        check(want, want, "test")
        for extra in ("alpm", "hardened", "unknown"):
            with self.assertRaisesRegex(Failure, "account-inventory"):
                check(want | {extra}, want, "test")
        for user in services:
            with self.assertRaisesRegex(Failure, "account-inventory"):
                check(want - {user}, want, "test")
        with self.assertRaisesRegex(Failure, "shadow-inventory"):
            check(want, want - {"root"}, "test")
        with self.assertRaisesRegex(Failure, "reserved-administrator"):
            check(services | {"alpm"}, services | {"alpm"}, "alpm")

    def test_account_policy_rejects_host_and_unreviewed_inputs(self):
        s = self.session
        s.require_target = Mock()
        s.on_root = Mock()
        with patch.object(os, "open") as opened, patch.object(Path, "is_mount", return_value=True):
            s.target_root = Path("/")
            with self.assertRaisesRegex(Failure, "account-target-boundary"):
                guest["prepare_account_policy"](s)
            s.target_root = ROOT
            meta = Mock(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o644, st_nlink=1)
            with patch.object(Path, "lstat", return_value=meta), patch.object(Path, "read_bytes", return_value=b"unexpected"):
                with self.assertRaisesRegex(Failure, "unreviewed-account-policy-input"):
                    guest["prepare_account_policy"](s)
            opened.assert_not_called()
        policy = guest["INSTALLED_SUDOERS"]
        self.assertIn("%wheel ALL=(ALL:ALL) ALL\n", policy)
        self.assertNotIn("NOPASSWD", policy)

    def test_structural_checks_precede_relabel_and_supplemental_checks(self):
        flow = Mock()
        s = self.session
        s.require_target = Mock()
        flow.inventory.return_value = (1000, 1000)
        flow.worker.validate.return_value = True
        flow.worker.uid = flow.worker.gid = 1000
        with patch.dict(guest, validate_accounts=flow.inventory,
                        SELinuxAccountValidationWorker=Mock(return_value=flow.worker)):
            self.assertEqual(s.validate_and_label_accounts(flow.labels, "test"), (1000, 1000))
            self.assertEqual([x[0] for x in flow.mock_calls],
                             ["inventory", "labels.label_accounts", "worker.validate"])
            flow.reset_mock()
            flow.inventory.side_effect = Failure("account-inventory")
            with self.assertRaises(Failure):
                s.validate_and_label_accounts(flow.labels, "test")
            flow.labels.label_accounts.assert_not_called()
            flow.worker.validate.assert_not_called()

    def test_policy_checks_reject_overrides_and_excessive_root_access(self):
        cls = guest["SELinuxAccountValidationWorker"]
        error = guest["AccountPolicyValidationError"]
        with patch.object(cls, "verify_boundary"):
            worker = cls(self.session, "test")
        worker.read_protected_file = Mock(return_value="root:root\n__default__:user_u\n")
        worker.validate_login_mappings()
        for value in ("__default__:user_u\n", "root:root\n__default__:root\n", "root:root\nroot:root\n"):
            worker.read_protected_file.return_value = value
            with self.assertRaises(error):
                worker.validate_login_mappings()
        worker.target_path = Mock()
        worker.target_path.return_value.lstat.return_value = Mock(st_mode=0o40750, st_uid=0, st_gid=0)
        with self.assertRaisesRegex(error, "root-home-permissions"):
            worker.validate_home_directories()

    def test_cleanup_failure_evidence_still_releases_once(self):
        s = self.session
        s.release = Mock(return_value=0)
        s.wrote_disk = True
        s.disk = Path("/dev/sda")
        cls = guest["InstallCleanupWorker"]
        worker = cls(s, Path("/run/test-evidence"), lambda: {})
        worker.preserve_evidence = Mock(side_effect=OSError())
        result = worker.cleanup()
        self.assertFalse(result.success or result.retry_ready)
        self.assertTrue(result.disk_reset_required and result.target_released)
        for duplicate in (worker, cls(s, Path("/run/test-evidence"), lambda: {})):
            with self.assertRaises(guest["InstallCleanupError"]):
                duplicate.cleanup()
        s.release.assert_called_once()

    def test_cleanup_blocks_foreign_and_remaining_mounts(self):
        s = self.session
        s.release = Mock(return_value=0)
        cls = guest["InstallCleanupWorker"]
        result = cls(s, Path("/run/test-evidence"), lambda: {30: ROOT}).cleanup()
        self.assertFalse(result.success or result.retry_ready)
        s.release.assert_not_called()
        s = Installer(self.log)
        s.release = Mock(return_value=0)
        s.owned = {30: ROOT}
        result = cls(s, Path("/run/test-evidence"), lambda: {30: ROOT}).cleanup()
        self.assertEqual(result.remaining, [30])
        self.assertFalse(result.success or result.retry_ready)

    def test_finalization_requires_correct_order_and_verified_release(self):
        s = self.session
        cls = guest["FinalizationWorker"]
        error = guest["FinalizationError"]
        s.verify_native = Mock()
        s.verify_machine_id = Mock()
        stages = self.complete_stages(s)
        self.assertEqual(tuple(stage.value for stage in stages.ORDER), cls.REQUIRED_STAGES)
        with patch.object(cls, "verify_target_boundary"), patch.object(Path, "is_mount", return_value=False):
            with self.assertRaises(error):
                cls(s, stages).finish(None)
            for variation in ("missing", "mounted", "release-failed", "disk-reset"):
                worker = cls(s, stages)
                if variation == "missing":
                    broken = self.complete_stages(s)
                    broken.completed.pop(1)
                    with self.assertRaises(error):
                        cls(s, broken).prepare()
                    continue
                worker.prepare()
                result = guest["CleanupResult"](release_attempted=True, target_released=True,
                                                  release_status=0, success=True)
                if variation == "release-failed":
                    result.release_status = 1
                if variation == "disk-reset":
                    result.disk_reset_required = True
                s.target_mount_table = Mock(return_value={1: ROOT} if variation == "mounted" else {})
                with self.assertRaises(error):
                    worker.finish(result)
                self.assertFalse(worker.result.reboot_ready)

    def test_original_failure_persists_through_cleanup(self):
        s = self.session
        s.disk = Path("/dev/sda")
        s.wrote_disk = True
        s.install = Mock(side_effect=Failure("account-inventory", 17))
        s.release = Mock(return_value=1)
        with patch.dict(guest, mount_table=lambda: {}):
            self.assertEqual(s.execute([]), 17)
        self.assertIn("reason=account-inventory cleanup=1 retry-ready=no", self.stderr.getvalue())
        self.assertNotIn("CHL_NATIVE_TARGET_VERIFIED_V1", self.stdout.getvalue())
        s.release.assert_called_once()

    def test_diagnostics_redact_and_bound_evidence(self):
        worker = guest["DiagnosticDumpWorker"](self.session)
        try:
            raise ValueError("sensitive-exception-content")
        except ValueError as exc:
            worker.dump_failure("account-and-policy-validation", exc, inspect_target=False)
        records = str(self.log.emit.mock_calls)
        self.assertIn("TRACEBACK", records)
        self.assertNotIn("sensitive-exception-content", records)
        self.assertNotIn("example-value", worker.sanitize("password=example-value"))
        self.assertFalse(worker.collect_command("unknown", ("unapproved",)))
        self.assertTrue(worker.result.failure_captured and worker.result.completed)
        self.assertLess(len(worker.sanitize("x" * 8192)), 4200)

    def test_outcomes_and_retry_readiness(self):
        for install, cleanup in ((0, 0), (0, 1), (17, 0), (17, 1), (143, 1)):
            s = Installer(self.log)
            s.disk = Path("/dev/sda")
            s.install = Mock(return_value=self.complete_stages(s),
                             side_effect=Failure("simulated", install) if install else None)
            s.verify_native = Mock()
            s.verify_machine_id = Mock()
            self.enterContext(patch.object(guest["FinalizationWorker"], "verify_target_boundary"))
            self.enterContext(patch.object(Path, "is_mount", return_value=False))
            self.enterContext(patch.dict(guest, mount_table=lambda: {}))
            s.release = Mock(return_value=cleanup)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(s.execute([]), install or cleanup)
            s.release.assert_called_once()
            self.assertEqual(out.getvalue().endswith("\nCHL_NATIVE_TARGET_VERIFIED_V1\n"),
                             not (install or cleanup))
            ready = "no" if cleanup else "yes" if install else "not-applicable"
            self.log.emit.assert_any_call("cleanup", f"exit={cleanup} retry-ready={ready}")

    def test_agent_shutdown_is_target_only_and_accounted(self):
        s = self.session
        s.keyring_started = True
        s.on_root = Mock()
        s.target = Mock(side_effect=Failure("busy", 3))
        with patch.dict(guest, mount_table=lambda: {}), patch.object(os.path, "lexists", return_value=True), \
                patch.object(Worker, "protected"):
            self.assertEqual(s.release(), 1)
        s.target.assert_called_once_with("/usr/bin/gpgconf", "--homedir", Worker.DIRECTORY,
                                         "--kill", "gpg-agent", capture_keyring="stderr")

    def test_private_signals_and_password_channel(self):
        self.session.require_target = Mock()
        self.calls.side_effect = [completed(stderr=b"untrusted")]
        self.session.target("/usr/bin/chpasswd", data=b"synthetic-input")
        self.assertNotIn("synthetic-input", str(self.calls.call_args.args))
        self.assertNotIn("synthetic-input", str(self.log.mock_calls))
        with self.assertRaises(Failure):
            guest["interrupted"](signal.SIGTERM, None)

    def test_fresh_target_identity_is_kept_and_never_logged(self):
        s = self.session
        s.require_target = Mock()
        s.on_root = Mock()
        s.target = Mock()
        meta = os.stat_result((0o100444, 44, 5, 1, 0, 0, 33, 1, 1, 1))
        def check(data, live):
            stream = io.BytesIO(data)
            stream.fileno = lambda: 19
            with patch.object(Path, "lstat", return_value=meta), \
                    patch.object(os, "open", return_value=19), \
                    patch.object(os, "fdopen", return_value=stream), \
                    patch.object(os, "fstat", return_value=meta), \
                    patch.object(os.path, "lexists", return_value=True), \
                    patch.object(Path, "samefile", return_value=False), \
                    patch.object(Path, "read_bytes", return_value=live), \
                    patch.object(Path, "unlink", side_effect=AssertionError("unexpected removal")):
                s.verify_machine_id()
        valid = b"a" * 32 + b"\n"
        for bad in (b"", b"0" * 32 + b"\n", b"x" * 32 + b"\n", b"uninitialized\n"):
            with self.assertRaises(Failure):
                check(bad, b"")
        with self.assertRaises(Failure):
            check(valid, valid)
        s.target.assert_not_called()
        check(valid, b"b" * 32 + b"\n")
        s.target.assert_called_once_with("/usr/bin/matchpathcon", "-V", "/etc/machine-id",
                                         capture_stderr=True)
        self.assertNotIn("a" * 32, str(self.log.mock_calls))

    def test_missing_or_untrusted_machine_id_is_refused(self):
        s = self.session
        s.require_target, s.on_root, s.target = Mock(), Mock(), Mock()
        with patch.object(Path, "lstat", side_effect=FileNotFoundError), self.assertRaises(FileNotFoundError):
            s.verify_machine_id()
        for mode, uid, links in ((0o120777, 0, 1), (0o100444, 1000, 1), (0o100444, 0, 2), (0o100666, 0, 1)):
            meta = os.stat_result((mode, 44, 5, links, uid, 0, 33, 1, 1, 1))
            with patch.object(Path, "lstat", return_value=meta), self.assertRaises(Failure):
                s.verify_machine_id()
        s.target.assert_not_called()

    def test_busy_format_blocks_retry_despite_clean_unmounts(self):
        s = self.session
        s.disk = Path("/dev/sda")
        s.phase = "format-btrfs"
        s.install = Mock(side_effect=Failure("busy"))
        s.release = Mock(return_value=0)
        self.assertEqual(s.execute([]), 1)
        self.log.emit.assert_any_call("cleanup", "exit=0 retry-ready=no")

    def test_exclusive_probe_is_read_only_and_refuses_busy_partition(self):
        s = self.session
        s.disk = Path("/dev/sda")
        s.run = Mock()
        s.check_disk = Mock()
        part = Path("/dev/sda2")
        with patch.dict(guest, safe=lambda p: p), patch.object(Path, "is_block_device", return_value=True), \
                patch.object(Path, "resolve", side_effect=[Path("/sys/block/sda/sda2"), Path("/sys/block/sda")]), \
                patch.object(os, "open", side_effect=OSError(16, "busy")) as probe, self.assertRaises(Failure):
            s.require_idle_partition(part)
        s.check_disk.assert_called_once()
        s.run.assert_called_once_with("udevadm", "settle", "--timeout=30")
        probe.assert_called_once_with(part, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK)
        self.assertFalse(s.wrote_disk)

    def test_label_errors_remain_private_and_keep_their_step(self):
        s = self.session
        s.phase = "initial-label-restore"
        self.calls.side_effect = [completed(1, stderr=b"Permission denied\n")]
        with self.assertRaises(Failure):
            s.run("restorecon", capture_stderr=True)
        self.log.emit.assert_any_call(s.phase, "stderr Permission denied", private=True)
        self.assertNotIn("Permission denied", self.stdout.getvalue())

    def test_worker_refuses_host_namespace(self):
        worker = runpy.run_path(str(BUILDER.parent / "chl_transaction.py"), run_name="test")
        with self.assertRaises(RuntimeError):
            worker["require_isolation"]([], Path("/"), [])
        self.calls.assert_not_called()



class DecemberPolicyTests(unittest.TestCase):
    def test_chl_archive_lock(self):
        lock = builder["_RC4_LOCK"]
        release = builder["_rc4_release"]
        name = "selinux-refpolicy"
        version = "2.20260922-1.1"
        digest = "d5a08990a3a2402796045db74907f3dbd68fc00b6c507a9183f69d98cefa227e"
        self.assertEqual(lock[name], (version, digest))
        release(name, version, digest)
        for v, h in ((version, "0" * 64), (version, ""), ("2.20260922-1", digest)):
            with self.assertRaises(builder["BuildError"]):
                release(name, v, h)
        for n in ("sudo", "nano", name):
            self.assertIn(n, builder["_RC4_FIXED"])
            self.assertIn(n, lock)
            with self.assertRaises(builder["BuildError"]):
                release(n, lock[n][0], "0" * 64)
        self.assertEqual(guest["AUTH_PINS"]["etc/pam.d/sudo-i"], guest["AUTH_PINS"]["etc/pam.d/sudo"])

    def test_chl_signer_and_filename(self):
        check = builder["_rc4_chl_identity"]
        name = "selinux-refpolicy"
        filename = "selinux-refpolicy-2.20260922-1.1-any.pkg.tar.zst"
        valid = b"[GNUPG:] VALIDSIG " + builder["_CHL_SIGNER"].encode()
        check(name, filename, valid)
        for f, signer in ((filename, b""), (filename, b"[GNUPG:] VALIDSIG " + b"A"*40),
                          ("another.pkg.tar.zst", valid)):
            with self.assertRaises(builder["BuildError"]):
                check(name, f, signer)

    def test_policy_payload_and_rendered_pins(self):
        pins = builder["_RC4_POLICY_PINS"]
        self.assertEqual(len(pins), 4)
        self.assertEqual(pins, guest["_RC4_POLICY_PINS"])
        check = builder["_rc4_policy_member"]
        for key, digest in pins.items():
            self.assertEqual(guest["AUTH_PINS"][key], digest)
            attrs = {"type": "file", "sha256digest": digest}
            check("selinux-refpolicy", key, attrs)
            for provider, entry in (("other", attrs), ("selinux-refpolicy", dict(attrs, type="link")),
                                    ("selinux-refpolicy", dict(attrs, sha256digest="0"*64))):
                with self.assertRaises(builder["BuildError"]):
                    check(provider, key, entry)
        with self.assertRaises(builder["BuildError"]):
            check("other", "etc/selinux/refpolicy/seusers", {})
        with self.assertRaises(builder["BuildError"]):
            check("selinux-refpolicy", "etc/selinux/refpolicy/policy/policy.39", {})



class DesktopLicenseTests(unittest.TestCase):
    def test_notices_match_builder_and_rendered_pins(self):
        for name in ("chl-desktop-theme", "chl-sddm-deep-explorer", "chl-xfce-defaults"):
            recipe = ROOT_DIR / "Packaging/rc4" / name
            text = (recipe / "PKGBUILD").read_text()
            self.assertIn("license=('GPL-3.0-only'", text)
            self.assertNotIn("LicenseRef-CHL-Review", text)
            for filename in ("COPYING", "NOTICE"):
                key = f"usr/share/licenses/{name}/{filename}"
                data = (recipe / "files" / key).read_bytes()
                if filename == "COPYING":
                    self.assertEqual(data, (ROOT_DIR / "LICENSE").read_bytes())
                else:
                    self.assertIn(b"SPDX-License-Identifier: GPL-3.0-only", data)
                for source in (builder, guest):
                    self.assertEqual(source["_RC4_DESKTOP_OWNERS"][key], name)
                    self.assertEqual(source["_RC4_DEFAULT_HASHES"][key], hashlib.sha256(data).hexdigest())

    def test_desktop_archive_identity(self):
        for name in ("chl-desktop-theme", "chl-sddm-deep-explorer", "chl-xfce-defaults"):
            version, digest = builder["_RC4_CATALOG"][name]
            self.assertEqual(version, builder["_RC4_COMMON_VERSIONS"][name])
            filename = f"{name}-{version}-any.pkg.tar.zst"
            signer = b"[GNUPG:] VALIDSIG " + builder["_CHL_SIGNER"].encode()
            builder["_rc4_chl_identity"](name, filename, signer)
            builder["_rc4_release"](name, version, digest)
            with self.assertRaises(builder["BuildError"]):
                builder["_rc4_chl_identity"](name, filename, b"[GNUPG:] VALIDSIG " + b"0"*40)
            with self.assertRaises(builder["BuildError"]):
                builder["_rc4_release"](name, version, "0"*64)
            with self.assertRaises(builder["BuildError"]):
                builder["_rc4_release"](name, version.rsplit("-", 1)[0] + "-1.1", digest)


if __name__ == "__main__":
    unittest.main(verbosity=2)
