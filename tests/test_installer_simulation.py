
## CHL Development
## SPX IMDENTIFER:3.0
## Author: Corbett Knowles
## Upstream Repo: https://corbett-s-hardened-linux.git

"""Non-destructive CHL installer simulation tests."""

import ast
import importlib
import sys
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]

BUILDER = ROOT / "builder" / "rc4"

sys.path.insert(0, str(BUILDER))


WORKER_FILES = (
    "install_target_assist_worker.py",
    "python_keyring_worker.py",
    "selinux_relabeler_worker.py",
    "selinux_account_validation_worker.py",
    "install_cleanup_worker.py",
    "diagnostic_dump_worker.py",
    "finalization_worker.py",
)


RUNTIME_FILES = (
    "runtime/session.py",
    "runtime/storage.py",
    "runtime/packages.py",
    "runtime/accounts.py",
    "runtime/installer.py",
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


TARGET = Path("/mnt/hardened-target")


class SourceValidationTests(unittest.TestCase):

    def test_builder_directory_exists(self):

        self.assertTrue(
            BUILDER.is_dir(),
            f"Builder directory missing: {BUILDER}",
        )

    def test_required_sources_exist(self):

        files = (
            WORKER_FILES
            + RUNTIME_FILES
            + ("build_hardened_arch_xfce_iso.py",)
        )

        for filename in files:

            with self.subTest(filename=filename):

                self.assertTrue(
                    (BUILDER / filename).is_file(),
                    f"Missing source: {filename}",
                )

    def test_all_sources_compile(self):

        files = (
            WORKER_FILES
            + RUNTIME_FILES
            + ("build_hardened_arch_xfce_iso.py",)
        )

        for filename in files:

            with self.subTest(filename=filename):

                path = BUILDER / filename

                source = path.read_text(
                    encoding="utf-8"
                )

                compile(
                    source,
                    str(path),
                    "exec",
                )

    def test_worker_imports(self):

        for filename in WORKER_FILES:

            with self.subTest(filename=filename):

                module = Path(filename).stem

                imported = importlib.import_module(
                    module
                )

                self.assertIsNotNone(
                    imported
                )

    def test_worker_class_names(self):

        expected = {

            "install_target_assist_worker.py": (
                "InstallStage",
                "InstallTargetAssistWorker",
            ),

            "python_keyring_worker.py": (
                "KeyringWorker",
            ),

            "selinux_relabeler_worker.py": (
                "SELinuxRelabelerWorker",
            ),

            "selinux_account_validation_worker.py": (
                "AccountPolicyValidationError",
                "SELinuxAccountValidationWorker",
            ),

            "install_cleanup_worker.py": (
                "InstallCleanupError",
                "CleanupResult",
                "InstallCleanupWorker",
            ),

            "diagnostic_dump_worker.py": (
                "DiagnosticDumpError",
                "DiagnosticResult",
                "DiagnosticDumpWorker",
            ),

            "finalization_worker.py": (
                "FinalizationError",
                "FinalizationState",
                "FinalizationResult",
                "FinalizationWorker",
            ),
        }

        for filename, names in expected.items():

            with self.subTest(filename=filename):

                tree = ast.parse(
                    (BUILDER / filename).read_text(
                        encoding="utf-8"
                    )
                )

                actual = tuple(
                    node.name
                    for node in tree.body
                    if isinstance(
                        node,
                        ast.ClassDef,
                    )
                )

                self.assertEqual(
                    actual,
                    names,
                )


class WorkerInterfaceTests(unittest.TestCase):

    def test_required_worker_interfaces(self):

        interfaces = (

            (
                "install_target_assist_worker",
                "InstallTargetAssistWorker",
                (
                    "prepare_target",
                    "bootstrap",
                    "install_packages",
                    "verify_system",
                    "label_initial",
                    "provision_keyring",
                    "configure_accounts",
                    "label_accounts",
                    "finalize_system",
                    "relabel_final",
                    "verify_final",
                    "complete",
                    "status",
                ),
            ),

            (
                "selinux_account_validation_worker",
                "SELinuxAccountValidationWorker",
                ("validate",),
            ),

            (
                "install_cleanup_worker",
                "InstallCleanupWorker",
                ("cleanup",),
            ),

            (
                "diagnostic_dump_worker",
                "DiagnosticDumpWorker",
                (
                    "dump_failure",
                    "capture_exception",
                    "flush",
                    "close",
                ),
            ),

            (
                "finalization_worker",
                "FinalizationWorker",
                (
                    "prepare",
                    "finish",
                ),
            ),
        )

        for module_name, class_name, methods in interfaces:

            module = importlib.import_module(
                module_name
            )

            worker = getattr(
                module,
                class_name,
            )

            for method in methods:

                with self.subTest(
                    worker=class_name,
                    method=method,
                ):

                    self.assertTrue(
                        callable(
                            getattr(
                                worker,
                                method,
                                None,
                            )
                        ),
                        f"Missing worker method: "
                        f"{class_name}.{method}",
                    )


class StageCoordinatorTests(unittest.TestCase):

    def setUp(self):

        module = importlib.import_module(
            "install_target_assist_worker"
        )

        self.Stage = module.InstallStage

        self.Worker = (
            module.InstallTargetAssistWorker
        )

        self.session = Mock()

        self.session.target_root = TARGET

        self.session.on_root.return_value = None

        self.session.require_target.return_value = None

        self.worker = self.Worker(
            self.session,
            TARGET,
        )

    def test_initial_state(self):

        status = self.worker.status()

        self.assertEqual(
            status["state"],
            "pending",
        )

        self.assertEqual(
            status["completed"],
            [],
        )

    def test_target_preparation(self):

        operation = Mock(
            return_value=None
        )

        self.worker.prepare_target(
            operation
        )

        operation.assert_called_once()

        status = self.worker.status()

        self.assertEqual(
            status["state"],
            "target-ready",
        )

        self.assertEqual(
            status["completed"],
            ["target-ready"],
        )

    def test_out_of_order_stage_rejected(self):

        operation = Mock()

        with self.assertRaises(Exception):

            self.worker.bootstrap(
                operation
            )

        operation.assert_not_called()

    def test_failed_operation_stops_progress(self):

        operation = Mock(
            side_effect=RuntimeError(
                "simulated-operation-failure"
            )
        )

        with self.assertRaises(RuntimeError):

            self.worker.prepare_target(
                operation
            )

        status = self.worker.status()

        self.assertEqual(
            status["state"],
            "failed",
        )

        self.assertEqual(
            status["failed_stage"],
            "target-ready",
        )

    def test_explicit_false_rejected(self):

        operation = Mock(
            return_value=False
        )

        with self.assertRaises(Exception):

            self.worker.prepare_target(
                operation
            )

        self.assertEqual(
            self.worker.status()["state"],
            "failed",
        )

    def test_premature_completion_rejected(self):

        with self.assertRaises(Exception):

            self.worker.complete()

    def test_complete_stage_sequence(self):

        operation = Mock(
            return_value=None
        )

        for name in REQUIRED_STAGES:

            stage = self.Stage(name)

            self.worker.execute(
                stage,
                operation,
            )

        self.worker.complete()

        status = self.worker.status()

        self.assertEqual(
            status["state"],
            "complete",
        )

        self.assertEqual(
            tuple(status["completed"]),
            REQUIRED_STAGES,
        )

        self.assertEqual(
            operation.call_count,
            len(REQUIRED_STAGES),
        )

    def test_account_validation_failure(self):

        operation = Mock(
            return_value=None
        )

        for name in REQUIRED_STAGES:

            if name == "accounts-labeled":

                break

            self.worker.execute(
                self.Stage(name),
                operation,
            )

        failure = Mock(
            side_effect=RuntimeError(
                "simulated-account-policy-failure"
            )
        )

        with self.assertRaises(RuntimeError):

            self.worker.execute(
                self.Stage("accounts-labeled"),
                failure,
            )

        status = self.worker.status()

        self.assertEqual(
            status["state"],
            "failed",
        )

        self.assertEqual(
            status["failed_stage"],
            "accounts-labeled",
        )

        self.assertNotIn(
            "system-finalized",
            status["completed"],
        )

        self.assertNotIn(
            "verified",
            status["completed"],
        )


class FinalizationSimulationTests(unittest.TestCase):

    def setUp(self):

        self.module = importlib.import_module(
            "finalization_worker"
        )

        self.session = Mock()

        self.session.target_root = TARGET

        self.session.log.failed = False

        self.session.log.target = None

        self.session.verify_native.return_value = None

        self.session.verify_machine_id.return_value = None

        self.stages = Mock()

        self.stages.session = self.session

        self.stages.root = TARGET

        self.stages.status.return_value = {

            "state": "complete",

            "completed": list(
                REQUIRED_STAGES
            ),

            "failed_stage": None,
        }

        self.worker = self.module.FinalizationWorker(
            self.session,
            self.stages,
        )

        # Never inspect or synchronize real target mounts.

        boundary = patch.object(
            self.worker,
            "verify_target_boundary",
            return_value=None,
        )

        sync = patch.object(
            self.module.os,
            "sync",
            return_value=None,
        )

        self.boundary = boundary.start()

        self.sync = sync.start()

        self.addCleanup(
            boundary.stop
        )

        self.addCleanup(
            sync.stop
        )

    @staticmethod
    def successful_cleanup():

        return SimpleNamespace(

            success=True,

            disk_reset_required=False,
            retry_ready=False,
            release_attempted=True,

            target_released=True,

            release_status=0,

            remaining=[],

            errors=[],
        )

    def finish_with_mocked_mounts(
        self,
        cleanup,
        remaining=None,
        mounted=False,
    ):

        if remaining is None:

            remaining = {}

        # Finalization reads the session's authoritative cleanup mount table.
        with patch.object(self.session, "target_mount_table", return_value=remaining):
            with patch.object(Path, "is_mount", return_value=mounted):
                return self.worker.finish(cleanup)

    def test_retry_ready_cannot_be_a_success(self):
        self.worker.prepare()
        cleanup = self.successful_cleanup()
        cleanup.retry_ready = True
        with self.assertRaisesRegex(self.module.FinalizationError, "cleanup-result-contradiction"):
            self.finish_with_mocked_mounts(cleanup)
        self.assertFalse(self.worker.result.reboot_ready)

    def test_disk_reset_prevents_reboot(self):
        self.worker.prepare()
        cleanup = self.successful_cleanup()
        cleanup.disk_reset_required = True
        with self.assertRaisesRegex(self.module.FinalizationError, "cleanup-result-contradiction"):
            self.finish_with_mocked_mounts(cleanup)
        self.assertFalse(self.worker.result.reboot_ready)

    def test_prepare_does_not_release_target(self):

        result = self.worker.prepare()

        self.assertTrue(
            result.prepared
        )

        self.assertTrue(
            result.synchronized
        )

        self.assertFalse(
            result.success
        )

        self.assertFalse(
            result.reboot_ready
        )

        self.session.release.assert_not_called()

        self.sync.assert_called_once()

    def test_successful_finalization(self):

        self.worker.prepare()

        result = self.finish_with_mocked_mounts(
            self.successful_cleanup()
        )

        self.assertTrue(
            result.success
        )

        self.assertTrue(
            result.reboot_ready
        )

        self.assertTrue(
            result.cleanup_verified
        )

        self.assertEqual(
            result.state.value,
            "complete",
        )

        self.session.release.assert_not_called()

    def test_incomplete_installation_rejected(self):

        self.stages.status.return_value = {

            "state": "failed",

            "completed": list(
                REQUIRED_STAGES[:7]
            ),

            "failed_stage": "accounts-labeled",
        }

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.worker.prepare()

        self.assertFalse(
            self.worker.result.success
        )

        self.assertFalse(
            self.worker.result.reboot_ready
        )

        self.sync.assert_not_called()

    def test_package_verification_failure(self):

        self.session.verify_native.return_value = False

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.worker.prepare()

        self.assertFalse(
            self.worker.result.prepared
        )

        self.sync.assert_not_called()

    def test_machine_identity_failure(self):

        self.session.verify_machine_id.return_value = False

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.worker.prepare()

        self.assertFalse(
            self.worker.result.reboot_ready
        )

        self.sync.assert_not_called()

    def test_cleanup_failure_blocks_reboot(self):

        self.worker.prepare()

        cleanup = self.successful_cleanup()

        cleanup.success = False

        cleanup.release_status = 1

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(
                cleanup
            )

        self.assertFalse(
            self.worker.result.reboot_ready
        )

    def test_remaining_mount_blocks_reboot(self):

        self.worker.prepare()

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(

                self.successful_cleanup(),

                remaining={
                    42: TARGET
                },
            )

        self.assertFalse(
            self.worker.result.success
        )

    def test_mounted_target_blocks_reboot(self):

        self.worker.prepare()

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(

                self.successful_cleanup(),

                mounted=True,
            )

        self.assertFalse(
            self.worker.result.reboot_ready
        )

    def test_diagnostic_failure_blocks_completion(self):

        self.worker.prepare()

        self.session.log.failed = True

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(
                self.successful_cleanup()
            )

        self.assertFalse(
            self.worker.result.success
        )

    def test_finish_without_prepare_rejected(self):

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(
                self.successful_cleanup()
            )

    def test_duplicate_prepare_rejected(self):

        self.worker.prepare()

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.worker.prepare()

        self.sync.assert_called_once()

    def test_duplicate_finish_rejected(self):

        self.worker.prepare()

        self.finish_with_mocked_mounts(
            self.successful_cleanup()
        )

        with self.assertRaises(
            self.module.FinalizationError
        ):

            self.finish_with_mocked_mounts(
                self.successful_cleanup()
            )

        self.session.release.assert_not_called()


class CleanupResultTests(unittest.TestCase):

    def test_cleanup_defaults_fail_closed(self):

        module = importlib.import_module(
            "install_cleanup_worker"
        )

        result = module.CleanupResult()

        self.assertFalse(
            result.success
        )

        self.assertFalse(
            result.retry_ready
        )

        self.assertFalse(
            result.target_released
        )

        self.assertFalse(
            result.release_attempted
        )

        self.assertNotEqual(
            result.release_status,
            0,
        )

    def test_cleanup_results_are_independent(self):

        module = importlib.import_module(
            "install_cleanup_worker"
        )

        first = module.CleanupResult()

        second = module.CleanupResult()

        first.errors.append(
            "simulated-cleanup-error"
        )

        self.assertEqual(
            second.errors,
            [],
        )


if __name__ == "__main__":

    unittest.main(
        verbosity=2
    )
