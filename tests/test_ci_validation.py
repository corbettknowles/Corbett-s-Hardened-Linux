import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / ".github" / "scripts" / "validate.py"
SPEC = importlib.util.spec_from_file_location("chl_ci_validate", VALIDATOR_PATH)
validator = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(validator)


class ValidationPolicyTests(unittest.TestCase):
    def test_system_security_and_package_paths_need_maintainer_approval(self):
        protected = (
            "Packages/pacman.pkg.tar.zst",
            "etc/pam.d/system-auth",
            "selinux/example.te",
            "usr/lib/systemd/system/example.service",
            "kernel.config",
        )
        for path in protected:
            with self.subTest(path=path):
                self.assertTrue(validator.is_sensitive_path(path))

        self.assertFalse(validator.is_sensitive_path(".github/workflows/ci-gate.yml"))
        self.assertFalse(validator.is_sensitive_path("Documentation/BUILD_NOTES.md"))

    def test_secret_scanner_detects_credentials_without_echoing_values(self):
        samples = (
            "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
            "ghp_" + "A" * 36,
            "github_pat_" + "b" * 40,
            "AKIA" + "1" * 16,
        )
        for sample in samples:
            with self.subTest(sample=sample[:8]):
                self.assertTrue(any(pattern.search(sample) for pattern in validator.SECRET_PATTERNS))
        self.assertFalse(any(pattern.search("GH_TOKEN=${{ github.token }}") for pattern in validator.SECRET_PATTERNS))

    def test_kernel_package_discovery_excludes_non_kernel_packages(self):
        self.assertTrue(validator.is_kernel_package("linux-7.1.2-hardened"))
        self.assertTrue(validator.is_kernel_package("kernel-hardened"))
        self.assertFalse(validator.is_kernel_package("linux-headers"))
        self.assertFalse(validator.is_kernel_package("linux-firmware"))
        self.assertFalse(validator.is_kernel_package("linux-pam"))


if __name__ == "__main__":
    unittest.main()
