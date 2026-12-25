#!/usr/bin/env python3
"""Repository checks used by the modular GitHub Actions workflows."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import gzip
import fnmatch
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
REQUIRED_DOCS = ("README.md", "CONTRIBUTING.md", "LICENSE", "THIRD_PARTY.MD")
MODES = (
    "commit-validation",
    "pull-request-validation",
    "repository-integrity",
    "workflow-validation",
    "python-ci",
    "shell-ci",
    "native-code-ci",
    "dependency-audit",
    "secret-scanning",
    "security-static-analysis",
    "license-compliance",
    "kernel-validation",
    "selinux-validation",
    "systemd-validation",
    "pam-validation",
    "pacman-validation",
    "package-validation",
    "signature-verification",
    "manifest-validation",
    "builder-validation",
    "boot-chain-validation",
    "iso-validation",
    "reproducible-build",
    "sbom-generation",
    "release-validation",
    "mirror-integrity",
    "scheduled-security-audit",
    "regression-testing",
)


class ValidationError(Exception):
    pass


def notice(message: str) -> None:
    print(f"::notice::{message}")


def warning(message: str) -> None:
    print(f"::warning::{message}")


def fail(message: str) -> None:
    raise ValidationError(message)


def run(
    args: list[str],
    *,
    cwd: Path = ROOT,
    check: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args,
        cwd=cwd,
        check=False,
        text=True,
        input=input_text,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and result.returncode:
        fail(f"{' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result


def repo_files() -> list[Path]:
    result = run(["git", "ls-files", "-co", "--exclude-standard", "-z"])
    return [
        ROOT / item
        for item in result.stdout.split("\0")
        if item and (ROOT / item).is_file()
    ]


def changed_files() -> list[Path]:
    event_name = os.getenv("GITHUB_EVENT_NAME", "")
    if event_name in {"workflow_dispatch", "schedule"}:
        return repo_files()
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if not event_path or not Path(event_path).is_file():
        return []
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    names: set[str] = set()

    pull_request = event.get("pull_request")
    if pull_request:
        number = pull_request["number"]
        page = 1
        while True:
            response = github_api(
                f"/repos/{os.environ['GITHUB_REPOSITORY']}/pulls/{number}/files"
                f"?per_page=100&page={page}"
            )
            if not isinstance(response, list):
                fail("GitHub API returned an invalid pull request file list")
            names.update(item["filename"] for item in response)
            if len(response) < 100:
                break
            page += 1
    elif event_name == "push":
        for commit in event.get("commits", []):
            names.update(commit.get("added", []))
            names.update(commit.get("modified", []))
            names.update(commit.get("removed", []))

    return [ROOT / name for name in sorted(names) if (ROOT / name).is_file()]


def github_api(path: str, *, allow_not_found: bool = False) -> Any:
    repository = os.getenv("GITHUB_REPOSITORY")
    token = os.getenv("GH_TOKEN") or os.getenv("GITHUB_TOKEN")
    if not repository or not token:
        fail("A read-only GitHub token and repository context are required")
    url = f"https://api.github.com{path}"
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        if allow_not_found and error.code == 404:
            return None
        detail = error.read().decode("utf-8", errors="replace")
        try:
            message = json.loads(detail).get("message", "")
        except json.JSONDecodeError:
            message = ""
        suffix = f": {message}" if message else ""
        fail(f"GitHub API request failed (HTTP {error.code}){suffix}")
    except (urllib.error.URLError, TimeoutError) as error:
        fail(f"GitHub API request failed ({type(error).__name__})")


def pr_labels(event: dict[str, Any]) -> set[str]:
    pull_request = event.get("pull_request", {})
    return {
        label.get("name", "")
        for label in pull_request.get("labels", [])
        if label.get("name")
    }


def validate_commit_messages_and_signatures() -> None:
    event_path = os.getenv("GITHUB_EVENT_PATH")
    if not event_path or not Path(event_path).is_file():
        notice("No GitHub event payload; commit metadata validation was not applicable.")
        return
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    event_name = os.getenv("GITHUB_EVENT_NAME", "")
    commits: list[dict[str, Any]] = []

    if event_name == "pull_request":
        pull_request = event.get("pull_request", {})
        number = pull_request.get("number")
        if not number:
            fail("Pull request event did not include a pull request number")
        commits = github_api(
            f"/repos/{os.environ['GITHUB_REPOSITORY']}/pulls/{number}/commits?per_page=100"
        )
        if not commits:
            fail("Pull request contains no commits")
        if len(commits) > 1 and "approved-multi-commit" not in pr_labels(event):
            fail(
                "Pull requests must contain one consolidated commit unless a maintainer "
                "adds the 'approved-multi-commit' label"
            )
        title = pull_request.get("title", "").strip()
        body = pull_request.get("body") or ""
        if len(title) < 10 or len(title) > 72 or not body.strip():
            fail("Pull request needs a descriptive 10–72 character title and a description")
    elif event_name == "push":
        commits = event.get("commits", [])
        if not commits:
            notice("Push event contains no commit list; commit metadata validation was not applicable.")
            return
        if len(commits) > 1:
            fail("Pushes to the protected branch must contain one consolidated commit")
        commits = [
            github_api(
                f"/repos/{os.environ['GITHUB_REPOSITORY']}/commits/{commit['id']}"
            )
            for commit in commits
        ]
    else:
        notice("Commit metadata checks run on push and pull request events only.")
        return

    invalid_subjects: list[str] = []
    unsigned: list[str] = []
    generic_subject = re.compile(r"^(update|changes?|fix|wip|miscellaneous)(\b|$)", re.I)
    for commit in commits:
        details = commit.get("commit", {})
        message = details.get("message", "").strip()
        subject = message.splitlines()[0] if message else ""
        if len(subject) < 10 or len(subject) > 72 or generic_subject.search(subject):
            invalid_subjects.append(subject or "(empty subject)")
        verification = details.get("verification", {})
        if verification.get("verified") is not True:
            unsigned.append(subject or "(empty subject)")

    if invalid_subjects:
        fail("Commit subjects must be meaningful and 10–72 characters: " + "; ".join(invalid_subjects))
    if unsigned:
        fail("Every commit must have a verified signature: " + "; ".join(unsigned))


SENSITIVE_PATH_PATTERNS = (
    "Packages/**",
    "**/PKGBUILD",
    "**/pacman.conf",
    "**/pacman.d/**",
    "**/*.config",
    "**/kernel-configs/**",
    "**/configs/kernel/**",
    "**/*.te",
    "**/*.if",
    "**/*.fc",
    "**/etc/selinux/**",
    "**/etc/pam.d/**",
    "**/*.service",
    "**/*.socket",
    "**/*.timer",
    "**/systemd/**",
)


def is_sensitive_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return any(
        fnmatch.fnmatch(normalized, pattern)
        or (pattern.startswith("**/") and fnmatch.fnmatch(normalized, pattern[3:]))
        for pattern in SENSITIVE_PATH_PATTERNS
    )


def validate_pull_request_scope() -> None:
    event_path = os.getenv("GITHUB_EVENT_PATH")
    event_name = os.getenv("GITHUB_EVENT_NAME", "")
    if event_name != "pull_request" or not event_path or not Path(event_path).is_file():
        notice("Pull request scope validation runs on pull request events only.")
        return
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    labels = pr_labels(event)
    touched = [str(path.relative_to(ROOT)) for path in changed_files()]
    protected = [name for name in touched if is_sensitive_path(name)]
    if protected and "maintainer-approved-sensitive-change" not in labels:
        fail(
            "Changes to package contents or system security configuration require the "
            "'maintainer-approved-sensitive-change' label: " + ", ".join(protected)
        )


def validate_repository_integrity() -> None:
    missing = [doc for doc in REQUIRED_DOCS if not (ROOT / doc).is_file() or (ROOT / doc).stat().st_size == 0]
    if missing:
        fail("Required documentation is missing or empty: " + ", ".join(missing))

    empty = [
        str(path.relative_to(ROOT))
        for path in repo_files()
        if path.stat().st_size == 0 and not str(path.relative_to(ROOT)).startswith(".git/")
    ]
    if empty:
        fail("Empty tracked files found: " + ", ".join(empty))

    archives = {path.name for path in (ROOT / "Packages").glob("*.pkg.tar.zst")}
    signatures = {path.name.removesuffix(".sig") for path in (ROOT / "Packages").glob("*.pkg.tar.zst.sig")}
    if archives != signatures:
        fail(
            f"Package/signature sidecar mismatch: {len(archives)} archives, "
            f"{len(signatures)} signatures"
        )
    print(f"Repository integrity: {len(archives)} package archives have matching sidecars.")


def validate_workflows() -> None:
    workflow_dir = ROOT / ".github" / "workflows"
    workflows = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
    required = {
        "ci-gate.yml",
        "commit-validation.yml",
        "pull-request-validation.yml",
        "repository-integrity.yml",
        "workflow-validation.yml",
        "python-ci.yml",
        "shell-ci.yml",
        "native-code-ci.yml",
        "dependency-audit.yml",
        "secret-scanning.yml",
        "codeql-analysis.yml",
        "security-static-analysis.yml",
        "license-compliance.yml",
        "kernel-validation.yml",
        "selinux-validation.yml",
        "systemd-validation.yml",
        "pam-validation.yml",
        "pacman-validation.yml",
        "package-validation.yml",
        "signature-verification.yml",
        "manifest-validation.yml",
        "builder-validation.yml",
        "boot-chain-validation.yml",
        "iso-validation.yml",
        "reproducible-build.yml",
        "sbom-generation.yml",
        "artifact-provenance.yml",
        "release-validation.yml",
        "release-publish.yml",
        "mirror-integrity.yml",
        "scheduled-security-audit.yml",
        "regression-testing.yml",
    }
    missing = sorted(required - {path.name for path in workflows})
    if missing:
        fail("Required workflow files are missing: " + ", ".join(missing))
    if not workflows:
        fail("No workflows were found under .github/workflows/")

    ruby = shutil_which("ruby")
    if not ruby:
        fail("Ruby is required to parse GitHub Actions workflow YAML")
    run([ruby, "-e", "require 'yaml'; ARGV.each { |f| YAML.safe_load_file(f, aliases: false) }", *map(str, workflows)])

    unpinned: list[str] = []
    dangerous: list[str] = []
    missing_permissions: list[str] = []
    action_ref = re.compile(r"^\s*uses:\s*([^\s#]+)", re.M)
    for path in workflows:
        text = path.read_text(encoding="utf-8")
        relative = str(path.relative_to(ROOT))
        if re.search(r"(?m)^\s*pull_request_target\s*:", text):
            dangerous.append(f"{relative}: pull_request_target")
        if not re.search(r"(?m)^permissions\s*:", text):
            missing_permissions.append(relative)
        for reference in action_ref.findall(text):
            if reference.startswith("./"):
                continue
            if "@" not in reference or not re.search(r"@[0-9a-f]{40}$", reference):
                unpinned.append(f"{relative}: {reference}")
    if dangerous:
        fail("Unsafe workflow trigger found: " + "; ".join(dangerous))
    if missing_permissions:
        fail("Workflows must declare least-privilege permissions: " + ", ".join(missing_permissions))
    if unpinned:
        fail("External actions must be pinned to full commit SHAs: " + "; ".join(unpinned))
    print(f"Parsed {len(workflows)} workflow YAML files; action references and permissions are pinned/declared.")


def validate_python() -> None:
    files = [path for path in changed_files() if path.suffix == ".py"]
    if not files:
        notice("No changed Python files; syntax and regression checks were not applicable.")
        return
    for path in files:
        compile(path.read_text(encoding="utf-8"), str(path), "exec")
    pyflakes = shutil_which("pyflakes3") or shutil_which("pyflakes")
    if not pyflakes:
        fail("pyflakes3 is required to lint changed Python files")
    run([pyflakes, *map(str, files)])
    print(f"Python syntax passed for {len(files)} changed file(s).")
    tests = ROOT / "tests"
    if tests.is_dir() and any(tests.rglob("test_*.py")):
        run([sys.executable, "-m", "unittest", "discover", "-s", str(tests)])
    else:
        notice("No Python unit-test suite is present.")


def validate_shell() -> None:
    files = [path for path in changed_files() if path.suffix == ".sh"]
    if not files:
        notice("No changed shell scripts; shell checks were not applicable.")
        return
    for path in files:
        run(["bash", "-n", str(path)])
    shellcheck = shutil_which("shellcheck")
    if shellcheck:
        result = run([shellcheck, "--severity=error", *map(str, files)], check=False)
        if result.returncode:
            fail("ShellCheck reported errors in changed shell scripts:\n" + result.stdout + result.stderr)
    else:
        warning("ShellCheck is unavailable; bash syntax checks passed.")


def validate_native_code() -> None:
    suffixes = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
    files = [path for path in repo_files() if path.suffix.lower() in suffixes]
    if not files:
        notice("No native C/C++ source files are present.")
        return
    compiler = shutil_which("clang")
    if not compiler:
        fail("C/C++ source exists but clang is unavailable")
    sources = [path for path in files if path.suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}]
    for path in sources:
        run([compiler, "--analyze", str(path)])
        run([compiler, "-fsyntax-only", str(path)])


def dependency_manifests() -> list[Path]:
    candidates = ("requirements*.txt", "pyproject.toml", "Pipfile", "poetry.lock", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Gemfile", "Gemfile.lock")
    return [path for path in repo_files() if any(fnmatch.fnmatch(path.name, pattern) for pattern in candidates)]


def validate_dependency_audit() -> None:
    manifests = dependency_manifests()
    if manifests:
        print("Dependency manifests found: " + ", ".join(str(path.relative_to(ROOT)) for path in manifests))
        notice("GitHub Dependency Review is enabled for pull requests containing supported manifests.")
    else:
        notice("No supported source dependency manifests are present; package archives are checked separately.")


SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
)


def scan_secrets() -> None:
    findings: list[str] = []
    for path in repo_files():
        if path.suffix == ".sig" or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for pattern in SECRET_PATTERNS:
            match = pattern.search(text)
            if match:
                line = text.count("\n", 0, match.start()) + 1
                findings.append(f"{path.relative_to(ROOT)}:{line}")
                break
    if findings:
        fail("Potential secret or private-key material found (values suppressed): " + ", ".join(findings))
    print("Secret scan found no supported credential or private-key patterns.")


def validate_static_security() -> None:
    errors: list[str] = []
    for path in repo_files():
        if path.suffix != ".py":
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError) as error:
            errors.append(f"{path.relative_to(ROOT)}: {error}")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            name = function.id if isinstance(function, ast.Name) else function.attr if isinstance(function, ast.Attribute) else ""
            if name in {"eval", "exec"}:
                errors.append(f"{path.relative_to(ROOT)}:{node.lineno}: dynamic {name}()")
            if name == "system" and isinstance(function, ast.Attribute) and function.attr == "system":
                errors.append(f"{path.relative_to(ROOT)}:{node.lineno}: os.system()")
            if name in {"run", "Popen", "call", "check_call", "check_output"} and any(
                keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                for keyword in node.keywords
            ):
                errors.append(f"{path.relative_to(ROOT)}:{node.lineno}: subprocess with shell=True")
    if errors:
        fail("Defensive Python static analysis findings:\n" + "\n".join(errors))
    print("Static Python checks found no dynamic eval/exec, os.system, or shell=True calls.")


def validate_license() -> None:
    validate_required_files(("LICENSE", "THIRD_PARTY.MD"))
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8", errors="replace")
    third_party = (ROOT / "THIRD_PARTY.MD").read_text(encoding="utf-8", errors="replace")
    if len(license_text.strip()) < 100 or len(third_party.strip()) < 50:
        fail("License or third-party redistribution notice is unexpectedly short")
    archives = package_archives()
    custom_licenses: list[str] = []
    for archive in archives:
        metadata = package_metadata(archive)
        declared_license = metadata.get("license", "").strip()
        if not declared_license:
            fail(f"{archive.name} has no license declaration in .PKGINFO")
        if "custom" in declared_license.lower():
            license_paths = [
                member.lower()
                for member in package_members(archive)
                if "/usr/share/licenses/" in f"/{member.lower()}"
            ]
            if not license_paths:
                fail(f"{archive.name} declares a custom license but contains no packaged license text")
            custom_licenses.append(archive.name)
    print(
        f"Project and third-party notices are present; {len(archives)} package license declarations "
        f"were checked ({len(custom_licenses)} custom-licensed package(s))."
    )


def validate_required_files(names: tuple[str, ...]) -> None:
    missing = [name for name in names if not (ROOT / name).is_file() or (ROOT / name).stat().st_size == 0]
    if missing:
        fail("Required files are missing or empty: " + ", ".join(missing))


def package_archives() -> list[Path]:
    return sorted((ROOT / "Packages").glob("*.pkg.tar.zst"))


PACKAGE_MEMBER_CACHE: dict[Path, list[str]] = {}
PACKAGE_METADATA_CACHE: dict[Path, dict[str, str]] = {}


def package_members(archive: Path) -> list[str]:
    if archive not in PACKAGE_MEMBER_CACHE:
        process = subprocess.Popen(
            ["tar", "--zstd", "-tf", str(archive)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert process.stdout and process.stderr
        members: list[str] = []
        for line in process.stdout:
            members.append(line.rstrip("\r\n"))
            if len(members) > 200_000:
                process.kill()
                process.wait()
                fail(f"{archive.name} has an unreasonable number of archive members")
        error = process.stderr.read().strip()
        if process.wait():
            fail(f"Cannot list {archive.name}: {error}")
        PACKAGE_MEMBER_CACHE[archive] = members
    return PACKAGE_MEMBER_CACHE[archive]


def package_member_bytes(archive: Path, member: str) -> bytes:
    process = subprocess.Popen(
        ["tar", "--zstd", "-xOf", str(archive), "--", member],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert process.stdout and process.stderr
    output = bytearray()
    while True:
        chunk = process.stdout.read(1024 * 1024)
        if not chunk:
            break
        output.extend(chunk)
        if len(output) > 16 * 1024 * 1024:
            process.kill()
            process.wait()
            fail(f"{member} in {archive.name} exceeds the 16 MiB metadata limit")
    error = process.stderr.read().decode(errors="replace").strip()
    if process.wait():
        fail(f"Cannot read {member} from {archive.name}: {error}")
    return bytes(output)


def package_metadata(archive: Path) -> dict[str, str]:
    if archive in PACKAGE_METADATA_CACHE:
        return PACKAGE_METADATA_CACHE[archive]
    raw_metadata = package_member_bytes(archive, ".PKGINFO").decode("utf-8", errors="replace")
    metadata: dict[str, str] = {}
    for line in raw_metadata.splitlines():
        if " = " in line:
            key, value = line.split(" = ", 1)
            metadata.setdefault(key, value)
    for key in ("pkgname", "pkgver", "arch"):
        if not metadata.get(key):
            fail(f"{archive.name} has no .PKGINFO {key} field")
    PACKAGE_METADATA_CACHE[archive] = metadata
    return metadata


def is_kernel_package(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered.startswith(("linux-", "kernel-"))
        and not any(excluded in lowered for excluded in ("headers", "firmware", "api", "docs", "tools", "pam"))
    ) or lowered in {"linux", "kernel"}


def validate_packages(*, verify_signatures: bool = False) -> None:
    archives = package_archives()
    if not archives:
        notice("No Arch package archives are present.")
        return
    if not shutil_which("zstd"):
        fail("zstd is required to validate Arch package archives")
    signatures = {path.name for path in (ROOT / "Packages").glob("*.pkg.tar.zst.sig")}
    nonroot_license_entries: list[str] = []
    for archive in archives:
        run(["zstd", "-t", str(archive)])
        members = package_members(archive)
        if not members:
            fail(f"{archive.name} contains no archive members")
        for member in members:
            normalized = member.removeprefix("./")
            if normalized.startswith("/") or ".." in Path(normalized).parts:
                fail(f"{archive.name} contains an unsafe archive path: {member}")
        owner_listing = run(
            ["tar", "--zstd", "--numeric-owner", "-tvf", str(archive)]
        ).stdout.splitlines()
        for line in owner_listing:
            columns = line.split(maxsplit=2)
            path = (
                columns[2].split(maxsplit=5)[-1].removeprefix("./")
                if len(columns) >= 3
                else ""
            )
            if (
                len(columns) >= 3
                and columns[1] == "1000/1000"
                and path.startswith("usr/share/licenses/")
            ):
                nonroot_license_entries.append(f"{archive.name}:{path}")
                continue
            if len(columns) < 3 or columns[1] != "0/0":
                fail(f"{archive.name} contains an entry not owned by root: {line[:160]}")
        metadata = package_metadata(archive)
        expected_prefix = f"{metadata['pkgname']}-{metadata['pkgver']}-{metadata['arch']}.pkg.tar.zst"
        if archive.name != expected_prefix:
            fail(f"{archive.name} does not match its .PKGINFO name/version/architecture")
        signature_name = archive.name + ".sig"
        signature = ROOT / "Packages" / signature_name
        if signature_name not in signatures or not signature.is_file() or signature.stat().st_size == 0:
            fail(f"{archive.name} is missing a non-empty detached signature")
    print(f"Validated compression, archive paths, .PKGINFO, and sidecars for {len(archives)} packages.")
    if nonroot_license_entries:
        notice(
            "UID 1000 owns license-document paths in "
            + ", ".join(sorted({entry.split(':', 1)[0] for entry in nonroot_license_entries}))
            + "; no non-license package entries use non-root ownership."
        )
    if verify_signatures:
        verify_package_signatures(archives)


def validate_pacman(*, validate_archives: bool = True) -> None:
    if validate_archives:
        validate_packages()
    pacman_archives = [
        archive
        for archive in package_archives()
        if package_metadata(archive).get("pkgname", "").lower() == "pacman"
    ]
    if not pacman_archives:
        notice("No pacman package is currently present.")
        return
    for archive in pacman_archives:
        members = {member.removeprefix("./").lstrip("/") for member in package_members(archive)}
        if "usr/bin/pacman" not in members:
            fail(f"{archive.name} does not contain usr/bin/pacman")
        if not any(re.fullmatch(r"usr/lib/libalpm\.so(?:\.\d+)*", member) for member in members):
            fail(f"{archive.name} does not contain libalpm's shared library")
    print(f"Pacman executable and libalpm library are present in {len(pacman_archives)} package(s).")


def verify_package_signatures(archives: list[Path]) -> None:
    public_key = os.getenv("CHL_PACKAGE_PUBLIC_KEY", "").strip()
    if not public_key:
        fail(
            "No trusted package public key is configured. Add the public signing key as the "
            "PACKAGE_SIGNING_PUBLIC_KEY repository variable before signature validation can pass."
        )
    gpg = shutil_which("gpg")
    if not gpg:
        fail("gpg is required to verify configured package signatures")
    with tempfile.TemporaryDirectory(prefix="chl-gpg-") as home:
        env = os.environ.copy()
        env["GNUPGHOME"] = home
        run([gpg, "--batch", "--import"], input_text=public_key, env=env)
        for archive in archives:
            run([gpg, "--batch", "--verify", str(archive) + ".sig", str(archive)], env=env)
    print(f"Cryptographically verified detached signatures for {len(archives)} packages.")


def validate_config_files(mode: str) -> None:
    if mode == "kernel-validation":
        candidates = [
            path for path in repo_files()
            if path.name == ".config" or path.name.endswith(".config") or path.name.startswith("config-")
        ]
        invalid: list[str] = []
        config_results: list[str] = []
        for path in candidates:
            config_text = path.read_text(encoding="utf-8", errors="replace")
            for line_number, line in enumerate(config_text.splitlines(), 1):
                if line and not (re.fullmatch(r"CONFIG_[A-Z0-9_]+=.*", line) or re.fullmatch(r"# CONFIG_[A-Z0-9_]+ is not set", line)):
                    invalid.append(f"{path.relative_to(ROOT)}:{line_number}")
            if not re.search(r"^CONFIG_SECURITY=y$", config_text, re.M) or not re.search(
                r"^CONFIG_SECURITY_SELINUX=(?:y|m)$", config_text, re.M
            ):
                fail(f"{path.relative_to(ROOT)} does not enable CONFIG_SECURITY and CONFIG_SECURITY_SELINUX")
            config_results.append(f"{path.relative_to(ROOT)} enables SELinux")
        if invalid:
            fail("Malformed kernel configuration lines: " + ", ".join(invalid))

        archives = package_archives()
        kernel_archives = [
            archive
            for archive in archives
            if is_kernel_package(package_metadata(archive).get("pkgname", ""))
        ]
        if not kernel_archives:
            if config_results:
                print("Kernel configuration validation passed: " + "; ".join(config_results))
            else:
                notice("No kernel package or kernel .config is currently present; kernel package support checks will run when uploaded.")
            return
        evidence: list[str] = []
        for archive in kernel_archives:
            members = package_members(archive)
            configs = [member for member in members if Path(member).name == ".config" or Path(member).name == "config.gz"]
            module_paths = [
                member for member in members
                if re.search(r"/kernel/security/selinux/selinux\.ko(?:\.(?:xz|zst|gz))?$", member)
            ]
            found_config = False
            for member in configs:
                raw = package_member_bytes(archive, member)
                if member.endswith(".gz"):
                    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
                        raw = compressed.read(16 * 1024 * 1024 + 1)
                    if len(raw) > 16 * 1024 * 1024:
                        fail(f"Kernel config in {archive.name} exceeds the 16 MiB limit")
                config = raw.decode("utf-8", errors="replace")
                security = re.search(r"^CONFIG_SECURITY=(y|m)$", config, re.M)
                selinux = re.search(r"^CONFIG_SECURITY_SELINUX=(y|m)$", config, re.M)
                if not security or not selinux:
                    fail(f"{archive.name} kernel config does not enable CONFIG_SECURITY and CONFIG_SECURITY_SELINUX")
                if selinux.group(1) == "m" and not module_paths:
                    fail(f"{archive.name} sets CONFIG_SECURITY_SELINUX=m but contains no selinux.ko module")
                found_config = True
                evidence.append(f"{archive.name}: kernel config enables SELinux")
                break
            if not found_config and module_paths:
                evidence.append(f"{archive.name}: packaged SELinux kernel module")
            elif not found_config:
                fail(
                    f"{archive.name} contains no kernel .config or SELinux module to verify SELinux support"
                )
        print("Kernel SELinux support verified: " + "; ".join((*config_results, *evidence)))
        return

    if mode == "selinux-validation":
        policies = [path for path in repo_files() if path.suffix in {".te", ".if", ".fc"}]
        archives = package_archives()
        selinux_archives = [
            archive
            for archive in archives
            if re.search(
                r"(selinux|libsemanage|libsepol|checkpolicy|policycoreutils)",
                package_metadata(archive).get("pkgname", ""),
                re.I,
            )
        ]
        module_count = 0
        for archive in selinux_archives:
            modules = [
                member for member in package_members(archive)
                if member.endswith((".pp", ".te", ".if", ".fc"))
                or "/etc/selinux/" in f"/{member.lower()}"
            ]
            module_count += len(modules)
            package_name = package_metadata(archive).get("pkgname", "").lower()
            if "selinux-policy" in package_name and not modules:
                fail(f"{archive.name} is a SELinux policy package but contains no policy/module files")
        if policies:
            checkpolicy = shutil_which("checkpolicy")
            if not checkpolicy:
                fail("SELinux policy sources exist but checkpolicy is unavailable")
            for path in (item for item in policies if item.suffix == ".te"):
                run([checkpolicy, "-M", "-o", os.devnull, str(path)])
        if not policies and not selinux_archives:
            notice("No SELinux policy sources or SELinux-related packages are currently present.")
            return
        print(
            f"SELinux validation inspected {len(policies)} source file(s), "
            f"{len(selinux_archives)} related package(s), and {module_count} policy/module path(s)."
        )
        if selinux_archives and module_count == 0 and not policies:
            notice("SELinux runtime packages are present, but no policy modules are included in this repository.")
        return

    if mode == "systemd-validation":
        units = [path for path in repo_files() if path.suffix in {".service", ".socket", ".timer", ".target", ".mount", ".path"}]
        packaged_units: list[tuple[Path, str]] = []
        for archive in package_archives():
            package_name = package_metadata(archive).get("pkgname", "").lower()
            if not package_name.startswith("systemd"):
                continue
            for member in package_members(archive):
                normalized = member.removeprefix("./").lstrip("/")
                if normalized.startswith("usr/lib/systemd/system/") and Path(normalized).suffix in {
                    ".service", ".socket", ".timer", ".target", ".mount", ".path"
                }:
                    packaged_units.append((archive, member))
        if not units and not packaged_units:
            notice("No systemd unit files are committed; systemd validation is not applicable.")
            return
        if units:
            analyzer = shutil_which("systemd-analyze")
            if not analyzer:
                fail("Systemd unit files exist but systemd-analyze is unavailable")
            run([analyzer, "verify", *map(str, units)])
        hardening_directives = {
            "AmbientCapabilities",
            "CapabilityBoundingSet",
            "DynamicUser",
            "LockPersonality",
            "MemoryDenyWriteExecute",
            "NoNewPrivileges",
            "PrivateTmp",
            "ProcSubset",
            "ProtectControlGroups",
            "ProtectHome",
            "ProtectKernelModules",
            "ProtectKernelTunables",
            "ProtectSystem",
            "RestrictAddressFamilies",
            "RestrictNamespaces",
            "RestrictSUIDSGID",
            "SystemCallFilter",
        }
        checked_package_units = 0
        hardened_package_units = 0
        for archive, member in packaged_units:
            try:
                text = package_member_bytes(archive, member).decode("utf-8")
            except UnicodeDecodeError:
                fail(f"Packaged systemd unit is not valid UTF-8: {archive.name}:{member}")
            if "[" not in text and "=" not in text:
                continue
            previous_assignment = False
            for line_number, line in enumerate(text.splitlines(), 1):
                content = line.strip()
                if not content or content.startswith(("#", ";")):
                    previous_assignment = False
                    continue
                if line[:1].isspace() and previous_assignment:
                    continue
                if re.fullmatch(r"\[[A-Za-z0-9_.-]+\]", content):
                    previous_assignment = False
                elif "=" in content and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*=.*", content):
                    key = content.split("=", 1)[0]
                    hardened_package_units += key in hardening_directives
                    previous_assignment = True
                else:
                    fail(f"Malformed packaged systemd entry at {archive.name}:{member}:{line_number}")
            checked_package_units += 1
        print(
            f"Validated {len(units)} source unit(s) and {checked_package_units} packaged unit(s); "
            f"found {hardened_package_units} packaged hardening directive(s)."
        )
        if checked_package_units and not hardened_package_units:
            notice("No hardening directives were found in packaged units; upstream package unit baselines are informational.")
        return

    if mode == "pam-validation":
        configs = [
            path
            for path in repo_files()
            if path.name.startswith("pam_") or "etc/pam.d/" in str(path).replace("\\", "/")
        ]
        for path in configs:
            for line_number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                content = line.strip()
                if not content or content.startswith("#"):
                    continue
                if len(content.split()) < 3 and not content.startswith("@include "):
                    fail(f"Malformed PAM entry at {path.relative_to(ROOT)}:{line_number}")
        package_paths = [
            (archive, package_members(archive))
            for archive in package_archives()
        ]
        pam_archives = [
            (archive, members)
            for archive, members in package_paths
            if re.search(r"(^|[-_])(pam|linux-pam)([-_]|$)", package_metadata(archive).get("pkgname", ""), re.I)
            or any(re.search(r"/pam_[^/]+\.so$", member) or "/etc/pam.d/" in f"/{member}" for member in members)
        ]
        module_paths = [
            member
            for _, members in pam_archives
            for member in members
            if re.search(r"/pam_[^/]+\.so$", member)
        ]
        package_config_paths = [
            (archive, member)
            for archive, members in pam_archives
            for member in members
            if "/etc/pam.d/" in f"/{member}"
        ]
        if not configs and not pam_archives:
            notice("No PAM configuration or PAM package is currently present; PAM package checks will run when uploaded.")
            return
        for archive, member in package_config_paths:
            try:
                text = package_member_bytes(archive, member).decode("utf-8")
            except UnicodeDecodeError:
                fail(f"PAM configuration in {archive.name} is not valid UTF-8: {member}")
            for line_number, line in enumerate(text.splitlines(), 1):
                content = line.strip()
                if content and not content.startswith("#") and len(content.split()) < 3 and not content.startswith("@include "):
                    fail(f"Malformed packaged PAM entry at {archive.name}:{member}:{line_number}")
        if pam_archives and not module_paths and not package_config_paths:
            fail("PAM-related packages were found, but no PAM modules or configuration files were present")
        print(
            f"PAM validation inspected {len(configs)} configuration file(s), "
            f"{len(pam_archives)} related package(s), {len(module_paths)} PAM module(s), "
            f"and {len(package_config_paths)} packaged configuration file(s)."
        )


def validate_manifest() -> None:
    candidates = [
        path for path in repo_files()
        if path.suffix.lower() in {".json", ".manifest"}
        and ("manifest" in path.name.lower() or "update" in path.name.lower() or "release" in path.name.lower())
    ]
    if not candidates:
        notice("No update or release manifests are committed.")
        return
    for path in candidates:
        if path.suffix.lower() == ".json":
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as error:
                fail(f"Invalid JSON manifest {path.relative_to(ROOT)}: {error}")
        elif not path.read_text(encoding="utf-8").strip():
            fail(f"Empty manifest: {path.relative_to(ROOT)}")
    print(f"Manifest syntax passed for {len(candidates)} file(s).")


def validate_builder() -> None:
    scripts = [
        path for path in repo_files()
        if path.suffix == ".py" and any(term in path.name.lower() for term in ("build", "iso", "stage"))
    ]
    if not scripts:
        notice("No builder scripts are present.")
        return
    for path in scripts:
        compile(path.read_text(encoding="utf-8"), str(path), "exec")
    required_inputs = ("linux-7.1.2", "xorg-source-stage", "hardened-arch-iso-build")
    absent = [name for name in required_inputs if not (ROOT / name).exists()]
    if absent:
        notice(
            "Builder syntax passed; full image builds were not run because external build inputs are absent: "
            + ", ".join(absent)
        )


def validate_boot_chain() -> None:
    configs = [
        path for path in repo_files()
        if path.name.lower() in {"limine.conf", "limine.cfg", "grub.cfg", "loader.conf", "efiboot.json"}
    ]
    if not configs:
        notice("No bootloader configuration files are committed; boot-chain validation is not applicable.")
        return
    for path in configs:
        text = path.read_text(encoding="utf-8", errors="replace")
        if not text.strip():
            fail(f"Empty boot-chain configuration: {path.relative_to(ROOT)}")
    print(f"Boot-chain configuration presence checks passed for {len(configs)} file(s).")


def validate_iso() -> None:
    images = list(ROOT.rglob("*.iso"))
    if not images:
        notice("No ISO artifacts are present; ISO structure validation is not applicable.")
        return
    file_command = shutil_which("file")
    if not file_command:
        fail("ISO artifacts exist but the file utility is unavailable")
    xorriso = shutil_which("xorriso")
    if not xorriso:
        fail("ISO artifacts exist but xorriso is unavailable")
    for image in images:
        description = run([file_command, "-b", str(image)]).stdout.strip()
        if "ISO 9660" not in description:
            fail(f"{image.relative_to(ROOT)} is not identified as an ISO 9660 image")
        run([xorriso, "-indev", str(image), "-toc"])


def validate_reproducibility() -> None:
    source_tree = ROOT / "linux-7.1.2"
    stage_tree = ROOT / "xorg-source-stage"
    if not source_tree.is_dir() or not stage_tree.is_dir():
        notice("Reproducible ISO builds require external kernel and staged-root inputs not present in this repository.")
        return
    fail("Build inputs are present but no approved reproducibility command is configured.")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_sbom() -> None:
    output = Path(os.getenv("SBOM_OUTPUT", str(ROOT / "chl-repository-sbom.spdx.json")))
    files: list[dict[str, Any]] = []
    for path in repo_files():
        relative = str(path.relative_to(ROOT)).replace("\\", "/")
        if path == output:
            continue
        digest = sha256_file(path)
        files.append(
            {
                "SPDXID": f"SPDXRef-File-{len(files) + 1}",
                "fileName": f"./{relative}",
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "licenseConcluded": "NOASSERTION",
                "licenseInfoInFiles": ["NOASSERTION"],
                "copyrightText": "NOASSERTION",
            }
        )
    packages: list[dict[str, Any]] = []
    for archive in package_archives():
        packages.append(
            {
                "name": archive.name.removesuffix(".pkg.tar.zst"),
                "SPDXID": f"SPDXRef-Package-{len(packages) + 1}",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "checksums": [
                    {"algorithm": "SHA256", "checksumValue": sha256_file(archive)}
                ],
            }
        )
    repository_package = {
        "name": "Corbett Hardened Linux repository",
        "SPDXID": "SPDXRef-Package-Repository",
        "downloadLocation": "https://github.com/corbettknowles/Corbett-s-Hardened-Linux",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "copyrightText": "NOASSERTION",
    }
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Corbetts-Hardened-Linux-repository",
        "documentNamespace": f"https://spdx.org/spdxdocs/chl-{os.getenv('GITHUB_SHA', 'local')}",
        "creationInfo": {
            "creators": ["Tool: CHL repository validation"],
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        },
        "files": files,
        "packages": [repository_package, *packages],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-Repository",
            },
            *[
                {
                    "spdxElementId": "SPDXRef-Package-Repository",
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": item["SPDXID"],
                }
                for item in [*files, *packages]
            ],
        ],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated SPDX 2.3 inventory with {len(files)} files and {len(packages)} package archives: {output}")


def validate_release() -> None:
    if not os.getenv("GITHUB_REF", "").startswith("refs/tags/"):
        notice("Release validation runs against version tags; no tag was supplied.")
        return
    tag = os.getenv("GITHUB_REF_NAME", "")
    if not re.fullmatch(r"v[0-9][A-Za-z0-9._+-]*", tag):
        fail(f"Release tag {tag!r} must use a v-prefixed version identifier")
    repository = os.environ["GITHUB_REPOSITORY"]
    commit = github_api(f"/repos/{repository}/commits/{os.environ['GITHUB_SHA']}")
    if commit.get("commit", {}).get("verification", {}).get("verified") is not True:
        fail(f"Release commit for {tag} does not have a verified signature")
    validate_repository_integrity()
    validate_packages(verify_signatures=True)


def validate_mirror_integrity() -> None:
    if os.getenv("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}:
        notice("SourceForge mirror checks run on the scheduled audit only.")
        return
    manifest_url = os.getenv("SOURCEFORGE_MIRROR_MANIFEST_URL", "").strip()
    if not manifest_url:
        fail(
            "MIRROR.md identifies SourceForge as canonical, but no machine-readable mirror manifest URL "
            "is configured. Add SOURCEFORGE_MIRROR_MANIFEST_URL before scheduled mirror checks can pass."
        )
    parsed = urllib.parse.urlparse(manifest_url)
    if parsed.scheme != "https" or parsed.hostname not in {"sourceforge.net", "www.sourceforge.net"}:
        fail("SOURCEFORGE_MIRROR_MANIFEST_URL must use HTTPS on sourceforge.net")
    request = urllib.request.Request(manifest_url, headers={"User-Agent": "CHL-mirror-integrity/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            manifest = json.loads(response.read())
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        fail(f"Could not retrieve the SourceForge mirror manifest ({type(error).__name__})")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        fail("SourceForge mirror manifest must contain a 'files' array")
    if not manifest["files"]:
        fail("SourceForge mirror manifest contains no files to compare")
    sourceforge_files: dict[str, str] = {}
    for item in manifest["files"]:
        name, expected = item.get("name"), item.get("sha256")
        if not isinstance(name, str) or not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
            fail("SourceForge mirror manifest contains an invalid filename or SHA-256 digest")
        if name in sourceforge_files:
            fail(f"SourceForge mirror manifest repeats {name}")
        sourceforge_files[name] = expected.lower()
    repository = os.environ["GITHUB_REPOSITORY"]
    release = github_api(f"/repos/{repository}/releases/latest", allow_not_found=True)
    if not release:
        fail("SourceForge has a configured release manifest, but GitHub has no latest release to compare")
    if not release.get("assets"):
        fail("GitHub latest release has no assets to compare with SourceForge")
    github_files: dict[str, str] = {}
    for asset in release.get("assets", []):
        digest = asset.get("digest", "")
        match = re.fullmatch(r"sha256:([a-fA-F0-9]{64})", digest)
        if not match:
            fail(f"GitHub release asset {asset.get('name', '(unnamed)')} has no API-provided SHA-256 digest")
        github_files[asset["name"]] = match.group(1).lower()
    if sourceforge_files != github_files:
        missing_on_sourceforge = sorted(set(github_files) - set(sourceforge_files))
        missing_on_github = sorted(set(sourceforge_files) - set(github_files))
        mismatched = sorted(
            name for name in set(sourceforge_files) & set(github_files)
            if sourceforge_files[name] != github_files[name]
        )
        fail(
            "SourceForge and GitHub release asset sets/digests differ: "
            f"missing_on_sourceforge={missing_on_sourceforge}, "
            f"missing_on_github={missing_on_github}, digest_mismatch={mismatched}"
        )
    print(f"SourceForge and GitHub release manifests match for {len(github_files)} asset(s).")


def validate_scheduled_audit() -> None:
    if os.getenv("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}:
        notice("Scheduled security checks run on their configured cron events.")
        return
    validate_dependency_audit()
    scan_secrets()
    validate_static_security()
    validate_packages(verify_signatures=True)


def validate_regression() -> None:
    test_root = ROOT / "tests"
    if test_root.is_dir() and any(test_root.rglob("test_*.py")):
        run([sys.executable, "-m", "unittest", "discover", "-s", str(test_root)])
    else:
        notice("No functional test suite is present; regression validation is limited to syntax/static checks.")


def shutil_which(name: str) -> str | None:
    from shutil import which

    return which(name)


VALIDATORS = {
    "commit-validation": validate_commit_messages_and_signatures,
    "pull-request-validation": validate_pull_request_scope,
    "repository-integrity": validate_repository_integrity,
    "workflow-validation": validate_workflows,
    "python-ci": validate_python,
    "shell-ci": validate_shell,
    "native-code-ci": validate_native_code,
    "dependency-audit": validate_dependency_audit,
    "secret-scanning": scan_secrets,
    "security-static-analysis": validate_static_security,
    "license-compliance": validate_license,
    "kernel-validation": lambda: validate_config_files("kernel-validation"),
    "selinux-validation": lambda: validate_config_files("selinux-validation"),
    "systemd-validation": lambda: validate_config_files("systemd-validation"),
    "pam-validation": lambda: validate_config_files("pam-validation"),
    "pacman-validation": validate_pacman,
    "package-validation": validate_packages,
    "signature-verification": lambda: validate_packages(verify_signatures=True),
    "manifest-validation": validate_manifest,
    "builder-validation": validate_builder,
    "boot-chain-validation": validate_boot_chain,
    "iso-validation": validate_iso,
    "reproducible-build": validate_reproducibility,
    "sbom-generation": create_sbom,
    "release-validation": validate_release,
    "mirror-integrity": validate_mirror_integrity,
    "scheduled-security-audit": validate_scheduled_audit,
    "regression-testing": validate_regression,
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {*MODES, "all"}:
        print(f"Usage: {Path(sys.argv[0]).name} <{'|'.join((*MODES, 'all'))}>", file=sys.stderr)
        return 2
    run_all = sys.argv[1] == "all"
    selected = (
        tuple(
            mode for mode in MODES
            if mode not in {
                "pacman-validation",
                "package-validation",
                "signature-verification",
                "sbom-generation",
            }
        )
        if run_all
        else (sys.argv[1],)
    )
    failures: list[str] = []
    for mode in selected:
        print(f"::group::{mode}")
        try:
            VALIDATORS[mode]()
        except ValidationError as error:
            failures.append(f"{mode}: {error}")
            print(f"::error::{mode}: {error}")
        except (OSError, ValueError, KeyError) as error:
            failures.append(f"{mode}: unexpected {type(error).__name__}: {error}")
            print(f"::error::{mode}: unexpected {type(error).__name__}: {error}")
        finally:
            print("::endgroup::")
    if run_all:
        print("::group::package-and-signature-validation")
        try:
            validate_packages(verify_signatures=True)
            validate_pacman(validate_archives=False)
        except ValidationError as error:
            failures.append(f"package-and-signature-validation: {error}")
            print(f"::error::package-and-signature-validation: {error}")
        finally:
            print("::endgroup::")
    if failures:
        print("\nValidation failures:")
        for failure in failures:
            print(f"- {failure}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
