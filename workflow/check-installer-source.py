## CHL-Development
## SPDX INDENTIFIER: GPL3.0
#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.0"

CHECKS = {
    "target_keyring": [
        r"target-keyring",
        r"pacman-key",
        r"gpgconf",
        r"gpg-agent",
        r"GNUPGHOME",
        r"trustdb",
        r"arch-chroot",
        r"keyring.*init",
    ],
    "disk_safety": [
        r"disk-safety-checks",
        r"lsblk",
        r"findmnt",
        r"wipefs",
        r"blkid",
        r"blockdev",
        r"disk-confirmation",
        r"partition-discovery",
        r"read.only",
    ],
    "installer_cleanup": [
        r"trap\s",
        r"cleanup",
        r"umount",
        r"losetup",
        r"target-mounts",
        r"mountpoint",
        r"rollback",
        r"btrfs.*subvolume",
    ],
    "library_access": [
        r"libsystemd\.so",
        r"agetty",
        r"serial-getty",
        r"ldconfig",
        r"ld\.so",
        r"chmod",
        r"chown",
        r"setfacl",
        r"getfacl",
    ],
    "selinux_policy": [
        r"restorecon",
        r"setfiles",
        r"setfattr",
        r"security\.selinux",
        r"file_contexts",
        r"genfscon",
        r"getty_t",
        r"lib_t",
        r"avc.*denied",
        r"SELINUX",
    ],
    "service_restrictions": [
        r"InaccessiblePaths",
        r"ReadOnlyPaths",
        r"ReadWritePaths",
        r"ProtectSystem",
        r"ProtectHome",
        r"PrivateUsers",
        r"RootDirectory",
        r"RootImage",
        r"NoNewPrivileges",
        r"SystemCallFilter",
    ],
    "builder_metadata": [
        r"rsync",
        r"shutil\.copy",
        r"copytree",
        r"copystat",
        r"mksquashfs",
        r"unsquashfs",
        r"fakeroot",
        r"mtree",
        r"setuid",
        r"xattr",
        r"metadata_worker",
    ],
    "diagnostic_logging": [
        r"/run/chl-install",
        r"/dev/ttyS0",
        r"installer-start",
        r"FAILED",
        r"BASH_LINENO",
        r"BASH_COMMAND",
        r"LINENO",
        r"stderr",
        r"journalctl",
    ],
}

EXTENSIONS = {
    ".py", ".sh", ".bash", ".c", ".h", ".cpp",
    ".hpp", ".conf", ".cfg", ".ini", ".service",
    ".socket", ".target", ".mount", ".te", ".fc",
    ".if", ".policy", ".rules", ".yaml", ".yml",
    ".json", ".toml", ".hook", ".xml", ".qml",
    ".ui", ".mk", ".in",
}

SPECIAL_FILES = {
    "PKGBUILD",
    "Makefile",
    "Kconfig",
    "CMakeLists.txt",
    "meson.build",
    "meson_options.txt",
}

EXCLUDED_DIRS = {
    ".git", "__pycache__", "node_modules",
    ".venv", "venv", ".cache",
}

COMPILED_CHECKS = {
    category: [
        re.compile(pattern, re.IGNORECASE)
        for pattern in patterns
    ]
    for category, patterns in CHECKS.items()
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def discover_files(root):
    for directory, dirs, files in os.walk(
        root, followlinks=False
    ):
        dirs[:] = sorted(
            d for d in dirs
            if d not in EXCLUDED_DIRS
        )

        for name in sorted(files):
            path = Path(directory) / name

            if path.is_symlink():
                continue

            if (
                path.suffix.lower() in EXTENSIONS
                or name in SPECIAL_FILES
                or path.suffix == ""
            ):
                yield path


def source_context(lines, index, radius):
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)

    return [
        {
            "line": n + 1,
            "source": lines[n],
        }
        for n in range(start, end)
    ]


def scan_file(path, root, radius, max_bytes):
    result = {
        "file": str(path.relative_to(root)),
        "sha256": None,
        "findings": [],
        "failure_line_candidates": [],
        "error": None,
        "skipped": None,
    }

    try:
        if path.stat().st_size > max_bytes:
            result["skipped"] = "File exceeds size limit"
            return result

        raw = path.read_bytes()

        if b"\x00" in raw:
            result["skipped"] = "Binary file"
            return result

        result["sha256"] = hashlib.sha256(raw).hexdigest()

        lines = raw.decode(
            "utf-8", errors="replace"
        ).splitlines()

        detected_stages = set()

        for index, line in enumerate(lines):
            for category, patterns in COMPILED_CHECKS.items():
                matches = [
                    pattern.pattern
                    for pattern in patterns
                    if pattern.search(line)
                ]

                if not matches:
                    continue

                result["findings"].append({
                    "category": category,
                    "line": index + 1,
                    "matches": matches,
                    "context": source_context(
                        lines, index, radius
                    ),
                })

                if "target-keyring" in line:
                    detected_stages.add("target-keyring")

                if "disk-safety-checks" in line:
                    detected_stages.add("disk-safety-checks")

        failure_locations = {
            "target-keyring": 160,
            "disk-safety-checks": 587,
        }

        for stage, number in failure_locations.items():
            if (
                stage in detected_stages
                and len(lines) >= number
            ):
                result["failure_line_candidates"].append({
                    "stage": stage,
                    "reported_line": number,
                    "verified_runtime_match": False,
                    "context": source_context(
                        lines, number - 1, 25
                    ),
                })

    except (OSError, ValueError) as exc:
        result["error"] = str(exc)

    return result


def write_reports(results, root, output):
    output.mkdir(parents=True, exist_ok=True)

    categories = {
        category: 0 for category in CHECKS
    }

    findings = []
    candidates = []
    errors = []
    skipped = []

    for result in results:
        for finding in result["findings"]:
            categories[finding["category"]] += 1

            findings.append({
                "file": result["file"],
                "sha256": result["sha256"],
                **finding,
            })

        for candidate in result["failure_line_candidates"]:
            candidates.append({
                "file": result["file"],
                "sha256": result["sha256"],
                **candidate,
            })

        if result["error"]:
            errors.append({
                "file": result["file"],
                "error": result["error"],
            })

        if result["skipped"]:
            skipped.append({
                "file": result["file"],
                "reason": result["skipped"],
            })

    report = {
        "worker_version": VERSION,
        "timestamp": utc_now(),
        "source_root": str(root),
        "source_modifications": False,
        "files_examined": len(results),
        "files_read": sum(
            r["sha256"] is not None for r in results
        ),
        "finding_count": len(findings),
        "category_totals": categories,
        "failure_line_candidates": candidates,
        "findings": findings,
        "errors": errors,
        "skipped": skipped,
    }

    json_path = output / "source-audit.json"

    json_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    report_path = output / "source-audit.txt"

    with report_path.open("w", encoding="utf-8") as out:
        out.write("CHL INSTALLER SOURCE AUDIT\n")
        out.write("=" * 72 + "\n")
        out.write(f"Version: {VERSION}\n")
        out.write(f"Timestamp: {utc_now()}\n")
        out.write(f"Source: {root}\n")
        out.write(f"Files examined: {len(results)}\n")
        out.write(f"Findings: {len(findings)}\n")
        out.write(f"Read errors: {len(errors)}\n")
        out.write(f"Skipped files: {len(skipped)}\n")
        out.write("Source modifications: NONE\n\n")

        out.write("CATEGORY TOTALS\n")
        out.write("-" * 72 + "\n")

        for category, count in categories.items():
            out.write(f"{category}: {count}\n")

        out.write("\nFAILURE LINE CANDIDATES\n")
        out.write("=" * 72 + "\n")

        for candidate in candidates:
            out.write(
                f"\nStage: {candidate['stage']}\n"
                f"File: {candidate['file']}\n"
                f"Reported line: "
                f"{candidate['reported_line']}\n"
                f"Runtime source match: UNVERIFIED\n"
            )

            for entry in candidate["context"]:
                marker = (
                    ">>"
                    if entry["line"]
                    == candidate["reported_line"]
                    else "  "
                )

                out.write(
                    f"{marker} {entry['line']:6d} "
                    f"{entry['source']}\n"
                )

        for category in CHECKS:
            out.write(f"\n\nCATEGORY: {category}\n")
            out.write("=" * 72 + "\n")

            for finding in findings:
                if finding["category"] != category:
                    continue

                out.write(
                    f"\n{finding['file']}:"
                    f"{finding['line']}\n"
                )

                for entry in finding["context"]:
                    marker = (
                        ">>"
                        if entry["line"] == finding["line"]
                        else "  "
                    )

                    out.write(
                        f"{marker} {entry['line']:6d} "
                        f"{entry['source']}\n"
                    )

        out.write("\n\nREAD ERRORS\n")

        for error in errors:
            out.write(
                f"{error['file']}: {error['error']}\n"
            )

        out.write("\nSKIPPED FILES\n")

        for item in skipped:
            out.write(
                f"{item['file']}: {item['reason']}\n"
            )

    print("\nCHL source audit completed.")
    print(f"Files examined: {len(results)}")
    print(f"Findings: {len(findings)}")
    print(f"Failure candidates: {len(candidates)}")
    print(f"Read errors: {len(errors)}")
    print(f"Text report: {report_path}")
    print(f"JSON report: {json_path}")

    return 2 if errors else 0


def main():
    parser = argparse.ArgumentParser(
        description="CHL installer source analysis worker"
    )

    parser.add_argument(
        "--source", required=True, type=Path
    )

    parser.add_argument(
        "--output", required=True, type=Path
    )

    parser.add_argument(
        "--workers", type=int, default=2
    )

    parser.add_argument(
        "--context", type=int, default=8
    )

    parser.add_argument(
        "--max-file-mib", type=int, default=8
    )

    args = parser.parse_args()

    root = args.source.expanduser().resolve()
    output = args.output.expanduser().resolve()

    if not root.is_dir():
        parser.error("Source directory does not exist")

    if output == root or root in output.parents:
        parser.error(
            "Output must be outside the source tree"
        )

    if output.exists():
        parser.error(
            "Output directory already exists; "
            "select a new report directory"
        )

    if not 1 <= args.workers <= 32:
        parser.error("Workers must be between 1 and 32")

    if args.context < 0 or args.max_file_mib < 1:
        parser.error("Invalid context or file size limit")

    paths = list(discover_files(root))

    print(f"CHL source worker {VERSION}")
    print(f"Source: {root}")
    print(f"Candidate files: {len(paths)}")
    print(f"Workers: {args.workers}")
    print("Mode: READ-ONLY SOURCE ANALYSIS")

    with ThreadPoolExecutor(
        max_workers=args.workers
    ) as executor:

        results = list(executor.map(
            lambda path: scan_file(
                path,
                root,
                args.context,
                args.max_file_mib * 1024 * 1024,
            ),
            paths,
        ))

    return write_reports(results, root, output)


if __name__ == "__main__":
    raise SystemExit(main())
