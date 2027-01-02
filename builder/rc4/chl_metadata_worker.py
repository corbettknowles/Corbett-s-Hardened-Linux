#!/usr/bin/env python3

"""
CHL Package Metadata Validation Worker

Validates filesystem metadata against authenticated package
mtree manifests.

Read-only validation:
    - File type
    - Complete permission mode
    - Setuid, setgid and sticky bits
    - Numeric UID and GID
    - Symbolic-link destinations
    - Missing package paths

Never modifies package payloads or filesystem metadata.
"""

import os
import re
import stat
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor


class MetadataValidationError(RuntimeError):
    pass


def decode_mtree(value):
    """Decode mtree octal-escaped characters."""
    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(int(match.group(1), 8)),
        value,
    )


def parse_mtree(data):
    """Parse package mtree, including inherited attributes."""

    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="surrogateescape")

    defaults = {}

    for raw_line in data.splitlines():

        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        fields = line.split()

        if fields[0] == "/set":
            for field in fields[1:]:
                if "=" in field:
                    key, value = field.split("=", 1)
                    defaults[key] = value
            continue

        if fields[0] == "/unset":
            for key in fields[1:]:
                if key == "all":
                    defaults.clear()
                else:
                    defaults.pop(key, None)
            continue

        if fields[0] == ".":
            continue

        if not fields[0].startswith("./"):
            raise MetadataValidationError(
                f"Unsupported mtree entry: {fields[0]}"
            )

        relative = decode_mtree(fields[0][2:])

        parts = relative.split("/")

        if (
            not relative
            or relative.startswith("/")
            or any(p in ("", ".", "..") for p in parts)
            or "\x00" in relative
        ):
            raise MetadataValidationError(
                f"Unsafe mtree path: {relative!r}"
            )

        attrs = defaults.copy()

        for field in fields[1:]:
            if "=" in field:
                key, value = field.split("=", 1)
                attrs[key] = value

        yield relative, attrs


def inspect_entry(root, package, relative, attrs):

    path = root / relative
    errors = []

    def report(field, expected, observed):
        errors.append(
            f"{package}: {relative}: "
            f"{field}: expected={expected}, "
            f"observed={observed}"
        )

    try:

        if path.parent.resolve() != path.parent:
            report("parent", "non-symlink path", "redirected")
            return errors

        metadata = path.lstat()

    except FileNotFoundError:
        report("existence", "present", "missing")
        return errors

    except OSError as error:
        report("inspection", "readable metadata", str(error))
        return errors

    expected_type = attrs.get("type")

    type_checks = {
        "file": stat.S_ISREG,
        "dir": stat.S_ISDIR,
        "link": stat.S_ISLNK,
        "fifo": stat.S_ISFIFO,
        "char": stat.S_ISCHR,
        "block": stat.S_ISBLK,
        "socket": stat.S_ISSOCK,
    }

    checker = type_checks.get(expected_type)

    if checker is None:
        report("type", "supported mtree type", expected_type)
        return errors

    if not checker(metadata.st_mode):
        report(
            "type",
            expected_type,
            stat.filemode(metadata.st_mode),
        )
        return errors

    # Preserve all twelve permission bits.
    # Never mask permissions down to 0777.

    if "mode" in attrs:

        expected_mode = int(attrs["mode"], 8)
        actual_mode = stat.S_IMODE(metadata.st_mode)

        # Linux symlink permissions are not independently
        # enforceable like regular-file permissions.

        if expected_type != "link":
            if actual_mode != expected_mode:
                report(
                    "mode",
                    f"{expected_mode:04o}",
                    f"{actual_mode:04o}",
                )

    elif expected_type != "link":
        report("mode", "manifest attribute", "missing")

    # Compare numeric filesystem ownership.

    for field, observed in (
        ("uid", metadata.st_uid),
        ("gid", metadata.st_gid),
    ):

        if field not in attrs:
            report(field, "manifest attribute", "missing")
            continue

        expected = int(attrs[field])

        if observed != expected:
            report(field, expected, observed)

    # Validate symbolic-link destination.

    if expected_type == "link":

        if "link" not in attrs:
            report("link-target", "manifest attribute", "missing")
        else:
            expected = decode_mtree(attrs["link"])
            observed = os.readlink(path)

            if observed != expected:
                report("link-target", expected, observed)

    return errors


def validate_package_metadata(
    root,
    payloads,
    workers=2,
    include_directories=True,
):

    root = Path(root).absolute()

    if (
        root == Path("/")
        or root.resolve() != root
        or not root.is_dir()
    ):
        raise MetadataValidationError(
            f"Unsafe validation root: {root}"
        )

    if not 1 <= workers <= 32:
        raise ValueError("Invalid worker count")

    tasks = []

    for package, version, archive, mtree in payloads:

        seen = set()

        for relative, attrs in parse_mtree(mtree):

            if relative in (
                ".PKGINFO",
                ".BUILDINFO",
                ".MTREE",
                ".INSTALL",
                ".CHANGELOG",
            ):
                continue

            if relative in seen:
                raise MetadataValidationError(
                    f"Duplicate mtree path: "
                    f"{package}: {relative}"
                )

            seen.add(relative)

            if (
                not include_directories
                and attrs.get("type") == "dir"
            ):
                continue

            tasks.append(
                (
                    root,
                    f"{package}-{version}",
                    relative,
                    attrs,
                )
            )

    if not tasks:
        raise MetadataValidationError(
            "No package metadata entries selected"
        )

    failures = []

    def worker(task):
        return inspect_entry(*task)

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        for result in executor.map(worker, tasks):
            failures.extend(result)

    print(
        f"CHL metadata worker: "
        f"{len(tasks)} entries inspected",
        flush=True,
    )

    if failures:

        print(
            f"CHL metadata worker: "
            f"{len(failures)} discrepancies detected",
            flush=True,
        )

        for failure in failures:
            print(f"FAIL: {failure}", flush=True)

        raise MetadataValidationError(
            f"Package metadata validation failed: "
            f"{len(failures)} discrepancies"
        )

    print(
        "CHL metadata worker: PASS",
        flush=True,
    )

    return len(tasks)