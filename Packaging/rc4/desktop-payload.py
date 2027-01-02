"""Recreate one CHL desktop package's payload.tar from its tracked files."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import tarfile

DESKTOP = ("chl-desktop-theme", "chl-sddm-deep-explorer", "chl-xfce-defaults")
PROGRAMS = {"usr/local/bin/hardened-toggle-orca", "usr/local/bin/hardened-xfce-first-login"}


def payload(directory):
    """Use the reviewed manifest and explicit modes, independent of checkout mtimes."""
    root = directory / "files"
    entries = {}
    for row in (directory / "files.sha256").read_text(encoding="utf-8").splitlines():
        digest, name = row.split("  ", 1)
        path = root / name
        if (not path.is_relative_to(root) or path.resolve() != path or not path.is_file()
                or name in entries or str(path.relative_to(root)) != name):
            raise ValueError(f"Unexpected payload path {name}")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Changed payload file {name}")
        entries[name] = data
        for parent in Path(name).parents:
            if parent != Path("."):
                entries.setdefault(str(parent), None)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in sorted(entries.items()):
            member = tarfile.TarInfo(name)
            member.uname = member.gname = "root"
            member.mtime = 1798848000
            if data is None:
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                archive.addfile(member)
            else:
                member.mode = 0o755 if name in PROGRAMS else 0o644
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", choices=DESKTOP)
    parser.add_argument("output", type=Path, help="new payload.tar path in a separate build directory")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent / args.package
    data = payload(directory)
    recipe = (directory / "PKGBUILD").read_text(encoding="utf-8")
    hashes = re.findall(r"^sha256sums=\('([0-9a-f]{64})'\)$", recipe, re.M)
    if hashes != [hashlib.sha256(data).hexdigest()]:
        raise SystemExit("Payload does not match its PKGBUILD")
    with args.output.open("xb") as out:
        out.write(data)


if __name__ == "__main__":
    main()
