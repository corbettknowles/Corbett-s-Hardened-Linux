"""Offline source checks for the RC1 branch. No candidate code is executed."""
import ast
import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "builder/rc4/build_hardened_arch_xfce_iso.py"
NOTICE = ROOT / "installer/rc4/INSTALLATION-NOTICE.txt"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def validate_files(recipe):
    root = recipe.parent / "files"
    expected = set()
    for line in (recipe.parent / "files.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        path = root / name
        require(path.is_relative_to(root) and path.resolve() == path
                and path.is_file() and path not in expected, f"Unsafe entry {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        require(actual == digest, f"Changed payload member {name}")
        expected.add(path)
    actual = {f for f in root.rglob("*") if f.is_file() or f.is_symlink()}
    require(expected and actual == expected, f"Unexpected file set in {root}")
    return len(expected)


def main():
    tree = ast.parse(BUILDER.read_bytes())
    notices = [ast.literal_eval(n.value) for n in tree.body
               if isinstance(n, ast.Assign)
               and any(getattr(t, "id", None) == "_RC4_NOTICE" for t in n.targets)]
    text = NOTICE.read_text()
    require(notices == [text] and text.splitlines()[0].endswith("Alpha RC1"),
            "Installer notice and builder must both identify RC1")
    versions = [getattr(kw.value, "value", None) for n in ast.walk(tree)
                if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "add_argument"
                and n.args and getattr(n.args[0], "value", None) == "--version"
                for kw in n.keywords if kw.arg == "default"]
    require(versions == ["1.10-alpha-rc1"], "Incorrect default version")
    desktop = [ROOT / "Packaging/rc4" / pkg / "PKGBUILD" for pkg in
               ("chl-desktop-theme", "chl-xfce-defaults", "chl-sddm-deep-explorer")]
    other = [ROOT / "Packaging/wayland" / mode / "PKGBUILD"
             for mode in ("source", "precompiled")]
    for recipe in desktop + other:
        subprocess.run(["bash", "--noprofile", "--norc", "-n", str(recipe)],
                       env={"PATH": "/usr/bin:/bin"}, check=True)
    count = sum(validate_files(recipe) for recipe in desktop)
    print(f"RC1 notice and version match. Five recipes parsed. {count} desktop files verified.")


if __name__ == "__main__":
    main()
