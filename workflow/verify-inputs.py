"""Verify only the declared local package set. Does not establish signer trust."""
import hashlib
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
pin = sys.argv[2]
if root.resolve() != root or not root.is_dir():
    sys.exit("Invalid input root")
raw = (root / "SHA256SUMS").read_bytes()
if hashlib.sha256(raw).hexdigest() != pin:
    sys.exit("Package manifest changed")
names = set()
for row in raw.decode().splitlines():
    m = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9@+_:.~-]+\.pkg\.tar\.(?:gz|zst))", row)
    if not m or m[2] in names:
        sys.exit("Bad or duplicate manifest entry")
    names.add(m[2])
    f = root / m[2]
    s = root / (m[2] + ".sig")
    for obj in (f, s):
        if obj.resolve() != obj or not obj.is_file() or not obj.stat().st_size:
            sys.exit("Missing or linked input: " + obj.name)
    with f.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != m[1]:
            sys.exit("Digest mismatch: " + f.name)
# The signed target inventory now includes Fish and Nano in every profile.
if len(names) != 633 or set(x.name for x in root.iterdir()) != names | {n+".sig" for n in names} | {"SHA256SUMS"}:
    sys.exit("Unexpected RC4 input set")
print(f"{len(names)} package SHA-256 matches and {len(names)} detached signatures present. Signature trust requires the separate RC4 verification step.")
