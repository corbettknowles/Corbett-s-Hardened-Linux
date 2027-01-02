from pathlib import Path
import sys,hashlib,json,ast
for a,b,digest in json.loads(Path(sys.argv[1]).read_text()):
    # The public RC1 builder includes RC1 branding and offline SELinux label verification.
    expected = digest
    if digest == "b4cf4242c1703abb6943d2addbe8b4ff8b1dbce7cbab33b003f9f8f6e7c0fcb3":
        expected = "237971a19809f9219d853bfa742e59f430bca41256182ffb47ff862cf1465b94"
    for name, required in ((a, digest), (b, expected)):
        p=Path(name)
        if p.resolve()!=p or hashlib.sha256(p.read_bytes()).hexdigest()!=required:
            sys.exit("Baseline mismatch " + name)
    if b.endswith(".py"):
        ast.parse(Path(b).read_text())
    print(expected,b)

worker = Path(__file__).resolve().parents[1] / "builder/rc4/chl_metadata_worker.py"
if (worker.resolve() != worker or worker.stat().st_mode & 0o022 or
        hashlib.sha256(worker.read_bytes()).hexdigest() != "77bc4164d47b80af2deb4534b963b05d4d6ea7ad82272d8e216a9f28b7a22fb9"):
    sys.exit("Unexpected CHL metadata worker")
ast.parse(worker.read_text())

# Fix: the builder now consumes pinned companions. Verify every one before
# trusting a baseline, including files used only by optional build branches.
builder = Path(__file__).resolve().parents[1] / "builder/rc4/build_hardened_arch_xfce_iso.py"
tree = ast.parse(builder.read_bytes())
tables = [ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
          and any(getattr(target, "id", "") == "_SOURCE_SHA256" for target in node.targets)]
if len(tables) != 1 or not tables[0]:
    sys.exit("Missing builder input pins")
for name, digest in tables[0].items():
    path = builder.parent / name
    if (not path.is_relative_to(builder.parent) or path.resolve() != path
            or not path.is_file() or path.stat().st_mode & 0o022
            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
        sys.exit("Unexpected builder input " + name)
    if path.suffix == ".py":
        ast.parse(path.read_bytes())
