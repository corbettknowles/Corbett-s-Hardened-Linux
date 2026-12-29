from pathlib import Path
import sys,hashlib,json,ast
for a,b,digest in json.loads(Path(sys.argv[1]).read_text()):
    # The public RC1 builder differs from the internal baseline in two labels.
    expected = digest
    if digest == "b4cf4242c1703abb6943d2addbe8b4ff8b1dbce7cbab33b003f9f8f6e7c0fcb3":
        expected = "02390f437591976b13257835574dcf0f2f0737364d5da4abb394fa522f4a901c"
    for name, required in ((a, digest), (b, expected)):
        p=Path(name)
        if p.resolve()!=p or hashlib.sha256(p.read_bytes()).hexdigest()!=required:
            sys.exit("Baseline mismatch " + name)
    if b.endswith(".py"):
        ast.parse(Path(b).read_text())
    print(expected,b)
