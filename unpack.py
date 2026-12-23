"""Opens archives with 7-Zip, straight into memory. Files inside are never written to disk."""
import re, shutil, subprocess, tempfile
from pathlib import Path

TOTAL, EACH, COUNT = 400 * 1024 * 1024, 100 * 1024 * 1024, 200
TOOL = shutil.which("7zz") or shutil.which("7z")


def seven(data, extra=()):
    skipped = []
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "archive.bin"
        p.write_bytes(data)
        for pw in ("infected", "2026", ""):
            run = lambda *a: subprocess.run([TOOL, *a, *extra, "-p" + pw, "-bd", "--", str(p)], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
            lst = run("l", "-slt", "-ba").stdout.decode("utf-8", "replace")
            items = []
            for block in re.split(r"\r?\n\r?\n", lst):
                f = dict(l.split(" = ", 1) for l in block.splitlines() if " = " in l)
                if f.get("Path") and f.get("Folder") != "+" and not f.get("Attributes", "").startswith("D"):
                    items.append((f["Path"], int(f["Size"]) if f.get("Size", "").isdigit() else 0))
            out, total = [], 0
            pick, left = formats.first([n for n, _ in items], COUNT)
            skipped = [("many", "", left)] if left else []
            for name, size in (items[i] for i in pick):
                if size > EACH or total + size > TOTAL or name.startswith(("-", "@")):
                    skipped.append(("big", name, 0))
                    continue
                r = subprocess.run([TOOL, "x", "-so", *extra, "-p" + pw, "-bd", "-spd", "--", str(p), name], capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
                if r.returncode and not r.stdout:
                    skipped.append(("locked", name, 0))
                if r.stdout:
                    total += len(r.stdout)
                    out.append((name, r.stdout))
            if out:
                return out + skipped
    return skipped


import formats  # noqa: E402

if TOOL:
    formats.SEVEN = seven
