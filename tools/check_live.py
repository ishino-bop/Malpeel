"""Compares the live website with a fresh build of the source. Any difference means someone changed the site from outside."""
import hashlib
import io
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

CHANGES = {"db.json", "rules.json", "abilities.json", "sigma.json", "network.json", "malpeel-offline.html"}      # these hold the threat list, which is new every time


def parts(name, data):
    """A zip also stores dates, so compare what is inside it."""
    if name.endswith("app.zip"):
        z = zipfile.ZipFile(io.BytesIO(data))
        return {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist()}
    return hashlib.sha256(data).hexdigest()


def main(base, site="site"):
    if not base.startswith(("https://", "http://localhost")):
        sys.exit("The address must start with https://")
    bad, unread = [], []
    for f in sorted(p for p in Path(site).rglob("*") if p.is_file()):
        name = f.relative_to(site).as_posix()
        if name in CHANGES or name.startswith("."):
            continue
        live = None
        for wait in (0, 5, 20):
            time.sleep(wait)
            try:
                with urllib.request.urlopen(f"{base.rstrip('/')}/{name}", timeout=60) as r:
                    live = r.read()
                break
            except (urllib.error.URLError, OSError) as e:
                print(f"could not read {name}: {e}")
        if live is None:                             # a file that can't be read was not compared, so it can't count as fine
            unread.append(name)
            continue
        try:
            same = parts(name, live) == parts(name, f.read_bytes())
        except zipfile.BadZipFile:
            same = False
        if not same:
            bad.append(name)
    if unread: print("NOT CHECKED, could not be read: " + ", ".join(unread))
    print("CHANGED: " + ", ".join(bad) if bad else "The live site matches the source." if not unread else "Everything that could be read matches the source.")
    return 1 if bad or unread else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
