"""Stamps every file link in the built page with a build number, so a browser never mixes a new page with old saved files."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
h = hashlib.sha256()
for p in sorted([*ROOT.glob("*.py"), *(ROOT / "rules").iterdir(), *(ROOT / "tools").iterdir(), *(p for p in (ROOT / "web").iterdir() if p.is_file())]):
    if p.is_file():
        h.update(p.name.encode() + b"\0" + p.read_bytes())
v = h.hexdigest()[:12]
page = ROOT / "site" / "index.html"
s = page.read_text(encoding="utf-8")
for a in ('href="style.css"', 'src="malware.js"', 'src="i18n.js"', 'src="app.js"'):
    assert s.count(a) == 1, a
    s = s.replace(a, f'{a[:-1]}?v={v}"')
page.write_text(s, encoding="utf-8")
print("Build number", v)
