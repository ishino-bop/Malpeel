#!/usr/bin/env python3
"""Pack the built site into one HTML file that works from a USB stick with no internet."""
import base64, datetime, gzip, hashlib, json, re, struct, subprocess, tempfile
from pathlib import Path

S = Path("site")
skip = {"index.html", "style.css", "app.js", "malpeel-offline.html", ".nojekyll", "vendor/familjen.woff2"}
# The worker and everything it loads, in one piece. Safari refuses to load parts one by one in a page that was opened from disk.
worker, parts = (S / "worker.js").read_text(), []
for p in sorted(set(re.findall(r'bring\("([^"]+)"\)', worker))):
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "part.mjs"
        src.write_text((S / p).read_text().replace("import.meta.url", json.dumps("https://offline.invalid/" + p)))
        t = subprocess.run(["npx", "--no-install", "esbuild", str(src), "--format=cjs", "--platform=browser", "--supported:dynamic-import=true", "--charset=utf8", "--minify", "--log-level=error"], cwd="web", capture_output=True, text=True, check=True).stdout
    parts.append(f"{json.dumps(p)}: () => {{ const module = {{ exports: {{}} }}, exports = module.exports, require = undefined;\n{t}\nreturn module.exports; }}")
    skip.add(p)
one = "self.MALPEEL_PARTS = {" + ",\n".join(parts) + "};\nfunction malpeelMain() {\n" + worker + "\n}\n"
raw = bytearray()
one = one.encode()
raw += struct.pack(">II", 17, len(one)) + b"worker-offline.js" + one
skip.add("worker.js")
for p in sorted(x for x in S.rglob("*") if x.is_file()):
    n = p.relative_to(S).as_posix()
    if n not in skip:
        b = p.read_bytes()
        raw += struct.pack(">II", len(n.encode()), len(b)) + n.encode() + b
pack = base64.b64encode(gzip.compress(bytes(raw), 9, mtime=0)).decode()
font = base64.b64encode((S / "vendor/familjen.woff2").read_bytes()).decode()
css = (S / "style.css").read_text().replace("url(vendor/familjen.woff2)", f"url(data:font/woff2;base64,{font})")
i18njs = (S / "malware.js").read_text() + (S / "i18n.js").read_text()
js = f'globalThis.MALPEEL_PACK = "{datetime.date.today():%B %d, %Y}";\n' + (S / "app.js").read_text()
h = lambda t: "'sha256-" + base64.b64encode(hashlib.sha256(t.encode()).digest()).decode() + "'"
html = (S / "index.html").read_text()
csp = f"default-src 'none'; script-src {h(i18njs)} {h(js)} blob: 'wasm-unsafe-eval'; worker-src blob:; connect-src 'none'; style-src {h(css)}; font-src data:; img-src data:; form-action 'none'; base-uri 'none'"
html = re.sub(r'(http-equiv="Content-Security-Policy" content=")[^"]*', lambda m: m.group(1) + csp, html)
html = html.replace("The page may only talk to its own site.", "This copy can't use the network at all.").replace('<link rel="stylesheet" href="style.css">', f"<style>{css}</style>")
html = re.sub(r'<div id="offline">.*?</div>', "", html, flags=re.S)
html = html.replace('<script src="malware.js"></script>\n<script src="i18n.js"></script>\n<script src="app.js" type="module"></script>', f'<script type="text/plain" id="pack">{pack}</script>\n<script>{i18njs}</script>\n<script type="module">{js}</script>')
(S / "malpeel-offline.html").write_text(html)
print(f"Built site/malpeel-offline.html ({len(html) / 1e6:.1f} MB)")
