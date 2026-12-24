#!/usr/bin/env bash
# Build the drag-and-drop page into site/. Needs node, npm, and python3 with pip.
set -euo pipefail
cd "$(dirname "$0")/.."
(cd web && npm ci --ignore-scripts --silent --no-audit --no-fund)
mkdir -p site/vendor/ghidra site/vendor/pyodide site/vendor/capstone build/pip
cp web/index.html web/style.css web/app.js web/worker.js web/i18n.js web/malware.js site/
n=web/node_modules
for f in pyodide.mjs pyodide.asm.mjs pyodide.asm.wasm python_stdlib.zip pyodide-lock.json; do cp "$n/pyodide/$f" site/vendor/pyodide/; done
cp "$n/capstone-wasm/dist/index.mjs" "$n/capstone-wasm/dist/capstone.wasm" site/vendor/capstone/
g=$n/@mauricelam/ghidra-decompiler-wasm/dist
cp "$g/ghidra_decompiler.wasm" site/vendor/ghidra/
{ cat "$g/ghidra_decompiler.js"; echo; echo "export default GhidraDecompiler;"; } > site/vendor/ghidra/ghidra_decompiler.mjs
for f in x86.sla x86-64.sla x86.pspec x86-64.pspec x86win.cspec x86-64-win.cspec x86gcc.cspec x86-64-gcc.cspec; do cp "$g/Processors/x86/data/languages/$f" site/vendor/ghidra/; done
for f in AARCH64.sla AARCH64.pspec AARCH64.cspec; do cp "$g/Processors/AARCH64/data/languages/$f" site/vendor/ghidra/; done
mkdir -p site/vendor/7z; z=$n/7z-wasm
cp "$z/7zz.es6.js" site/vendor/7z/7zz.mjs; cp "$z/7zz.wasm" "$z/License.txt" "$z/unRarLicense.txt" site/vendor/7z/
mkdir -p site/vendor/vm
(cd web && npx --no-install esbuild vm.js --bundle --format=esm --platform=browser --loader:.txt=text --minify --log-level=warning --outfile=../site/vendor/vm/vm.mjs)
cp "$n/@jitl/quickjs-wasmfile-release-sync/dist/emscripten-module.wasm" site/vendor/vm/quickjs.wasm
mkdir -p site/vendor/chip; u=$n/@alexaltea/unicorn-js
# One small addition to Unicorn.js: a way to read its memory quickly.
python3 - "$u/dist/unicorn_x86.js" site/vendor/chip/unicorn.mjs <<'PY'
import sys
s, mark = open(sys.argv[1], encoding="utf-8", newline="").read(), 'Module["ccall"]=ccall;'
assert s.count(mark) == 1
open(sys.argv[2], "w", encoding="utf-8", newline="").write("// Unicorn.js 2.1.4 (GPL-2.0). Changed by malpeel: Module.heap added, and exported as a module.\n" + s.replace(mark, mark + "Module.heap=()=>HEAPU8;") + "\nexport default MUnicorn;\n")
PY
cp web/emu.js site/vendor/chip/emu.mjs; cp "$u/LICENSE" site/vendor/chip/LICENSE.txt
mkdir -p site/vendor/yara; y=$n/@virustotal/yara-x
cp "$y/pkg/yara_x_js.js" "$y/pkg/yara_x_js_bg.wasm" site/vendor/yara/
cp "$n/@fontsource-variable/familjen-grotesk/files/familjen-grotesk-latin-wght-normal.woff2" site/vendor/familjen.woff2
python3 -m pip install -q --upgrade --no-deps --no-compile --target build/pip --require-hashes --only-binary :all: -r tools/build-requirements.txt
python3 - <<'PY'
import zipfile
from pathlib import Path
files = {p: p.name for p in map(Path, ("malpeel.py", "readcode.py", "insight.py", "formats.py", "checkup.py", "engines.py", "abilities.py", "deep.py", "links.py", "virtual.py", "unlock.py", "sigma.py", "network.py", "hide.py", "papers.py", "codes.py", "setups.py", "traffic.py", "hunt.py", "similar.py", "lab.py", "details.py"))}
files |= {p: str(p) for p in Path("rules").iterdir() if p.is_file()}
pip = Path("build/pip")
files |= {p: str(p.relative_to(pip)) for p in [pip / "pefile.py", *pip.glob("ordlookup/*.py"), *pip.glob("olefile/*.py"), *pip.glob("dnfile/**/*.py"), *pip.glob("dncil/**/*.py")]}
with zipfile.ZipFile("site/vendor/app.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for src, dst in files.items():
        z.write(src, dst)
PY
mkdir -p site/licenses; cp web/licenses/* site/licenses/
if [ ! -f site/db.json ] && [ -f threats/db.json ]; then cp threats/*.json site/; fi
[ -f site/db.json ] || python3 tools/update_db.py site/db.json || echo "No threat list yet"
if [ -f site/rules.json ]; then node tools/check_rules.mjs site/rules.json site/vendor/yara; fi
python3 tools/build_offline.py
python3 tools/stamp.py
touch site/.nojekyll
echo "Built site/ ($(du -sh site | cut -f1)). Preview: python3 -m http.server -d site"
