// Runs the same Python scanner as the command line, inside this tab. Nothing is uploaded.
const base = self.MALPEEL_BASE, dated = self.MALPEEL_BUILD || "";
// The offline version has every file built in. It hands them over here instead of loading them from the site.
const own = self.MALPEEL_FILES;
const get = self.fetch.bind(self);         // malpeel's private key to its own files. The public door gets locked below
const load = (p) => own ? Promise.resolve(new Response(own[p])) : get(base + p + dated);
const bring = (p) => own ? Promise.resolve(self.MALPEEL_PARTS[p]()) : import(base + p + dated);      // Safari won't load separate parts in a page opened from disk
const bytes = async (p) => new Uint8Array(await (await load(p)).arrayBuffer());
const say = (step) => postMessage({ step });
let py;

// ---------- breach guard ----------
// Nothing in here should ever need the network once it has loaded. So every way out is replaced with an alarm.
let breached = false;
const alarm = (what) => { if (!breached) { breached = true; postMessage({ breach: what }); } };
self.addEventListener("securitypolicyviolation", (e) => /^(data|blob)\b/.test(e.blockedURI) || alarm(`Something tried to reach ${String(e.blockedURI).slice(0, 80) || "the network"}. The browser blocked it`));
const DOORS = ["fetch", "XMLHttpRequest", "WebSocket", "WebTransport", "EventSource", "importScripts", "BroadcastChannel", "indexedDB", "caches", "Worker"];
const traps = {};
function lockDoors() {
  for (const d of DOORS) {
    traps[d] = function () { alarm(`Something tried to use ${d} from inside the scanner`); throw Error("locked"); };
    try { Object.defineProperty(self, d, { value: traps[d], writable: false, configurable: false }); } catch { traps[d] = self[d]; }
  }
}
const KEEP = { postMessage: self.postMessage, onmessage: null, instantiate: WebAssembly.instantiate, compile: WebAssembly.compile, Function: self.Function };
let seal = "";
const digest = () => py.globals.get("self_check")();
function guard() {                          // run after every scan: is everything still what it was?
  if (self.postMessage !== KEEP.postMessage || WebAssembly.instantiate !== KEEP.instantiate || WebAssembly.compile !== KEEP.compile || self.Function !== KEEP.Function || DOORS.some((d) => traps[d] && self[d] !== traps[d])) alarm("Part of the scanner was replaced while it worked");
  else if (seal && digest() !== seal) alarm("The scanner's own code changed while it worked");
  return !breached;
}

const G = "vendor/ghidra/", SPEC = {      // processor -> [language file, processor notes, compiler notes]
  "x64-windows": ["x86-64.sla", "x86-64.pspec", "x86-64-win.cspec"], "x86-windows": ["x86.sla", "x86.pspec", "x86win.cspec"],
  "x64-gcc": ["x86-64.sla", "x86-64.pspec", "x86-64-gcc.cspec"], "x86-gcc": ["x86.sla", "x86.pspec", "x86gcc.cspec"],
  arm64: ["AARCH64.sla", "AARCH64.pspec", "AARCH64.cspec"],
};
let gh, put = {}, makeGhidra, seven;
async function loadGhidra() {
  try {
    makeGhidra ??= (await bring(G + "ghidra_decompiler.mjs")).default;
    gh = await makeGhidra({ wasmBinary: await bytes(G + "ghidra_decompiler.wasm"), print() {}, printErr() {} });
    gh.ccall("init_decompiler", null, [], []);
    put = {};
    for (const f of new Set(Object.values(SPEC).flat())) {
      const b = await bytes(G + f), at = gh._malloc(b.length + 1);
      gh.HEAPU8.set(b, at); gh.HEAPU8[at + b.length] = 0;
      put[f] = [at, b.length];
    }
  } catch { gh = null; }
}
function decompile(xml, name, cpu) {
  if (!gh || !SPEC[cpu]) return null;
  const m = gh, mem = [];
  const str = (t) => { const b = new TextEncoder().encode(t + "\0"), p = m._malloc(b.length); m.HEAPU8.set(b, p); mem.push(p); return p; };
  try {
    const [s, p, c] = SPEC[cpu].map((f) => put[f]);
    const out = m._decompile_pcode(s[0], s[1], p[0], c[0], str(xml), str(name)), text = m.UTF8ToString(out);
    m._free_string(out); mem.forEach((x) => m._free(x));
    return text;
  } catch { gh = null; return null; }       // a crash ends decompiling for this file, not the scan
}
async function loadSeven() {
  try {
    const make = (await bring("vendor/7z/7zz.mjs")).default;
    seven = await make({ wasmBinary: await bytes("vendor/7z/7zz.wasm"), print: (l) => lines.push(l), printErr() {}, stdin: () => null });
  } catch { seven = null; }
}
// VirusTotal's YARA-X engine with Signature-Base's rules. Loading takes a few seconds, so it happens in small steps.
let rules, ruleCount = 0;
const pause = () => new Promise((r) => setTimeout(r));
async function loadRules() {
  try {
    const y = await bring("vendor/yara/yara_x_js.js"), res = await load("rules.json");
    if (!res.ok) return;
    y.initSync({ module: await bytes("vendor/yara/yara_x_js_bg.wasm") });
    const files = Object.entries((await res.json()).files), GLOBALS = ["filename", "filepath", "extension", "filetype", "owner"];
    const count = (t) => (t.match(/^\s*(?:(?:private|global)\s+)*rule\s+\w+/gm) || []).length;
    const fresh = () => { const c = new y.Compiler(); for (const g of GLOBALS) c.defineGlobal(g, ""); return c; };
    // One broken rule file spoils everything compiled with it, so each file that fails is left out and the rest is compiled again.
    let good = files;
    for (let round = 0; round < 4 && !rules; round++) {
      const c = fresh(), kept = [];
      for (let i = 0; i < good.length; i++) {
        try { c.newNamespace(good[i][0]); c.addSource(good[i][1]); kept.push(good[i]); } catch {}
        if (i % 25 === 0) { postMessage({ alive: true }); await pause(); }
      }
      if (kept.length === good.length) { rules = c.build(); ruleCount = good.reduce((n, f) => n + count(f[1]), 0); }
      good = kept;
    }
  } catch { rules = null; ruleCount = 0; }
}
let ruleRunner = null;                     // starting one is slow, so it is kept for all files of a scan
function runRules(data, name) {
  try {
    if (!ruleRunner) { ruleRunner = rules.scanner(); ruleRunner.setTimeoutMs(60000); ruleRunner.setMaxMatchesPerPattern(1); }
    ruleRunner.setGlobal("filename", name); ruleRunner.setGlobal("extension", name.includes(".") ? "." + name.split(".").pop().toLowerCase() : "");
    return JSON.stringify((ruleRunner.scan(data).matches || []).filter((m) => !m.isPrivate).map((m) => [m.identifier, Object.fromEntries((m.metadata || []).map((x) => [x.identifier, x.value]))]));
  } catch (e) { try { ruleRunner?.free(); } catch {} ruleRunner = null; throw e; }
}

// The same work as hide.unfilter, about 50 times faster: turns a PNG's stored differences back into colors.
function unfilter(raw, row, ch) {
  raw = raw.toJs ? raw.toJs() : raw;
  const n = Math.floor(raw.length / (row + 1)), out = new Uint8Array(n * row);
  for (let y = 0; y < n; y++) {
    const s = y * (row + 1) + 1, o = y * row, f = raw[s - 1];
    for (let x = 0; x < row; x++) {
      const a = x >= ch ? out[o + x - ch] : 0, b = y ? out[o + x - row] : 0;
      let p = 0;
      if (f === 1) p = a; else if (f === 2) p = b; else if (f === 3) p = (a + b) >> 1;
      else if (f === 4) { const c = x >= ch && y ? out[o + x - row - ch] : 0, pa = Math.abs(b - c), pb = Math.abs(a - c), pc = Math.abs(a + b - 2 * c); p = pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      out[o + x] = raw[s + x] + p;
    }
  }
  return out;
}
// A sealed virtual machine for scripts and web pages. See vm.js.
let vm;
async function loadVM() {
  try { vm ??= await bring("vendor/vm/vm.mjs"); await vm.start(await bytes("vendor/vm/quickjs.wasm")); } catch { vm = null; }
}
const runVM = (scripts, page) => JSON.stringify(vm ? vm.run(JSON.parse(scripts), JSON.parse(page)) : [["note", "The virtual machine is not available"]]);

// The VM's processor. A fresh one is made for each scan and thrown away right after. See emu.js and unlock.py.
let chip, makeChip, wrap;
async function newChip() {
  try {
    if (!makeChip) { makeChip = (await bring("vendor/chip/unicorn.mjs")).default; wrap = (await bring("vendor/chip/emu.mjs")).processor; }
    chip = await makeChip({ print() {}, printErr() {} });
  } catch { chip = null; }
}
const chipRun = (x64) => { if (!chip) throw Error("the VM is not available"); return wrap(chip, x64); };
const chipOn = (on) => postMessage({ machine: on });

function destroyVM() {                     // after every scan, whatever happened in it
  chip = null;
  if (vm) vm.stop();
  py.runPython("import gc; gc.collect()");
}

// TLSH, the near-copy fingerprint. Same steps as similar.py, but fast enough for big files.
const TV = Uint8Array.from("0157310cb0b266a679c10654f9e62ca30ec5d5b5a155da5040ef18e2ec8e26c86eb168678dfdff324d6551122d601fde196bbe4656edf02248f214d6f4e395eb61ea39163cfa52afd0057fc76f3e87f8aea9d33a429a6ac3f5ab11bbb6b300f38438944b80859e64827e5b0d99f6d8db7744df4e5358c9637a0b5c208872340a8a1e30b79c233d1a8f4afb5e81a23f98aa0773a7f1ce0396373b97dc5a3517837dad0fee4f5f59106989e1e0d9a0257b7649029d2e74099186e4cfd4cad745e51bbc437ca8fc2a041d6c15f713cd27cbe928ba93c6c09b21a4bf62cca5b4754c8c24d2ac29369f08b9e871c4e72f927833411c90fedd5dbdc28b702b476db8d1".match(/../g), (x) => parseInt(x, 16));
const TSIZE = [1, 2, 3, 5, 7, 11, 17, 25, 38, 57, 86, 129, 194, 291, 437, 656, 854, 1110, 1443, 1876, 2439, 3171, 3475, 3823, 4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195, 9014, 9916, 10907, 11998, 13198, 14518, 15970, 17567, 19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656, 41422, 45564, 50121, 55133, 60646, 66711, 73382, 80721, 88793, 97672, 107439, 118183, 130002, 143002, 157302, 173032, 190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911, 408002, 448802, 493682, 543050, 597356, 657091, 722800, 795081, 874589, 962048, 1058252, 1164078, 1280486, 1408534, 1549388, 1704327, 1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252, 3653374, 4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333, 8614467, 9475909, 10423501, 11465851, 12612437, 13873681, 15261050, 16787154, 18465870, 20312458, 22343706, 24578077, 27035886, 29739474, 32713425, 35984770, 39583245, 43541573, 47895730, 52685306, 57953837, 63749221, 70124148, 77136564, 84850228, 93335252, 102668779, 112935659, 124229227, 136652151, 150317384, 165349128, 181884040, 200072456, 220079703, 242087671, 266296456, 292926096, 322218735, 354440623, 389884688, 428873168, 471760495, 518936559, 570830240, 627913311, 690704607, 759775136, 835752671, 919327967, 1011260767, 1112386880, 1223623232, 1345985727, 1480584256, 1628642751, 1791507135, 1970657856, 2167723648, 2384496256, 2622945920, 2885240448, 3173764736, 3491141248, 3840255616, 4224281216];
// ssdeep, the fuzzy fingerprint VirusTotal shows. Same steps as details.py.
function ssdeep(d) {
  const B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; let size = 3; while (size * 64 < d.length) size *= 2;
  for (;;) {
    let h1 = 0x27, h2 = 0x27, r1 = 0, r2 = 0, r3 = 0, rh = 0, n = 0, s1 = "", s2 = "", l1 = "", l2 = ""; const win = new Uint8Array(7);
    for (let i = 0; i < d.length; i++) {
      const b = d[i]; h1 = (h1 * 19 ^ b) & 63; h2 = (h2 * 19 ^ b) & 63;
      r2 += 7 * b - r1; r1 += b - win[n]; win[n] = b; n = n < 6 ? n + 1 : 0; r3 = (r3 << 5 ^ b) >>> 0; rh = (r1 + r2 + r3) % 4294967296;
      if (rh % size === size - 1) {
        l1 = B[h1]; if (s1.length < 63) { s1 += B[h1]; h1 = 0x27; l1 = ""; }
        if (rh % (2 * size) === 2 * size - 1) { l2 = B[h2]; if (s2.length < 31) { s2 += B[h2]; h2 = 0x27; l2 = ""; } }
      }
    }
    if (size > 3 && s1.length < 32) { size /= 2; continue; }
    return `${size}:${s1 + (rh ? B[h1] : l1)}:${s2 + (rh ? B[h2] : l2)}`;
  }
}
function tlsh(data) {
  const d = data.toJs ? data.toJs() : data, n = d.length, b = new Uint32Array(256), v = TV;
  if (n < 50) return "";
  let check = 0;
  for (let i = 4; i < n; i++) {
    const a = d[i], p = d[i - 1], q = d[i - 2], r = d[i - 3], s = d[i - 4];
    check = v[v[v[1 ^ a] ^ p] ^ check];
    b[v[v[v[49 ^ a] ^ p] ^ q]]++; b[v[v[v[12 ^ a] ^ p] ^ r]]++; b[v[v[v[178 ^ a] ^ q] ^ r]]++;
    b[v[v[v[166 ^ a] ^ q] ^ s]]++; b[v[v[v[84 ^ a] ^ p] ^ s]]++; b[v[v[v[230 ^ a] ^ r] ^ s]]++;
  }
  const half = b.slice(0, 128), o = half.slice().sort(), q1 = o[31], q2 = o[63], q3 = o[95];
  if (!q3 || half.filter((x) => x > 0).length <= 64) return "";
  const turn = (x) => (x & 15) << 4 | x >> 4, out = [turn(check), 0, turn(Math.floor(q1 * 100 / q3) % 16 | Math.floor(q2 * 100 / q3) % 16 << 4)];
  let z = TSIZE.findIndex((x) => n <= x); if (z < 0) z = 169;
  out[1] = turn(z);
  for (let i = 31; i >= 0; i--) { let h = 0; for (let k = 0; k < 4; k++) { const x = half[4 * i + k]; h |= (x > q3 ? 3 : x > q2 ? 2 : x > q1 ? 1 : 0) << 2 * k; } out.push(h); }
  return "T1" + out.map((x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();
}

let lines = [];
const LIMIT = 100 * 1024 * 1024, TOTAL = 400 * 1024 * 1024;
function unpack(data, extra) {             // everything happens in this tab's memory
  const FS = seven?.FS, out = [];
  if (!FS) return JSON.stringify({ n: 0 });
  const wipe = (d) => { for (const x of FS.readdir(d)) if (x !== "." && x !== "..") { const p = d + "/" + x; FS.isDir(FS.lstat(p).mode) ? wipe(p) : FS.unlink(p); } FS.rmdir(d); };
  const walk = (d, r) => { for (const x of FS.readdir(d)) if (x !== "." && x !== "..") { const p = d + "/" + x, st = FS.lstat(p); if (FS.isDir(st.mode)) walk(p, r + x + "/"); else if (FS.isFile(st.mode)) all.push([r + x, p, st.size]); } };
  const head = (p) => { const f = FS.open(p, "r"), b = new Uint8Array(8); try { FS.read(f, b, 0, 8, 0); } finally { FS.close(f); } return [...b]; };
  const ROOM = 300; let all = [], listed = 0;
  try {
    FS.mkdir("/w"); FS.writeFile("/w/in", data);
    for (const pw of ["infected", "2026"]) {
      lines = [];
      seven.callMain(["l", "-slt", "-ba", "-p" + pw, ...extra, "/w/in"]);
      if (lines.reduce((t, l) => t + (l.startsWith("Size = ") ? +l.slice(7) || 0 : 0), 0) > TOTAL) { out.push(["big", "", 0]); break; }
      listed = lines.reduce((t, l) => t + (l.startsWith("Size = ") && +l.slice(7) > 0 ? 1 : 0), 0);
      seven.callMain(["x", "-y", "-p" + pw, ...extra, "-o/w/out", "/w/in"]);
      all = []; try { walk("/w/out", ""); } catch {}
      const full = all.filter((x) => x[2] > 0);
      if (full.length) {                    // programs and scripts first, so nothing can hide behind thousands of harmless files
        const [order, left] = JSON.parse(py.globals.get("pick_first")(JSON.stringify(full.map((x) => [x[0], full.length > ROOM ? head(x[1]) : []])), ROOM));
        if (left) out.push(["many", "", left]);
        for (const k of order) { const [n, p, size] = full[k]; if (size > LIMIT) out.push(["big", n, 0]); else out.push([n, FS.readFile(p)]); }
        if (listed > full.length) out.push(["locked", `${listed - full.length} files inside`, 0]);
      }
      if (out.length) break;
      try { wipe("/w/out"); } catch {}
    }
  } catch {}
  try { wipe("/w"); } catch {}
  return out;
}

async function start() {
  say("Loading the scanner");
  const { loadPyodide } = await bring("vendor/pyodide/pyodide.mjs");
  if (own) {       // no network at all: every request is answered from the built-in files
    self.fetch = async (u) => {
      const p = String(u.url ?? u).split("offline.invalid/")[1];
      return own[p] ? new Response(own[p], { headers: { "Content-Type": p.endsWith(".wasm") ? "application/wasm" : "application/octet-stream" } }) : new Response("", { status: 404 });
    };
    py = await loadPyodide({ indexURL: "https://offline.invalid/vendor/pyodide/", lockFileContents: await (await load("vendor/pyodide/pyodide-lock.json")).text(),
                             createPyodideModule: (await bring("vendor/pyodide/pyodide.asm.mjs")).default });
  } else py = await loadPyodide({ indexURL: base + "vendor/pyodide/" });
  const app = await (await load("vendor/app.zip")).arrayBuffer();
  say("Loading the scanner, step 2 of 5");
  py.unpackArchive(app, "zip", { extractDir: "/app" });
  const cs = await bring("vendor/capstone/index.mjs");
  await cs.loadCapstone({ wasmBinary: await bytes("vendor/capstone/capstone.wasm") });
  const { Capstone, Const } = cs;
  // Small stand-in so readcode.py can use the web disassembler as if it were Python's capstone.
  py.registerJsModule("_capjs", {
    run(bytes, cpu, address) {
      const md = cpu === "arm64" ? new Capstone(Const.CS_ARCH_ARM64 ?? Const.CS_ARCH_AARCH64, 0) : new Capstone(Const.CS_ARCH_X86, cpu === "x64" ? Const.CS_MODE_64 : Const.CS_MODE_32);
      try {
        const list = md.disasm(bytes, { address: Number(address) });
        return JSON.stringify(list.map((i) => [Number(i.address), i.size, i.mnemonic, i.opStr ?? i.op_str ?? ""]));
      } catch { return "[]"; }        // it throws when nothing in the slice decodes
      finally { md.close?.(); }
    },
  });
  // One after the other, each with its own message: if a browser ever freezes here, the message says where.
  say("Loading the scanner, step 3 of 5"); await loadGhidra();
  say("Loading the scanner, step 4 of 5"); await loadSeven(); await loadVM();
  say("Loading the scanner, step 5 of 5");
  py.registerJsModule("_sevenjs", { run: unpack });
  py.registerJsModule("_vmjs", { run: runVM });
  py.registerJsModule("_tlshjs", { run: tlsh });
  py.registerJsModule("_pixjs", { run: unfilter });
  py.registerJsModule("_ssdeepjs", { run: ssdeep });
  py.registerJsModule("_yarajs", { run: runRules });
  py.registerJsModule("_chipjs", { run: chipRun, on: chipOn });
  py.registerJsModule("_ghidrajs", { run: decompile });
  try {        // refreshed on a schedule by the website workflow
    const db = own ? await load("db.json") : await get(base + "db.json", { cache: "no-cache" });
    if (db.ok) py.FS.writeFile("/db.json", await db.text());
  } catch {}
  for (const f of ["abilities.json", "sigma.json", "network.json"]) try {
    const r = await load(f);
    if (r.ok) py.FS.writeFile("/" + f, await r.text());
  } catch {}
  await py.runPythonAsync(`
import sys, types, json
sys.path.insert(0, "/app")
import _capjs
from pyodide.ffi import to_js
c = types.ModuleType("capstone")
c.CS_ARCH_X86, c.CS_MODE_32, c.CS_MODE_64, c.CS_ARCH_ARM64, c.CS_MODE_LITTLE_ENDIAN = 3, 4, 8, 1, 0
class Cs:
    def __init__(self, arch, mode): self.cpu = "arm64" if arch == 1 else "x64" if mode == 8 else "x86"
    def disasm_lite(self, data, addr):
        return json.loads(_capjs.run(to_js(data), self.cpu, addr)) if data else []
c.Cs = Cs
sys.modules["capstone"] = c
import malpeel, links, readcode, insight, formats, checkup, engines, abilities, deep, _ghidrajs, _sevenjs, _yarajs, _vmjs, _chipjs, _tlshjs, _ssdeepjs, _pixjs, virtual, unlock, sigma, network, similar, lab, details, hide, papers, codes, setups, traffic, hunt, hashlib, os
def seven(data, extra=()):
    r = _sevenjs.run(to_js(data), to_js(list(extra)))
    return [] if isinstance(r, str) else [(x[0], x[1], x[2]) if len(x) == 3 else (x[0], x[1].to_bytes()) for x in r]
def pick_first(names, room):
    L = json.loads(names)
    return json.dumps(formats.first([n for n, _ in L], room, lambda i: bytes(L[i][1])))
formats.SEVEN = seven
virtual.RUN = lambda scripts, page: json.loads(_vmjs.run(json.dumps(scripts), json.dumps(page)))
_broken = []
for _file, _name, _load in (("/db.json", "fingerprints", malpeel.load_db), ("/abilities.json", "ability rules", abilities.load), ("/sigma.json", "behavior rules", sigma.load), ("/network.json", "network rules", network.load)):
    try: _load(_file)
    except Exception: _broken.append(_name)       # one bad list must never stop the scanner for everyone
similar.RUN = lambda data: _tlshjs.run(to_js(data))
details.RUN = lambda data: _ssdeepjs.run(to_js(data))
_machine = unlock.in_page(_chipjs.run, to_js)
def _unlock(data, name, seconds):
    _chipjs.on(True)
    try: return _machine(data, name, seconds)
    finally: _chipjs.on(False)
unlock.RUN = _unlock
hide.FAST = lambda raw, row, ch: _pixjs.run(raw, row, ch).to_py().tobytes()
_MODS = (malpeel, links, readcode, insight, formats, checkup, engines, abilities, deep, virtual, unlock, sigma, network, similar, lab, details, hide, papers, codes, setups, traffic, hunt)
def self_check():          # the code in memory and on the virtual disk, boiled down to one number
    h = hashlib.sha256()
    for m in _MODS:
        for k, v in sorted(vars(m).items()):
            c = getattr(v, "__code__", None)
            if c: h.update(f"{m.__name__}.{k}".encode() + c.co_code)
        with open(m.__file__, "rb") as f: h.update(f.read())
    return h.hexdigest()
def rules_on(n):
    engines.RULES = lambda data, name: engines.tidy([tuple(x) for x in json.loads(_yarajs.run(to_js(data), name))])
    engines.COUNT = n
def quick(buf, name, path="", novm=""):          # for whole folders: the verdict and the main reason only
    data = buf.to_bytes()
    if checkup.is_report(data): return json.dumps({"verdict": "NOTHING OBVIOUS", "score": 0, "label": "a malpeel checkup", "why": ""})
    unlock.ENABLED = False            # too slow for whole folders. Opening the file itself does it
    try: r = after_kill(malpeel.analyze(data, name), novm)
    finally: unlock.ENABLED = True
    malpeel.PROGS.clear()
    if (odd := checkup.odd_place(path, r["real_type"])):
        r["score"], r["verdict"] = max(r["score"], 70), r["verdict"] if r["score"] >= 60 else "HIGHLY SUSPICIOUS"
        r["why"].insert(0, {"reason": odd})
    return json.dumps({"verdict": r["verdict"], "score": r["score"], "label": r["label"], "sha256": r["sha256"], "why": r["why"][0]["reason"] if r["why"] else "", "hunt": r.get("hunt", [])})
def hunt_for(t): hunt.read(t)
def link(u): return json.dumps(links.lookup(u, malpeel.DB))
DEEP, SKIPPED = [], []
def deep_begin():
    DEEP.clear(); SKIPPED.clear()
    for score, name, blob in malpeel.PROGS[:5]:
        try: DEEP.append(deep.Deep(blob, name, malpeel.API_GROUP, malpeel.WEIGHT, malpeel.TEXT, readcode.web_one))
        except Exception as e: SKIPPED.append(f"{name}: {str(e)[:150]}")
    return json.dumps([d.total for d in DEEP])
def deep_step(i):
    try: return DEEP[i].step()
    except Exception:
        DEEP[i].todo = DEEP[i].todo[1:]; DEEP[i].bad += 1
        return len(DEEP[i].todo)
def deep_end():
    R = [d.result() for d in DEEP]
    for r in R:
        r["unlocked"] = r["wrapped"] and (result.get("unlock") or {}).get("unlocked", False)
        for x in r["items"]: x["shown"] = deep.safe(x)
        r["texts"] = [[deep.defang(t), w] for t, w in r["texts"]]
    return json.dumps({"programs": R, "skipped": SKIPPED, "sections": deep.SECTIONS, "report": deep.report([{**d.result(), "unlocked": r["unlocked"]} for d, r in zip(DEEP, R)])})
readcode.WEB = lambda xml, me, cpu: _ghidrajs.run(xml, me, cpu) or None
def db_info(): return json.dumps([malpeel.DB.get("updated"), len(malpeel.DB["hashes"]), len(malpeel.DB["addresses"]), _broken])

def after_kill(r, novm):          # the VM was killed from outside. This is the rest of that scan, done by a fresh scanner without a VM
    if not novm: return r
    kind, _, detail = novm.partition("|")
    points, what = unlock.KILLS[kind]
    r["vmkill"] = {"kind": kind, "what": what, "detail": malpeel.clean(detail)[:200]}
    r["score"] = min(100, r["score"] + points)
    if r["verdict"] != "KNOWN MALWARE": r["verdict"] = "HIGHLY SUSPICIOUS" if r["score"] >= 60 else "SUSPICIOUS"
    r["missed"] = [m for m in r["missed"] if m[0] != "wrecked"] + [["stalled", name_of(r), 0]]
    r["why"].insert(0, {"points": points, "reason": f"The VM was killed to stop it: {what[0].lower() + what[1:]}", "check": "virtual"})
    for c in r["checks"]:
        if c["check"] == "Virtual run": c["state"], c["detail"] = "bad", what
    if "engines" in r: r["engines"] = malpeel.engine_list(r)
    return r
def name_of(r): return r["name"]
def scan(buf, name, novm=""):
    global data, result
    data = buf.to_bytes()
    unlock.ENABLED = not novm
    if checkup.is_report(data):
        result = checkup.read(data, malpeel.DB, malpeel.defang)
        return json.dumps(result)
    result = after_kill(malpeel.analyze(data, name), novm)
    unlock.ENABLED = True
    result["notes"] = [n for n in result["notes"] if "yara-python" not in n]
    result["tldr"] = insight.tldr(result)
    result["reporting"] = insight.REPORTING
    lab.attach(result)
    return json.dumps(result)

def exports():
    if result.get("checkup"):
        return json.dumps({"report": checkup.to_text(result)})
    return json.dumps({"report": insight.report(result), "csv": insight.iocs_csv(result), "yara": insight.yara_rule(result)})
`);
}

const lastLine = (e) => String(e.message || e).trim().split("\n").pop();
let rulesReady;
const ready = start().then(() => {
  postMessage({ ready: true, db: JSON.parse(py.globals.get("db_info")()) });
  rulesReady = loadRules().then(() => { if (rules) py.globals.get("rules_on")(ruleCount); postMessage({ rules: ruleCount }); lockDoors(); seal = digest(); });
}, (e) => postMessage({ fatal: String(e.message || e) }));

let stop = false, chain = Promise.resolve();
async function deepScan() {
  stop = false;
  say("Deep scan running. Results so far are below");
  if (!gh || gh.HEAPU8.length > 300e6) { gh = null; await loadGhidra(); }
  const totals = JSON.parse(py.globals.get("deep_begin")()), all = totals.reduce((a, b) => a + b, 0), step = py.globals.get("deep_step");
  let done = 0, shown = 0;
  const began = Date.now();
  for (let i = 0; i < totals.length && !stop; i++) {
    for (let left = totals[i]; left > 0 && !stop;) {
      left = step(i); done++;
      // The engine never gives memory back, so swap in a fresh one before it fills up, or after a crash.
      if (!gh || gh.HEAPU8.length > 500e6) { gh = null; await loadGhidra(); }
      if (Date.now() - shown > 250) { shown = Date.now(); postMessage({ deepAt: [done, all, (shown - began) / done * (all - done)] }); await pause(); }
    }
  }
  postMessage({ deep: JSON.parse(py.globals.get("deep_end")()), stopped: stop });
}
let hunting = "";
async function handle(m) {
  await ready;
  if (!py) return;
  try {
    if (breached) return;
    if (m.link) return postMessage({ link: JSON.parse(py.globals.get("link")(m.link)) });
    if (m.deep) { await deepScan(); if (guard()) postMessage({ done: true }); return; }
    if (!rules) { say("Loading expert detection rules, first scan only"); await rulesReady; }
    if ((m.hunt || "") !== hunting) { hunting = m.hunt || ""; py.globals.get("hunt_for")(hunting); }
    if (vm && !m.novm) await vm.start();                  // replace any virtual machine that the last script wrecked
    if (m.quick) { postMessage({ going: true }); const slim = JSON.parse(py.globals.get("quick")(new Uint8Array(m.file), m.name, m.path || "", m.novm || "")); destroyVM(); if (guard()) postMessage({ slim }); return; }
    await rulesReady;
    if (!m.novm) await newChip();
    say("Taking the file apart"); postMessage({ going: true });
    let result;
    try { result = JSON.parse(py.globals.get("scan")(new Uint8Array(m.file), m.name, m.novm || "")); }
    finally { destroyVM(); }                 // finished, killed or crashed: the VM is gone, and everything that was in it
    if (!guard()) return;                    // no results from a scanner that can't be trusted
    const can = !result.checkup && py.runPython("len(malpeel.PROGS)") > 0;
    const auto = can && (m.wantDeep || result.score >= 60 || result.score >= 30 && result.size < 3e6);
    postMessage({ result, files: JSON.parse(py.globals.get("exports")()), can, auto });
    if (auto) await deepScan();
    if (!guard()) return;
    postMessage({ done: true });
  } catch (e) {
    if (!guard()) return;                    // a scan that fails may have been made to fail
    postMessage(m.quick ? { slim: { failed: lastLine(e) } } : { failed: lastLine(e) });
  }
}
self.onmessage = ({ data: m }) => { if (m.stop) { stop = true; return; } chain = chain.then(() => handle(m)); };          // only the page that made this worker can write to it, so there is no origin to check
