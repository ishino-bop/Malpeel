// Runs the same Python scanner as the command line, inside this tab. Nothing is uploaded.
const base = self.MALPEEL_BASE, dated = self.MALPEEL_BUILD || "";
// The offline version has every file built in. It hands them over here instead of loading them from the site.
const own = self.MALPEEL_FILES;
const get = self.fetch.bind(self);         // malpeel's private key to its own files. The public door gets locked below
const load = (p) => own ? Promise.resolve(new Response(own[p])) : get(base + p + dated);
const bring = (p) => import(own ? URL.createObjectURL(new Blob([new TextDecoder().decode(own[p]).replaceAll("import.meta.url", JSON.stringify("https://offline.invalid/" + p))], { type: "text/javascript" })) : base + p + dated);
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
        if (i % 25 === 0) await pause();
      }
      if (kept.length === good.length) { rules = c.build(); ruleCount = good.reduce((n, f) => n + count(f[1]), 0); }
      good = kept;
    }
  } catch { rules = null; ruleCount = 0; }
}
function runRules(data, name) {
  const s = rules.scanner();
  try {
    s.setTimeoutMs(60000); s.setMaxMatchesPerPattern(1);
    s.setGlobal("filename", name); s.setGlobal("extension", name.includes(".") ? "." + name.split(".").pop().toLowerCase() : "");
    return JSON.stringify((s.scan(data).matches || []).filter((m) => !m.isPrivate).map((m) => [m.identifier, Object.fromEntries((m.metadata || []).map((x) => [x.identifier, x.value]))]));
  } finally { s.free(); }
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
  await Promise.all([loadGhidra(), loadSeven(), loadVM()]);
  py.registerJsModule("_sevenjs", { run: unpack });
  py.registerJsModule("_vmjs", { run: runVM });
  py.registerJsModule("_yarajs", { run: runRules });
  py.registerJsModule("_chipjs", { run: chipRun, on: chipOn });
  py.registerJsModule("_ghidrajs", { run: decompile });
  try {        // refreshed on a schedule by the website workflow
    const db = own ? await load("db.json") : await get(base + "db.json", { cache: "no-cache" });
    if (db.ok) py.FS.writeFile("/db.json", await db.text());
    const ab = await load("abilities.json");
    if (ab.ok) py.FS.writeFile("/abilities.json", await ab.text());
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
import malpeel, links, readcode, insight, formats, checkup, engines, abilities, deep, _ghidrajs, _sevenjs, _yarajs, _vmjs, _chipjs, virtual, unlock, hashlib, os
def seven(data, extra=()):
    r = _sevenjs.run(to_js(data), to_js(list(extra)))
    return [] if isinstance(r, str) else [(x[0], x[1], x[2]) if len(x) == 3 else (x[0], x[1].to_bytes()) for x in r]
def pick_first(names, room):
    L = json.loads(names)
    return json.dumps(formats.first([n for n, _ in L], room, lambda i: bytes(L[i][1])))
formats.SEVEN = seven
virtual.RUN = lambda scripts, page: json.loads(_vmjs.run(json.dumps(scripts), json.dumps(page)))
if os.path.exists("/db.json"):
    try: malpeel.load_db("/db.json")
    except ValueError: pass
if os.path.exists("/abilities.json"):
    try: abilities.load("/abilities.json")
    except (ValueError, KeyError): pass
_machine = unlock.in_page(_chipjs.run, to_js)
def _unlock(data, name, seconds):
    _chipjs.on(True)
    try: return _machine(data, name, seconds)
    finally: _chipjs.on(False)
unlock.RUN = _unlock
_MODS = (malpeel, links, readcode, insight, formats, checkup, engines, abilities, deep, virtual, unlock)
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
    return json.dumps({"verdict": r["verdict"], "score": r["score"], "label": r["label"], "sha256": r["sha256"], "why": r["why"][0]["reason"] if r["why"] else ""})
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
def db_info(): return json.dumps([malpeel.DB.get("updated"), len(malpeel.DB["hashes"]), len(malpeel.DB["addresses"])])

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
async function handle(m) {
  await ready;
  if (!py) return;
  try {
    if (breached) return;
    if (m.link) return postMessage({ link: JSON.parse(py.globals.get("link")(m.link)) });
    if (m.deep) { await deepScan(); if (guard()) postMessage({ done: true }); return; }
    if (!rules) { say("Loading expert detection rules, first scan only"); await rulesReady; }
    if (vm && !m.novm) await vm.start();                  // replace any virtual machine that the last script wrecked
    if (m.quick) { const slim = JSON.parse(py.globals.get("quick")(new Uint8Array(m.file), m.name, m.path || "", m.novm || "")); destroyVM(); if (guard()) postMessage({ slim }); return; }
    await rulesReady;
    if (!m.novm) await newChip();
    say("Taking the file apart");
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
self.onmessage = ({ data: m }) => { if (m.stop) { stop = true; return; } chain = chain.then(() => handle(m)); };
