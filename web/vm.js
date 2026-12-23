// The sealed virtual machine: QuickJS compiled to WebAssembly. Code inside it can only reach the virtual world in
// vm-env.txt. It has its own memory, no network, no files, no page, and strict time and memory limits.
import { newQuickJSWASMModuleFromVariant, newVariant } from "quickjs-emscripten-core";
import base from "@jitl/quickjs-wasmfile-release-sync";
import env from "./vm-env.txt";

const pool = [];
let wasm;
export async function start(wasmBinary) {        // a few spares, because a script can wreck the machine it runs in
  wasm ??= wasmBinary;
  while (pool.length < 4) pool.push(await newQuickJSWASMModuleFromVariant(newVariant(base, { wasmBinary: wasm })));
}

export function run(scripts, page, seconds = 15) {
  if (!pool.length) return [["note", "The virtual machine was not available for this one"]];
  const rt = pool[0].newRuntime(), events = [], seen = new Set(), end = Date.now() + seconds * 1000;
  let late = false, wrecked = false;
  rt.setMemoryLimit(128 * 1024 * 1024);
  rt.setMaxStackSize(640 * 1024);
  rt.setInterruptHandler(() => (late = Date.now() > end));
  const vm = rt.newContext();
  const set = (n, h) => { vm.setProp(vm.global, n, h); h.dispose(); };
  const go = (code, name) => {                 // returns the error text, or ""
    const r = vm.evalCode(code, name);
    if (r.error) { let e = ""; try { const d = vm.dump(r.error); e = String(d?.name ? d.name + ": " + d.message : d); } catch {} r.error.dispose(); return e || "error"; }
    r.value.dispose(); return "";
  };
  const jobs = () => { for (let i = 0; i < 50; i++) { const r = rt.executePendingJobs(500); if (r.error) { r.error.dispose(); continue; } const n = r.value; if (!n) break; } };
  let missing = 0;
  const tough = (code, name) => {              // when a script needs something unknown, add a stand-in and go again
    for (;;) {
      const e = go(code, name), m = /ReferenceError: '?([\w$]+)'? is not defined/.exec(e);
      if (!m || late || ++missing > 40) return e;
      go(`__fake(${JSON.stringify(m[1])})`, "stand-in");
    }
  };
  try {
    set("__log", vm.newFunction("__log", (t, d) => {
      const e = [vm.getString(t), vm.getString(d)], k = e.join("\0");
      if (events.length < 400 && !seen.has(k)) { seen.add(k); events.push(e); }
    }));
    set("__page", vm.newString(JSON.stringify(page)));
    const bad = go(env, "world");
    if (bad) return [["error", "The virtual machine could not start: " + bad]];
    let failed = "";
    for (const s of scripts) { const e = tough(s, "script"); if (e && !/__quit/.test(e)) failed ||= e; jobs(); if (late) break; }
    for (let i = 0; i < 60 && !late; i++) {
      const e = tough("__drain(100)", "later"); jobs();
      const n = vm.evalCode("__drain(0)"); const left = n.error ? (n.error.dispose(), 0) : vm.getNumber(n.value); n.value?.dispose?.();
      if (!left && !e) break;
    }
    if (late) events.push(["kill", "lag"]);
    else if (/out of memory/i.test(failed)) events.push(["kill", "overload"]);
    else if (failed) events.push(["note", "A script stopped early: " + failed.slice(0, 200)]);
  } catch (e) { wrecked = true; events.push(["kill", "wrecked"], ["note", "The virtual run ended early: " + String(e.message || e).slice(0, 150)]); }
  finally { try { vm.dispose(); rt.dispose(); } catch { wrecked = true; } }
  if (wrecked) pool.shift();
  return events;
}

export function stop() { pool.length = 0; return pool.length; }      // nothing of the VM is kept between scans
