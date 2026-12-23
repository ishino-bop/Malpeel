// Compiles every rule file with the same engine the web page uses. Fixes a missing import, leaves out what still fails, and stops the build if too much is lost.
import { readFileSync, writeFileSync } from "node:fs";
const [file, dir] = process.argv.slice(2), d = JSON.parse(readFileSync(file, "utf8"));
const y = await import(new URL(dir + "/yara_x_js.js", "file://" + process.cwd() + "/"));
y.initSync({ module: readFileSync(dir + "/yara_x_js_bg.wasm") });
const good = {}, total = Object.keys(d.files).length, bad = [];
const tryOne = (n, t) => { const c = new y.Compiler(); for (const g of ["filename", "filepath", "extension", "filetype", "owner"]) c.defineGlobal(g, ""); try { c.newNamespace(n); c.addSource(t); c.build(); return ""; } catch (e) { return String(e.message || e); } finally { c.free?.(); } };
for (let [n, t] of Object.entries(d.files)) {
  let e = tryOne(n, t);
  for (let i = 0; i < 6 && e; i++) { const m = /module named `(\w+)`, but the `import/.exec(e); if (!m) break; t = `import "${m[1]}"\n${t}`; e = tryOne(n, t); }
  if (e) bad.push([n, e.split("\n")[0]]); else good[n] = t;
}
d.files = good;
console.log(`${Object.keys(good).length} of ${total} rule files work in the browser${bad.length ? ". Left out: " + bad.map((b) => b.join(" ")).join("; ").slice(0, 1500) : ""}`);
if (Object.keys(good).length < total * 0.9) { console.error("Too many rules fail. Something is wrong with the list or the engine."); process.exit(1); }
writeFileSync(file, JSON.stringify(d));
