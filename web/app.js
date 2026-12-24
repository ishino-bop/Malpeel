const $ = (id) => document.getElementById(id);
const LIMIT = 100 * 1024 * 1024;
// Guard: in some sandboxed preview contexts location.href is an opaque/blob origin and `new URL` throws.
// The offline build doesn't use base (it has its files built in), so a fallback is fine.
const base = (() => { try { return new URL("./", location.href).href; } catch { return (location.href || "").replace(/[^/]*$/, "") || "./"; } })();

const build = (/[?&](v=[0-9a-f]+)/.exec(import.meta.url) || ["", ""])[1];      // see tools/stamp.py
const dated = build ? "?" + build : "";

// A blob worker inherits this page's security policy, so it cannot send the file anywhere either.
const own = globalThis.MALPEEL_PACK ? await unpackOwn() : null;       // only the offline version has a pack
const js = (t) => URL.createObjectURL(new Blob([t], { type: "text/javascript" }));
const code = own
  ? `self.MALPEEL_BASE = ""; self.MALPEEL_BUILD = ""; self.onmessage = (e) => { self.MALPEEL_FILES = e.data.own; malpeelMain(); };\n${new TextDecoder().decode(own["worker-offline.js"])}`      // one piece: see tools/build_offline.py
  : `self.MALPEEL_BASE = ${JSON.stringify(base)}; self.MALPEEL_BUILD = ${JSON.stringify(dated)};
const held = [];
self.onmessage = (e) => held.push(e);
import(${JSON.stringify(base + "worker.js" + dated)}).then(() => held.forEach((e) => self.onmessage(e)));`;
async function unpackOwn() {           // [name length, size, name, bytes] repeated, gzipped, as base64 text
  const raw = await (await new Response(new Blob([Uint8Array.from(atob($("pack").textContent.trim()), (c) => c.charCodeAt(0))]).stream().pipeThrough(new DecompressionStream("gzip")))).arrayBuffer();
  $("pack").remove();
  const v = new DataView(raw), out = {};
  for (let i = 0; i < raw.byteLength;) {
    const n = v.getUint32(i), size = v.getUint32(i + 4), name = new TextDecoder().decode(new Uint8Array(raw, i + 8, n));
    out[name] = new Uint8Array(raw.slice(i + 8 + n, i + 8 + n + size)); i += 8 + n + size;
  }
  return out;
}
const BIG = 8 * 1024 * 1024;
let worker, busy = false, ready = false, waiting = null, last = null, heavy = false;
const status = (t) => { $("status").textContent = t; };

function boot() {
  worker = new Worker(URL.createObjectURL(new Blob([code], { type: "text/javascript" })), own ? {} : { type: "module" });   // browsers refuse module workers on pages opened from disk
  if (own) worker.postMessage({ own });
  const mine = worker;
  watch();
  worker.onmessage = ({ data: m }) => {
    if (mine !== worker) return;                // a late word from a scanner that was already replaced
    if (m.going) { clearTimeout(stall); started = true; again = 0; return; }           // from here on it works on the file, which may take long
    if (m.breach) return breach(m.breach);
    if (m.machine != null) { clearTimeout(machineTimer); if (m.machine) { status("Watching the program on a VM. This can take up to 2.5 minutes…"); machineTimer = setTimeout(() => breach("The VM would not stop when it was told to", "stuck"), MACHINE_LIMIT); } else status("Scanning what came out…"); }
    if (m.step && !(last && !ready)) status(m.step + "…");
    if (m.ready) {
      ready = true;
      if (!waiting && !job) status(last ? T("done") : T("ready"));
      if (waiting) { const f = waiting; waiting = null; scan(f, !!f.deep); }
    }
    if (m.fatal) status("The scanner could not load. Refresh the page. If that fails, try another browser. (" + m.fatal + ")");
    if (m.db) {
      const made = new Date(m.db[0]), age = Math.floor((Date.now() - made) / 864e5), old = !(age <= (own ? 30 : 3)), broken = m.db[3] || [];
      $("db").textContent = m.db[1]
        ? `Files are checked against ${m.db[1].toLocaleString()} known malware fingerprints and ${m.db[2].toLocaleString()} attack servers from public research labs. List refreshed ${isNaN(made) ? "at an unknown time" : made.toLocaleString()}. `
        : "This copy has no online threat list yet, so it only knows the malware built into it. ";
      const warn = (m.db[1] && old ? `This list is ${isNaN(made) ? "of unknown age" : age + " days old"}, so newer malware can be missed. ${own ? "Download a new copy." : "Refresh the page, and check the address is ishino-bop.github.io/Malpeel."} ` : "") + (broken.length ? `Part of the threat list could not be read (${broken.join(", ")}), so scans are weaker than normal. ` : "");
      if (warn) $("db").append(el("strong", warn));
    }
    if (m.db?.[1]) { const a = el("a", "Sources and research labs"); a.href = "licenses/THIRD-PARTY.txt"; if (own) a.href = URL.createObjectURL(new Blob([own["licenses/THIRD-PARTY.txt"]], { type: "text/plain" })); a.rel = "noopener noreferrer"; a.target = "_blank"; $("db").append(a); }
    if (m.rules != null) $("rules").textContent = m.rules ? `${m.rules.toLocaleString()} expert detection rules are loaded.` : "The expert detection rules could not be loaded, so scans are weaker than normal. Refresh the page to try again.";
    if (m.link) return showLink(m.link);
    if (m.slim) return nextInFolder(m.slim);
    if (m.deepAt) deepProgress(...m.deepAt);
    if (m.deep) showDeep(m.deep, m.stopped);
    if (m.result) (m.result.checkup ? showCheckup : show)(m.result, m.files, m.can, m.auto);
    if (m.failed) { busy = false; job = null; status("Could not scan this file: " + m.failed); }
    if (m.done || m.failed) refresh();
    if (m.done) { busy = false; job = null; status(T("done")); }
    if (!started && (m.rules != null || m.ready || m.step || m.alive)) watch();
    if (m.rules != null && !busy || m.done || m.failed || m.fatal) clearTimeout(stall);
  };
  worker.onerror = (e) => { busy = false; status("The scanner stopped. Refresh the page and try again. " + (e.message || "")); };
}

// ---------- a scanner that goes silent before it even starts on the file is replaced ----------
const SILENT = globalThis.MALPEEL_TEST_SILENT || 120000;
let stall = 0, again = 0, started = false;
function watch() { started = false; clearTimeout(stall); stall = setTimeout(stuck, SILENT); }
function stuck() {
  worker.terminate(); ready = false;
  if (again++) { busy = false; job = waiting = null; if (list) list.stop = true; return status("The scanner could not start in this browser. Refresh the page, or try another browser."); }
  boot();
  if (job) { status(T("working")); sendJob(); }
}

// ---------- breach guard ----------
const MACHINE_LIMIT = globalThis.MALPEEL_TEST_LIMIT || 200000;     // the VM stops itself after 150 seconds
let machineTimer = 0;
let job = null;                // the file being scanned, so the rest of its scan can finish after the VM is killed
function breach(what, kind = "breach") {
  const early = !ready && !job;          // before any file was opened: something is wrong with this copy, so don't start it again and again
  // end the worker first. Everything it held, the file included, goes with it
  clearTimeout(machineTimer);
  worker.terminate();            // this destroys the VM and everything in it at once
  if (job && !job.novm) {        // first alarm for this file: a fresh scanner finishes the rest without a VM
    job.novm = kind + "|" + what; ready = false;
    boot(); status(T("vm_rest"));
    return sendJob();
  }
  job = null;                    // the alarm went off again without a VM: this scanner can't be trusted with the file at all
  busy = ready = heavy = false; waiting = last = map = list = null;
  $("report").hidden = $("tldr").hidden = true; $("folder").hidden = true;
  for (const id of ["details", "deepout", "hits", "sealedlist", "virtuallist"]) $(id).replaceChildren();
  $("pick").value = ""; $("droptext").textContent = "Drop another file";
  $("breachwhat").textContent = what + ".";
  $("breach").hidden = false; scrollTo({ top: 0 });
  if (early) return status("This copy of malpeel stopped itself while loading. Get a fresh copy.");
  boot();
}

async function sendJob() {
  const j = job;
  watch();
  try { const buf = await j.file.arrayBuffer(); if (job === j) worker.postMessage({ file: buf, name: j.file.name, path: j.path, quick: j.quick, novm: j.novm, wantDeep: j.deep, hunt }, [buf]); }
  catch { job = null; busy = false; status("Your computer would not let the page read that file again."); }
}
$("cancel").onclick = () => { job = null; again = 0; clearTimeout(machineTimer); clearTimeout(stall); worker.terminate(); busy = ready = heavy = false; waiting = null; if (list) { list.stop = true; $("folderstop").hidden = true; } $("deepbox").hidden = true; $("cancel").hidden = true; boot(); };
setInterval(() => { $("cancel").hidden = !busy; }, 500);

function refresh() {           // big files leave a lot of memory behind, so start a clean worker
  if (!heavy) return;
  heavy = false; ready = false;
  worker.terminate();
  boot();
}

// ---------- links ----------
$("linkform").onsubmit = (e) => { e.preventDefault(); const u = $("link").value.trim(); if (!u) return; if (!ready || busy) return void ($("linkout").textContent = "One moment, the scanner is busy. Try again shortly."); worker.postMessage({ link: u }); };
function showLink(c) {
  const [cls, title] = c.verdict === "NOT ON THE LISTS" ? ["", T("notlisted")] : WORDS[c.verdict] || ["warn", T("notlink")], out = $("linkout"), u = el("ul");
  u.append(...c.why.map(([, w]) => el("li", w)));
  out.className = cls;
  const host = (c.host || "").replace(/[^\w.-]/g, ""), look = el("p");
  const more = c.hash ? [["VirusTotal", "https://www.virustotal.com/gui/file/" + c.hash], ...(c.hash.length === 64 ? [["MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=sha256%3A" + c.hash]] : [])] : c.ip ? [["VirusTotal", "https://www.virustotal.com/gui/ip-address/" + c.ip], ["AbuseIPDB", "https://www.abuseipdb.com/check/" + c.ip]] : null;
  if (host || more) for (const [n, u] of more || [["urlscan.io", "https://urlscan.io/domain/" + host], ["VirusTotal", "https://www.virustotal.com/gui/domain/" + host], ["Google Safe Browsing", "https://transparencyreport.google.com/safe-browsing/search?url=" + host]]) { const a = el("a", n); a.href = u; a.target = "_blank"; a.rel = "noopener noreferrer"; look.append(a, " "); }
  out.replaceChildren(el("b", title), ...(c.owner ? [el("p", `This link really belongs to ${c.owner}. malpeel did not visit it.`)] : []), u, ...(cls === "clear" ? [el("p", "That is not proof it is safe. Type the address of important sites yourself instead of using links.")] : []), ...(c.verdict === "NOT ON THE LISTS" ? [el("p", T("notlisted_tip"))] : []), ...(host || more ? [el("p", T("others")), look] : []));
}

$("pageform").onsubmit = (e) => { e.preventDefault(); const t = $("pagesource").value; if (t.trim().length < 20) return void ($("pagesource").focus()); scan(new File([t], "pasted-page.html", { type: "text/html" })); scrollTo({ top: 0 }); };

// ---------- hunting for a visitor's own list ----------
let hunt = "";
const huntSize = () => new Set(hunt.split("\n").map((l) => l.trim()).filter((l) => l.length > 3 && !/^[#;]/.test(l))).size;
$("huntform").onsubmit = (e) => { e.preventDefault(); hunt = $("huntlist").value.slice(0, 2e6); $("huntsays").textContent = huntSize() ? T("hunt_on").replace("{n}", huntSize().toLocaleString()) : T("hunt_off"); };
$("huntclear").onclick = () => { hunt = $("huntlist").value = ""; $("huntsays").textContent = T("hunt_off"); };

// ---------- light and dark ----------
const theme = (t) => { document.documentElement.dataset.theme = t; $("dark").textContent = t === "dark" ? "Light mode" : "Dark mode"; $("dark").setAttribute("aria-pressed", t === "dark"); };
let saved = ""; try { saved = localStorage.getItem("malpeel-theme") || ""; } catch {}
theme(saved || "light");
$("dark").onclick = () => { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; theme(t); try { localStorage.setItem("malpeel-theme", t); } catch {} if (map) strip(map); };

// ---------- another site must not wear malpeel as a mask ----------
if (!own && window.top !== window.self) {
  const a = el2("a", "Open malpeel at its own address"); a.href = base; a.target = "_blank"; a.rel = "noopener noreferrer";
  document.body.replaceChildren(el2("p", "This page is showing malpeel inside another website, so malpeel turned itself off here."), a);
  throw Error("malpeel does not run inside other websites");
}
function el2(tag, text) { const e = document.createElement(tag); e.textContent = text; return e; }

// ---------- language ----------
const T = (k) => globalThis.I18N.t(k);
let savedLang = ""; try { savedLang = localStorage.getItem("malpeel-lang") || ""; } catch {}
I18N.pickLang(savedLang);
const picker = $("langpick");
for (const [code, name] of Object.entries(I18N.LANGS)) { const o = document.createElement("option"); o.textContent = name; o.value = code; picker.append(o); }
picker.value = I18N.cur();
function applyLang() {
  for (const n of document.querySelectorAll("[data-i18n]")) { const x = T(n.dataset.i18n); if (x !== n.dataset.i18n) n.textContent = x; }
  drawGuide(); drawMalware();
  $("dark").textContent = document.documentElement.dataset.theme === "dark" ? T("light") : T("dark");
  if (!busy && ready) status(last ? T("done") : T("ready"));
  if (!$("drop").classList.contains("small")) $("droptext").textContent = T("drop");
  if (last && last.kind === "show") {      // draw the results again in the new language, and keep the code check
    const deep = last.deep;
    show(last.r, last.files, last.can, last.auto && busy);
    if (deep) { last.deep = deep; $("deepgo").hidden = true; showDeep(...deep); }
  }
}
// ---------- how to protect yourself ----------
function drawGuide() {
  const G = I18N.guide(), mk = (t, x) => { const e = document.createElement(t); if (x) e.textContent = x; return e; };
  $("guidebody").replaceChildren(mk("h1", G.title), mk("p", G.lead), ...G.parts.map(([h, list, open]) => { const d = mk("details"), u = mk("ul"); d.open = !!open; u.append(...list.map((x) => { const li = mk("li"), k = x.indexOf(". "); li.append(mk("b", x.slice(0, k + 1)), " " + x.slice(k + 2)); return li; })); d.append(mk("summary", h), u); return d; }), mk("p", G.checked));
}
function drawMalware() {
  const M = MALWARE[I18N.cur()] || MALWARE.en, mk = (t, x) => { const e = document.createElement(t); if (x) e.textContent = x; return e; };
  const list = (tag, L) => { const u = mk(tag); u.append(...L.map((x) => mk("li", x))); return u; };
  const box = ([h, L], tag) => { const d = mk("div"); d.className = "first"; d.append(mk("h2", h), list(tag, L)); return d; };
  const was = new Set([...document.querySelectorAll("#malwarebody details[open]")].map((d) => d.id));      // a language change keeps them open
  const how = mk("details"); how.id = "malware-reinstall"; how.open = was.has(how.id); how.append(mk("summary", M.os.how[0]), list("ul", M.os.how[1]));
  $("malwarebody").replaceChildren(mk("h1", M.title), mk("p", M.lead), box(M.never, "ul"), box(M.first, "ol"), how, ...M.list.map(([id, name, is, signs, steps, others, enough]) => {
    const d = mk("details"); d.id = "malware-" + id; d.open = was.has(d.id);
    const [need, why] = M.os.list[id], os = mk("p", why + " "), to = mk("a", M.os.how[0]); os.className = "reinstall " + need;
    if (need !== "no") { to.href = "#malware-reinstall"; os.append(to); }
    d.append(mk("summary", name), mk("p", is), mk("h3", M.os.q), os, mk("h3", M.h.signs), mk("p", signs), mk("h3", M.h.steps), list("ol", steps), mk("h3", M.h.others), mk("p", others), mk("h3", M.h.enough), mk("p", enough));
    return d;
  }), mk("p", M.checked));
}
const kindName = (k) => ((MALWARE[I18N.cur()] || MALWARE.en).list.find((x) => x[0] === k) || [k, k])[1];
function route() {
  const h = location.hash, m = /^#malware(-[a-z]+)?$/.test(h), g = h === "#protect", away = m || g;
  $("guide").hidden = !g; $("malware").hidden = !m; $("home").hidden = away; document.querySelector("header > h1").hidden = away; for (const p of document.querySelectorAll("header > p")) p.hidden = away; $("toguide").hidden = away;
  const one = m && h.length > 9 && $(h.slice(1));
  if (one) { one.open = true; one.scrollIntoView(); } else if (away) scrollTo({ top: 0 });
}
addEventListener("hashchange", route);
picker.onchange = () => { I18N.setLang(picker.value); try { localStorage.setItem("malpeel-lang", picker.value); } catch {} applyLang(); };
applyLang(); route();        // the pages must exist before a link can open one of them


// ---------- deep scan ----------
function deepProgress(done, all, left) {
  $("deepbar").max = all; $("deepbar").value = done;
  const s = Math.round(left / 1000);
  $("deepat").textContent = Number.isNaN(left) ? "Starting" : `Read ${done.toLocaleString()} of ${all.toLocaleString()} functions. About ${s > 90 ? Math.round(s / 60) + " minutes" : s + " seconds"} left.`;
}
let lastFile = null;
$("deepgo").onclick = () => { if (busy || !lastFile) return; $("deepgo").hidden = true; scan(lastFile, true); };      // the VM from the first scan is gone, so this starts over with a new one
$("deepstop").onclick = () => { $("deepstop").disabled = true; worker.postMessage({ stop: true }); };
function showDeep(d, stopped) {
  last.deep = [d, stopped];
  drawEngines(last.r, d);
  $("deepbox").hidden = true;
  const out = $("deepout"), nodes = [];
  for (const p of d.programs) {
    if (d.programs.length > 1) nodes.push(el("h3", p.name));
    nodes.push(el("p", `Checked ${p.lines.toLocaleString()} lines of code in ${p.read.toLocaleString()} of ${p.functions.toLocaleString()} functions. ${p.bad} dangerous, ${p.warn} to be careful with, ${p.info} for information.${p.left ? ` Stopped with ${p.left.toLocaleString()} functions left.` : ""}`));
    if (p.wrapped && p.unlocked) nodes.push(el("p", "This is only the outer wrapper. It unlocked itself on the VM, and the program that was hidden inside is checked separately here.", "promise"));
    else if (p.wrapped) { const w = el("p", null, "promise"); w.append(el("b", "This program is packed, so only its outer wrapper could be read."), " The real code is locked inside. A short or clean list here is not good news. Unless you trust where it came from, treat it as unsafe."); nodes.push(w); }
    if (!p.items.length) nodes.push(el("p", "Nothing notable was found in the code."));
    for (const s of d.sections) {
      const rows = p.items.filter((x) => x.section === s);
      if (!rows.length) continue;
      const u = el("ul", null, "rows");
      u.append(...rows.map((x) => {
        const li = el("li");
        li.append(el("span", { bad: "Dangerous", warn: "Careful", info: "Info" }[x.level], "s " + (x.level === "info" ? "skipped" : x.level)), el("b", x.what), el("code", x.shown, "d"), el("small", `${x.function}${x.line ? ", line " + x.line : ""}`, "d"));
        return li;
      }));
      nodes.push(el("h3", `${s} (${rows.length})`), u);
    }
    if (p.actions.length) nodes.push(fold(`Function by function (${p.actions.length})`, p.actions.map((f) => `${f.name}  ${f.does.join(", ")}`).join("\n")));
    if (p.texts.length) nodes.push(fold(`All text the code uses (${p.texts.length})`, p.texts.map(([t, w]) => `${t}   (${w})`).join("\n")));
  }
  for (const s of d.skipped) nodes.push(el("p", "Could not read " + s));
  const row = el("p", null, "actions"), stem = last.r.sha256.slice(0, 16);
  for (const [t, end, body] of [["Save code check report", ".code-check.md", d.report]]) { const b = el("button", t); b.onclick = () => save(stem + end, body); row.append(b); }
  out.replaceChildren(...nodes, row);
}
function fold(title, body) { const d = el("details"); d.append(el("summary", title), el("pre", body)); return d; }

// ---------- whole folders ----------
let list = null;
const RANK = { "KNOWN MALWARE": 0, "HIGHLY SUSPICIOUS": 1, "SUSPICIOUS": 2, "NOT FULLY CHECKED": 3 };
function scanMany(files) {
  if (busy) return;
  if (!ready) { waiting = files; return status("Got it. Scanning starts when the scanner has loaded."); }
  busy = true;
  list = { files, at: -1, hits: [], failed: 0, used: 0, big: 0, stop: false };
  $("report").hidden = $("tldr").hidden = true; $("folder").hidden = false; $("hits").replaceChildren(); $("hitsnone").hidden = true; $("folderstop").hidden = false; $("savelist").hidden = true;
  $("droptext").textContent = `${files.length.toLocaleString()} files`; $("drop").classList.add("small");
  nextInFolder();
}
async function nextInFolder(r) {
  const L = list, now = L.files[L.at];
  if (r?.failed) L.failed++;
  else if (r && (RANK[r.verdict] != null || r.hunt?.length)) {
    if (r.hunt?.length) r.why = `${T("hunt_hit")}: ${r.hunt.slice(0, 5).map((h) => h[1]).join(", ")}` + (r.why ? `. ${r.why}` : "");
    L.hits.push({ ...r, path: now.path }); L.hits.sort((a, b) => (RANK[a.verdict] ?? 4) - (RANK[b.verdict] ?? 4) || b.score - a.score);
    const [cls, title] = WORDS[r.verdict], li = el("li"), b = el("button", now.path, "link"), f = now.file;
    b.onclick = () => { if (!busy) { scan(f); scrollTo({ top: 0 }); } };
    li.dataset.rank = (RANK[r.verdict] ?? 4) * 1000 - r.score;
    li.append(el("span", title, "s " + cls), b, el("span", r.why, "d"));
    const after = [...$("hits").children].find((x) => +x.dataset.rank > +li.dataset.rank);
    $("hits").insertBefore(li, after || null);
  }
  while (++L.at < L.files.length && !L.stop) {
    const { file } = L.files[L.at];
    if (file.size > LIMIT) { L.big++; continue; }
    if (!file.size) continue;
    let buf;
    try { buf = await file.arrayBuffer(); } catch { L.failed++; continue; }
    $("folderat").textContent = `Scanned ${L.at.toLocaleString()} of ${L.files.length.toLocaleString()}. ${L.hits.length} to look at.`;
    $("folderbar").max = L.files.length; $("folderbar").value = L.at;
    if ((L.used += buf.byteLength) > 150e6) { L.used = 0; ready = false; worker.terminate(); boot(); }   // free the memory
    job = { file, path: L.files[L.at].path, quick: true };
    watch();
    worker.postMessage({ quick: true, file: buf, name: file.name, path: L.files[L.at].path, hunt }, [buf]);
    return;
  }
  busy = false; job = null;
  const n = Math.min(L.at, L.files.length);
  $("folderat").textContent = `${L.stop ? "Stopped. " : ""}Scanned ${(n - L.big - L.failed).toLocaleString()} files. ${L.hits.length} to look at.` + (L.big ? ` ${L.big} over 100 MB were skipped.` : "") + (L.failed ? ` ${L.failed} could not be read. Antivirus may be blocking them.` : "");
  $("folderbar").value = $("folderbar").max; $("folderstop").hidden = true; $("hitsnone").hidden = L.hits.length > 0; $("savelist").hidden = !L.hits.length;
  status("Done. Drop another file or folder to scan it.");
}
$("folderstop").onclick = () => { if (list) list.stop = true; };
$("savelist").onclick = () => save("malpeel-folder.csv", "result,score,file,sha256,reason\n" + list.hits.map((h) => [h.verdict, h.score, h.path, h.sha256, h.why].map((x) => `"${String(x).replace(/^[=+@-]/, "'$&").replaceAll('"', '""')}"`).join(",")).join("\n"));
async function collect(entries) {
  const out = [], walk = async (e, p) => {
    if (out.length >= 50000) return;
    if (e.isFile) { try { out.push({ path: p + e.name, file: await new Promise((a, b) => e.file(a, b)) }); } catch {} }
    else if (e.isDirectory) { const r = e.createReader(); for (;;) { const part = await new Promise((a) => r.readEntries(a, () => a([]))); if (!part.length) break; for (const x of part) await walk(x, p + e.name + "/"); } }
  };
  for (const e of entries) await walk(e, "");
  return out;
}

async function scan(file, deep = false) {
  if (Array.isArray(file)) return scanMany(file);
  if (busy) return;
  if (!ready) { waiting = file; waiting.deep = deep; return status("Got it. Scanning starts when the scanner has loaded."); }
  if (file.size > LIMIT) return status("That file is over 100 MB. Use the command line version for big files.");
  busy = true;
  heavy = file.size > BIG;
  $("breach").hidden = true;
  $("report").hidden = $("tldr").hidden = true;
  $("details").replaceChildren();
  let buf;
  try { buf = await file.arrayBuffer(); }
  catch { busy = false; return status("Your computer would not let the page read that file. Antivirus may have blocked it, or it may be a folder."); }
  $("droptext").textContent = file.name;
  $("drop").classList.add("small");
  status(T("working"));
  map = new Uint8Array(buf.slice(0)); if (map.length > 20e6) map = null;
  strip(new Uint8Array(buf));
  job = { file, deep }; lastFile = file;
  watch();
  worker.postMessage({ file: buf, name: file.name, wantDeep: deep, hunt }, [buf]);
  $("folder").classList.toggle("after", !$("folder").hidden);
}

let map = null;
function strip(b) {            // entropy of each slice, drawn as an X-ray of the file
  const css = getComputedStyle(document.documentElement), c = $("strip"), g = c.getContext("2d"), n = Math.min(300, Math.max(1, Math.ceil(b.length / 256)));
  g.clearRect(0, 0, c.width, c.height);
  for (let i = 0; i < n; i++) {
    const a = Math.floor(i * b.length / n), z = Math.min(Math.floor((i + 1) * b.length / n), a + 65536), h = new Uint32Array(256);
    if (z <= a) continue;
    for (let j = a; j < z; j++) h[b[j]]++;
    let e = 0;
    for (const v of h) if (v) e -= v / (z - a) * Math.log2(v / (z - a));
    const f = e / Math.min(8, Math.log2(Math.max(2, z - a)));
    g.fillStyle = f > .93 ? css.getPropertyValue("--high") : f > .45 ? css.getPropertyValue("--mid") : css.getPropertyValue("--low");
    const t = Math.max(3, f * c.height), x = Math.floor(i * c.width / n);
    g.fillRect(x, c.height - t, Math.ceil(c.width / n), t);
  }
}

const el = (tag, text, cls) => { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; };
function addDetail(title, body) {
  const d = el("details");
  d.append(el("summary", title), el("pre", body));
  $("details").append(d);
}

const WORDS = {
  "KNOWN MALWARE": ["bad", "Known malware", "Delete it. If it was ever run, change your passwords from another device, then reinstall that computer's operating system."],
  "HIGHLY SUSPICIOUS": ["bad", "Highly suspicious", "Don't run this. Delete it unless you are sure what it is."],
  "SUSPICIOUS": ["warn", "Suspicious", "Some legitimate programs look like this too. Check the reasons and the lookups below."],
  "NOT FULLY CHECKED": ["warn", "Not fully checked", "Parts of this file could not be opened, so malpeel can't say it looks clean."],
  "NOTHING OBVIOUS": ["clear", "Nothing obvious", "That is not the same as safe. Check the lookups below before you run it."],
};
const LABEL = { bad: "Flagged", warn: "Caution", clear: "Clear", skipped: "Skipped" };

// ---------- one line per engine, like the vendors on VirusTotal ----------
function drawEngines(r, deep) {
  const L = (r.engines || []).filter((e) => e.state !== "skipped").map((e) => ({ ...e }));
  if (deep) {
    const P = deep.programs, bad = P.reduce((n, p) => n + p.bad, 0), warn = P.reduce((n, p) => n + p.warn, 0);
    if (P.length) L.push({ engine: "Ghidra", about: "Reads the program's code line by line", state: bad ? "bad" : "clear", detail: `${P.reduce((n, p) => n + p.lines, 0).toLocaleString()} lines read. ${bad} dangerous, ${warn} to be careful with.` });
  }
  const flagged = L.filter((e) => e.state === "bad" || e.state === "warn").length, order = ["bad", "warn", "cut", "info", "clear"];
  L.sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
  $("engines").hidden = !L.length;
  $("enginescore").textContent = `${flagged} / ${L.length}`; $("enginescore").className = flagged ? (L.some((e) => e.state === "bad") ? "bad" : "warn") : "clear";
  $("enginecount").textContent = T("eng_count").replace("{a}", flagged).replace("{b}", L.length);
  $("enginelist").replaceChildren(...L.map((e) => { const li = el("li"); li.append(el("span", T("eng_" + e.state), "s " + ({ info: "skipped", cut: "warn" }[e.state] || e.state)), el("b", e.engine), el("span", e.detail || e.about, "d")); return li; }));
}

// ---------- the lab report: every block is always shown ----------
function drawLab(r) {
  const L = r.lab; $("lab").hidden = !L; if (!L) return;
  const e = L.exam, none = () => el("span", T("none"), "none");
  $("labexam").replaceChildren(...[["ex_ran", e.ran ? T("yes") : T("ex_read")], ["ex_calls", e.calls ? e.calls.toLocaleString() : null], ["ex_parts", e.parts.toLocaleString()], ["ex_engines", `${e.engines[0]} / ${e.engines[1]}`], ["ex_killed", e.killed ? T("yes") + ". " + e.killed : T("no")], ["ex_missed", String(e.missed)]].flatMap(([k, v]) => { const d = el("dd"); d.append(v == null ? none() : v); return [el("dt", T(k)), d]; }));
  $("labblocks").replaceChildren(...L.blocks.map((b, i) => {
    const s = el("section"), h = el("h3", `${i + 1}. ${T("lab_" + b.id)}`);
    s.append(h);
    if (!b.rows.length) { s.className = "empty"; s.append(none()); return s; }
    const rows = b.rows.map((x) => {
      const li = el("li", null, x.level === "bad" || x.level === "warn" ? x.level : "");
      if (b.id === "kind") { const k = L.kinds.find((k) => k.why === x.detail) || {}, a = el("a", kindName(k.kind)); a.href = "#malware-" + k.kind; const w = el("b"); w.append(a); li.append(w); }
      else if (b.id === "attack") { const a = el("a", x.what), w = el("b"); a.href = "https://attack.mitre.org/techniques/" + x.what.split(" ")[0].replace(".", "/") + "/"; a.target = "_blank"; a.rel = "noopener noreferrer"; w.append(a); li.append(w); }
      else li.append(el("b", x.what));
      if (x.detail) li.append(x.detail === T("none") || x.detail === "Not Identified" ? none() : el("code", x.detail));
      if (x.how !== "file" || x.src) li.append(el("small", T("how_" + x.how) + (x.src ? `, ${T("inside")} ${x.src}` : "")));
      return li;
    });
    const some = b.id === "id" ? 40 : 6, u = el("ul"); u.append(...rows.slice(0, some)); s.append(u);
    if (rows.length > some) { const d = el("details"), v = el("ul"); v.append(...rows.slice(some)); d.append(el("summary", T("more").replace("{n}", rows.length - some + b.more)), v); s.append(d); }
    return s;
  }));
  $("labusual").textContent = e.usual ? T("lab_usual").replace("{n}", e.usual) : "";
}
function glance(r) {                 // the short answers, under the plain-English summary
  const d = el("dl", null, "glance");
  for (const [q, { list, more }] of r.lab.glance) {
    const v = el("dd");
    if (!list.length) v.append(el("span", T("none"), "none"));
    else if (q === "kind") list.forEach((k, i) => { const a = el("a", kindName(k)); a.href = "#malware-" + k; v.append(...(i ? [", "] : []), a); });
    else { const u = el("ul"); u.append(...list.map((x) => el("li", x)), ...(more ? [el("li", T("plus").replace("{n}", more), "none")] : [])); v.append(u); }
    d.append(el("dt", T("g_" + q)), v);
  }
  return d;
}

function inner(r) { return [r, ...(r.layers || []), ...(r.contents || [])].flatMap((x, i) => i ? inner(x) : [x]); }

function rows(id, list, make) {
  $(id).hidden = !list.length;
  $(id + "list").replaceChildren(...list.map(make));
}
function layer(x) {
  const li = el("li"), bad = x.score >= 60;
  li.append(el("b", x.how), el("span", `${x.label[0].toUpperCase() + x.label.slice(1)}, ${x.size.toLocaleString()} bytes. `), el("span", WORDS[x.verdict][1], "s " + WORDS[x.verdict][0]));
  const inner = [...(x.layers || []), ...(x.contents || []).filter((c) => c.sha256)];
  if (inner.length) { const u = el("ol"); u.append(...inner.map((y) => layer({ how: y.how || y.name, ...y }))); li.append(u); }
  return li;
}

function steps(all) {
  $("steps").replaceChildren(...Object.entries(all).flatMap(([head, list]) => {
    const o = el("ol"); o.append(...list.map((t) => el("li", t))); return [el("h3", head), o];
  }));
}
function mode(checkup) {               // the same page area shows a file scan or a checkup
  for (const e of document.querySelectorAll(".scan")) e.hidden = checkup;
  for (const e of document.querySelectorAll(".check")) e.hidden = !checkup;
}
const everything = (x) => [x, ...(x.layers || []), ...(x.contents || [])].flatMap((y, i) => i ? everything(y) : [y]);

const CHECKED = {
  "SIGNS OF INFECTION": ["bad", "Signs of infection", "At least one thing here is a strong warning sign. It isn't proof, but act on it."],
  "WORTH A LOOK": ["warn", "Worth a look", "Nothing here is clearly malware. Many of these have an ordinary explanation."],
  "NOTHING OBVIOUS": ["clear", "Nothing obvious", "Good sign, but not proof. Some malware hides from checks like this."],
  "INCOMPLETE": ["warn", "The report is cut short", "Run the checkup again and wait for it to say Done."],
};
const SIGN = { bad: "Bad sign", warn: "Look", info: "For info" };
function showCheckup(r, files) {
  $("tldr").hidden = true;
  last = { r: { sha256: "malpeel-checkup" }, files };
  mode(true); $("stepsbox").hidden = false;
  const [cls, title, advice] = CHECKED[r.verdict], v = $("verdict");
  v.className = cls;
  v.replaceChildren(el("b", title), el("p", advice), el("p", `${r.info.system || r.os}, checked ${(r.info.when || "").replace("T", " at ")}.`));
  if (!r.admin) v.append(el("p", "It ran without administrator rights, so some places could not be checked."));
  steps(r.steps);
  $("found").replaceChildren(...r.findings.map((f) => {
    const li = el("li");
    li.append(el("span", SIGN[f.level], "s " + (f.level === "info" ? "skipped" : f.level)), el("b", f.title), el("span", f.why, "d"));
    if (f.detail) li.append(el("code", f.detail, "d"));
    return li;
  }));
  $("foundnone").hidden = r.findings.length > 0;
  $("report").hidden = false;
}

function show(r, files, can, auto) {
  last = { r, files, can, auto, kind: "show" };
  mode(false);
  $("deep").hidden = !can;
  $("deepout").replaceChildren();
  $("deepbox").hidden = !auto; $("deepgo").hidden = auto;
  $("deepwhy").textContent = auto ? "This file looks risky, so malpeel is reading every line it can. It can take a few minutes. You can stop early and keep what it has found." : "Reads the program's code line by line and explains what it does. Slow but thorough.";
  $("deepstop").disabled = false; deepProgress(0, 1, NaN);
  const [cls, title, advice] = WORDS[r.verdict], v = $("verdict");
  v.className = cls;
  v.replaceChildren(el("b", title), el("p", advice), el("p", `This is ${r.label}, ${r.size.toLocaleString()} bytes.`));
  for (const m of r.family_matches) v.append(el("p", `${m.family}, ${m.strength} match. ${m.about}`));
  drawEngines(r); drawLab(r);
  $("filedetails").hidden = !(r.details || []).length;
  $("signer").hidden = !r.signed_by; $("signer").className = "promise"; $("signer").textContent = r.signed_by ? T("signer").replace("{name}", r.signed_by) : "";
  $("filedetailslist").replaceChildren(...(r.details || []).map(([t, L], i) => { const d = el("details"), l = el("dl", null, "glance"); d.open = !i; for (const [k, v] of L) l.append(el("dt", k || "\u00a0"), el("dd", v)); d.append(el("summary", t), l); return d; }));
  const seen = new Set(), sig = inner(r).flatMap((x) => x.sigma || []).filter((h) => !seen.has(h.id) && seen.add(h.id));
  rows("sigma", sig, (h) => { const li = el("li"); li.append(el("span", T("lv_" + h.level), "s " + (h.level === "medium" ? "warn" : "bad")), el("b", h.title)); if (h.saw && h.saw !== "script text") li.append(el("code", h.saw.replace(/http/gi, "hxxp"), "d")); li.append(el("small", T(h.sure ? "sg_sure" : "sg_text") + " " + T("sg_by") + " " + h.author, "d")); return li; });
  const known = new Set(), net = inner(r).flatMap((x) => x.network || []).filter((h) => !known.has(h.id) && known.add(h.id));
  rows("network", net, (h) => { const li = el("li"); li.append(el("span", T("lv_" + h.level), "s " + (h.level === "medium" ? "warn" : "bad")), el("b", h.title), el("code", h.saw.replace(/http/gi, "hxxp").replace(/\./g, "[.]"), "d"), el("small", `${T("nw_rule")} ${h.id}`, "d")); return li; });
  $("missedlink").href = "https://github.com/Ishino-bop/Malpeel/issues/new?" + new URLSearchParams({ template: "wrong-result.yml", title: `Wrong result: ${r.sha256.slice(0, 16)}`, sha: r.sha256, verdict: `${r.verdict}, score ${r.score}/100, ${r.label}`, expected: `VirusTotal page: https://www.virustotal.com/gui/file/${r.sha256}\nEngines that flag it there: ` });
  const ran = r.checks.filter((c) => c.state !== "skipped"), hit = ran.filter((c) => c.state !== "clear");
  $("count").textContent = `${hit.length} of ${ran.length} raised a flag. These are malpeel's own checks, not antivirus brands.`;
  $("checks").replaceChildren(...ran.map((c) => {
    const li = el("li");
    li.append(el("span", LABEL[c.state], "s " + c.state), el("b", c.check), el("span", c.detail, "d"));
    return li;
  }));
  steps(r.advice); $("stepsbox").hidden = !!r.tldr;
  const places = [...new Set(r.forecast.map((f) => f.where))];
  rows("goes", places, (p) => {
    const d = el("div"), u = el("ul");
    u.append(...r.forecast.filter((f) => f.where === p).map((f) => { const li = el("li"); li.append(el("span", f.what), el("small", f.basis)); return li; }));
    d.append(el("h3", p), u); return d;
  });
  const RATE = { bad: ["Unsafe", "bad"], warn: ["Careful", "warn"], unknown: ["Unknown", "skipped"], known: ["Known name", "clear"], info: ["Info", "skipped"], clear: ["Good", "clear"] };
  const line = (level, title, detail, note) => { const li = el("li"), [t, c] = RATE[level]; li.append(el("span", t, "s " + c), title.address ? el("code", title.address, "a") : el("b", title)); if (detail) li.append(el("code", detail, "d")); if (note) li.append(el("span", note, "d")); return li; };
  // ----- plain-English TLDR, on top for everyone -----
  const t = r.tldr;
  if (t) {
    const cls = t.safe ? "clear" : ["careful", "partial"].includes(t.state_key) ? "warn" : "bad";
    $("tldr").className = "scan tldr " + cls; $("tldr").hidden = false;
    const state = T(t.state_key), line = T("line_" + t.state_key);
    const what = t.safe ? t.what : I18N.whatItIs(t);
    const kids = [el("span", state, "s " + cls), el("p", line, "big"), el("p", "")];
    kids[2].append(el("b", T("whatIs") + " "), document.createTextNode(what));
    if (!t.safe && t.does_codes && t.does_codes.length) {
      kids.push(el("p", null)); kids.at(-1).append(el("b", T("whatDoes")));
      const u = el("ul", null, "rows"); u.append(...t.does_codes.map(([code, extra]) => el("li", I18N.behavior(code, extra)))); kids.push(u);
    }
    if (r.hunt?.length) { const k = el("div", null, "killed"); k.append(el("b", T("hunt_hit")), el("p", r.hunt.slice(0, 20).map((h) => h[1]).join(", "))); kids.splice(1, 0, k); }
    if (r.private) { const k = el("div", null, "first"); k.append(el("b", T("private_h") + ": " + Object.entries(r.private).map(([a, n]) => `${a} (${n})`).join(", ")), el("p", T("private_p"))); kids.push(k); }
    if (t.killed) { const k = el("div", null, "killed"); k.append(el("b", T("vm_killed")), el("p", T("k_" + t.killed) + " " + T("vm_done"))); kids.splice(1, 0, k); }
    if (t.missed && t.missed.length) { kids.push(el("p", null)); kids.at(-1).append(el("b", T("notChecked"))); const u = el("ul", null, "rows"); u.append(...t.missed.map((m) => el("li", I18N.missed(m)))); kids.push(u); }
    if (r.lab) {
      if (!t.safe) kids.push(el("h3", T("g_head")), glance(r));
      const p = el("p", null, "actions"), b = el("button", T("g_full")); b.type = "button"; b.onclick = () => $("lab").scrollIntoView(); p.append(b);
      if (!t.safe) { const a = el("a", T("g_types"), "button"); a.href = "#malware" + (r.lab.kinds[0] ? "-" + r.lab.kinds[0].kind : r.score >= 30 ? "-unknown" : ""); p.append(" ", a); }
      kids.push(p);
    }
    const steps = el("div", null, "advice");
    for (const blk of I18N.adviceBlocks(t.adv_key)) { const d = el("div"); d.append(el("h3", blk.head)); const ol = el("ol"); ol.append(...blk.steps.map((s) => el("li", s))); d.append(ol); steps.append(d); }
    kids.push(el("p", null)); kids.at(-1).append(el("b", T("whatDo"))); kids.push(steps);
    $("tldrbody").replaceChildren(...kids);
  }
  rows("virtual", r.virtual || [], (x) => line(x.level, x.what, x.detail.replace(/http/gi, "hxxp"), x.note));
  // ----- every call on the sealed PC, in order, for professional eyes -----
  const cl = (r.unlock || {}).calllog || [];
  $("calllog").hidden = !cl.length;
  if (cl.length) {
    const net = /WSA|socket|connect|send|recv|Internet|WinHttp|Http|URLDownload|getaddrinfo/i, file = /CreateFile|ReadFile|WriteFile|fopen|fread|fwrite/i;
    $("callhead").textContent = T("calls_fmt").replace("{n}", cl.length.toLocaleString());
    $("calllist").replaceChildren(...cl.map(([dll, name], i) => { const li = el("li"); const tag = net.test(name) ? el("span", T("net"), "s bad") : file.test(name) ? el("span", T("data"), "s warn") : null; li.append(el("small", String(i + 1), "d"), ...(tag ? [tag] : []), el("code", `${dll}!${name}`)); return li; }));
  }
  // ----- report this malware, by region -----
  const rep = r.reporting || [];
  if (rep.length && r.score >= 30) {
    $("report-malware").hidden = false;
    const sel = $("region"), box = $("reportlinks");
    if (!sel.dataset.filled) {
      sel.dataset.filled = "1";
      sel.append(...rep.map(([region], i) => { const o = el("option", region); o.value = i; return o; }));
      const draw = () => { const [, links] = rep[sel.value || 0]; box.replaceChildren(...links.map(([n, u]) => { const a = el("a", n, "button"); a.href = u + (u.includes("virustotal") ? "/" + r.sha256 : ""); a.target = "_blank"; a.rel = "noopener noreferrer"; return a; })); };
      sel.onchange = draw; draw();
    } else $("region").onchange();
    const en = (k) => { const l = I18N.cur(); I18N.setLang("en"); const v = k(); I18N.setLang(l); return v; };      // the public list is kept in English
    const bad = (r.connections || []).filter((c) => c.level === "bad" || c.level === "warn" || c.level === "unknown").slice(0, 8).map((c) => "- " + String(c.address).replace(/\[\.\]/g, ".").replace(/http/gi, "hxxp").replace(/\./g, "[.]"));
    const found = en(() => [I18N.whatItIs(t), ...(t.does_codes || []).map(([c, e]) => "- " + I18N.behavior(c, e)), ...(bad.length ? ["", "Addresses (made unclickable):", ...bad] : [])].join("\n")).replace(/http/gi, "hxxp").replace(/hxxhxxp/g, "hxxp").replace(/(\w)\.(?=[a-z]{2,}\b)/gi, "$1[.]").replace(/@/g, "(at)").slice(0, 1800);
    $("sharewhat").textContent = `SHA-256: ${r.sha256}\nResult: ${r.verdict}, score ${r.score}/100\nType: ${r.label}\n\n${found}`;
    $("sharelink").href = "https://github.com/Ishino-bop/Malpeel/issues/new?" + new URLSearchParams({ template: "threat-report.yml", title: `Threat report: ${r.sha256.slice(0, 16)}`, sha: r.sha256, verdict: `${r.verdict}, score ${r.score}/100, ${r.label}`, found });
  } else $("report-malware").hidden = true;
  $("virtualnone").hidden = !(r.virtual && !r.virtual.length) || !!r.vmkill; if (r.virtual) $("virtual").hidden = false;
  if (/Linux|Mac/.test(r.label)) v.append(el("p", "malpeel's VM runs Windows programs only. This one was read line by line, not run."));
  const u = r.unlock;
  if (u || r.virtual || r.vmkill) heavy = true;               // a VM ran, so this whole worker is thrown away afterwards
  $("virtualhow").textContent = T("virt_ran");
  const k = r.vmkill; $("vmkilled").hidden = !k;
  if (k) { $("virtual").hidden = false; $("vmkilled").replaceChildren(el("b", T("vm_killed")), el("p", T("k_" + k.kind) + (k.detail ? ` (${k.detail})` : "")), el("p", T("vm_done"))); }
  rows("sealed", u?.files || [], ([n, size]) => { const li = el("li"); li.append(el("code", n, "a"), el("span", `${size.toLocaleString()} bytes`, "d")); return li; });
  const con = r.connections || [], loud = con.filter((c) => c.level === "bad" || c.level === "warn"), quiet = con.filter((c) => !loud.includes(c));
  const conline = (c) => line(c.level, { address: `${c.way === "In" ? "" : ""}${c.address}` }, "", `${c.way === "In" ? "Incoming. " : ""}${c.note}. ${c.basis}.`);
  rows("connections", loud.length ? loud : con.slice(0, 5), conline);
  $("connections").hidden = !con.length;
  $("conmore").replaceChildren();
  const rest = loud.length ? quiet : con.slice(5);
  if (rest.length) { const d = el("details"), u = el("ul", null, "rows"); u.append(...rest.map(conline)); d.append(el("summary", `${rest.length} more, unknown or well-known`), u); $("conmore").append(d); }
  rows("weak", r.weak || [], (w) => line(w.state, w.what, "", w.why));
  for (const w of $("weaklist").querySelectorAll(".s.warn")) w.textContent = "Weak";
  rows("layers", [...r.layers, ...(r.contents || []).filter((c) => c.sha256).map((c) => ({ how: c.name, ...c }))], layer);
  rows("attack", r.attack, (a) => {
    const li = el("li"), k = el("a", `${a.id} ${a.name}`);
    k.href = "https://attack.mitre.org/techniques/" + a.id.replace(".", "/") + "/"; k.target = "_blank"; k.rel = "noopener noreferrer";
    li.append(k, el("small", "Because of: " + a.because)); return li;
  });
  const h = r.sha256;
  const site = { "VirusTotal": "https://www.virustotal.com/gui/file/" + h, "Hybrid Analysis": "https://www.hybrid-analysis.com/sample/" + h, "Triage": "https://tria.ge/s?q=" + h };
  $("services").replaceChildren(...Object.entries(r.services).map(([name, list]) => {
    const d = el("details"), u = el("ul", null, "rows"), a = el("a", "Open this file on " + name);
    u.append(...list.map((x) => {
      const li = el("li");
      li.append(el("span", { bad: "Flagged", warn: "Caution", clear: "Clear", info: "Info", away: "Their site" }[x.state], "s " + ({ info: "skipped", away: "skipped" }[x.state] || x.state)), el("b", x.item), el("span", x.result, "d"));
      return li;
    }));
    a.href = site[name]; a.target = "_blank"; a.rel = "noopener noreferrer";
    const p = el("p"); p.append(a);
    d.append(el("summary", name + " checklist"), u, p);
    return d;
  }));
  $("lookups").replaceChildren(...[
    ["VirusTotal", "https://www.virustotal.com/gui/file/" + h],
    ["MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=sha256%3A" + h],
    ["Triage", "https://tria.ge/s?q=" + h], ["Hybrid Analysis", "https://www.hybrid-analysis.com/sample/" + h],
  ].map(([n, u]) => { const a = el("a", n); a.href = u; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; }));
  addDetail("Fingerprints", `SHA-256  ${r.sha256}\nSHA-1    ${r.sha1}\nMD5      ${r.md5}${r.pe?.imphash ? "\nImports  " + r.pe.imphash : ""}${r.pe ? "\nAuthentihash  " + r.pe.authentihash : ""}${r.pe?.richhash ? "\nRich header  " + r.pe.richhash : ""}${r.tlsh ? "\nTLSH     " + r.tlsh : ""}${r.ssdeep ? "\nssdeep   " + r.ssdeep : ""}${r.telfhash ? "\ntelfhash " + r.telfhash : ""}${r.permhash ? "\npermhash " + r.permhash : ""}`);
  const i = r.iocs, all = i ? [...i.urls, ...i.ips, ...i.domains] : [];
  if (all.length) addDetail(`Addresses found (${all.length})`, "Made unclickable. Ordinary programs contain addresses too.\n\n" + all.join("\n"));
  if (r.rules?.length) addDetail(`Expert rules that matched (${r.rules.length})`, r.rules.map((x) => `${x.rule}\n  ${x.about}\n  Score ${x.score}. By ${x.author}. ${x.link}`).join("\n\n") + "\n\nFrom Signature-Base, Detection Rule License 1.1");
  if (r.abilities?.length) addDetail(`What its code can do (${r.abilities.length})`, r.abilities.map((x) => `${x.name}  [${x.group}]  at ${x.where[0]}`).join("\n") + "\n\nFound with Mandiant's capa rules, Apache License 2.0. Ordinary programs have many of these.");
  if (r.facts.length) addDetail("What it is made of", r.facts.map(([k, x]) => k + ": " + x).join("\n"));
  for (const x of everything(r).filter((x) => x.source).slice(0, 12)) addDetail("Script text: " + (x.how || x.name), x.source);
  addDetail("Detection rule (YARA)", files.yara);
  $("report").hidden = false;
}

function save(name, body) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([body], { type: "text/plain" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
for (const [id, end, key] of [["save", ".report.md", "report"], ["savecsv", ".indicators.csv", "csv"], ["saveyara", ".yar", "yara"]])
  $(id).onclick = () => save(last.r.sha256.slice(0, 16) + (last.files.csv ? end : ".txt"), last.files[key]);
$("savejson").onclick = () => save(last.r.sha256.slice(0, 16) + ".json", JSON.stringify(last.r, null, 1));
$("pickdir").onchange = (e) => { const f = [...e.target.files].map((x) => ({ path: x.webkitRelativePath || x.name, file: x })); if (f.length) scan(f); e.target.value = ""; };
$("pick").onchange = (e) => { if (e.target.files[0]) scan(e.target.files[0]); e.target.value = ""; };
for (const t of ["dragenter", "dragover"]) addEventListener(t, (e) => { e.preventDefault(); $("drop").classList.add("over"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("drop").classList.remove("over"); });
addEventListener("drop", async (e) => {
  e.preventDefault(); $("drop").classList.remove("over");
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry?.()).filter(Boolean), one = e.dataTransfer.files[0];
  if (entries.length > 1 || entries.some((x) => x.isDirectory)) { status("Listing the files"); const f = await collect(entries); f.length ? scan(f) : status("No files found in there."); }
  else if (one) scan(one);
});
for (const a of document.querySelectorAll("a[data-file]")) {
  const f = a.dataset.file;
  if (own) { a.href = URL.createObjectURL(new Blob([own[f]], { type: "application/octet-stream" })); a.download = f.split("/").pop(); }
}
if (own) $("db").after(el("p", `This is the offline version, made ${globalThis.MALPEEL_PACK}. It works without internet. Download a new copy now and then for a fresher threat list.`));
boot();
