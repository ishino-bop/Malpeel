"""Turn machine code into something readable. Never runs the sample.

1. Find functions and see which Windows calls and text each one uses.
2. Rank them, most suspicious first.
3. Write instructions (capstone) and C-like code (Ghidra's engine, or angr).
"""
import bisect, json, os, re, signal, struct, subprocess, sys, tempfile, time
from pathlib import Path
from xml.sax.saxutils import quoteattr

HERE = Path(__file__).resolve().parent
ENGINE = HERE / "engine" / "ghidra-decompile"


def clean(s):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in s)


class Program:
    arm, abi, stubs = False, "windows", {}

    def __init__(self, data):
        import pefile
        pe = self.pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories([1, 13])
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.x64 = pe.FILE_HEADER.Machine == 0x8664
        if pe.FILE_HEADER.Machine not in (0x8664, 0x14C):
            raise ValueError("Reading code works on x86 and x64 programs only")
        self.entry = self.base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.secs = [(self.base + s.VirtualAddress, data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData],
                      bool(s.Characteristics & 0x20000000)) for s in pe.sections]
        self.iat = {}
        for e in list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])):
            for i in e.imports:
                if i.address:
                    self.iat[i.address] = i.name.decode("latin-1") if i.name else f"{Path(e.dll.decode('latin-1')).stem}_{i.ordinal}"
        self.funcs = self._functions()
        self.starts = [f[0] for f in self.funcs]

    def read(self, va, n):
        for start, blob, _ in self.secs:
            if start <= va < start + len(blob):
                return blob[va - start:va - start + n]
        return b""

    def text_at(self, va):
        if any(ex and v <= va < v + len(b) for v, b, ex in self.secs):
            return None                   # code bytes can look like text
        b = self.read(va, 400)
        m = re.match(rb"[\x20-\x7e\t\r\n]{4,}", b)
        if m:
            return clean(m.group().decode("ascii"))
        m = re.match(rb"(?:[\x20-\x7e\t\r\n]\0){4,}", b)
        return clean(m.group().decode("utf-16-le")) if m else None

    def _functions(self):
        out = set()
        if self.x64:                      # Windows x64 files list their own functions
            d = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
            table = self.read(self.base + d.VirtualAddress, d.Size) if d.VirtualAddress else b""
            for b, e, u in struct.iter_unpack("<III", table[:len(table) // 12 * 12]):
                if not b or e <= b or e - b > 1_000_000:
                    continue
                info = self.read(self.base + u, 1)
                if info and (info[0] >> 3) & 4:   # continuation of another function
                    continue
                out.add((self.base + b, self.base + e))
        if not out:
            out = self._follow_calls()
        elif not any(a <= self.entry < b for a, b in out):
            out.add((self.entry, self.entry + 200))
        return sorted(out)

    def _follow_calls(self):
        out = set()
        starts = {self.entry}
        for sva, blob, ex in self.secs:
            if ex:
                for m in re.finditer(rb"\xe8(?=(.{4}))", blob, re.S):
                    t = sva + m.start() + 5 + struct.unpack("<i", m.group(1))[0]
                    if any(s <= t < s + len(b) and x for s, b, x in self.secs) and \
                            self.read(t, 1) and self.read(t, 1)[0] in (0x55, 0x53, 0x56, 0x57, 0x83, 0x81, 0x8B, 0x6A, 0x68, 0x48, 0x40, 0xFF, 0x51):
                        starts.add(t)
        s = sorted(starts)
        for i, a in enumerate(s):
            sec_end = next((v + len(b) for v, b, x in self.secs if v <= a < v + len(b)), a)
            out.add((a, min(s[i + 1] if i + 1 < len(s) else sec_end, sec_end, a + 20000)))
        return out

    def owner(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return i if i >= 0 and va < self.funcs[i][1] else None

    def usage(self):
        """Quick byte scan: which function touches which import or text."""
        apis, texts = {}, {}
        for sva, blob, ex in self.secs:
            if not ex:
                continue
            for m in re.finditer(rb"\xff[\x15\x25](?=(.{4}))|\x48\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(.{4}))", blob, re.S):
                raw = m.group(1) or m.group(2)
                t = (sva + m.end() + 4 + struct.unpack("<i", raw)[0]) if self.x64 else struct.unpack("<I", raw)[0]
                if t in self.iat and (i := self.owner(sva + m.start())) is not None:
                    apis.setdefault(i, set()).add(self.iat[t])
            pat = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(.{4}))" if self.x64 else rb"[\x68\xb8-\xbf](?=(.{4}))"
            for m in re.finditer(pat, blob, re.S):
                t = (sva + m.end() + 4 + struct.unpack("<i", m.group(1))[0]) if self.x64 else struct.unpack("<I", m.group(1))[0]
                if (i := self.owner(sva + m.start())) is not None and (s := self.text_at(t)):
                    texts.setdefault(i, set()).add(s)
            if self.abi == "gcc":                 # Linux and Mac calls go through small named stubs
                for m in re.finditer(rb"[\xe8\xe9](?=(.{4}))", blob, re.S):
                    t = sva + m.end() + 4 + struct.unpack("<i", m.group(1))[0]
                    if t in self.stubs and (i := self.owner(sva + m.start())) is not None:
                        apis.setdefault(i, set()).add(self.stubs[t])
                for m in re.finditer(rb"[\xb8-\xbf](?=(.{4}))", blob, re.S) if self.x64 and self.base else ():
                    t = struct.unpack("<I", m.group(1))[0]
                    if t >= self.base and (i := self.owner(sva + m.start())) is not None and (s := self.text_at(t)):
                        texts.setdefault(i, set()).add(s)
        return apis, texts


class NativeProgram(Program):
    """The same view of a Linux or Mac program."""
    abi = "gcc"

    def __init__(self, data, kind):
        import formats
        p = formats.elf(data) if kind == "elf" else formats.macho(data)
        self.arm = p["cpu"].endswith("arm64") and p["machine"] in (183, 0x0100000C)
        if not self.arm and p["machine"] not in (62, 3, 0x01000007, 7):
            raise ValueError(f"Reading code works on Intel, AMD and 64-bit ARM programs, not {p['cpu']}")
        self.x64, self.entry, self.kind = p["x64"], p["entry"], kind
        self.secs = [(va, b, x) for va, b, x, _ in p["segs"]]
        if not self.secs:
            raise ValueError("No loadable code found")
        self.base = min(v for v, b, _ in self.secs if b) if any(b for _, b, _ in self.secs) else 0
        self.iat = {slot: n for n, slots in p["imports"].items() for slot in slots}
        self.code = [(v, v + len(b)) for v, b, x in self.secs if x]
        # Mac programs keep their text in the same area as code, so remember where code really is.
        if kind == "macho" and (t := p["secs"].get("__TEXT,__text")):
            self.code = [(t[1], t[1] + t[2])]
        elif kind == "elf" and p["secs"]:
            self.code = [(s[3], s[3] + s[5]) for s in p["secs"].values() if s[2] & 4 and s[1] == 1] or self.code
        self.names = {a: n for a, (_, n) in p["funcs"].items() if n}
        self.stubs = {}
        for va, blob, x in self.secs:
            if x and self.arm:
                self._scan_arm(va, blob, stubs=True)
            elif x:
                for m in re.finditer(rb"(\xf3\x0f\x1e\xfa)?\xf2?\xff\x25(?=(.{4}))", blob, re.S):
                    d = struct.unpack("<i" if self.x64 else "<I", m.group(2))[0]
                    t = va + m.end() + 4 + d if self.x64 else d
                    if t in self.iat:
                        self.stubs[va + m.start()] = self.iat[t]
        out = {(a, b) for a, (b, _) in p["funcs"].items() if b > a and a not in self.stubs and any(s <= a < e for s, e in self.code)}
        if not out and not self.arm:
            out = self._follow_calls()
        if not out and self.entry:
            out = {(self.entry, self.entry + 4000)}
        self.funcs = sorted(out)
        self.starts = [f[0] for f in self.funcs]

    def text_at(self, va):
        if any(a <= va < b for a, b in self.code):
            return None
        b = self.read(va, 400)
        m = re.match(rb"[\x20-\x7e\t\r\n]{4,}", b)
        return clean(m.group().decode("ascii")) if m else None

    def _scan_arm(self, va, blob, stubs=False):
        """Follow the two-step way ARM builds addresses. Yields (where, kind, address)."""
        page, out = {}, []
        for k, (w,) in enumerate(struct.iter_unpack("<I", blob[:len(blob) // 4 * 4])):
            pc = va + 4 * k
            if w & 0x9F000000 == 0x90000000:                               # adrp
                imm = (w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3
                page[w & 31] = (pc & ~0xFFF) + ((imm - (1 << 21) if imm >> 20 else imm) << 12), pc
            elif w & 0xFFC00000 == 0x91000000 and (r := w >> 5 & 31) in page:  # add
                if not stubs and pc - page[r][1] < 64:
                    out.append((pc, "text", page[r][0] + (w >> 10 & 0xFFF)))
            elif w & 0xFFC00000 == 0xF9400000 and (r := w >> 5 & 31) in page:  # ldr
                t = page[r][0] + ((w >> 10 & 0xFFF) << 3)
                if pc - page[r][1] < 64 and t in self.iat:
                    if stubs:
                        nxt = struct.unpack("<II", blob[4 * k + 4:4 * k + 12].ljust(8, b"\0"))
                        if any(x & 0xFFFFFC1F == 0xD61F0000 for x in nxt):  # br
                            at = page[r][1]
                            self.stubs[at] = self.iat[t]
                            if blob[max(0, at - va - 4):at - va] == b"\x5f\x24\x03\xd5":
                                self.stubs[at - 4] = self.iat[t]
                    else:
                        out.append((pc, "api", t))
            elif w & 0x7C000000 == 0x14000000 and not stubs:                # b, bl
                imm = w & 0x3FFFFFF
                out.append((pc, "call", pc + 4 * (imm - (1 << 26) if imm >> 25 else imm)))
        return out

    def usage(self):
        if not self.arm:
            return super().usage()
        apis, texts = {}, {}
        for va, blob, x in self.secs:
            for pc, kind, t in self._scan_arm(va, blob) if x else ():
                n = self.iat.get(t) if kind == "api" else self.stubs.get(t) if kind == "call" else None
                s = self.text_at(t) if kind == "text" else None
                if (n or s) and (i := self.owner(pc)) is not None:
                    (apis if n else texts).setdefault(i, set()).add(n or s)
        return apis, texts


def rank(prog, groups, weights, patterns):
    apis, texts = prog.usage()
    out = []
    for i, (a, b) in enumerate(prog.funcs):
        # Text equal to an API name usually means it is looked up at run time to hide it.
        looked_up = {t for t in texts.get(i, ()) if t in groups}
        used = {x for x in apis.get(i, ()) if x in groups} | looked_up
        hot = [label for label, rx, _ in patterns if any(rx.search(t) for t in texts.get(i, ()))]
        pts = sum(5 + weights[groups[x]] for x in used) + 25 * len(hot) + min(len(texts.get(i, ())), 10) + min((b - a) / 400, 5)
        if a <= prog.entry < b:
            pts += 8
        out.append({"start": a, "end": b, "score": pts, "apis": sorted(used), "hot": hot,
                    "text": sorted(texts.get(i, ()), key=len, reverse=True)[:8]})
    return sorted(out, key=lambda f: -f["score"])


def instructions(prog, f):
    """Return (text lines, addresses this function refers to)."""
    import capstone
    if prog.arm:
        return arm_instructions(prog, f, capstone)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if prog.x64 else capstone.CS_MODE_32)
    lines, refs, calls = [], set(), set()
    tails = []                            # jumps that leave the function for good: (where, size, first byte kind, target)
    for addr, size, mn, ops in md.disasm_lite(prog.read(f["start"], f["end"] - f["start"]), f["start"]):
        note = ""
        for sign, num in re.findall(r"(?:rip ([+-]) )?\b(0x[0-9a-f]+)\b", ops):
            v = int(num, 16)
            t = addr + size + (v if sign == "+" else -v) if sign else v
            if t in prog.iat:
                note = f"   ; {clean(prog.iat[t])}"
                if mn == "jmp":
                    tails.append((addr, size, "slot", t))
            elif not (f["start"] <= t < f["end"]):
                s = prog.text_at(t) if mn not in ("call", "jmp") else None
                if s:
                    note = f'   ; "{s[:80]}"'
            for x in (t, prog.base + v):      # second form covers jump tables
                if prog.read(x, 1) or x in prog.iat:
                    refs.add(x)
            if (mn == "call" or mn[0] == "j" and not f["start"] <= t < f["end"]) and re.fullmatch(r"0x[0-9a-f]+", ops):
                calls.add(t)              # a jump out of the function is a call in disguise
                if mn[0] == "j" and size >= 5:
                    tails.append((addr, size, "near", t))
        lines.append(f"{addr:#014x}  {mn:<8} {ops}{note}")
    f["tails"] = tails                    # set in one step: another thread may be reading the same function
    return lines, refs, calls


def arm_instructions(prog, f, capstone):
    body = prog.read(f["start"], f["end"] - f["start"])
    hits = {pc: (kind, t) for pc, kind, t in prog._scan_arm(f["start"], body)}
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    lines, refs, calls = [], set(), set()
    tails = []
    for addr, size, mn, ops in md.disasm_lite(body, f["start"]):
        note = ""
        if addr in hits:
            kind, t = hits[addr]
            n = prog.iat.get(t) or prog.stubs.get(t)
            if n:
                note = f"   ; {clean(n)}"
            elif kind == "text" and (s := prog.text_at(t)):
                note = f'   ; "{s[:80]}"'
            if kind == "call" and not f["start"] <= t < f["end"]:
                calls.add(t)
                if mn == "b":
                    tails.append((addr, 4, "near", t))
            refs.add(t)
        lines.append(f"{addr:#014x}  {mn:<8} {ops}{note}")
    f["tails"] = tails
    return lines, refs, calls


def ident(s):
    return re.sub(r"\W", "_", s)[:120] or "unnamed"


WEB = None      # the web page sets this to a function that runs Ghidra's engine in the browser


def leave_politely(prog, f, body):
    """Point each jump that leaves the function at a tiny "call it, then return", so the call shows up in the code."""
    if not (prog.x64 or prog.arm) or not f.get("tails"):       # 32-bit code passes values on the stack, where this would shift them
        return body, []
    b, extra = bytearray(body), []
    at = max(v + len(x) for v, x, _ in prog.secs) + 0x20000 & ~0xFFF
    if abs(at - f["start"]) > (0x7000000 if prog.arm else 0x70000000):
        return body, []
    for k, (addr, size, kind, target) in enumerate(f["tails"][:200]):
        t, o = at + 32 * k, addr - f["start"]
        if prog.arm:
            extra.append((t, struct.pack("<II", 0x94000000 | ((target - t) >> 2) & 0x3FFFFFF, 0xD65F03C0)))
            b[o:o + 4] = struct.pack("<I", 0x14000000 | ((t - addr) >> 2) & 0x3FFFFFF)
            continue
        op = b"\xff\x15" if kind == "slot" else b"\xe8"
        extra.append((t, op + struct.pack("<i", target - (t + len(op) + 4)) + b"\xc3"))
        if kind == "slot":
            b[o:o + size] = (b"\xe9" + struct.pack("<i", t - (addr + 5))).ljust(size, b"\x90")
        else:
            b[o + size - 4:o + size] = struct.pack("<i", t - (addr + size))
    return bytes(b), extra


def ghidra_image(prog, f, refs, calls, more=()):
    """Describe one function, and the data around it, in the format Ghidra's engine reads."""
    fake, names, chunks = (0x7FF000000000 if prog.x64 else 0x70000000), {}, []
    ptr = "<Q" if prog.x64 else "<I"
    body = prog.read(f["start"], f["end"] - f["start"])
    body, extra = leave_politely(prog, f, body)
    chunks += extra
    # Code after a call that never returns can run past the end, so finish with plain "return" instructions.
    chunks.append((f["start"], body + (b"\xc0\x03\x5f\xd6" * 16 if prog.arm else b"\xc3" * 64)))
    thunks = {c: prog.stubs[c] for c in calls if c in prog.stubs}
    for c in calls - set(thunks) if not prog.arm else ():   # name small "jump to import" stubs
        b = prog.read(c, 6)
        if b[:2] == b"\xff\x25":
            t = (c + 6 + struct.unpack("<i", b[2:])[0]) if prog.x64 else struct.unpack("<I", b[2:])[0]
            if t in prog.iat:
                thunks[c] = prog.iat[t]
    used = set()
    for r in sorted(refs):
        if r in prog.iat:
            target = fake + 16 * len(names)
            names[target] = ident(prog.iat[r])
            chunks.append((r, struct.pack(ptr, target)))
    covered = sorted((a, a + len(b)) for a, b in chunks)
    for r in sorted(refs - set(prog.iat) - calls):
        if any(a <= r < e for a, e in covered):
            continue
        nxt = min([a for a, _ in covered if a > r] + [r + 2048])
        b = prog.read(r, nxt - r)
        if b:
            chunks.append((r, b))
            covered.append((r, r + len(b)))
    arch = "AARCH64:LE:64:v8A:default" if prog.arm else f'x86:LE:{"64" if prog.x64 else "32"}:default:{prog.abi}'
    stop = b"\xc0\x03\x5f\xd6" if prog.arm else b"\xc3"
    for c in calls:                                   # jumps to other functions end here, not in unmapped space
        if not any(a <= c < e for a, e in covered) and c != f["start"]:
            chunks.append((c, stop))
    chunks += [(t, stop) for t in names]              # a jump straight into a system call ends there too
    for a in more:                                    # far-away pieces the engine asked for
        nxt = min([x for x, _ in chunks if x > a] + [a + 4096])
        chunks.append((a, prog.read(a, max(0, nxt - a - 64)) + stop if prog.read(a, 1) else stop))
    x = [f'<binaryimage arch="{arch}">']
    x += [f'<bytechunk space="ram" offset="{a:#x}" readonly="true">{b.hex()}</bytechunk>' for a, b in chunks if b]
    x += [f'<symbol space="ram" offset="{a:#x}" name={quoteattr(n)}/>' for a, n in names.items()]
    for c in calls - {f["start"]}:
        x.append(f'<symbol space="ram" offset="{c:#x}" name={quoteattr(ident(thunks.get(c) or getattr(prog, "names", {}).get(c) or f"sub_{c:x}"))}/>')
    me = f"sub_{f['start']:x}"
    x += [f'<symbol space="ram" offset="{f["start"]:#x}" name="{me}"/>', "</binaryimage>"]
    return "\n".join(x), me


def rebuild(run, prog, f, refs, calls):
    """Run the engine. When it needs code that wasn't supplied, add the real bytes and try again."""
    more = []
    for _ in range(12):
        xml, me = ghidra_image(prog, f, refs, calls, more)
        ok, text = run(xml, me)
        if ok:
            return text
        m = re.search(r"Bytes at (?:\w+:)?0x([0-9a-f]+) are not mapped", text or "")
        if not m or int(m.group(1), 16) in more:
            return None
        more.append(int(m.group(1), 16))
    return None


def ghidra_one(prog, f, refs, calls, tmp, limit):
    p, end = Path(tmp) / "f.xml", time.time() + limit

    def run(xml, me):
        p.write_text(xml)
        try:
            so = subprocess.run([str(ENGINE)], input=f"load file {p}\nload function {me}\ndecompile\nprint C\nquit\n", capture_output=True, text=True, errors="replace",
                                timeout=max(1, end - time.time()), env={"SLEIGHHOME": str(ENGINE.parent), "PATH": "/usr/bin:/bin"}, cwd=tmp).stdout
        except subprocess.TimeoutExpired:
            return False, None
        m = re.search(r"\[decomp\]> print C\n(.*?)\n\[decomp\]> quit", so, re.S)
        return (True, m.group(1).strip("\n")) if m and "{" in m.group(1) else (False, so)
    return rebuild(run, prog, f, refs, calls)


def web_one(prog, f, refs, calls):
    """The same, with the engine that runs inside the web page."""
    cpu = "arm64" if prog.arm else ("x64" if prog.x64 else "x86") + "-" + prog.abi

    def run(xml, me):
        t = WEB(xml, me, cpu) or ""
        return bool("{" in t and not re.match(r"[A-Z][a-z]+ ?[A-Za-z]* ?(?:Error|Exception):", t)), t
    return rebuild(run, prog, f, refs, calls)


def add_text_notes(prog, code):
    """Show the text next to any address that points at some."""
    def api(m):
        name = prog.iat.get(int(m.group(1), 16))
        return ident(name) if name else m.group()
    code = re.sub(r"\(\*\w*?Ram0*([0-9a-f]{6,16})\)", api, code)      # call through an import
    code = re.sub(r"\b[a-z]\w*?Ram0*([0-9a-f]{6,16})\b", api, code)    # import used as a value
    lines, few = [], 4 if prog.base < 0x100000 else 6       # many Linux programs use short addresses
    for line in code.split("\n"):
        seen = []
        for h in re.findall(r"(?:0x|Ram|_)0*([0-9a-f]{%d,16})\b" % few, line):
            s = prog.text_at(int(h, 16))
            if s and s not in seen:
                seen.append(s)
        line = "".join(c if c == "\t" or 32 <= ord(c) < 127 else "?" for c in line)
        note = " | ".join(s[:100] for s in seen).replace("*/", "* /")
        lines.append(line + (f"   /* text: {note} */" if note else ""))
    return "\n".join(lines)


def angr_worker(sample, spans):
    import logging
    logging.disable(logging.CRITICAL)
    import angr
    import io
    # Loaded from memory so angr leaves no cache file beside the sample.
    proj = angr.Project(io.BytesIO(Path(sample).read_bytes()), auto_load_libs=False)
    for a, b in spans:
        try:
            cfg = proj.analyses.CFGFast(regions=[(a, b)], function_starts=[a], normalize=True,
                                        start_at_entry=False, symbols=False, force_smart_scan=False, force_complete_scan=False)
            d = proj.analyses.Decompiler(cfg.kb.functions[a], cfg=cfg.model)
            text = d.codegen.text if d.codegen else None
        except Exception:
            text = None
        print(json.dumps([a, text]), flush=True)


def angr_all(sample, funcs, timeout):
    spans = json.dumps([[f["start"], f["end"]] for f in funcs])
    p = subprocess.Popen([sys.executable, "-I", str(HERE / "readcode.py"), str(Path(sample).resolve()), spans],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True)
    try:
        so, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL) if hasattr(os, "killpg") else p.kill()
        so, _ = p.communicate()
    out = {}
    for line in so.splitlines():
        try:
            a, t = json.loads(line)
            out[a] = t
        except ValueError:
            pass
    return out


def pick_engine(want):
    has_angr = False
    try:
        import importlib.util
        has_angr = importlib.util.find_spec("angr") is not None
    except ImportError:
        pass
    if want in ("auto", "ghidra") and ENGINE.exists():
        return "ghidra"
    if want in ("auto", "angr") and has_angr:
        return "angr"
    return None


def read_code(sample, data, stem, count, timeout, engine, groups, weights, patterns):
    kind = "elf" if data[:4] == b"\x7fELF" else "pe" if data[:2] == b"MZ" else "macho"
    prog = Program(data) if kind == "pe" else NativeProgram(data, kind)
    ranked = rank(prog, groups, weights, patterns)
    picked = ranked[:count]
    engine = None if engine == "none" else engine if engine == "web" else pick_engine(engine)
    asm, src = Path(f"{stem}.asm.txt"), Path(f"{stem}.code.txt")
    deadline = time.time() + timeout
    by_angr = angr_all(sample, picked, timeout) if engine == "angr" else {}
    good = 0
    with open(asm, "w") as A, open(src, "w") as C, tempfile.TemporaryDirectory() as tmp:
        A.write("; Instructions of the most interesting functions. Text only.\n")
        C.write(f"/* {len(prog.funcs)} functions found, {len(picked)} shown, most interesting first. Engine: {'ghidra in the browser' if engine == 'web' else engine or 'none'}.\n"
                "   Rebuilt from machine code: names are made up and details can be wrong. For reading only. */\n")
        for f in picked:
            head = (f"{f['start']:#x}  ({f['end'] - f['start']} bytes)\n   System calls of note: {', '.join(f['apis']) or 'none'}\n"
                    f"   Looks like: {', '.join(f['hot']) or 'no known pattern'}\n"
                    f"   Text used: {' | '.join(t[:70] for t in f['text'][:5]) or 'none'}").replace("*/", "* /")
            lines, refs, calls = instructions(prog, f)
            A.write(f"\n; ==== {head.replace(chr(10), chr(10) + ';')}\n" + "\n".join(lines) + "\n")
            code = None
            if engine == "ghidra" and time.time() < deadline:
                code = ghidra_one(prog, f, refs, calls, tmp, min(30, max(1, deadline - time.time())))
            elif engine == "web" and time.time() < deadline and f["end"] - f["start"] < 12_000:
                code = web_one(prog, f, refs, calls)     # big functions are skipped: a stuck one can't be stopped
            elif engine == "angr":
                code = by_angr.get(f["start"])
            good += bool(code)
            C.write(f"\n/* ==== {head} */\n" + (add_text_notes(prog, code) if code else
                    "/* could not be rebuilt, see the .asm.txt file */") + "\n")
    msg = [f"Instructions: {asm}"]
    msg.append(f"Readable code: {src} ({good} of {len(picked)} functions, {engine})" if engine else
               "No decompiler found. See the README to add Ghidra's engine or angr.")
    return msg


if __name__ == "__main__":
    angr_worker(sys.argv[1], json.loads(sys.argv[2]))
