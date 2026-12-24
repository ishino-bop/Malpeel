# SPDX-License-Identifier: GPL-2.0-or-later
"""Lets a locked (packed) Windows program unlock itself on a virtual processor, then takes the unlocked code for scanning.

How it stays safe: every instruction runs in Unicorn, a processor emulator, never on the real processor. Every Windows call goes
to the virtual Windows below. It has no files, no network and no way to reach real ones: connecting, writing and starting programs
only add a line to a list. Each machine is made fresh for one file, has hard limits, and is wiped as soon as it finishes.
"""
import base64, hashlib, json, re, struct, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ENABLED = True
RUN = None                    # function(bytes, name) -> result dict. Set by malpeel.py (own process) or by the web page
IDLE = {"PeekMessageA", "PeekMessageW", "MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx", "GetMessageA", "GetMessageW", "WaitMessage"}
SECONDS, LAYER, CALLS, MEMORY = 150, 45, 400_000, 384 * 1024 * 1024
PAGE = 0x1000
# The VM: 2 cores, 4 GB of memory, on for a year, normal screen. Malware checks these to spot test machines.
CORES, RAM, UPTIME = 2, 4 * 1024 ** 3, 365 * 86400 * 1000
USER, PC = "Alex", "DESKTOP-7Q2M9KL"
PROT_R, PROT_W, PROT_X = 1, 2, 4
API = None


def table():
    global API
    if API is None:
        API = json.loads((HERE / "rules" / "winapi.json").read_text())["dlls"]
        API["kernel32"].update(InterlockedIncrement=4, InterlockedDecrement=4, InterlockedExchange=8, InterlockedExchangeAdd=8, InterlockedCompareExchange=12, FlsGetValue2=4, WaitOnAddress=16, WakeByAddressSingle=4, WakeByAddressAll=4, GetTempPath2W=8, GetTempPath2A=8, CompareObjectHandles=8, SetThreadDescription=8, GetThreadDescription=8, RoInitialize=4, RoUninitialize=0,
                                   AppPolicyGetProcessTerminationMethod=8,
                                   AppPolicyGetThreadInitializationType=8, AppPolicyGetWindowingModel=8, AppPolicyGetShowDeveloperDiagnostic=8)      # the list lacks these
        API["kernelbase"] = API["kernel32"]
        API.setdefault("bcryptprimitives", {})["ProcessPrng"] = 8
    return API


def up(n, a=PAGE):
    return (n + a - 1) // a * a


def build_pe(x64, base, secs, entry, dirs=None, imports=None):
    """Make a normal program file from pieces of memory, so every other check can read it."""
    dirs, imports = dict(dirs or {}), imports or {}
    secs = [s for s in secs if s[2]]
    end = max(up(r + len(b)) for _, r, b, _ in secs)
    if imports:                                     # {slot address in the program: (dll, call)}
        size, runs, last = 8 if x64 else 4, [], None
        for rva in sorted(imports):
            dll, n = imports[rva]
            if last is None or rva != last + size or runs[-1][0] != dll:
                runs.append((dll, rva, []))
            runs[-1][2].append(n)
            last = rva
        desc, names, body = b"", {}, bytearray(20 * (len(runs) + 1))
        for dll, rva, L in runs:
            hints = []
            for n in L:
                if n not in names:
                    names[n] = end + len(body)
                    body += b"\0\0" + n.encode() + b"\0"
                    body += b"\0" * (len(body) % 2)
                hints.append(names[n])
            body += b"\0" * (-len(body) % 8)
            oft = end + len(body)
            body += b"".join(h.to_bytes(size, "little") for h in hints) + bytes(size)
            nm = end + len(body)
            body += dll.encode() + b".dll\0"
            desc += struct.pack("<IIIII", oft, 0, 0, nm, rva)
        body[:len(desc)] = desc
        dirs[1] = (end, len(desc) + 20)
        secs.append((".calls", end, bytes(body), 0x40000040))
    n, opt = len(secs), 240 if x64 else 224
    head = bytearray(b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0")
    head += struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14C, n, 0, 0, 0, opt, 0x22 if x64 else 0x102)
    image = max(up(r + len(b)) for _, r, b, _ in secs)
    code = next((r for _, r, _, c in secs if c & 0x20000000), PAGE)
    if x64:
        head += struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 0, 0, 0, entry, code, base, PAGE, 512, 6, 0, 0, 0, 6, 0, 0, image, up(64 + 24 + opt + 40 * n, 512), 0, 2, 0, 1 << 20, PAGE, 1 << 20, PAGE, 0, 16)
    else:
        head += struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 0, 0, 0, entry, code, 0, base, PAGE, 512, 6, 0, 0, 0, 6, 0, 0, image, up(64 + 24 + opt + 40 * n, 512), 0, 2, 0, 1 << 20, PAGE, 1 << 20, PAGE, 0, 16)
    for i in range(16):
        head += struct.pack("<II", *dirs.get(i, (0, 0)))
    at, body = up(len(head) + 40 * n, 512), b""
    for name, rva, b, ch in secs:
        b = b.rstrip(b"\0") or b"\0"
        raw = b.ljust(up(len(b), 512), b"\0")
        head += name.encode()[:8].ljust(8, b"\0") + struct.pack("<IIIIIIHHI", max(len(b), 1), rva, len(raw), at + len(body), 0, 0, 0, 0, ch)
        body += raw
    return bytes(head).ljust(at, b"\0") + body


class Stop(Exception):
    pass


class Machine:
    """One VM for one program. Call run() once, then close()."""

    def __init__(self, data, name, uc, seconds=SECONDS):
        import pefile
        self.uc, self.data, self.name, self.limit = uc, data, re.sub(r"[^\w. -]", "_", name)[-60:] or "file.exe", seconds
        pe = self.pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories([1, 13, 9])
        self.x64 = pe.FILE_HEADER.Machine == 0x8664
        if pe.FILE_HEADER.Machine not in (0x8664, 0x14C):
            raise ValueError("only Intel and AMD programs can be unlocked")
        self.P = 8 if self.x64 else 4
        self.base, self.size = pe.OPTIONAL_HEADER.ImageBase, up(pe.OPTIONAL_HEADER.SizeOfImage)
        if self.size > 200 * 1024 * 1024:
            raise ValueError("too large to unlock")
        self.u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if self.x64 else uc.UC_MODE_32)
        R = uc.x86_const
        self.SP, self.IP, self.AX = (R.UC_X86_REG_RSP, R.UC_X86_REG_RIP, R.UC_X86_REG_RAX) if self.x64 else (R.UC_X86_REG_ESP, R.UC_X86_REG_EIP, R.UC_X86_REG_EAX)
        self.ARG = (R.UC_X86_REG_RCX, R.UC_X86_REG_RDX, R.UC_X86_REG_R8, R.UC_X86_REG_R9)
        self.sizes, self.absent = {}, []
        self.used, self.maps, self.clock, self.calls = 0, {}, UPTIME, 0
        self.prot, self.flips, self.dirty, self.ran, self.zero = {}, {}, set(), set(), 0
        self.events, self.files, self.blobs, self.dumps, self.wave, self.why, self.threads, self.err = [], {}, [], [], 0, "", [], 0
        self.calllog = []
        self.web = []
        self.handles, self.tls, self.names, self.counts, self.vars = 0x100, {}, {}, {}, {}
        self.stub, self.mods, self.bymod = {}, {}, {}
        self.where = {}
        self.veh, self.uef, self.inside, self.traps, self.direct, self.straight, self.tables = [], 0, [], 0, False, 0, []
        self._windows()
        self._load()

    # ----- memory -----
    def map(self, at, size, prot):
        size = up(size)
        self.used += size
        if self.used > MEMORY:
            raise Stop("used too much memory")
        self.u.mem_map(at, size, prot)
        self.maps[at] = size
        for p in range(at, at + size, PAGE):
            self.prot[p] = prot
        return at

    def guard(self, p, prot):
        self.prot[p] = prot
        self.u.mem_protect(p, PAGE, prot)

    def put(self, at, b):
        self.u.mem_write(at, bytes(b))

    def get(self, at, n):
        try:
            return bytes(self.u.mem_read(at, n))
        except Exception:
            return b""

    def ptr(self, v):
        return (v & (1 << 8 * self.P) - 1).to_bytes(self.P, "little")

    def rptr(self, at):
        return int.from_bytes(self.get(at, self.P), "little")

    def text(self, at, wide=False, most=600):
        if at < 0x10000:
            return ""
        out = b""
        while len(out) < most * 2:                       # small steps, so text near the edge of a block still reads
            b = self.get(at + len(out), min(64, PAGE - (at + len(out)) % PAGE))
            if not b:
                break
            out += b
            if (b"\0\0" if wide else b"\0") in b:
                break
        if wide:
            t = out[:len(out) // 2 * 2].decode("utf-16-le", "replace")
        else:
            t = out.decode("latin-1")
        return t.split("\0")[0][:most]

    def alloc(self, n):
        want, n = n, up(max(n, 1), 16)
        if n > 0x100000:
            at = self.big(n)
            self.sizes[at] = want
            return at
        if self.heap + n > self.heap_end:
            self.heap = self.big(0x400000)
            self.heap_end = self.heap + 0x400000
        at, self.heap = self.heap, self.heap + n
        self.sizes[at] = want
        return at

    def big(self, n):
        at = self.next
        self.next += up(n, 0x10000) + 0x10000
        return self.map(at, n, PROT_R | PROT_W)

    # ----- the virtual Windows -----
    def _windows(self):
        self.next = 0x20000000 if not self.x64 else 0x240000000
        while any(self.next < self.base + self.size + 0x100000 and self.base < self.next + 0x18000000 for _ in (0,)):
            self.next += 0x20000000
        self.heap = self.heap_end = 0
        self.heap = self.big(0x400000)
        self.heap_end = self.heap + 0x400000
        self.lib = 0x7FFA00000000 if self.x64 else 0x70000000
        self.lib_next = self.lib
        self.lib_end = self.lib + (0x4000000 if self.x64 else 0x4000000)
        stack = 0x100000
        self.top = (0x14F000000 if self.x64 else 0x1000000 if self.base > 0x2000000 or self.base + self.size < 0xE00000 else 0x1F000000)
        self.map(self.top - stack, stack, PROT_R | PROT_W)
        self.teb, self.peb = self.big(0x3000), 0
        self.peb = self.teb + 0x1000
        if self.x64:
            self.u.reg_write(self.uc.x86_const.UC_X86_REG_GS_BASE, self.teb)
        else:
            self.segments()
        self.vars["run_list"] = self.run_list()
        self.need = [m.dll.decode("latin-1").lower() for m in list(getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(self.pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))]
        for d in ["ntdll", "kernel32", "kernelbase"] + [re.sub(r"\.dll$", "", x) for x in self.need]:
            self.module(d)

    def segments(self):
        """32-bit programs find their thread block through FS. Give the processor a proper table, so address 0 stays off limits as on real Windows."""
        R = self.uc.x86_const
        d = lambda base, pages, kind: struct.pack("<Q", pages & 0xFFFF | (base & 0xFFFFFF) << 16 | kind << 40 | (pages >> 16 & 15) << 48 | 0xC << 52 | (base >> 24) << 56)
        at = self.big(PAGE)
        self.put(at, bytes(8) + d(0, 0xFFFFF, 0x9B) + d(0, 0xFFFFF, 0x93) + d(self.teb, 2, 0x93))
        self.u.reg_write(R.UC_X86_REG_GDTR, (0, at, 31, 0))
        for r, v in ((R.UC_X86_REG_SS, 16), (R.UC_X86_REG_DS, 16), (R.UC_X86_REG_ES, 16), (R.UC_X86_REG_FS, 24), (R.UC_X86_REG_CS, 8)):
            self.u.reg_write(r, v)

    def module(self, name):
        """Make a pretend DLL with a real export table, because locked programs often read it themselves."""
        name = re.sub(r"\.dll$", "", re.split(r"[\\/]", name.lower().strip())[-1])
        if name.startswith(("api-ms-win-crt", "ext-ms-win-crt")):
            name = "ucrtbase"
        elif name.startswith(("api-ms", "ext-ms")):
            name = "kernelbase"
        if name in self.mods:
            return self.mods[name]
        known = table().get(name, {})
        want = {i.name.decode("latin-1") for m in list(getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(self.pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))
                if re.sub(r"\.dll$", "", m.dll.decode("latin-1").lower()) == name for i in m.imports if i.name}
        L = sorted(set(known) | want)
        n = len(L)
        code, spare = 0x1000, 0x1000                             # a spare page for calls asked for later
        ex = code + up(16 * n + spare)
        names = b"".join(x.encode() + b"\0" for x in L)
        at_f, at_n, at_o = ex + 40, ex + 40 + 4 * n, ex + 40 + 8 * n
        at_s = at_o + 2 * n
        size = up(at_s + len(names) + 80)
        base = self.lib_next
        self.lib_next += up(size, 0x10000) + 0x10000
        if self.lib_next > self.lib_end:
            raise Stop("asked for too many libraries")
        b, off, pos = bytearray(size), [], at_s
        for i, x in enumerate(L):
            off.append(pos)
            pos += len(x) + 1
            struct.pack_into("<I", b, at_f + 4 * i, code + 16 * i)
            struct.pack_into("<I", b, at_n + 4 * i, off[i])
            struct.pack_into("<H", b, at_o + 2 * i, i)
            b[code + 16 * i:code + 16 * i + 16] = self.landing(x, known.get(x, 0))
            self.stub[base + code + 16 * i] = (name, x)
        b[at_s:at_s + len(names)] = names
        title = f"{name}.dll".encode() + b"\0"
        b[pos:pos + len(title)] = title
        struct.pack_into("<IIHHIIIIIII", b, ex, 0, 0, 0, 0, pos, 1, n, n, at_f, at_n, at_o)
        h = build_pe(self.x64, base, [(".text", code, bytes(b[code:]), 0x60000020)], 0, {0: (ex, pos + len(title) - ex)})
        b[:0x400] = h[:0x400]
        self.map(base, size, PROT_R)                     # not runnable: every call stops the processor and comes to us
        self.put(base, b)
        for x, v in {"_acmdln": 0, "_wcmdln": 1, "__argc": 2, "__argv": 3, "__wargv": 4, "__initenv": 5, "__winitenv": 5, "_environ": 5, "_wenviron": 5}.items():      # values, not calls
            if name in ("msvcrt", "ucrtbase") and x in L:
                p = (lambda: Windows.command_line(self, bool(v))) if v < 2 else (lambda: 1) if v == 2 else (lambda: Windows.args(self, v == 4)) if v < 5 else (lambda: Windows.cell(self, "env"))
                self.put(base + code + 16 * L.index(x), self.ptr(p()))
        self.mods[name] = base
        self.bymod[base] = (name, size, {x: base + code + 16 * i for i, x in enumerate(L)}, base + code + 16 * n, base + code + 16 * n + spare)
        self._list()
        return base

    def landing(self, n, args):
        """What the program finds at a call's address: just "return". The real work happens in the virtual Windows."""
        return (b"\xc3" if self.x64 or not args else b"\xc2" + struct.pack("<H", args)).ljust(16, b"\xcc")

    def run_list(self):
        """Tiny helper that runs a program's list of start-up functions, as the C library does."""
        i = bytes.fromhex("53564883ec284889cb4889d64839f37310488b034885c07402ffd04883c308ebeb" "31c04883c4285e5bc3" if self.x64 else "53568b5c240c8b74241039f3730d8b0385c07402ffd083c304ebef31c05e5bc3")
        at = self.big(PAGE)
        self.put(at, i)
        self.guard_exec(at)
        return at

    def guard_exec(self, at):
        p = at & ~(PAGE - 1)
        self.vars.setdefault("ours", set()).add(p)
        self.guard(p, PROT_R | PROT_W | PROT_X)

    def find(self, base, n):
        """Address of a call in a pretend DLL, making it on the spot if the name is unknown."""
        m = self.bymod.get(base)
        if not m or not n:
            return 0
        name, size, ex, free, end = m
        if n not in ex:
            if not re.fullmatch(r"[A-Za-z_?@$][\w?@$]{1,120}", n) or free >= end or name in table() and re.search(r"(?i)^wine_", n):
                return 0
            self.stub[free] = (name, n)
            self.put_code(free, self.landing(n, next((d[n] for d in table().values() if n in d), 0)))
            ex[n] = free
            self.bymod[base] = (name, size, ex, free + 16, end)
        return ex[n]

    def put_code(self, at, b):
        self.u.mem_write(at, bytes(b))

    def _list(self):
        """The process block and list of loaded DLLs, where programs look things up without asking Windows."""
        P, x = self.P, self.x64
        mods = [(self.base, self.size, self.name)] + [(b, m[1], m[0] + ".dll") for b, m in self.bymod.items()]
        ldr = self.vars.setdefault("ldr", self.alloc(0x100))
        node = self.vars.setdefault("nodes", self.alloc(0x120 * 80))
        heads = [ldr + (0x10 if x else 0x0C) + 2 * P * k for k in range(3)]
        ent = [node + 0x120 * i for i in range(len(mods[:80]))]
        for i, (b, size, n) in enumerate(mods[:80]):
            e = bytearray(0x120)
            for k in range(3):
                nxt = ent[i + 1] + 2 * P * k if i + 1 < len(ent) else heads[k]
                prv = ent[i - 1] + 2 * P * k if i else heads[k]
                e[2 * P * k:2 * P * (k + 1)] = self.ptr(nxt) + self.ptr(prv)
            full = (f"C:\\Users\\{USER}\\Downloads\\{n}" if i == 0 else f"C:\\Windows\\System32\\{n}").encode("utf-16-le")
            key = ("s", n)
            if key not in self.vars:
                self.vars[key] = self.alloc(len(full) + 2)
                self.put(self.vars[key], full + b"\0\0")
            s, short = self.vars[key], n.encode("utf-16-le")
            o = 6 * P
            pad = b"\0" * (P - 4)
            e[o:o + 3 * P] = self.ptr(b) + self.ptr(b + 0x1000) + self.ptr(size)
            u = lambda t, at: struct.pack("<HH", len(t), len(t) + 2) + pad + self.ptr(at)
            w = u(full, s) + u(short, s + len(full) - len(short))
            e[o + 3 * P:o + 3 * P + len(w)] = w
            self.put(ent[i], e)
        for k, h in enumerate(heads):
            self.put(h, self.ptr(ent[0] + 2 * P * k) + self.ptr(ent[-1] + 2 * P * k))
        self.put(self.peb + 2 * P, self.ptr(self.base))
        self.put(self.peb + 3 * P, self.ptr(ldr))
        if x:
            self.put(self.teb + 0x08, self.ptr(self.top) + self.ptr(self.top - 0x100000))
            self.put(self.teb + 0x30, self.ptr(self.teb))
            self.put(self.teb + 0x40, self.ptr(4712) + self.ptr(4716))
            self.put(self.teb + 0x60, self.ptr(self.peb))
            self.put(self.peb + 0x30, self.ptr(self.heap_id()))
            self.put(self.peb + 0xB8, struct.pack("<I", CORES))
            self.put(self.peb + 0x118, struct.pack("<IIH", 10, 0, 26100))
        else:
            if "teb" not in self.vars:                               # only once: the program keeps its list of error handlers here
                self.vars["teb"] = 1
                self.put(self.teb, self.ptr(0xFFFFFFFF) + self.ptr(self.top) + self.ptr(self.top - 0x100000))
            self.put(self.teb + 0x18, self.ptr(self.teb))
            self.put(self.teb + 0x20, self.ptr(4712) + self.ptr(4716))
            self.put(self.teb + 0x30, self.ptr(self.peb))
            self.put(self.peb + 0x18, self.ptr(self.heap_id()))
            self.put(self.peb + 0x64, struct.pack("<I", CORES))
            self.put(self.peb + 0xA4, struct.pack("<IIH", 10, 0, 26100))
        if "params" not in self.vars:                               # name, folder and command line
            self.vars["params"] = p = self.alloc(0x400)
            path = f"C:\\Users\\{USER}\\Downloads\\{self.name}"
            for off, t in (((0x60, path), (0x70, f'"{path}"')) if x else ((0x38, path), (0x40, f'"{path}"'))):
                b = t.encode("utf-16-le")
                s = self.alloc(len(b) + 2)
                self.put(s, b + b"\0\0")
                self.put(p + off, struct.pack("<HH", len(b), len(b) + 2) + b"\0" * (P - 4) + self.ptr(s))
            self.put(self.peb + 4 * P, self.ptr(p))
        # The shared clock page that some programs read directly.
        if 0x7FFE0000 not in self.maps:
            self.map(0x7FFE0000, PAGE, PROT_R)
            self.put(0x7FFE0004, struct.pack("<I", 0xFA00000))
            self.put(0x7FFE0320, struct.pack("<Q", (UPTIME << 24) // 0xFA00000))

    def heap_id(self):
        return self.vars.setdefault("heapid", self.alloc(64))

    # ----- the program -----
    def _load(self):
        pe = self.pe
        self.map(self.base, self.size, PROT_R | PROT_X)
        self.put(self.base, self.data[:pe.OPTIONAL_HEADER.SizeOfHeaders])
        for s in pe.sections:
            b = self.data[s.PointerToRawData:s.PointerToRawData + min(s.SizeOfRawData, up(max(s.Misc_VirtualSize, 1)))]
            if b and s.VirtualAddress + len(b) <= self.size:
                self.put(self.base + s.VirtualAddress, b)
        for m in list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])):
            lib = self.module(m.dll.decode("latin-1"))
            for i in m.imports:
                if i.address:
                    n = i.name.decode("latin-1") if i.name else self.ordinal(m.dll.decode("latin-1"), i.ordinal)
                    self.put(i.address, self.ptr(self.find(lib, n)))
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        slot, block = self.alloc(64 * self.P), self.alloc(0x100)              # every thread's own storage
        if tls:
            t = tls.struct
            b = self.get(t.StartAddressOfRawData, min(max(t.EndAddressOfRawData - t.StartAddressOfRawData, 0), 1 << 24))
            block = self.alloc(len(b) + min(t.SizeOfZeroFill, 1 << 24) + 64)
            self.put(block, b)
            if self.base <= t.AddressOfIndex < self.base + self.size:
                self.put(t.AddressOfIndex, bytes(4))
        self.put(slot, self.ptr(block))
        self.put(self.teb + (0x58 if self.x64 else 0x2C), self.ptr(slot))
        # libraries this file can't start without, and that a scan of one file can't have
        ours = {"vcruntime140", "vcruntime140_1", "mscoree"} | set(table())
        self.absent = sorted({n[:-4] if n.endswith(".dll") else n for n in (m.dll.decode("latin-1").lower() for m in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
                              if not n.startswith(("api-ms", "ext-ms"))} - ours)

    def ordinal(self, dll, n):
        try:
            import ordlookup
            r = ordlookup.ordLookup(dll.lower().encode(), n)
            return r.decode() if r else f"Ordinal{n}"
        except Exception:
            return f"Ordinal{n}"

    def log(self, kind, detail):
        d = "".join(c if c.isprintable() else " " for c in str(detail))[:500]
        if len(self.events) < 400 and [kind, d] not in self.events:
            self.events.append([kind, d])

    def keep(self, how, b):
        if len(b) >= 64 and len(self.blobs) < 12 and all(b != x for _, x in self.blobs):
            self.blobs.append((how, bytes(b)))

    # ----- traps -----
    def on_fault(self, u, access, at, size, value, _):
        """Any trap stops the processor. fix() then decides what happens, with nothing running."""
        self.fault = (access, at, size)
        return False

    def fix(self, access, at, size):
        U, p = self.uc, at & ~(PAGE - 1)
        if access == U.UC_MEM_FETCH_PROT and self.lib <= at < self.lib_end:
            return self.windows_call(at)
        if access == U.UC_MEM_WRITE_PROT:
            for q in {p, at + max(size, 1) - 1 & ~(PAGE - 1)}:
                if self.prot.get(q, 0) & PROT_W or q not in self.prot:
                    continue
                if self.lib <= q < self.lib_end:                       # someone is patching Windows itself
                    self.log("patches", self.nearest(q, at))
                    self.guard(q, PROT_R | PROT_W)
                    continue
                self.flips[q] = self.flips.get(q, 0) + 1
                self.dirty.add(q)
                here = q == self.u.reg_read(self.IP) & ~(PAGE - 1)      # it is editing the page it runs from
                self.guard(q, PROT_R | PROT_W | (PROT_X if here or self.flips[q] > 24 else 0))
            return True
        if access == U.UC_MEM_FETCH_PROT:
            ip = self.u.reg_read(self.IP)
            for q in {p, ip & ~(PAGE - 1)}:
                if q in self.prot and not self.prot[q] & PROT_X:
                    self.unlocked(q, ip if q == ip & ~(PAGE - 1) else at)
                    self.guard(q, PROT_R | PROT_X | (PROT_W if self.flips.get(q, 0) > 24 else 0))
            return True
        def pages():                                                   # nobody wants this error: give it an empty page and see where it goes
            if access not in (U.UC_MEM_READ_UNMAPPED, U.UC_MEM_WRITE_UNMAPPED) or self.zero >= 64 or not 0xFFFF < at < 1 << 47:
                return False
            self.zero += 1
            for q in {p, at + max(size, 1) - 1 & ~(PAGE - 1)}:
                if q not in self.prot:
                    self.map(q, PAGE, PROT_R | PROT_W)
            return True
        ip = self.u.reg_read(self.IP)
        kind = 1 if access == U.UC_MEM_WRITE_UNMAPPED else 0 if access == U.UC_MEM_READ_UNMAPPED else 8
        return self.trap(0xC0000005, ip, (kind, at), f"it crashed at {ip:#x} (used address {at:#x})", pages)

    # ----- errors: real Windows hands them to the program's own error handlers, and malware hides its work in there -----
    def reg_ids(self):
        R = self.uc.x86_const
        L = "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15 RIP" if self.x64 else "EDI ESI EBX EDX ECX EAX EBP EIP ESP"
        return {n: getattr(R, "UC_X86_REG_" + n) for n in L.split() + ["EFLAGS"]}

    def regs(self):
        return {n: self.u.reg_read(r) for n, r in self.reg_ids().items()}

    def set_regs(self, g):
        for n, r in self.reg_ids().items():
            self.u.reg_write(r, g[n] & ((1 << 8 * self.P) - 1 if n != "EFLAGS" else 0xFFFFFFFF))

    def context(self, g):
        """The processor's state, laid out the way Windows shows it to error handlers."""
        if self.x64:
            b = bytearray(1232)
            struct.pack_into("<I", b, 0x30, 0x10000B)
            struct.pack_into("<I", b, 0x34, 0x1F80)
            struct.pack_into("<I", b, 0x44, g["EFLAGS"])
            for i, n in enumerate("RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15 RIP".split()):
                struct.pack_into("<Q", b, 0x78 + 8 * i, g[n])
            return bytes(b)
        b = bytearray(716)
        struct.pack_into("<I", b, 0, 0x10007)
        for o, n in zip((0x9C, 0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xC0, 0xC4), "EDI ESI EBX EDX ECX EAX EBP EIP EFLAGS ESP".split()):
            struct.pack_into("<I", b, o, g[n])
        for o, v in ((0x8C, 0x2B), (0x90, 0x53), (0x94, 0x2B), (0x98, 0x2B), (0xBC, 0x23), (0xC8, 0x2B)):
            struct.pack_into("<I", b, o, v)
        return bytes(b)

    def from_context(self, at):
        b = self.get(at, 1232 if self.x64 else 716)
        if len(b) < 716:
            return False
        if self.x64:
            g = {n: struct.unpack_from("<Q", b, 0x78 + 8 * i)[0] for i, n in enumerate("RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15 RIP".split())}
            g["EFLAGS"] = struct.unpack_from("<I", b, 0x44)[0]
        else:
            g = {n: struct.unpack_from("<I", b, o)[0] for o, n in zip((0x9C, 0xA0, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xC0, 0xC4), "EDI ESI EBX EDX ECX EAX EBP EIP EFLAGS ESP".split())}
        self.set_regs(g)
        return True

    def ask(self, fn, args, then):
        """Run one of the program's own functions. When it returns, then(answer) decides what happens next."""
        sp = self.u.reg_read(self.SP) & ~0xF
        if self.x64:
            sp -= 0x48
            for r, v in zip(self.ARG, args):
                self.u.reg_write(r, v)
            self.put(sp, self.ptr(self.find(self.mods["ntdll"], "MalpeelReturn")))
        else:
            sp -= 0x44
            self.put(sp, self.ptr(self.find(self.mods["ntdll"], "MalpeelReturn")) + b"".join(self.ptr(v) for v in args))
        self.u.reg_write(self.SP, sp)
        self.u.reg_write(self.IP, fn)
        self.inside = self.inside[-64:] + [(sp, then)]
        return True

    def answered(self):
        r, sp = self.u.reg_read(self.AX) & 0xFFFFFFFF, self.u.reg_read(self.SP)
        while self.inside:
            at, then = self.inside.pop()
            if at < sp <= at + 0x40:                    # handlers that jumped away instead of returning leave old entries behind
                return then(r)
        self.why = "its error handler returned to nowhere"
        return False

    def trap(self, code, addr, info=(), why="", otherwise=None):
        """Something went wrong in the program. Offer it to its error handlers in the same order as Windows."""
        self.traps += 1
        self.where[(code, addr)] = same = self.where.get((code, addr), 0) + 1
        if same > 60 and code == 0xC0000005 and len(self.where) < 20:        # stuck on one spot: far more often a gap in this VM than an attack, so it is never held against the program
            raise Stop("it got stuck on one error it could not get past")
        if self.traps > 5000:
            raise Stop("it caused errors over and over to waste time")
        g = self.regs()
        s = {"code": code, "regs": g, "why": why, "otherwise": otherwise, "veh": list(self.veh), "n": 0}
        sp = (g["RSP" if self.x64 else "ESP"] - 0x800) & ~0xF
        rec, ctx, ptrs = sp + 0x20, sp + 0x100, sp
        info = list(info)[:15]
        b = struct.pack("<II", code, 0) + self.ptr(0) + self.ptr(addr) + struct.pack("<I", len(info)) + (b"\0" * 4 if self.x64 else b"") + b"".join(self.ptr(x) for x in info)
        try:
            self.put(rec, b)
            self.put(ctx, self.context(g))
            self.put(ptrs, self.ptr(rec) + self.ptr(ctx))
        except Exception:
            self.why = self.why or why
            return False
        self.u.reg_write(self.SP, sp)
        s.update(rec=rec, ctx=ctx, ptrs=ptrs, sp=sp, frame=dict(g) if self.x64 else self.rptr(self.teb))
        return self.offer(s)

    def offer(self, s):
        again = lambda r: self.from_context(s["ctx"]) if r == 0xFFFFFFFF else self.offer(s)      # -1: carry on where it stopped
        self.u.reg_write(self.SP, s["sp"])
        if s["veh"]:
            return self.handling() and self.ask(s["veh"].pop(0), [s["ptrs"]], again)
        s["n"] += 1
        if s["n"] < 80 and (self.offer64(s) if self.x64 else self.offer32(s)):
            return True
        self.set_regs(s["regs"])
        if s["otherwise"] and s["otherwise"]():
            if self.uef and len(self.threads) < 8 and "uef" not in self.vars:       # carry on, but also try its last-resort handler afterwards
                rec, ctx, at = self.alloc(160), self.alloc(1232), self.alloc(16)
                self.put(rec, self.get(s["rec"], 160))
                self.put(ctx, self.get(s["ctx"], 1232))
                self.put(at, self.ptr(rec) + self.ptr(ctx))
                self.vars["uef"] = 1
                self.threads.append((self.uef, (at,)))
            return True
        if self.uef and not s.get("last"):
            s["last"] = 1
            self.u.reg_write(self.SP, s["sp"])
            return self.handling() and self.ask(self.uef, [s["ptrs"]], lambda r: self.from_context(s["ctx"]) if r == 0xFFFFFFFF else self.gave_up(s))
        return self.gave_up(s)

    def gave_up(self, s):
        self.why = self.why or s["why"]
        return False

    def handling(self):
        self.log("note", "Something went wrong in it, and its own error handler took over. Many programs do this, and malware does it on purpose to lose scanners")
        return True

    def offer32(self, s):
        rec = s["frame"]
        if rec in (0, 0xFFFFFFFF) or len(self.get(rec, 8)) < 8:
            return False
        s["frame"], fn = self.rptr(rec), self.rptr(rec + 4)
        return self.handling() and self.ask(fn, [s["rec"], rec, s["ctx"], s["sp"] + 0x10], lambda r: self.from_context(s["ctx"]) if r == 0 else self.offer(s))

    def entry64(self, rip):
        """The program's own notes on how to undo the function at this address: (start, end, notes, base)."""
        H = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        for base, at, size in [(self.base, self.base + H.VirtualAddress, H.Size)] + self.tables:
            t = self.get(at, min(size, 0x200000)) if size else b""
            lo, hi, r = 0, len(t) // 12 - 1, rip - base
            while lo <= hi:
                k = (lo + hi) // 2
                a, z, u = struct.unpack_from("<III", t, 12 * k)
                if r < a:
                    hi = k - 1
                elif r >= z:
                    lo = k + 1
                else:
                    return a, z, u, base
        return None

    def undo64(self, g):
        """Step out of one function. Answers (registers in its caller, its frame, its table of guarded parts)."""
        N = "RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15".split()
        c, e, table = dict(g), self.entry64(g["RIP"]), None
        frame = g["RSP"]
        if e:
            a, _, u, base = e
            for depth in range(8):
                h = self.get(base + u, 4)
                if len(h) < 4:
                    return None
                flags, pro, n, fr = h[0] >> 3, h[1], h[2], h[3]
                w = struct.unpack(f"<{n}H", self.get(base + u + 4, 2 * n).ljust(2 * n, b"\0"))
                off = g["RIP"] - base - a if not depth else 1 << 30
                if fr & 15 and off >= pro and not depth:
                    frame = g[N[fr & 15]] - (fr >> 4) * 16
                i = 0
                while i < n:
                    at, op, x = w[i] & 255, w[i] >> 8 & 15, w[i] >> 12
                    size = {1: 3 if x else 2, 4: 2, 5: 3, 8: 2, 9: 3}.get(op, 1)
                    if at <= off:
                        if op == 0:
                            c[N[x]] = self.rptr(c["RSP"])
                            c["RSP"] += 8
                        elif op == 1:
                            c["RSP"] += w[i + 1] | w[i + 2] << 16 if x else w[i + 1] * 8
                        elif op == 2:
                            c["RSP"] += x * 8 + 8
                        elif op == 3:
                            c["RSP"] = c[N[fr & 15]] - (fr >> 4) * 16
                        elif op in (4, 5):
                            c[N[x]] = self.rptr(frame + (w[i + 1] * 8 if op == 4 else w[i + 1] | w[i + 2] << 16))
                    i += size
                end = base + u + 4 + 2 * (n + n % 2)
                if flags & 4:
                    a, _, u = struct.unpack("<III", self.get(end, 12).ljust(12, b"\0"))
                    continue
                if flags & 1:
                    table = end + 4
                break
        c["RIP"] = self.rptr(c["RSP"])
        c["RSP"] += 8
        return c, frame, table

    def offer64(self, s):
        g = s["frame"]
        for _ in range(64):
            todo = s.setdefault("todo", None)
            if todo is None:
                if not self.base <= g["RIP"] < self.base + self.size and not self.entry64(g["RIP"]):
                    return False
                try:
                    r = self.undo64(g)
                except (IndexError, struct.error):
                    r = None
                if not r:
                    return False
                s["next"], s["est"], table = r
                todo, base = s["todo"], _ = [], 0
                if table:
                    base = (self.entry64(g["RIP"]) or (0, 0, 0, self.base))[3]
                    n = int.from_bytes(self.get(table, 4), "little")
                    rva = g["RIP"] - base - (1 if s.get("deep") else 0)
                    if 0 < n < 200:
                        for a, z, f, to in struct.iter_unpack("<IIII", self.get(table + 4, 16 * n).ljust(16 * n, b"\0")):
                            if a <= rva < z and to and to < self.size and f < self.size:
                                todo.append((base + f if f > 1 else 1, base + to))
            if todo:
                f, to = todo.pop(0)

                def go(_=None):                        # undo everything down to this function and enter its error block
                    n = dict(g)
                    n["RIP"], n["RAX"] = to, s["code"]
                    self.set_regs(n)
                    return True
                self.handling()
                if f == 1:
                    return go()
                return self.ask(f, [s["ptrs"], s["est"]], lambda r: go() if r == 1 else self.from_context(s["ctx"]) if r == 0xFFFFFFFF else self.offer(s))
            g = s["frame"] = s["next"]
            s["todo"], s["deep"] = None, 1
        return False

    def cpu_error(self, why=""):
        """The processor refused an instruction. Work out which error Windows would report."""
        ip, R = self.u.reg_read(self.IP), self.uc.x86_const
        b, fl = self.get(ip, 4), self.u.reg_read(R.UC_X86_REG_EFLAGS)
        if self.get(ip - 2, 2) == b"\xcd\x2e":
            return self.core_call()
        if fl & 0x100:
            self.u.reg_write(R.UC_X86_REG_EFLAGS, fl & ~0x100)
            return self.trap(0x80000004, ip, (), f"it stopped at {ip:#x}: single step")
        for back, code in ((b"\xcc", 0), (b"\xcd\x03", 0), (b"\xcd\x2d", 1)):
            if self.get(ip - len(back), len(back)) == back and b[:1] not in (b"\xf6", b"\xf7"):
                if not code:
                    self.u.reg_write(self.IP, ip - len(back))
                return self.trap(0x80000003, ip - len(back), (0,), f"it stopped itself at {ip:#x}")
        if b[:2] == b"\xcd\x29" or self.get(ip - 2, 2) == b"\xcd\x29":
            raise Stop("it shut itself down after one of its own safety checks failed")
        op = b.lstrip(b"\x66\x67\x2e\x36\x3e\x26\x64\x65\xf2\xf3")
        op = op[1:] if self.x64 and op[:1] and 0x40 <= op[0] < 0x50 else op
        if op[:1] not in (b"\xf6", b"\xf7") and "21" in why:        # the browser's processor names the start of the block, so look ahead for the division
            m = re.search(rb"[\xf6\xf7][\x30-\x3f\x70-\x7f\xb0-\xbf\xf0-\xff]", self.get(ip, 256))
            if m:
                ip += m.start() - (1 if self.x64 and m.start() and 0x40 <= self.get(ip + m.start() - 1, 1)[0] < 0x50 else 0)
                self.u.reg_write(self.IP, ip)
                op = b"\xf7"
        if op[:1] in (b"\xf6", b"\xf7"):
            return self.trap(0xC0000094, ip, (), f"it divided by zero at {ip:#x}")
        if op[:1] == b"\xf1":
            self.u.reg_write(self.IP, ip + 1)
            return self.trap(0x80000004, ip + 1, (), f"it stopped itself at {ip:#x}")
        if op[:1] in (b"\xc4", b"\xc5", b"\x62") and self.x64:
            return self.trap(0xC000001D, ip, (), "it needs a newer processor than the VM has")
        return self.trap(0xC000001D, ip, (), f"it used an instruction that doesn't exist at {ip:#x}")

    def core_call(self):
        """A program that skips Windows' normal calls and talks to its core directly. Security tools watch the normal calls, so malware goes around them."""
        self.straight += 1
        if self.straight == 1:
            self.log("direct", "It asked the core of Windows directly, skipping the calls that security tools watch")
        if self.straight > 2000:
            self.why = "it talks to the Windows core directly"
            return False
        self.u.reg_write(self.AX, 0)
        return True

    def nearest(self, page, at):
        m = next(((b, x) for b, x in self.bymod.items() if b <= at < b + x[1]), None)
        n = self.stub.get(at & ~15) if m else None
        return f"{n[0]}.dll {n[1]}" if n else (m[1][0] + ".dll" if m else hex(at))

    def unlocked(self, p, at):
        """The program jumped into something it wrote itself. That is freshly unlocked code."""
        if p in self.vars.get("ours", ()):
            return
        self.ran.add(p)
        fresh = len(self.dirty) - self.wave
        if self.base <= p < self.base + self.size:
            if (not self.dumps or fresh >= 4) and len(self.dumps) < 6:
                self.wave = len(self.dirty)
                self.dumps.append(("image", self.base, at, self.get(self.base, self.size)))
        else:
            start = next((b for b, s in self.maps.items() if b <= p < b + s), p)
            if not any(d[0] == "block" and d[1] == start and fresh < 2 for d in self.dumps) and len(self.dumps) < 6:
                self.wave = len(self.dirty)
                self.dumps.append(("block", start, at, self.get(start, self.maps.get(start, PAGE))))

    def windows_call(self, at):
        s = self.stub.get(at)
        if not s:
            self.why = "it jumped into the middle of Windows"
            return False
        n = s[1]
        if n == "MalpeelReturn":
            return self.answered()
        self.calls += 1
        self.counts[n] = self.counts.get(n, 0) + 1
        if len(self.calllog) < 4000 and self.counts[n] <= 50:
            self.calllog.append([s[0][:120], n[:200]])          # the whole call sequence, in order, for professional eyes
        if self.calls > CALLS:
            raise Stop("it made too many calls")
        if n in ("_initterm", "_initterm_e"):
            self.u.reg_write(self.IP, self.vars["run_list"])
            return True
        if self.counts[n] > 3000 and n in IDLE:
            self.log("note", "It opened and then waited for someone to use it, like any program with a window. What it does after a click was not seen")
            raise Stop("it was waiting for someone to use it")
        if self.counts[n] > 60_000:
            raise Stop(f"it called {n} over and over to waste time")
        if n in ("RaiseException", "RtlRaiseException", "_CxxThrowException", "DebugBreak", "DbgBreakPoint", "NtRaiseException"):
            return self.raised(s, n)
        if n in ("NtContinue", "ZwContinue", "RtlRestoreContext"):
            return self.from_context(self.arg(0))
        try:
            r = Windows.call(self, s[0], n)
        except Stop:
            raise
        except Exception as e:
            self.log("note", f"{n} could not be pretended: {type(e).__name__}")
            r = 0
        sp = self.u.reg_read(self.SP)
        self.u.reg_write(self.AX, (0 if r is None else int(r)) & (1 << 8 * self.P) - 1)
        self.u.reg_write(self.IP, self.rptr(sp))
        self.u.reg_write(self.SP, sp + self.P + (0 if self.x64 else self.bytes_of(s)))
        return True

    def raised(self, s, n):
        """The program reports an error by itself."""
        a, sp = [self.arg(i) for i in range(4)], self.u.reg_read(self.SP)
        self.u.reg_write(self.AX, 0)
        self.u.reg_write(self.IP, self.rptr(sp))
        self.u.reg_write(self.SP, sp + self.P + (0 if self.x64 else self.bytes_of(s)))
        ip = self.u.reg_read(self.IP)
        if "Break" in n:
            return self.trap(0x80000003, ip, (0,), f"it stopped itself at {ip:#x}")
        if n == "_CxxThrowException":
            return self.trap(0xE06D7363, ip, (0x19930520, a[0], a[1], self.base if self.x64 else 0), "it raised an error that the VM could not follow")
        if n == "RaiseException":
            code, k = a[0] & 0xFFFFFFFF, min(a[2] & 0xFFFFFFFF, 15) if a[3] > 0xFFFF else 0
            info = [self.rptr(a[3] + self.P * i) for i in range(k)]
        else:
            code, info = int.from_bytes(self.get(a[0], 4), "little"), []
        quiet = code in (0x406D1388, 0x40010006, 0x4001000A)                  # only messages for a debugger
        return self.trap(code, ip, info, "it raised an error that the VM could not follow", (lambda: True) if quiet else None)

    def bytes_of(self, s):
        """32-bit Windows calls clean up their own arguments, so the size matters."""
        t = table()
        if s[1] in t.get(s[0], {}):
            return t[s[0]][s[1]]
        return next((d[s[1]] for d in t.values() if s[1] in d), 0)

    def arg(self, i):
        if self.x64:
            return self.u.reg_read(self.ARG[i]) if i < 4 else self.rptr(self.u.reg_read(self.SP) + 0x28 + 8 * (i - 4))
        return self.rptr(self.u.reg_read(self.SP) + 4 + 4 * i)

    def go(self, at, *a):
        """Run from an address until it returns or the machine stops."""
        U, sp = self.uc, self.top - 0x8000
        quit_at = self.vars.setdefault("quit", self.alloc(PAGE * 2) + PAGE & ~(PAGE - 1))
        if self.x64:
            sp -= 0x48
            self.put(sp, self.ptr(quit_at))
            for r, v in zip(self.ARG, a):
                self.u.reg_write(r, v)
        else:
            sp -= 0x40
            self.put(sp, self.ptr(quit_at) + b"".join(self.ptr(v) for v in a))
            self.put(self.teb, self.ptr(0xFFFFFFFF))
        self.u.reg_write(self.SP, sp)
        self.u.reg_write(self.IP, at)
        self.inside = []
        while True:
            left = self.end - time.time()
            if left <= 0:
                raise Stop("ran out of time")
            self.fault = None
            try:
                self.u.emu_start(self.u.reg_read(self.IP), quit_at, int(left * 1_000_000), 0)
            except Stop:
                raise
            except Exception as e:                  # traps arrive as errors from the emulator
                if not (self.cpu_error(str(getattr(e, "errno", e))) if self.fault is None else self.fix(*self.fault)):
                    return
                continue
            ip = self.u.reg_read(self.IP)
            if self.direct:
                self.direct = False
                if not self.core_call():
                    return
            elif ip == quit_at:
                return
            elif self.get(ip - 1, 1) == b"\xf4":                          # only Windows itself may pause the processor
                self.u.reg_write(self.IP, ip - 1)
                if not self.trap(0xC0000096, ip - 1, (), f"it tried to pause the processor at {ip - 1:#x}"):
                    return

    def on_direct(self, *_):
        self.direct = True
        self.u.emu_stop()

    def run(self):
        U = self.uc
        for i in (699, 700):                                                  # the "syscall" and "sysenter" instructions
            self.u.hook_add(U.UC_HOOK_INSN, self.on_direct, None, 1, 0, i)
        self.end = time.time() + self.limit
        self.u.hook_add(U.UC_HOOK_MEM_WRITE_PROT | U.UC_HOOK_MEM_FETCH_PROT | U.UC_HOOK_MEM_READ_UNMAPPED | U.UC_HOOK_MEM_WRITE_UNMAPPED | U.UC_HOOK_MEM_FETCH_UNMAPPED, self.on_fault)
        entry = self.base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        starts = [(entry, (self.base, 1, 0))]
        tls = getattr(self.pe, "DIRECTORY_ENTRY_TLS", None)
        if tls and tls.struct.AddressOfCallBacks:
            for k in range(8):
                cb = self.rptr(tls.struct.AddressOfCallBacks + self.P * k)
                if not self.base <= cb < self.base + self.size:
                    break
                starts.insert(k, (cb, (self.base, 1, 0)))
        done = 0
        while starts and time.time() < self.end and done < 96:
            at, a = starts.pop(0)
            done += 1
            try:
                self.go(at, *a)
            except Stop as e:
                self.why = str(e)
                if kill_kind(self.why):
                    break               # an attack on the VM: nothing else gets to run in it
            if time.time() >= self.end:
                self.why = "ran out of time"
            if self.why and "exit" not in self.why and not self.threads and not starts:
                break   # keep going through other entry points to capture every call
            starts += self.threads
            self.threads = []
        return self.result()

    def early(self):
        """Did it break before it was done? Leaving by itself is normal. A file that needs other files breaks on any computer without them."""
        w = self.why
        return bool(w) and not self.absent and not kill_kind(w) and not any(x in w for x in ("exited", "shut itself down", "sleep forever", "waiting for someone"))

    # ----- what came out -----
    def result(self):
        out, seen = [], set()

        def give(how, b):
            h = hashlib.sha256(b).hexdigest()
            if h not in seen and h != hashlib.sha256(self.data).hexdigest() and len(out) < 10 and len(b) >= 64:
                seen.add(h)
                out.append((how, b))
        for kind, start, at, mem in self.dumps[-3:]:
            try:                                # one broken piece must never cost the whole report
                if kind == "image" and len(self.dirty) >= 2:
                    give("Unlocked program.exe", self.image(mem, at))
                elif kind == "block":
                    inner = list(programs(mem))
                    if not inner and len(mem.rstrip(b"\0")) > 48:
                        give("Unlocked code.exe", self.block(start, mem, at))
            except (struct.error, ValueError, OverflowError, IndexError, KeyError, MemoryError, AttributeError):
                give("Unlocked memory.bin", bytes(mem))
        for how, b in self.blobs + [("Saved in the sealed folder: " + re.split(r"[\\/]", k)[-1][:60], bytes(v)) for k, v in self.files.items()]:
            inner = list(programs(b))
            for x in inner:
                give(how + (".exe" if not how.lower().endswith((".exe", ".dll")) else ""), x)
            if not inner:
                give(how, b)
        for start, size in list(self.maps.items()):              # finished programs lying around in memory
            if self.lib <= start < self.lib_end or start == self.base or size > 64 * 1024 * 1024 or not any(p in self.dirty or self.prot.get(p, 0) & PROT_W for p in range(start, start + size, PAGE)):
                continue
            for x in programs(self.get(start, size)):
                give("Program unlocked in memory.exe", x)
        unlocked = bool(out) and (len(self.dirty) >= 2 or bool(self.blobs))
        return {"unlocked": unlocked, "layers": out, "events": self.events, "calls": self.calls, "why": self.why or "it finished", "early": self.early(), "absent": self.absent[:12], "files": [[k[:200], len(v)] for k, v in self.files.items()][:60], "calllog": [[d, c] for d, c in self.calllog], "requests": self.web[:200],
                "top": sorted(self.counts.items(), key=lambda x: -x[1])[:12]}

    def slots(self, mem, rva0=0):
        """Where the unlocked program keeps the addresses of Windows calls."""
        out, P = {}, self.P
        lo, hi = self.lib, self.lib_next
        key = (lo >> 32 if self.x64 else lo >> 24).to_bytes(4 if self.x64 else 1, "little")[: 2 if self.x64 else 1]
        for m in re.finditer(re.escape(key), mem):
            o = m.start() - (4 if self.x64 else 3)
            if o < 0 or o % P:
                continue
            v = int.from_bytes(mem[o:o + P], "little")
            if lo <= v < hi and v in self.stub:
                out[rva0 + o] = self.stub[v]
        return out

    def image(self, mem, entry):
        H = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        secs = [(s.Name.rstrip(b"\0").decode("latin-1")[:8] or f"part{i}", s.VirtualAddress, mem[s.VirtualAddress:s.VirtualAddress + up(max(s.Misc_VirtualSize, s.SizeOfRawData))], s.Characteristics & 0x60000060 | 0x40000000)
                for i, s in enumerate(self.pe.sections)]
        secs = [(re.sub(r"(?i)^upx", "part", n), r, b, c) for n, r, b, c in secs]
        dirs = {i: (H[i].VirtualAddress, H[i].Size) for i in (2, 3) if H[i].VirtualAddress and H[i].VirtualAddress + H[i].Size <= len(mem)}
        inner = mem                                                   # an unlocked program often brings its own function list back
        return build_pe(self.x64, self.base, secs, entry - self.base, dirs, self.slots(inner))

    def block(self, start, mem, entry):
        mem = mem[:16 * 1024 * 1024]
        base = start - 0x1000
        return build_pe(self.x64, base, [(".text", 0x1000, mem, 0x60000020)], entry - base, None, self.slots(mem, 0x1000))

    def close(self):
        """Wipe and drop everything. Nothing about this machine survives."""
        for at, size in list(self.maps.items()):
            try:
                self.u.mem_unmap(at, size)
            except Exception:
                pass
        if hasattr(self.u, "close"):
            self.u.close()
        self.__dict__.clear()


def programs(b, most=4):
    """Complete Windows programs inside a piece of memory, whether stored as a file or already spread out."""
    import pefile
    pos, n = b.find(b"MZ"), 0
    while pos >= 0 and n < most:
        lf = int.from_bytes(b[pos + 60:pos + 64], "little")
        if 64 <= lf < 0x1000 and b[pos + lf:pos + lf + 4] == b"PE\0\0":
            try:
                pe = pefile.PE(data=b[pos:], fast_load=True)
                raw = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=0)
                if pe.sections and raw >= 512:
                    s = max(pe.sections, key=lambda s: s.SizeOfRawData)
                    spread = s.VirtualAddress != s.PointerToRawData and not any(b[pos + s.PointerToRawData:pos + s.PointerToRawData + 64]) and any(b[pos + s.VirtualAddress:pos + s.VirtualAddress + 64])
                    n += 1
                    if spread:
                        H = pe.OPTIONAL_HEADER
                        secs = [(x.Name.rstrip(b"\0").decode("latin-1") or "part", x.VirtualAddress, b[pos + x.VirtualAddress:pos + x.VirtualAddress + up(max(x.Misc_VirtualSize, 1))], x.Characteristics) for x in pe.sections]
                        yield build_pe(pe.FILE_HEADER.Machine == 0x8664, H.ImageBase, secs, H.AddressOfEntryPoint, {i: (H.DATA_DIRECTORY[i].VirtualAddress, H.DATA_DIRECTORY[i].Size) for i in (1, 2, 3)})
                    elif pos + raw <= len(b) + 512:
                        yield bytes(b[pos:pos + raw])
            except Exception:
                pass
        pos = b.find(b"MZ", pos + 2)


class Windows:
    """What the virtual Windows answers. It only fills in the program's own memory and writes down what was asked."""
    HOME = f"C:\\Users\\{USER}"
    ENV = {"TEMP": HOME + r"\AppData\Local\Temp", "TMP": HOME + r"\AppData\Local\Temp", "APPDATA": HOME + r"\AppData\Roaming", "LOCALAPPDATA": HOME + r"\AppData\Local", "USERPROFILE": HOME, "USERNAME": USER, "COMPUTERNAME": PC,
           "PROGRAMDATA": r"C:\ProgramData", "PUBLIC": r"C:\Users\Public", "WINDIR": r"C:\Windows", "SYSTEMROOT": r"C:\Windows", "COMSPEC": r"C:\Windows\System32\cmd.exe", "NUMBER_OF_PROCESSORS": str(CORES), "PROGRAMFILES": r"C:\Program Files", "OS": "Windows_NT"}
    TRUE = set("""VirtualFree HeapFree HeapDestroy CloseHandle SetEvent ResetEvent FreeLibrary SetThreadPriority InitializeCriticalSectionAndSpinCount InitializeCriticalSectionEx TryEnterCriticalSection FlushInstructionCache SetPriorityClass TlsFree FlsFree
        SetFileAttributes SetHandleInformation ReleaseMutex GetExitCodeProcess GetExitCodeThread TerminateThread SwitchToThread SetProcessWorkingSetSize SetInformationJobObject AssignProcessToJobObject SetStdHandle FlushFileBuffers SetEndOfFile
        VirtualLock VirtualUnlock IsProcessorFeaturePresent HeapValidate HeapSetInformation SetConsoleCtrlHandler SetProcessDEPPolicy AdjustTokenPrivileges LookupPrivilegeValue OpenProcessToken OpenThreadToken CryptAcquireContext CryptGenRandom
        CryptReleaseContext CryptDestroyKey CryptDestroyHash CryptHashData InternetCloseHandle WinHttpCloseHandle WinHttpReceiveResponse InternetSetOption WinHttpSetOption IsWindowVisible ShowWindow UpdateWindow DestroyWindow PostMessage TranslateMessage
        GetVolumeInformation GetDiskFreeSpaceEx GetFileSizeEx SetFilePointerEx CopyFile MoveFile MoveFileEx RemoveDirectory GetComputerNameEx EnumWindows EnumDisplayMonitors GetMonitorInfo GetProcessTimes GetTokenInformation Wow64DisableWow64FsRedirection
        SetFileTime GetFileTime DeviceIoControl WriteConsole GetConsoleMode SetConsoleMode ReadProcessMemory GetThreadContext SetThreadContext Wow64GetThreadContext Wow64SetThreadContext DuplicateHandle InitOnceExecuteOnce InitializeSListHead""".split())
    HANDLE = set("""OpenProcess CreateMutex CreateMutexEx CreateEvent CreateEventEx OpenEvent CreateSemaphore CreateFileMapping OpenMutex CreateToolhelp32Snapshot GetProcessHeap HeapCreate CreateJobObject InternetOpen WinHttpOpen CreateWindowEx GetDC LoadIcon LoadCursor
        RegisterClass RegisterClassEx OpenSCManager OpenService CreateService socket WSASocket GetDesktopWindow GetForegroundWindow OpenThread CreateIoCompletionPort CreateWaitableTimer AddVectoredContinueExceptionHandler GetStdHandle
        SetWindowsHookEx CreateCompatibleDC CreateCompatibleBitmap SelectObject LoadImage GlobalFindAtom RegisterClipboardFormat CreateThreadpoolTimer CreateThreadpoolWork BeginPaint GetWindowDC GetStockObject CreateSolidBrush LoadMenu LoadAccelerators""".split())

    @staticmethod
    def call(m, dll, full):
        n = full[:-1] if len(full) > 3 and full[-1] in "AW" and (full[-2].islower() or full[-2].isdigit() or full[-3:-1] in ("Ex", "32")) else full
        wide = full.endswith("W") and n != full
        a, T = m.arg, lambda i: m.text(m.arg(i), wide)
        f = getattr(Windows, "x_" + n, None)
        if f:
            return f(m, a, T, wide)
        import deep
        got = deep.API.get(n)
        if got and got[0] not in ("Files", "Encryption") and n not in ("IsDebuggerPresent",):
            bits = [t for i in range(5) if (t := m.text(a(i), wide, 200)) and len(t) > 2 and t.isprintable()] if a(0) is not None and re.search(r"Service|Reg|Url|Http|Internet|Ftp|Find|Directory|Logon|Cred|Dns|WNet|NetUser|Shell|Lookup", n) else []      # only calls that really take names, so leftovers are never shown as facts
            m.log("calls", f"{got[1]}: {n}" + (f" ({'; '.join(bits[:3])})" if bits else ""))
        if n in Windows.TRUE:
            return 1
        if n in Windows.HANDLE:
            m.handles += 4
            return m.handles
        if dll == "ntdll" and n.startswith(("Nt", "Zw", "Rtl", "Ldr")):
            return 0
        return 0

    # memory
    def x_VirtualAlloc(m, a, T, w, at=None, n=None):
        at, n = a(0) if at is None else at, a(1) if n is None else n
        if not n or n > MEMORY:
            return 0
        if at and (at & ~(PAGE - 1)) in m.prot:
            return at & ~(PAGE - 1)
        if at and at > 0x10000 and not any(p in m.prot for p in range(at & ~0xFFFF, at + n, PAGE)):
            return m.map(at & ~(PAGE - 1), n + at % PAGE, PROT_R | PROT_W)
        return m.big(n)

    def x_VirtualAllocEx(m, a, T, w): m.log("calls", "Makes room inside another program"); return Windows.x_VirtualAlloc(m, a, T, w, 0, a(2))
    def x_NtAllocateVirtualMemory(m, a, T, w):
        r = Windows.x_VirtualAlloc(m, a, T, w, m.rptr(a(1)), m.rptr(a(3)))
        m.put(a(1), m.ptr(r))
        return 0
    x_ZwAllocateVirtualMemory = x_NtAllocateVirtualMemory

    def x_VirtualProtect(m, a, T, w):
        if a(3) > 0xFFFF:
            m.put(a(3), struct.pack("<I", 0x40 if m.prot.get(a(0) & ~(PAGE - 1), 0) & PROT_X else 4))
        return 1                                          # malpeel keeps its own traps whatever the program asks for
    x_VirtualProtectEx = x_VirtualProtect
    def x_NtProtectVirtualMemory(m, a, T, w): return 0
    x_ZwProtectVirtualMemory = x_NtProtectVirtualMemory

    def x_VirtualQuery(m, a, T, w):
        p = a(0) & ~(PAGE - 1)
        start = next((b for b, s in m.maps.items() if b <= p < b + s), None)
        size, prot = (m.maps[start] - (p - start), 0x40) if start is not None else (PAGE, 1)
        f = "<QQIIQIII" if m.x64 else "<IIIIIII"
        v = (p, start or 0, 0x40, 0, size, 0x1000 if start is not None else 0x10000, prot, 0x1000000 if start == m.base else 0x20000)
        b = struct.pack(f, *v) if m.x64 else struct.pack(f, p, start or 0, 0x40, size, v[5], prot, v[7])
        m.put(a(1), b)
        return len(b)

    def x_HeapAlloc(m, a, T, w): return m.alloc(a(2)) if a(2) < MEMORY else 0
    x_RtlAllocateHeap = x_HeapAlloc
    def x_HeapReAlloc(m, a, T, w): return Windows.move(m, a(2), a(3))
    x_RtlReAllocateHeap = x_HeapReAlloc
    def move(m, old, n):
        if n > MEMORY: return 0
        r = m.alloc(n)
        b = m.get(old, n) if old else b""
        while old and not b and n > 16:
            n //= 2
            b = m.get(old, n)
        m.put(r, b)
        return r
    def x_LocalAlloc(m, a, T, w): return m.alloc(a(1)) if a(1) < MEMORY else 0
    x_GlobalAlloc = x_LocalAlloc
    def x_LocalFree(m, a, T, w): return 0
    x_GlobalFree = x_LocalFree
    def x_GlobalLock(m, a, T, w): return a(0)
    x_LocalLock = x_GlobalLock
    def x_CoTaskMemAlloc(m, a, T, w): return m.alloc(a(0)) if a(0) < MEMORY else 0
    x_malloc = x__malloc_base = x_SysAllocStringByteLen = x_CoTaskMemAlloc
    def x_calloc(m, a, T, w): return m.alloc(a(0) * a(1)) if a(0) * a(1) < MEMORY else 0
    x__calloc_base = x_calloc
    def x_realloc(m, a, T, w): return Windows.move(m, a(0), a(1))
    def x_memcpy(m, a, T, w):
        n = a(2)
        if 0 < n < MEMORY:
            m.put_guarded(a(0), m.get(a(1), n))
        return a(0)
    x_memmove = x_RtlMoveMemory = x_RtlCopyMemory = x_memcpy
    def x_memset(m, a, T, w):
        if 0 < a(2) < MEMORY: m.put_guarded(a(0), bytes([a(1) & 255]) * a(2))
        return a(0)
    def x_RtlZeroMemory(m, a, T, w):
        if 0 < a(1) < MEMORY: m.put_guarded(a(0), bytes(a(1)))
        return 0
    def x_memcmp(m, a, T, w):
        x, y = m.get(a(0), a(2)), m.get(a(1), a(2))
        return (x > y) - (x < y)
    def x_RtlDecompressBuffer(m, a, T, w):
        b = lznt1(m.get(a(3), a(4)))[:a(2)]
        m.put_guarded(a(1), b)
        m.keep("Unpacked with Windows' own unpacker", b)
        if a(5) > 0xFFFF: m.put(a(5), struct.pack("<I", len(b)))
        return 0

    # finding things
    def x_LoadLibrary(m, a, T, w):
        n = T(0)
        if not n or re.search(r"(?i)sbiedll|cuckoo|dbghelp_fake|vboxhook|snxhk", n):
            return 0
        return m.module(n)
    x_LoadLibraryEx = x_LoadLibrary
    def x_GetModuleHandle(m, a, T, w):
        if not a(0): return m.base
        n = re.sub(r"\.dll$", "", T(0).lower().split("\\")[-1])
        return m.base if n == m.name.lower() else m.mods.get(n, m.module(n) if n in table() else 0)
    def x_GetModuleHandleEx(m, a, T, w):
        n = T(1) if not a(0) & 4 else ""
        m.put(a(2), m.ptr(m.mods.get(re.sub(r"\.dll$", "", n.lower()), m.base) if n else m.base))
        return 1
    def x_GetProcAddress(m, a, T, w):
        if a(1) < 0x10000:
            return m.find(a(0), m.ordinal(m.bymod.get(a(0), ("x",))[0] + ".dll", a(1)))
        n = m.text(a(1))
        lib = m.bymod.get(a(0), ("",))[0]
        if not m.x64 and lib in table() and n not in m.bymod[a(0)][2] and not any(n in d for d in table().values()):
            m.err = 127                                    # unknown size of arguments: say this Windows doesn't have it, as older ones do
            return 0
        r = m.find(a(0), n)
        import deep, re
        if re.search(r"(?i)^(AmsiScanBuffer|AmsiInitialize|EtwEventWrite|EtwNotificationRegister|NtTraceEvent|DbgUiRemoteBreakin)$", n):
            m.log("patches", f"looked up {n}, used to switch off Windows' malware and event checks")   # AV/telemetry evasion
        elif r and deep.base(n) in deep.API and len(m.events) < 200:
            m.log("hidden", n)
        return r
    def x_LdrLoadDll(m, a, T, w):
        n = m.text(m.rptr(a(2) + m.P), True)
        m.put(a(3), m.ptr(m.module(n)))
        return 0
    def x_LdrGetProcedureAddress(m, a, T, w):
        m.put(a(3), m.ptr(m.find(a(0), m.text(m.rptr(a(1) + m.P)))))
        return 0
    def x_GetModuleFileName(m, a, T, w): return Windows.give(m, a(1), a(2), f"{Windows.HOME}\\Downloads\\{m.name}" if a(0) in (0, m.base) else f"C:\\Windows\\System32\\{m.bymod.get(a(0), ('kernel32',))[0]}.dll", w)
    def give(m, at, room, t, wide):
        b = (t + "\0").encode("utf-16-le" if wide else "latin-1", "replace")
        if at > 0xFFFF and room * (2 if wide else 1) >= len(b): m.put_guarded(at, b)
        return len(t)

    # time and hardware
    def tick(m, n=16): m.clock += n; return m.clock
    def x_GetTickCount(m, a, T, w): return Windows.tick(m) & 0xFFFFFFFF
    x_timeGetTime = x_GetTickCount
    def x_GetTickCount64(m, a, T, w): return Windows.tick(m)
    def x_Sleep(m, a, T, w):
        if a(0) == 0xFFFFFFFF: raise Stop("it went to sleep forever")
        Windows.tick(m, a(0)); m.log("waits", f"about {a(0) // 1000} seconds") if a(0) >= 30_000 else None
        return 0
    x_SleepEx = x_Sleep
    def x_NtDelayExecution(m, a, T, w):
        v = int.from_bytes(m.get(a(1), 8), "little", signed=True); Windows.tick(m, abs(v) // 10_000 if abs(v) < 1 << 50 else 1000); return 0
    def x_WaitForSingleObject(m, a, T, w): Windows.tick(m, min(a(1), 60_000)); return 0
    x_WaitForSingleObjectEx = x_WaitForMultipleObjects = x_WaitForSingleObject
    def x_QueryPerformanceCounter(m, a, T, w): m.put_guarded(a(0), struct.pack("<Q", Windows.tick(m, 1) * 10_000)); return 1
    def x_QueryPerformanceFrequency(m, a, T, w): m.put_guarded(a(0), struct.pack("<Q", 10_000_000)); return 1
    def now(m): return 134_110_080_000_000_000 + (m.clock - UPTIME) * 10_000           # late December 2025 in Windows time
    def x_GetSystemTimeAsFileTime(m, a, T, w): m.put_guarded(a(0), struct.pack("<Q", Windows.now(m))); return 0
    x_GetSystemTimePreciseAsFileTime = x_GetSystemTimeAsFileTime
    def x_GetSystemTime(m, a, T, w): m.put_guarded(a(0), struct.pack("<8H", 2026, 12, 2, 22, 15, 6, 30, 120)); return 0
    x_GetLocalTime = x_GetSystemTime
    def x_GetSystemInfo(m, a, T, w):
        m.put_guarded(a(0), struct.pack("<HHIQQQIIIHH" if m.x64 else "<HHIIIIIIIHH", 9 if m.x64 else 0, 0, PAGE, 0x10000, 0x7FFFFFFEFFFF if m.x64 else 0x7FFEFFFF, 2 ** CORES - 1, CORES, 8664 if m.x64 else 586, 0x10000, 6, 0x9E0A)); return 0
    x_GetNativeSystemInfo = x_GetSystemInfo
    def x_GlobalMemoryStatusEx(m, a, T, w): m.put_guarded(a(0) + 4, struct.pack("<I7Q", 46, RAM, RAM // 2, RAM * 2, RAM, 1 << 47, (1 << 47) - (1 << 30), 0)); return 1
    def x_GetPhysicallyInstalledSystemMemory(m, a, T, w): m.put_guarded(a(0), struct.pack("<Q", RAM // 1024)); return 1
    def x_GetSystemMetrics(m, a, T, w): return {0: 1920, 1: 1080, 78: 1920, 79: 1080, 80: 1, 43: 3, 19: 1}.get(a(0), 0)
    def x_GetDeviceCaps(m, a, T, w): return {116: 60, 8: 1920, 10: 1080, 12: 32, 88: 96, 90: 96, 117: 1080, 118: 1920}.get(a(1), 1)
    def x_EnumDisplaySettings(m, a, T, w):
        o = a(2) + (168 if w else 104)
        m.put_guarded(o, struct.pack("<5I", 32, 1920, 1080, 0, 60)); return 1
    x_EnumDisplaySettingsEx = x_EnumDisplaySettings
    def x_GetCursorPos(m, a, T, w): k = Windows.tick(m); m.put_guarded(a(0), struct.pack("<ii", 400 + k % 700, 300 + k // 7 % 400)); return 1
    def x_GetLastInputInfo(m, a, T, w): m.put_guarded(a(0) + 4, struct.pack("<I", m.clock - 900 & 0xFFFFFFFF)); return 1
    def x_GetVersion(m, a, T, w): return 0x65F4000A
    def x_GetVersionEx(m, a, T, w): m.put_guarded(a(0) + 4, struct.pack("<IIII", 10, 0, 26100, 2)); return 1
    x_RtlGetVersion = lambda m, a, T, w: (Windows.x_GetVersionEx(m, a, T, w), 0)[1]
    def x_GetUserName(m, a, T, w): Windows.give(m, a(0), 99, USER, w); m.put_guarded(a(1), struct.pack("<I", len(USER) + 1)); return 1
    def x_GetComputerName(m, a, T, w): Windows.give(m, a(0), 99, PC, w); m.put_guarded(a(1), struct.pack("<I", len(PC))); return 1
    def x_IsDebuggerPresent(m, a, T, w): return 0
    def x_CheckRemoteDebuggerPresent(m, a, T, w): m.put_guarded(a(1), bytes(4)); return 1
    def x_NtQueryInformationProcess(m, a, T, w):
        if a(2) > 0xFFFF: m.put_guarded(a(2), bytes(min(a(3), 64)))
        if a(1) == 0 and a(3) >= 6 * m.P: m.put_guarded(a(2) + m.P, m.ptr(m.peb))
        return 0xC0000353 if a(1) == 30 else 0
    x_ZwQueryInformationProcess = x_NtQueryInformationProcess
    def x_GetDiskFreeSpaceEx(m, a, T, w):
        for i, v in ((1, 180 << 30), (2, 476 << 30), (3, 180 << 30)):
            if a(i) > 0xFFFF: m.put_guarded(a(i), struct.pack("<Q", v))
        return 1

    # the program itself
    def x_GetCommandLine(m, a, T, w):
        k = ("cmd", w)
        if k not in m.vars:
            m.vars[k] = m.alloc(600); Windows.give(m, m.vars[k], 290, f'"{Windows.HOME}\\Downloads\\{m.name}"', w)
        return m.vars[k]
    def x_GetEnvironmentStrings(m, a, T, w):
        b = "".join(f"{k}={v}\0" for k, v in Windows.ENV.items()) + "\0"
        at = m.alloc(len(b) * 2 + 4); m.put(at, b.encode("utf-16-le" if w else "latin-1")); return at
    def x_GetEnvironmentVariable(m, a, T, w):
        v = Windows.ENV.get(T(0).upper()); return Windows.give(m, a(1), a(2), v, w) if v else 0
    def x_ExpandEnvironmentStrings(m, a, T, w): return Windows.give(m, a(1), a(2), re.sub(r"%(\w+)%", lambda x: Windows.ENV.get(x.group(1).upper(), x.group()), T(0)), w) + 1
    def x_GetTempPath(m, a, T, w): return Windows.give(m, a(1), a(0), Windows.ENV["TEMP"] + "\\", w)
    def x_GetSystemDirectory(m, a, T, w): return Windows.give(m, a(0), a(1), r"C:\Windows\System32", w)
    def x_GetWindowsDirectory(m, a, T, w): return Windows.give(m, a(0), a(1), r"C:\Windows", w)
    def x_GetCurrentDirectory(m, a, T, w): return Windows.give(m, a(1), a(0), Windows.HOME + r"\Downloads", w)
    def x_GetStartupInfo(m, a, T, w): m.put_guarded(a(0), struct.pack("<I", 104 if m.x64 else 68) + bytes(100 if m.x64 else 64)); return 0
    def x_GetCurrentProcess(m, a, T, w): return -1
    def x_GetCurrentThread(m, a, T, w): return -2
    def x_GetCurrentProcessId(m, a, T, w): return 4712
    def x_GetCurrentThreadId(m, a, T, w): return 4716
    def x_GetLastError(m, a, T, w): return m.err
    def x_SetLastError(m, a, T, w): m.err = a(0); return 0
    def x_TlsAlloc(m, a, T, w): m.tls[len(m.tls) + 1] = 0; return len(m.tls)
    x_FlsAlloc = x_TlsAlloc
    def x_TlsSetValue(m, a, T, w): m.tls[a(0)] = a(1); return 1
    x_FlsSetValue = x_TlsSetValue
    def x_TlsGetValue(m, a, T, w): m.err = 0; return m.tls.get(a(0), 0)
    x_FlsGetValue = x_TlsGetValue
    def x_EncodePointer(m, a, T, w): return a(0)
    x_DecodePointer = x_RtlEncodePointer = x_RtlDecodePointer = x_EncodePointer
    def x_UnhandledExceptionFilter(m, a, T, w): return 1                   # nobody is watching, so the program's own handler goes on
    def x_CharNext(m, a, T, w): p = a(0); return p + (2 if w else 1) if p > 0xFFFF and m.get(p, 2 if w else 1).strip(b"\0") else p
    def x_CharPrev(m, a, T, w): p, q = a(0), a(1); return max(p, q - (2 if w else 1)) if q > p else p
    def fold(m, a, w, up):
        p = a(0)
        if p <= 0xFFFF: return ord((chr(p).upper() if up else chr(p).lower())[0]) if p else 0
        s = m.text(p, w, 100_000); t = "".join(k if len(k := (c.upper() if up else c.lower())) == 1 else c for c in s)
        m.put_guarded(p, t.encode("utf-16-le" if w else "latin-1", "replace")[:len(s) * (2 if w else 1)]); return p
    def x_CharUpper(m, a, T, w): return Windows.fold(m, a, w, True)
    def x_CharLower(m, a, T, w): return Windows.fold(m, a, w, False)
    def folded(m, a, w, up):                    # these get a length, and the text may not end with a zero
        n = min(a(1), 100_000) * (2 if w else 1); k = "utf-16-le" if w else "latin-1"
        t = m.get(a(0), n).decode(k, "replace"); b = "".join(q if len(q := (c.upper() if up else c.lower())) == 1 else c for c in t).encode(k, "replace")
        if len(b) == n: m.put_guarded(a(0), b)
        return a(1)
    def x_CharUpperBuff(m, a, T, w): return Windows.folded(m, a, w, True)
    def x_CharLowerBuff(m, a, T, w): return Windows.folded(m, a, w, False)
    def x_SetUnhandledExceptionFilter(m, a, T, w): old, m.uef = m.uef, a(0); return old
    def x_AddVectoredExceptionHandler(m, a, T, w): m.veh.insert(0 if a(0) else len(m.veh), a(1)); return a(1)
    x_RtlAddVectoredExceptionHandler = x_AddVectoredExceptionHandler
    def x_RemoveVectoredExceptionHandler(m, a, T, w): m.veh = [h for h in m.veh if h != a(0)]; return 1
    x_RtlRemoveVectoredExceptionHandler = x_RemoveVectoredExceptionHandler
    def x_RtlUnwind(m, a, T, w):
        if not m.x64 and a(0): m.put(m.teb, m.ptr(a(0)))
        return a(3)
    def x_RtlAddFunctionTable(m, a, T, w): m.tables = m.tables[-7:] + [(a(2), a(0), 12 * min(a(1), 100_000))]; return 1
    def x_RtlCaptureContext(m, a, T, w):
        g, sp = m.regs(), m.u.reg_read(m.SP)
        g["RIP" if m.x64 else "EIP"], g["RSP" if m.x64 else "ESP"] = m.rptr(sp), sp + m.P
        m.put(a(0), m.context(g))
        return 0
    def not_mine(m, a, T, w): return 1                    # a library's error handler that says: ask the next one
    x__except_handler2 = x__except_handler3 = x__except_handler4_common = x__except_handler4 = x___CxxFrameHandler = x___CxxFrameHandler2 = x___CxxFrameHandler3 = x___C_specific_handler = not_mine
    def locked(m, at, new):
        old = int.from_bytes(m.get(at, 4), "little")
        m.put(at, struct.pack("<I", new(old) & 0xFFFFFFFF))
        return old
    def x_InterlockedIncrement(m, a, T, w): return Windows.locked(m, a(0), lambda v: v + 1) + 1
    def x_InterlockedDecrement(m, a, T, w): return Windows.locked(m, a(0), lambda v: v - 1) - 1
    def x_InterlockedExchange(m, a, T, w): v = a(1); return Windows.locked(m, a(0), lambda _: v)
    def x_InterlockedExchangeAdd(m, a, T, w): v = a(1); return Windows.locked(m, a(0), lambda o: o + v)
    def x_InterlockedCompareExchange(m, a, T, w): n, c = a(1), a(2); return Windows.locked(m, a(0), lambda o: n if o == c else o)
    def x_ExitProcess(m, a, T, w): raise Stop("it exited by itself")
    x_exit = x__exit = x_TerminateSelf = x_abort = x__amsg_exit = x_ExitThread = x_RtlExitUserProcess = x_NtTerminateProcess = x__cexit_never = x_ExitProcess
    def x_TerminateProcess(m, a, T, w):
        if a(0) & 0xFFFFFFFF == 0xFFFFFFFF: raise Stop("it exited by itself")
        m.log("calls", "Stops another program"); return 1
    def x_CreateThread(m, a, T, w):
        if len(m.threads) < 8: m.threads.append((a(2), (a(3),)))
        m.handles += 4; return m.handles
    def x__beginthreadex(m, a, T, w):
        if len(m.threads) < 8: m.threads.append((a(2), (a(3),)))
        m.handles += 4; return m.handles
    def x_EnumSystemLocales(m, a, T, w): m.threads.append((a(0), (0,))); return 1      # sometimes used to start hidden code

    # things that would touch the outside world: written down, never done
    def x_CreateFile(m, a, T, w):
        n = T(0)
        if re.search(r"(?i)\\\\\.\\(?:VBox|vmci|HGFS|pipe\\VBox)|vbox\w{0,20}\.sys|vmmouse|vmhgfs", n):
            m.log("checks", f"for a virtual machine: {n}"); m.err = 2; return -1
        m.handles += 4; m.names[m.handles] = n
        write, k = a(1) & 0x40000000 or a(4) in (1, 2), n.lower()
        if k in m.files or write:                                    # the sealed folder: files that exist only in this machine's memory
            if a(4) == 1 and k in m.files: m.err = 80; return -1
            if a(4) in (2, 5) or k not in m.files:
                if len(m.files) >= 200: m.err = 112; return -1
                m.files[k] = bytearray()
            m.log("file" if write else "reads", n)
            m.vars[("pos", m.handles)] = len(m.files[k]) if a(4) == 4 and not a(1) & 0x80000000 else 0
            return m.handles
        m.log("reads", n)
        if not write and not (m.name.lower() in n.lower() or re.search(r"(?i)\\windows\\", n)): m.err = 2; return -1
        return m.handles
    def x_ReadFile(m, a, T, w):
        n, mine = m.names.get(a(0), ""), b""
        f = m.files.get(n.lower())
        if f is not None:
            o = m.vars.get(("pos", a(0)), 0); mine = bytes(f[o:o + a(2)]); m.vars[("pos", a(0))] = o + len(mine); m.put_guarded(a(1), mine)
        elif m.name.lower() in n.lower():                              # locked programs often read their own file
            o = m.vars.get(("pos", a(0)), 0); mine = m.data[o:o + a(2)]; m.vars[("pos", a(0))] = o + len(mine); m.put_guarded(a(1), mine)
        if a(3) > 0xFFFF: m.put_guarded(a(3), struct.pack("<I", len(mine)))
        return 1
    def x_SetFilePointer(m, a, T, w):
        d = a(1) - (1 << 32) if a(1) & 0xFFFFFFFF >= 1 << 31 else a(1) & 0xFFFFFFFF
        m.vars[("pos", a(0))] = p = max(0, {0: 0, 1: m.vars.get(("pos", a(0)), 0), 2: Windows.size_of(m, a(0))}.get(a(3), 0) + d); return p
    def size_of(m, h):
        n = m.names.get(h, "").lower(); return len(m.files[n]) if n in m.files else len(m.data) if m.name.lower() in n else 0
    def x_GetFileSize(m, a, T, w): return Windows.size_of(m, a(0))
    def x_GetFileSizeEx(m, a, T, w): m.put_guarded(a(1), struct.pack("<Q", Windows.x_GetFileSize(m, a, T, w))); return 1
    def x_WriteFile(m, a, T, w):
        n = m.names.get(a(0), "")
        if n and a(2) < 64 << 20:
            f, o, b = m.files.setdefault(n.lower(), bytearray()), m.vars.get(("pos", a(0)), 0), m.get(a(1), a(2))
            if o + len(b) <= 64 << 20 and sum(map(len, m.files.values())) < 128 << 20:
                f.extend(bytes(max(0, o - len(f)))); f[o:o + len(b)] = b; m.vars[("pos", a(0))] = o + len(b)
        if a(3) > 0xFFFF: m.put_guarded(a(3), struct.pack("<I", a(2)))
        return 1
    def x_WriteProcessMemory(m, a, T, w):
        m.log("calls", "Writes code into another program"); m.keep("Code it puts into another program", m.get(a(2), min(a(3), 64 << 20)))
        if a(4) > 0xFFFF: m.put_guarded(a(4), m.ptr(a(3)))
        return 1
    x_NtWriteVirtualMemory = lambda m, a, T, w: (Windows.x_WriteProcessMemory(m, a, T, w), 0)[1]
    def x_CreateProcess(m, a, T, w):
        m.log("command", " ".join(x for x in (T(0), T(1)) if x))
        if a(9) > 0xFFFF: m.handles += 8; m.put_guarded(a(9), m.ptr(m.handles - 4) + m.ptr(m.handles) + struct.pack("<II", 5120, 5124))
        return 1
    def x_WinExec(m, a, T, w): m.log("command", m.text(a(0))); return 33
    x_system = x_WinExec
    def x_ShellExecute(m, a, T, w): m.log("command", " ".join(x for x in (T(2), T(3)) if x)); return 33
    def x_CreateMutex(m, a, T, w): m.log("marks", T(2)) if a(2) and T(2) else None; m.handles += 4; return m.handles
    def x_CreateMutexEx(m, a, T, w): m.log("marks", T(1)) if a(1) and T(1) else None; m.handles += 4; return m.handles
    def x_WriteConsole(m, a, T, w): m.put_guarded(a(3), struct.pack("<I", a(2) & 0xFFFFFFFF)) if a(3) > 0xFFFF else None; return 1
    def x_DeleteFile(m, a, T, w): m.log("deletes", T(0)); return 1          # kept in the sealed folder, so it still gets scanned
    def sends(m, b, how):
        if b: m.log("sends", f"{len(b):,} bytes {how}: " + "".join(chr(c) if 32 <= c < 127 else "." for c in b[:160])); m.keep("Data it tried to send", b) if len(b) > 256 else None
    # Whole web requests, put together from the calls that make them, so network rules can look at them. None is ever sent.
    def ask(m, url, method="", agent="", headers="", body=b""):
        q = {"url": url[:2000], "method": method, "agent": agent[:400], "headers": headers[:4000], "body": body[:4096].decode("latin-1")}
        if q not in m.web and len(m.web) < 200: m.web.append(q)
    def raw(m, s, b):
        """A web request written by hand into a plain connection."""
        to = m.vars.get(("to", s))
        if to and (h := re.match(rb"([A-Z]{3,10}) (\S{1,2000}) HTTP/1\.[01]\r?\n(.*?)(?:\r?\n\r?\n(.*)|$)", b, re.S)):
            head = h[3].decode("latin-1"); host = re.search(r"(?im)^Host:\s*(\S+)", head)
            Windows.ask(m, h[2].decode("latin-1") if h[2].startswith(b"http") else f"http://{host[1] if host else to}{h[2].decode('latin-1')}", h[1].decode(), "", head, h[4] or b"")
    def x_InternetOpen(m, a, T, w): m.handles += 4; m.vars[("agent", m.handles)] = T(0); return m.handles
    def x_WinHttpOpen(m, a, T, w): m.handles += 4; m.vars[("agent", m.handles)] = m.text(a(0), True) if a(0) else ""; return m.handles
    def joined(m, up, host, port): m.handles += 4; m.vars[("site", m.handles)] = (m.vars.get(("agent", up), ""), host, port); return m.handles
    def wanted(m, up, verb, path, safe):
        agent, host, port = m.vars.get(("site", up), ("", "", 0)); m.handles += 4
        usual = 443 if safe else 80
        if host: m.vars[("ask", m.handles)] = (f"http{'s' if safe else ''}://{host}{'' if port in (0, usual) else f':{port}'}{path if path.startswith('/') else '/' + path}", verb or "GET", agent)
        return m.handles
    def fired(m, h, headers, body):
        if (q := m.vars.get(("ask", h))): Windows.ask(m, q[0], q[1], q[2], m.vars.get(("more", h), "") + headers, body)
    def x_HttpAddRequestHeaders(m, a, T, w): m.vars[("more", a(0))] = (m.vars.get(("more", a(0)), "") + T(1).rstrip("\r\n") + "\r\n")[:4000]; return 1
    def x_WinHttpAddRequestHeaders(m, a, T, w): m.vars[("more", a(0))] = (m.vars.get(("more", a(0)), "") + m.text(a(1), True).rstrip("\r\n") + "\r\n")[:4000]; return 1
    def x_send(m, a, T, w): b = m.get(a(1), min(a(2), 1 << 20)); Windows.raw(m, a(0), b); Windows.sends(m, b, "to the server"); return a(2)
    def x_WSASend(m, a, T, w):
        b = b"".join(m.get(m.rptr(a(1) + 2 * m.P * i + m.P), min(int.from_bytes(m.get(a(1) + 2 * m.P * i, 4), "little"), 1 << 20)) for i in range(min(a(2), 8)))
        Windows.raw(m, a(0), b); Windows.sends(m, b, "to the server"); m.put_guarded(a(3), struct.pack("<I", len(b))) if a(3) > 0xFFFF else None; return 0
    def x_recv(m, a, T, w): return 0                                      # the pretend server hangs up politely
    def x_InternetReadFile(m, a, T, w): m.put_guarded(a(3), bytes(4)) if a(3) > 0xFFFF else None; return 1
    x_WinHttpReadData = x_InternetReadFile
    def x_InternetWriteFile(m, a, T, w): Windows.sends(m, m.get(a(1), min(a(2), 1 << 20)), "to the server"); m.put_guarded(a(3), struct.pack("<I", a(2))) if a(3) > 0xFFFF else None; return 1
    x_WinHttpWriteData = x_InternetWriteFile
    def x_WinHttpSendRequest(m, a, T, w): b = m.get(a(3), min(a(4), 1 << 20)) if a(3) else b""; Windows.fired(m, a(0), m.text(a(1), True, 4000) if a(1) else "", b); Windows.sends(m, b, "in a web request"); return 1
    def x_CreateDirectory(m, a, T, w): m.log("file", T(0)); return 1
    def x_GetFileAttributes(m, a, T, w): return 0x20 if m.name.lower() in T(0).lower() else 0x10 if re.fullmatch(r"(?i)[a-z]:\\(?:windows|users|programdata)?[^.]*", T(0)) else -1
    def x_URLDownloadToFile(m, a, T, w): m.log("connect", "GET " + T(1)); Windows.ask(m, T(1), "GET"); m.log("file", T(2)); return 0
    def x_InternetOpenUrl(m, a, T, w): m.log("connect", "GET " + T(1)); Windows.ask(m, T(1), "GET", m.vars.get(("agent", a(0)), ""), T(2) if a(2) else ""); m.handles += 4; return m.handles
    def x_InternetConnect(m, a, T, w): m.log("connect", f"TCP tcp://{T(1)}:{a(2) & 0xFFFF}"); return Windows.joined(m, a(0), T(1), a(2) & 0xFFFF)
    def x_WinHttpConnect(m, a, T, w): m.log("connect", f"TCP tcp://{m.text(a(1), True)}:{a(2) & 0xFFFF}"); return Windows.joined(m, a(0), m.text(a(1), True), a(2) & 0xFFFF)
    def x_HttpOpenRequest(m, a, T, w): m.log("calls", f"Asks the server for {T(2)}"); return Windows.wanted(m, a(0), T(1) if a(1) else "", T(2) if a(2) else "/", a(6) & 0x800000)
    def x_WinHttpOpenRequest(m, a, T, w): m.log("calls", f"Asks the server for {m.text(a(2), True)}"); return Windows.wanted(m, a(0), m.text(a(1), True) if a(1) else "", m.text(a(2), True) if a(2) else "/", a(6) & 0x800000)
    def x_HttpSendRequest(m, a, T, w): b = m.get(a(3), min(a(4), 1 << 20)) if a(3) else b""; Windows.fired(m, a(0), T(1) if a(1) else "", b); Windows.sends(m, b, "in a web request"); return 1
    def x_connect(m, a, T, w):
        b = m.get(a(1), 8)
        if len(b) == 8 and b[0] == 2: m.vars[("to", a(0))] = to = f"{'.'.join(map(str, b[4:8]))}:{b[2] << 8 | b[3]}"; m.log("connect", "TCP tcp://" + to)
        return 0
    x_WSAConnect = x_connect
    def x_bind(m, a, T, w): b = m.get(a(1), 4); m.log("listens", f"port {b[2] << 8 | b[3]}") if len(b) == 4 else None; return 0
    def looked_up(m, n, r): m.log("connect", f"LOOKUP dns://{n}"); Windows.ask(m, f"dns://{n}/"); return r
    def x_gethostbyname(m, a, T, w): return Windows.looked_up(m, m.text(a(0)), 0)
    def x_getaddrinfo(m, a, T, w): return Windows.looked_up(m, m.text(a(0)), 11001)
    def x_GetAddrInfoW(m, a, T, w): return Windows.looked_up(m, m.text(a(0), True), 11001)
    def x_htons(m, a, T, w): v = a(0) & 0xFFFF; return v >> 8 | (v & 255) << 8
    def x_inet_addr(m, a, T, w):
        p = m.text(a(0)).split("."); return int.from_bytes(bytes(int(x) & 255 for x in p), "little") if len(p) == 4 and all(x.isdigit() for x in p) else 0xFFFFFFFF
    def x_RegCreateKeyEx(m, a, T, w): i = 7; m.handles += 4; m.names[m.handles] = T(1); m.put_guarded(a(i), m.ptr(m.handles)); return 0
    def x_RegOpenKeyEx(m, a, T, w):
        n = T(1)
        if re.search(r"(?i)vbox|vmware|virtualbox|qemu", n): m.log("checks", f"for a virtual machine: {n}"); return 2
        m.handles += 4; m.names[m.handles] = n; m.put_guarded(a(4), m.ptr(m.handles)); return 0
    def x_RegSetValueEx(m, a, T, w): m.log("registry", f"{m.names.get(a(0), '?')}\\{T(1)} = {m.text(a(4), w, 200) if a(3) in (1, 2) else f'{a(5)} bytes'}"); m.keep("Stored in the registry", m.get(a(4), min(a(5), 32 << 20))) if a(5) > 400 else None; return 0
    def x_RegQueryValueEx(m, a, T, w): return 2
    def x_RegCloseKey(m, a, T, w): return 0
    def x_MessageBox(m, a, T, w): m.log("popup", f"{T(2)}: {T(1)}"); return 1
    def x_CryptUnprotectData(m, a, T, w): m.log("calls", "Unlocks passwords saved in Windows"); return 0
    def x_Process32First(m, a, T, w): m.log("calls", "Lists running programs"); return 0

    # C runtime
    def x_strlen(m, a, T, w): return len(m.text(a(0), False, 100_000))
    x_lstrlen = lambda m, a, T, w: len(m.text(a(0), w, 100_000)) if a(0) else 0
    def x_wcslen(m, a, T, w): return len(m.text(a(0), True, 100_000))
    def cmp(x, y): return (x > y) - (x < y)
    def x_strcmp(m, a, T, w): return Windows.cmp(m.text(a(0)), m.text(a(1)))
    def x_strncmp(m, a, T, w): return Windows.cmp(m.text(a(0))[:a(2)], m.text(a(1))[:a(2)])
    def x_lstrcmpi(m, a, T, w): return Windows.cmp(T(0).lower(), T(1).lower())
    x__stricmp = x_lstrcmpi
    def x__wcsicmp(m, a, T, w): return Windows.cmp(m.text(a(0), True).lower(), m.text(a(1), True).lower())
    def x_lstrcpy(m, a, T, w): Windows.give(m, a(0), 1 << 20, T(1), w); return a(0)
    def x_strcpy(m, a, T, w): Windows.give(m, a(0), 1 << 20, m.text(a(1)), False); return a(0)
    def x_lstrcat(m, a, T, w): Windows.give(m, a(0), 1 << 20, T(0) + T(1), w); return a(0)
    def x_strcat(m, a, T, w): Windows.give(m, a(0), 1 << 20, m.text(a(0)) + m.text(a(1)), False); return a(0)
    def x_MultiByteToWideChar(m, a, T, w):
        n = a(3) & 0xFFFFFFFF; t = m.text(a(2), False, 20_000) + "\0" if n == 0xFFFFFFFF else m.get(a(2), min(n, 1 << 20)).decode("latin-1")
        if a(5): m.put_guarded(a(4), t[:a(5)].encode("utf-16-le"))
        return len(t)
    def x_WideCharToMultiByte(m, a, T, w):
        n = a(3) & 0xFFFFFFFF; t = m.text(a(2), True, 20_000) + "\0" if n == 0xFFFFFFFF else m.get(a(2), 2 * min(n, 1 << 20)).decode("utf-16-le", "replace")
        if a(5): m.put_guarded(a(4), t[:a(5)].encode("latin-1", "replace"))
        return len(t)
    def cell(m, k, v=0, n=64):
        if k not in m.vars: m.vars[k] = m.alloc(n); m.put(m.vars[k], m.ptr(v))
        return m.vars[k]
    def args(m, wide):
        k = ("argv", wide)
        if k not in m.vars:
            s = m.alloc(600); Windows.give(m, s, 290, f"{Windows.HOME}\\Downloads\\{m.name}", wide); m.vars[k] = m.alloc(32); m.put(m.vars[k], m.ptr(s) + bytes(8))
        return m.vars[k]
    def main(m, a, wide):
        env = Windows.cell(m, "env"); m.put_guarded(a(0), struct.pack("<I", 1)); m.put_guarded(a(1), m.ptr(Windows.args(m, wide))); m.put_guarded(a(2), m.ptr(env)); return 0
    def x___getmainargs(m, a, T, w): return Windows.main(m, a, False)
    def x___wgetmainargs(m, a, T, w): return Windows.main(m, a, True)
    def x___p__fmode(m, a, T, w): return Windows.cell(m, "fmode")
    def x___p__commode(m, a, T, w): return Windows.cell(m, "commode")
    def x___p___argc(m, a, T, w): return Windows.cell(m, "argc", 1)
    def x___p___argv(m, a, T, w): return Windows.cell(m, "argvp", Windows.args(m, False))
    def x___p__environ(m, a, T, w): return Windows.cell(m, "envp", Windows.cell(m, "env"))
    def x___iob_func(m, a, T, w): return Windows.cell(m, "iob", 0, 0x400)
    x___acrt_iob_func = x___iob_func
    def x__errno(m, a, T, w): return Windows.cell(m, "errno")
    def x___lconv_init(m, a, T, w): return 0
    def command_line(m, wide):
        k = ("cmdline", wide)
        if k not in m.vars:
            m.vars[k] = m.alloc(700)
            Windows.give(m, m.vars[k], 340, f'"{Windows.HOME}\\Downloads\\{m.name}"', wide)
        return m.vars[k]
    def x___p___wargv(m, a, T, w): return Windows.cell(m, "wargvp", Windows.args(m, True))
    def x___p___initenv(m, a, T, w): return Windows.cell(m, "envp", Windows.cell(m, "env"))
    x___p___winitenv = x___p__wenviron = x___p___initenv
    def x__get_initial_narrow_environment(m, a, T, w): return Windows.cell(m, "env")
    x__get_initial_wide_environment = x__get_initial_narrow_environment
    def x__get_narrow_winmain_command_line(m, a, T, w): return Windows.command_line(m, False) + len(f'"{Windows.HOME}\\Downloads\\{m.name}"')
    def x__get_wide_winmain_command_line(m, a, T, w): return Windows.command_line(m, True) + 2 * len(f'"{Windows.HOME}\\Downloads\\{m.name}"')
    def x___p__acmdln(m, a, T, w): return Windows.cell(m, "acmdlnp", Windows.command_line(m, False))
    def x___p__wcmdln(m, a, T, w): return Windows.cell(m, "wcmdlnp", Windows.command_line(m, True))
    def x_CommandLineToArgv(m, a, T, w):
        if a(1) > 0xFFFF: m.put(a(1), struct.pack("<I", 1))
        return Windows.args(m, True)
    def x__aligned_malloc(m, a, T, w):
        n, k = a(0), min(max(a(1), 16), 1 << 16)
        return m.alloc(n + k) + k - 1 & ~(k - 1) if n < MEMORY else 0
    def x___current_exception(m, a, T, w): return Windows.cell(m, "now_error")
    def x___current_exception_context(m, a, T, w): return Windows.cell(m, "now_context")
    def x_HeapSize(m, a, T, w): return m.sizes.get(a(2), -1)
    x_RtlSizeHeap = x_HeapSize
    def x__msize(m, a, T, w): return m.sizes.get(a(0), -1)
    x_GlobalSize = x_LocalSize = x__msize
    def x_InitOnceBeginInitialize(m, a, T, w):
        first = m.rptr(a(0)) == 0
        if a(2) > 0xFFFF: m.put(a(2), struct.pack("<I", int(first)))
        return 1
    def x_InitOnceComplete(m, a, T, w): m.put(a(0), m.ptr(2)); return 1
    def x_AppPolicyGetProcessTerminationMethod(m, a, T, w): m.put(a(1), bytes(4)); return 0
    x_AppPolicyGetThreadInitializationType = x_AppPolicyGetWindowingModel = x_AppPolicyGetShowDeveloperDiagnostic = x_AppPolicyGetProcessTerminationMethod
    def x_ProcessPrng(m, a, T, w): m.put_guarded(a(0), bytes((m.tick() * 73 + i * 151 >> 3) & 255 for i in range(min(a(1), 4096)))); return 1
    def x_VerSetConditionMask(m, a, T, w): return 1
    def x_VerifyVersionInfo(m, a, T, w): return 1
    def x_GetACP(m, a, T, w): return 1252
    x_GetOEMCP = x_GetConsoleOutputCP = x_GetConsoleCP = x_GetACP
    def x_GetFileType(m, a, T, w): return 2
    def x_FindFirstFile(m, a, T, w): m.err = 2; return -1
    x_FindFirstFileEx = x_FindFirstFile
    def x_GetFullPathName(m, a, T, w):
        t = T(0)
        t = t if re.match(r"[A-Za-z]:|\\\\", t) else f"{Windows.HOME}\\Downloads\\{t}"
        if a(1) <= len(t): return len(t) + 1
        if a(3) > 0xFFFF: m.put(a(3), m.ptr(a(2) + (t.rfind("\\") + 1) * (2 if w else 1)))
        return Windows.give(m, a(2), a(1), t, w)

    # text calls that answer with a place inside the text
    def seek(m, at, i, wide): return at + i * (2 if wide else 1) if i >= 0 else 0
    def x_strchr(m, a, T, w): c = a(1) & 255; return Windows.seek(m, a(0), (m.text(a(0), False, 1 << 16) + "\0").find(chr(c)), False)
    def x_strrchr(m, a, T, w): c = a(1) & 255; return Windows.seek(m, a(0), (m.text(a(0), False, 1 << 16) + "\0").rfind(chr(c)), False)
    def x_wcschr(m, a, T, w): c = a(1) & 0xFFFF; return Windows.seek(m, a(0), (m.text(a(0), True, 1 << 16) + "\0").find(chr(c)), True)
    def x_wcsrchr(m, a, T, w): c = a(1) & 0xFFFF; return Windows.seek(m, a(0), (m.text(a(0), True, 1 << 16) + "\0").rfind(chr(c)), True)
    def x_strstr(m, a, T, w): return Windows.seek(m, a(0), m.text(a(0), False, 1 << 16).find(m.text(a(1))), False)
    def x_wcsstr(m, a, T, w): return Windows.seek(m, a(0), m.text(a(0), True, 1 << 16).find(m.text(a(1), True)), True)
    def x_wcscmp(m, a, T, w): return Windows.cmp(m.text(a(0), True), m.text(a(1), True))
    def x_wcsncmp(m, a, T, w): return Windows.cmp(m.text(a(0), True)[:a(2)], m.text(a(1), True)[:a(2)])
    def x__wcsnicmp(m, a, T, w): return Windows.cmp(m.text(a(0), True).lower()[:a(2)], m.text(a(1), True).lower()[:a(2)])
    def x__strnicmp(m, a, T, w): return Windows.cmp(m.text(a(0)).lower()[:a(2)], m.text(a(1)).lower()[:a(2)])
    def x_wcscpy(m, a, T, w): Windows.give(m, a(0), 1 << 20, m.text(a(1), True, 1 << 16), True); return a(0)
    def x_wcscat(m, a, T, w): Windows.give(m, a(0), 1 << 20, m.text(a(0), True, 1 << 16) + m.text(a(1), True, 1 << 16), True); return a(0)
    def x_strncpy(m, a, T, w):
        n = min(a(2), 1 << 20)
        m.put_guarded(a(0), m.text(a(1), False, 1 << 16).encode("latin-1")[:n].ljust(n, b"\0"))
        return a(0)
    def x_wcsncpy(m, a, T, w):
        n = min(a(2), 1 << 20)
        m.put_guarded(a(0), m.text(a(1), True, 1 << 16)[:n].encode("utf-16-le").ljust(2 * n, b"\0"))
        return a(0)
    def x__onexit(m, a, T, w): return a(0)


def put_guarded(self, at, b):
    """Write for the program while keeping track that this memory changed."""
    for p in range(at & ~(PAGE - 1), at + len(b), PAGE):
        if self.lib <= p < self.lib_end:
            return
        if self.prot.get(p) == PROT_R | PROT_X:
            self.flips[p] = self.flips.get(p, 0) + 1
            self.guard(p, PROT_R | PROT_W)
            self.dirty.add(p)
    self.put(at, b)


Machine.put_guarded = put_guarded


def lznt1(b):
    out, i = bytearray(), 0
    while i + 2 <= len(b) and len(out) < 128 << 20:
        h = int.from_bytes(b[i:i + 2], "little")
        if not h:
            break
        end, i, start = i + 3 + (h & 0xFFF), i + 2, len(out)
        if not h & 0x8000:
            out += b[i:end]
            i = end
            continue
        while i < min(end, len(b)):
            f, i = b[i], i + 1
            for k in range(8):
                if i >= min(end, len(b)):
                    break
                if f >> k & 1:
                    t = int.from_bytes(b[i:i + 2], "little")
                    i += 2
                    pos, bits = len(out) - start - 1, 12
                    while pos >= 0x10:
                        pos >>= 1
                        bits -= 1
                    n, back = (t & (1 << bits) - 1) + 3, (t >> bits) + 1
                    if back > len(out):
                        return bytes(out)
                    for _ in range(n):
                        out.append(out[-back])
                else:
                    out.append(b[i])
                    i += 1
    return bytes(out)


def time_for(r, data, depth):
    """The most seconds this program gets on the VM. The dropped file gets up to 2.5 minutes, parts inside it less. Waiting is skipped, so most finish in a second or two."""
    pe = r.get("pe")
    if not pe or pe.get("dotnet") or pe["cpu"] not in ("x86", "x64") or len(data) > 60 << 20:
        return 0
    return SECONDS if depth == 0 else LAYER if looks_locked(r, data) else 0


def looks_locked(r, data):
    pe = r["pe"]
    code = [s for s in pe["sections"] if s["size"]]
    few = sum(len(v) for v in pe["imports"].values()) < 25
    return any(w["check"] == "packing" for w in r["why"]) or (few and any(s["entropy"] > 7 for s in code)) or r["score"] >= 30


def seal():
    """Linux: tell the kernel to refuse files, network, other programs and deleting for the rest of this process's life.
    Even a break out of the emulator would land in a process that can only do arithmetic. Can't be undone, even by an administrator."""
    import ctypes, platform
    calls = {"x86_64": (0xC000003E, 56, [2, 85, 257, 437, 41, 42, 49, 50, 53, 57, 58, 59, 322, 76, 77, 82, 83, 84, 86, 87, 88, 90, 91, 92, 94, 101, 105, 106, 133, 155, 161, 165, 166, 200, 234, 62,
                                       258, 259, 260, 263, 264, 265, 266, 268, 280, 298, 304, 310, 311, 316, 317, 321, 425, 452]),
             "aarch64": (0xC00000B7, 220, [56, 437, 198, 199, 200, 201, 203, 221, 281, 45, 46, 33, 34, 35, 36, 37, 38, 276, 39, 40, 41, 51, 52, 53, 54, 55, 88, 117, 129, 130, 131, 144, 146, 241, 265, 270, 271, 277, 280, 425, 452])}.get(platform.machine())
    if not sys.platform.startswith("linux") or not calls:
        return False
    arch, clone, deny = calls
    op = lambda code, jt, jf, k: struct.pack("<HBBI", code, jt, jf, k)
    no, kill, yes, nosys = 0x50000 | 1, 0x80000000, 0x7FFF0000, 0x50000 | 38
    f = [op(0x20, 0, 0, 4), op(0x15, 1, 0, arch), op(6, 0, 0, kill), op(0x20, 0, 0, 0), op(0x35, 0, 1, 0x40000000), op(6, 0, 0, kill)]      # another processor mode: stop at once
    f += [op(0x15, 0, 1, 435), op(6, 0, 0, nosys)]                       # clone3: say it doesn't exist, so threads use clone
    f += [op(0x15, 0, 4, clone), op(0x20, 0, 0, 16), op(0x45, 1, 0, 0x10000), op(6, 0, 0, no), op(6, 0, 0, yes)]     # threads yes, new processes no
    for n in deny:
        f += [op(0x15, 0, 1, n), op(6, 0, 0, no)]
    f.append(op(6, 0, 0, yes))
    code = b"".join(f)
    buf = ctypes.create_string_buffer(code, len(code))
    prog = ctypes.create_string_buffer(struct.pack("<HxxxxxxQ", len(f), ctypes.addressof(buf)), 16)
    c = ctypes.CDLL(None, use_errno=True)
    return c.prctl(38, 1, 0, 0, 0) == 0 and c.prctl(22, 2, prog, 0, 0) == 0


def child():
    """The throwaway process: read one program, run one machine, print what came out, end."""
    import unicorn
    import unicorn.x86_const
    try:
        import os, resource
        try:
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)            # no network card at all, where Linux allows it
        except (AttributeError, OSError):
            pass
        resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30))
        resource.setrlimit(resource.RLIMIT_CPU, (int(sys.argv[2]) + 30,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))              # it can't write a single byte to any file
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # No limit on processes here: it would also stop the VM's own timer thread for everyone but administrators. seal() blocks new processes instead.
    except (ImportError, ValueError, OSError):
        pass
    data = sys.stdin.buffer.read()
    table()
    import deep, ordlookup, pefile  # noqa: F401  (loaded before the machine starts)
    m = Machine(data, sys.argv[3], unicorn, int(sys.argv[2]))
    sealed = seal()                                                    # from here on nothing outside exists
    r = m.run()
    m.close()
    r["sealed"] = sealed
    r["layers"] = [[h, base64.b64encode(b).decode()] for h, b in r["layers"]]
    print("MALPEEL-RESULT" + json.dumps(r), flush=True)


def isolated(data, name, seconds=SECONDS):
    """Run one machine in its own process with hard limits, then make sure the process is gone."""
    import os, signal, subprocess
    before = fingerprint()
    p = subprocess.Popen([sys.executable, "-I", str(HERE / "unlock.py"), "--child", str(seconds), name[-80:] or "file"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         start_new_session=True, cwd="/" if os.name != "nt" else None, env={"UC_IGNORE_REG_BREAK": "1"} | ({"SYSTEMROOT": os.environ.get("SYSTEMROOT", "")} if os.name == "nt" else {}))
    breach = ""
    try:
        so, _ = p.communicate(data, timeout=seconds + 40)
    except subprocess.TimeoutExpired:
        so, breach = b"", "The VM would not stop, so it was shut down"
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL) if hasattr(os, "killpg") else p.kill()     # nothing it may have started survives
        except (OSError, ProcessLookupError):
            pass
        p.wait()
    if fingerprint() != before:
        raise Breach("malpeel's own files changed while a locked program was unlocking. Stop using this copy and download a fresh one")
    r = None
    if len(so) < 900 << 20 and so.startswith(b"MALPEEL-RESULT"):
        try:
            r = json.loads(so[14:])
            r["layers"] = [(str(h)[:120], base64.b64decode(b)) for h, b in r["layers"]][:10]
        except (ValueError, KeyError, TypeError):
            r = None
    if r is None:
        r = {"unlocked": False, "layers": [], "events": [], "calls": 0, "top": [], "files": [], "calllog": [], "why": breach or "the VM was wrecked and thrown away"}
    r["breach"] = breach
    return r


# When a program attacks the VM instead of just running in it, the VM is killed on the spot and that counts against the program.
# Points: a breakout attempt is proof enough alone. Being slow or hungry is not, because a few honest programs are.
KILLS = {"brute": (45, "It hammered the VM with the same calls to wear it out"), "overload": (35, "It tried to use more memory than the VM has"),
         "lag": (35, "It kept the VM busy until the time ran out"), "stuck": (45, "It froze the VM so it would not stop when told to"),
         "breach": (90, "It tried to break out of the VM")}


def kill_kind(why):
    """Which attack on the VM this was, or nothing for a normal ending."""
    if why.startswith("it could not start"):
        return ""
    return ("brute" if "over and over" in why or "too many calls" in why else "overload" if "too much memory" in why or "too many libraries" in why
            else "lag" if why == "ran out of time" else "stuck" if "would not stop" in why else "")


class Breach(Exception):
    """Something tampered with malpeel itself."""


LOCK = b"MALPEEL-LOCKED\n"


def quarantine(path, data):
    """Scramble a file so nothing can run it, keep it under a new name, and remove the original."""
    path = Path(path)
    out = path.with_name(hashlib.sha256(data).hexdigest()[:16] + ".malpeel-locked")
    out.write_bytes(LOCK + path.name.encode() + b"\n" + data.translate(bytes(b ^ 0xA5 for b in range(256))))
    path.unlink()
    return out


def restore(path):
    path = Path(path)
    raw = path.read_bytes()
    if not raw.startswith(LOCK):
        raise ValueError("that isn't a file malpeel locked away")
    name, data = raw[len(LOCK):].split(b"\n", 1)
    out = path.with_name(re.sub(r"[^\w. -]", "_", name.decode("utf-8", "replace")) + ".restored")
    out.write_bytes(data.translate(bytes(b ^ 0xA5 for b in range(256))))
    return out


def fingerprint():
    h = hashlib.sha256()
    for f in sorted([*HERE.glob("*.py"), *(HERE / "rules").glob("*")]):
        h.update(f.name.encode() + b"\0" + f.read_bytes())
    return h.hexdigest()


class WebProcessor:
    """Makes the browser's emulator (web/emu.js) look like the Python one."""

    def __init__(self, js, to_js):
        self.js, self.to_js, self.cb = js, to_js, None

    def mem_map(self, at, n, p): self.js.map(str(at), n, p)
    def mem_unmap(self, at, n): self.js.unmap(str(at), n)
    def mem_protect(self, at, n, p): self.js.protect(str(at), n, p)
    def mem_write(self, at, b): self.js.write(str(at), self.to_js(b)) if b else None

    def mem_read(self, at, n):
        r = self.js.read(str(at), n)
        if not r:
            raise ValueError("unreadable")
        return r.to_bytes()

    def reg_read(self, r): return int(self.js.get(r))
    def reg_write(self, r, v):
        if isinstance(v, tuple):
            self.js.table(r, v[1], v[2])
        else:
            self.js.set(r, str(v))
    def hook_add(self, kind, cb, *_):
        if kind == 2:
            self.on_direct = cb
        else:
            self.cb = cb
    def emu_stop(self): pass                              # emu.js has already stopped it

    def emu_start(self, at, until, timeout, count):
        err, fault, late, direct = json.loads(self.js.run(str(at), str(until), max(1, timeout // 1000)))
        if late:
            raise Stop("ran out of time")
        if direct:
            return self.on_direct()
        if err or fault:
            if fault:
                self.cb(self, fault[0], int(fault[1]), fault[2], 0, None)
            raise ValueError(f"emulator error {err}")

    def close(self): self.js.close()


CONSTS = {"uc": {'UC_ARCH_X86': 4, 'UC_HOOK_INSN': 2, 'UC_HOOK_MEM_FETCH_PROT': 512, 'UC_HOOK_MEM_FETCH_UNMAPPED': 64, 'UC_HOOK_MEM_READ_UNMAPPED': 16, 'UC_HOOK_MEM_WRITE_PROT': 256, 'UC_HOOK_MEM_WRITE_UNMAPPED': 32, 'UC_MEM_FETCH_PROT': 24, 'UC_MEM_READ_UNMAPPED': 19, 'UC_MEM_WRITE_PROT': 22, 'UC_MEM_WRITE_UNMAPPED': 20, 'UC_MODE_32': 4, 'UC_MODE_64': 8},
          "x86": {'UC_X86_REG_RAX': 35, 'UC_X86_REG_RBX': 37, 'UC_X86_REG_RCX': 38, 'UC_X86_REG_RDX': 40, 'UC_X86_REG_RSI': 43, 'UC_X86_REG_RDI': 39, 'UC_X86_REG_RBP': 36, 'UC_X86_REG_RSP': 44, 'UC_X86_REG_R8': 106, 'UC_X86_REG_R9': 107, 'UC_X86_REG_R10': 108, 'UC_X86_REG_R11': 109, 'UC_X86_REG_R12': 110, 'UC_X86_REG_R13': 111, 'UC_X86_REG_R14': 112, 'UC_X86_REG_R15': 113, 'UC_X86_REG_RIP': 41, 'UC_X86_REG_EAX': 19, 'UC_X86_REG_EBX': 21, 'UC_X86_REG_ECX': 22, 'UC_X86_REG_EDX': 24, 'UC_X86_REG_ESI': 29, 'UC_X86_REG_EDI': 23, 'UC_X86_REG_EBP': 20, 'UC_X86_REG_ESP': 30, 'UC_X86_REG_EIP': 26, 'UC_X86_REG_EFLAGS': 25, 'UC_X86_REG_GS_BASE': 251, 'UC_X86_REG_GDTR': 243, 'UC_X86_REG_FS': 32, 'UC_X86_REG_CS': 11, 'UC_X86_REG_SS': 49, 'UC_X86_REG_DS': 17, 'UC_X86_REG_ES': 28}}          # same numbers as the unicorn package


def web_module(make, to_js, consts=CONSTS):
    """A stand-in for the unicorn package, built on the browser's emulator."""
    from types import SimpleNamespace as N
    m = N(**consts["uc"], x86_const=N(**consts["x86"]))
    m.Uc = lambda arch, mode: WebProcessor(make(mode == m.UC_MODE_64), to_js)
    return m


def in_page(make, to_js):
    def run(data, name, seconds=SECONDS):
        m = None
        try:
            m = Machine(data, name, web_module(make, to_js), seconds)
            return {**m.run(), "breach": ""}
        except Exception as e:
            return {"unlocked": False, "layers": [], "events": [], "calls": 0, "top": [], "files": [], "calllog": [], "why": f"it could not start: {str(e)[:120]}", "breach": ""}
        finally:                        # finished, killed or crashed: the VM is destroyed either way
            if m:
                try:
                    m.close()
                except Exception:
                    pass                # already wrecked. The page throws the whole engine away next
                m.u = None
    return run


if __name__ == "__main__" and len(sys.argv) > 3 and sys.argv[1] == "--child":
    sys.path.insert(0, str(HERE))
    child()
