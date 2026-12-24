"""Documents: PDF, Word, Excel, RTF, Outlook, OneNote and the small file types that can start programs. They are only read, never opened."""
import base64, html, io, re, struct, zipfile, zlib
import codes, hide

MOST = 40_000_000
TOOL = r"(?:cmd(?:\.exe)?\b|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl\b|wget\b|\.exe\b|\.hta\b|\.vbs\b|\.scr\b|\bbash\b)"
IP = r"(?:\d{1,3}\.){3}\d{1,3}"


def clean(s):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(s))


def shown(u):
    return clean(u)[:100].replace("http", "hxxp").replace(".", "[.]")


def flag(out, points, why, check="document"):
    if not any(f[1] == why for f in out["flags"]): out["flags"].append((points, why, check))


def layer(out, name, b):
    if b and len(out["layers"]) < 60 and not any(x == b for _, x in out["layers"]): out["layers"].append((name, b))


def what(b):
    """Does this start with something that runs, or that can hold something that runs?"""
    h = b[:8]
    if h[:2] == b"MZ" or h[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe"): return "program"
    if h[:4] == b"PK\x03\x04": return "zip"
    if h[:4] == b"\xd0\xcf\x11\xe0": return "ole"
    if h[:4] == b"{\\rt": return "rtf"
    if h[:4] == b"%PDF": return "pdf"
    if h[:4] in (b"Rar!", b"7z\xbc\xaf", b"MSCF"): return "archive"
    if h[:4] == b"L\0\0\0" and b[4:6] == b"\x01\x14": return "shortcut"
    if b[:10] == b"ActiveMime": return "activemime"
    t = b[:3000].lstrip(b"\xef\xbb\xbf\r\n\t ")
    if re.match(rb"(?i)<!doctype html|<html|<script|<hta:|<svg[\s>]", t): return "page"
    if not t[:200].translate(None, hide.TEXT) and hide.STRONG.search(t): return "script"
    return ""


ENDING = {"program": ".exe", "zip": ".zip", "ole": ".doc", "rtf": ".rtf", "pdf": ".pdf", "archive": ".7z", "shortcut": ".lnk", "page": ".html", "script": ".txt"}


def inside(out, name, b, where):
    """Something found in a document: hand it on under a fitting name, and say when a program was tucked away."""
    if b[:10] == b"ActiveMime": b = activemime(b)
    k = what(b)
    if not k:
        if codes.is_code(b): raw_code(out, b, where)
        elif (x := hide.undo(b)): k, b, name = "program" if "program" in x[0] else "found", x[2], f"{x[0][0].upper() + x[0][1:]} hidden in the {where}, {x[1]}"
        else: return False
        if not k: return True
    if k == "program" and "." not in clean(name)[-5:]: name += ENDING[k]
    layer(out, name if "." in name[-6:] else name + ENDING.get(k, ""), b)
    if k == "program": flag(out, 45, f"A program is hidden in the {where}", "hidden")
    return True


def raw_code(out, b, where):
    layer(out, f"Raw machine code from the {where}, wrapped as a program.exe", codes.wrap(b[:2_000_000]))
    flag(out, 60, f"Raw machine code is hidden in the {where}. It is made to be dropped into a running program", "hidden")


def written(out, t, where):
    """Files and machine code written out as text."""
    for b in codes.code_in_text(t):
        if codes.is_code(b): raw_code(out, b, where); break
    n = 0
    for m in re.finditer(r"[A-Za-z0-9+/]{60,}(?:\s*[A-Za-z0-9+/]{4,})*={0,2}", t):
        if n > 40 or len(out["layers"]) > 40: break
        n += 1
        b = hide.zlib_free(re.sub(r"\s+", "", m[0]).encode())
        if what(b) or codes.is_code(b): inside(out, f"File written as text in the {where}", b, where)
    for m in list(re.finditer(r"(?:[0-9a-fA-F]{2}\s*){200,}", t))[:10]:
        h = re.sub(r"\s", "", m[0])
        b = bytes.fromhex(h[:len(h) // 2 * 2])
        if what(b) or codes.is_code(b): inside(out, f"File written as numbers in the {where}", b, where)


def activemime(b):
    at = next((m.start() for m in re.finditer(rb"\x78[\x01\x5e\x9c\xda]", b[:200])), 0)
    try: return zlib.decompressobj().decompress(b[at:], MOST)
    except zlib.error: return b


# ---------- PDF ----------
SHORT = {b"AHx": b"ASCIIHexDecode", b"A85": b"ASCII85Decode", b"LZW": b"LZWDecode", b"Fl": b"FlateDecode", b"RL": b"RunLengthDecode"}
EXPLOIT = re.compile(r"Collab\s*\.\s*(?:collectEmailInfo|getIcon)|util\s*\.\s*printf\s*\(\s*[\"']%\d{4,}|media\s*\.\s*newPlayer|spell\s*\.\s*customDictionaryOpen|getAnnots[\s\S]{0,300}unescape\(")


def pdf_filter(name, b):
    if name == b"FlateDecode":
        d = zlib.decompressobj()
        try: return d.decompress(b, MOST)
        except zlib.error:
            try: return zlib.decompressobj(-15).decompress(b[2:], MOST)
            except zlib.error:                                  # broken near the end: keep what came out before
                d, out = zlib.decompressobj(), []
                try:
                    for i in range(0, len(b), 256): out.append(d.decompress(b[i:i + 256]))
                except zlib.error: pass
                return b"".join(out)
    if name == b"ASCIIHexDecode":
        h = re.sub(rb"[^0-9a-fA-F]", b"", b.split(b">")[0])
        return bytes.fromhex((h + b"0" * (len(h) % 2)).decode())
    if name == b"ASCII85Decode":
        t = re.sub(rb"\s", b"", b.split(b"~")[0])
        try: return base64.a85decode(t[2:] if t[:2] == b"<~" else t)
        except ValueError: return b""
    if name == b"LZWDecode": return hide.lzw(b, 8, MOST, True)
    if name == b"RunLengthDecode":
        out, i, n = [], 0, 0
        while i < len(b) and b[i] != 128 and n < MOST:
            c = b[i]
            out.append(b[i + 1:i + 2 + c] if c < 128 else b[i + 1:i + 2] * (257 - c))
            n += len(out[-1]); i += c + 2 if c < 128 else 2
        return b"".join(out)
    return b


def pdf_names(b):
    return re.sub(rb"/[^\s/<>()\[\]{}%]*#[0-9a-fA-F]{2}[^\s/<>()\[\]{}%]*", lambda m: re.sub(rb"#([0-9a-fA-F]{2})", lambda x: bytes([int(x[1], 16)]), m[0]), b)


PLAIN = re.compile(rb"[^\\()]+")


def pdf_text(b, at):
    """The string at this place, as bytes. (…) with escapes, or <hex>."""
    if b[at:at + 1] == b"<":
        h = re.sub(rb"[^0-9a-fA-F]", b"", b[at + 1:b.find(b">", at) if b.find(b">", at) > 0 else at + 1])
        return bytes.fromhex((h + b"0" * (len(h) % 2)).decode())
    out, i, deep = bytearray(), at + 1, 1
    while i < len(b):
        c = b[i]
        if c == 92:
            m = re.compile(rb"\\(?:([0-7]{1,3})|(\r\n|.))", re.S).match(b, i)
            if not m: break
            if m[1]: out.append(int(m[1], 8) & 255)
            elif m[2] not in (b"\r\n", b"\r", b"\n"): out += {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}.get(m[2], m[2])
            i = m.end(); continue
        if c == 40: deep += 1; out.append(c); i += 1; continue
        if c == 41:
            deep -= 1
            if not deep: break
            out.append(c); i += 1; continue
        m = PLAIN.match(b, i)
        out += m[0]; i = m.end()
    return bytes(out)


def words(b):
    return b[2:].decode("utf-16-be", "replace") if b[:2] == b"\xfe\xff" else b[2:].decode("utf-16-le", "replace") if b[:2] == b"\xff\xfe" else b.decode("latin-1")


def without_streams(b):
    """The file with its packed parts cut out. One pass, however the marks are arranged."""
    out, at = [], 0
    for m in re.finditer(rb"\bstream\r?\n", b):
        if m.start() < at: continue
        end = b.find(b"endstream", m.end())
        if end < 0: break
        out += [b[at:m.start()], b" "]; at = end + 9
    return b"".join(out) + b[at:]


class Pdf:
    def __init__(self, data):
        self.data, self.objs, self.key, self.how, self.locked = data, {}, None, "none", False
        spots = [(int(m[1]), int(m[2]), m.end(), m.start()) for m in re.finditer(rb"(?<!\d)(\d{1,7})\s{1,9}(\d{1,5})\s{1,9}obj\b", data)][:60_000]
        self.read, self.spent, self.short = 0, 0, len(spots) == 60_000          # short: something was too big to read in full
        for i, (n, g, at, _) in enumerate(spots):
            stop = spots[i + 1][3] if i + 1 < len(spots) else len(data)
            m = re.compile(rb"\bstream\r?\n?").search(data, at, min(stop, at + 200_000))
            head = pdf_names(data[at:m.start() if m else min(stop, at + 3_000_000)])
            body = None
            if m:
                size = re.search(rb"/Length\s+(\d{1,10})(?!\d|\s+\d+\s+R)", head)
                end = m.end() + int(size[1]) if size else 0
                if not size or not re.match(rb"\s*endstream", data[end:end + 20]):
                    end = data.find(b"endstream", m.end())
                    end = end if end > 0 else stop
                body = (m.end(), end)
            else: head = head.split(b"endobj")[0]
            self.objs.setdefault(n, []).append((g, head, body))
        self.rest = pdf_names(without_streams(data) if len(data) < 30_000_000 else b"")
        self.unlock()
        for n in list(self.objs):                               # objects packed together in one stream
            for g, head, body in self.objs[n]:
                if body and re.search(rb"/Type\s*/ObjStm\b", head):
                    b, first = self.stream(n, g, head, body), re.search(rb"/First\s+(\d{1,9})", head)
                    if not first: continue
                    f = int(first[1])
                    nums = [int(x[:9]) for x in re.findall(rb"\d+", b[:f])][:40_000]
                    at = nums[1::2] + [len(b)]
                    for k, (num, a) in enumerate(zip(nums[::2], nums[1::2])): self.objs.setdefault(num, []).append((-1, pdf_names(b[f + a:f + (at[k + 1] if k + 2 < len(at) else len(b))]), None))

    def unlock(self):
        t = self.rest + b"".join(h for L in self.objs.values() for _, h, b in L if b and b"/XRef" in h)
        m = re.search(rb"/Encrypt\s*(?:(\d{1,9})\s+\d+\s+R|<<)", t)
        if not m: return
        self.locked = True
        d = next((h for _, h, _ in self.objs.get(int(m[1]), [])), b"") if m[1] else t[m.end():m.end() + 3000]
        num = lambda k, e: int(x[1]) if (x := re.search(rb"/" + k + rb"\s+(-?\d{1,10})", d)) else e
        raw = lambda k: pdf_text(d, x.end() - 1) if (x := re.search(rb"/" + k + rb"\s*[(<]", d)) else b""
        ids = re.search(rb"/ID\s*\[\s*([(<])", t)
        V, L = num(b"V", 1), re.findall(rb"/Length\s+(\d{1,9})", d)
        E = {"R": num(b"R", 2), "P": num(b"P", 0), "O": raw(b"O"), "U": raw(b"U"), "UE": raw(b"UE"), "meta": b"/EncryptMetadata false" not in d,
             "Length": 128 if V == 4 else 40 if V == 1 else max([int(x) for x in L if int(x) >= 40] or [40])}
        try: self.key = codes.pdf_key(E, pdf_text(t, ids.start(1)) if ids else b"")
        except (KeyError, IndexError, struct.error): return
        if self.key: self.how = "aes256" if V >= 5 else "aes" if b"/AESV2" in d else "rc4"
        self.encrypt = int(m[1]) if m[1] else -1

    def stream(self, n, g, head, body):
        b = self.data[body[0]:body[1]]
        if self.key and not re.search(rb"/Type\s*/XRef\b", head):
            if self.how != "rc4": self.spent += len(b)
            if self.spent > codes.MOST: self.short = True; return b""
            b = codes.pdf_open(self.key, self.how, n, g, b)
        for f in re.findall(rb"/(\w+)", (re.search(rb"/F(?:ilter)?\s*(\[[^\]]*\]|/\w+)", head) or [b"", b""])[1])[:8]:
            f = SHORT.get(f, f)
            if f in (b"DCTDecode", b"JPXDecode", b"CCITTFaxDecode", b"JBIG2Decode", b"Crypt"): break
            b = pdf_filter(f, b)
            if len(b) >= MOST: self.short = True
        return b

    def value(self, n, g, head, at):
        """What stands at this place: a string, or a link to an object that holds a string or a stream."""
        m = re.compile(rb"\s{0,200}(?:([(<])(?!<)|(\d{1,9})\s{1,20}\d{1,9}\s{1,20}R)").match(head, at)
        if not m: return b""
        if m[1]:
            if self.read > 30_000_000: self.short = True; return b""        # endless strings, made to stall a scanner
            b = pdf_text(head, m.start(1))
            self.read += len(b)
            return codes.pdf_open(self.key, self.how, n, g, b) if self.key and g >= 0 and n != self.encrypt else b
        out = []
        for g2, h2, body in self.objs.get(int(m[2]), [])[:4]:
            if body: out.append(self.stream(int(m[2]), g2, h2, body))
            elif (x := re.match(rb"\s*[(<](?!<)", h2)): out.append(self.value(int(m[2]), g2, h2, 0))
        return b"\n".join(out)


def look_pdf(data, name, out):
    at = data.find(b"%PDF", 0, 2048)
    p = Pdf(data[max(at, 0):])
    if p.locked:
        out["facts"].append(("Locked", "No password was needed, so it was opened and read" if p.key else "It asks for a password, so the contents can't be read"))
        if not p.key: out["missed"].append(["locked", name, 0])
    js, links, runs, seen = [], set(), False, set()
    every = [(n, g, h, b) for n, L in p.objs.items() for g, h, b in L] + [(-1, -1, p.rest, None)]
    heads = b"\n".join(h for _, _, h, _ in every)
    runs = bool(re.search(rb"/OpenAction\b|/AA\b", heads))
    file_names = {}
    for n, g, h, b in every:
        for m in list(re.finditer(rb"/JS\b", h))[:200]:
            v = p.value(n, g, h, m.end())
            if v and v not in js: js.append(v)
        for m in list(re.finditer(rb"/URI\s*(?=[(<])", h))[:2000]: links.add(words(p.value(n, g, h, m.end()))[:500])
        if (m := re.search(rb"/EF\s*<<[^<>]{0,500}?/U?F\s+(\d{1,9})\s", h)) and (f := re.search(rb"/UF\s*(?=[(<])", h) or re.search(rb"/F\s*(?=[(<])", h)):
            file_names[int(m[1])] = clean(words(p.value(n, g, h, f.end())))[-80:]
        for m in list(re.finditer(rb"/S\s*/(Launch|GoToR|GoToE|SubmitForm|ImportData)\b", h))[:50]:
            near = h[max(0, h.rfind(b"<<", 0, m.start())):m.end() + 3000]
            f = [words(p.value(n, g, near, x.end())) for x in list(re.finditer(rb"/(?:F|UF|P)\s*(?=[(<](?!<))", near))[:4]]
            t = " ".join(f)
            if m[1] == b"Launch":
                paper = f and re.search(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|mp[34]|avi|mov|wmv)\W*$", f[0]) and not re.search(rf"(?i){TOOL}|\.exe|^\\\\|//", t)
                if paper: flag(out, 5, "Opens another document when clicked"); continue
                flag(out, 60 if re.search(rf"(?i){TOOL}|^\\\\|//", t) else 45, f"Can start another program{': ' + shown(t) if t else ''}")
                if t: out["layers"].append(("Command inside the PDF.bat", t.encode("utf-8", "replace")))
            elif re.search(r"^\s*(?:\\\\|//|file:)", t): flag(out, 45, f"Connects to an outside computer, which can leak your Windows sign-in: {shown(t)}")
            elif m[1] in (b"SubmitForm", b"ImportData") and re.search(r"(?i)https?:", t):
                flag(out, 45 if runs and re.search(rf"//{IP}", t) else 15, f"Sends what is filled in to {shown(t)}")
    js += [m.group(1) for m in list(re.finditer(rb"<script[^<>]{0,500}(?:javascript|JavaScript)[^<>]{0,500}>((?:(?!<script).){10,200000}?)</script", p.rest, re.S))[:10]]
    for n, g, h, b in every:
        if not b: continue
        s = p.stream(n, g, h, b)
        if not s or s[:4000] in seen: continue
        seen.add(s[:4000])
        if re.search(rb"/Type\s*/EmbeddedFile\b", h) or n in file_names:
            fn = file_names.get(n, "file")
            layer(out, f"Attached to the PDF: {fn}", s)
            if re.search(r"(?i)\.(?:exe|scr|com|jse?|vb[se]|wsf|hta|lnk|bat|cmd|ps1|msi|jar|dll|settingcontent-ms)$", fn) or what(s) == "program": flag(out, 45, f"Has a program or script attached: {fn}")
        elif re.search(rb"/Subtype\s*/Image\b", h):
            if s[:2] in (b"\xff\xd8", b"\x89P") and len(s) < 20_000_000:
                extra, flags, _ = hide.find(s, "jpeg")
                for x in extra: layer(out, *x)
                for f in flags: flag(out, *f)
        elif what(s) and not (what(s) in ("script", "page") and re.search(rb"(?i)<xdp:|<template\b|<\w+:script|<event\b", s[:200_000])): inside(out, "File stored in the PDF", s, "PDF")
        elif re.search(rb"(?i)<(?:\w+:)?script\b", s[:3_000_000]): js += [html.unescape(x.decode("utf-8", "replace")).encode() for x in re.findall(rb"(?is)<(?:\w+:)?script\b[^>]*>(.{10,}?)</(?:\w+:)?script", s)[:20]]
        elif re.search(rb"\b(?:app\.|this\.exportDataObject|util\.printf|eval\(|unescape\()", s[:3_000_000]) and s[:2000].isascii() and s not in js and not re.search(rb"/Type\s*/(?:ObjStm|XRef|Metadata)", h): js.append(s)
    if js:
        t = "\n\n".join(words(x) for x in js)[:5_000_000]
        flag(out, 25 if runs else 15, "Contains JavaScript" + (" that runs when opened" if runs else ""))
        import formats
        for c in (t, formats.tidy_script(t) or ""):
            if (m := re.search(r"exportDataObject\s*\([\s\S]{0,300}?nLaunch\s*[\"']?\s*:\s*[12]", c)): flag(out, 50 if runs or re.search(rb"(?i)\.(?:exe|scr|com|js|vbs|hta|lnk|bat|cmd|ps1|msi|settingcontent-ms|doc[mx]?|xls[mxb]?)\b", c.encode() + repr(file_names).encode()) else 30, "Its JavaScript saves an attached file and starts it")
            if (m := EXPLOIT.search(c)): flag(out, 60, "Its JavaScript attacks a known hole in Adobe Reader")
            if re.search(r"(?:app\.launchURL|getURL|submitForm)\s*\(\s*(?:\{[^}]{0,80})?[\"']https?://" + IP, c): flag(out, 30, "Its JavaScript opens an address without a name, a common sign of malware")
            if re.search(r"\beval\s*\(", c) and re.search(r"unescape\(|fromCharCode|\.replace\(|getField|\.info\.|getAnnots", c): flag(out, 35 if runs else 10, "Its JavaScript hides code and runs it")
        written(out, t, "PDF's JavaScript")
        out["layers"].append(("JavaScript from the PDF.js", t.encode("utf-8", "replace")))
    if p.short: out["missed"].append(["big", name, 0])
    if re.search(rb"/EmbeddedFiles?\b", heads): flag(out, 10, "Has a file attached")
    if re.search(rb"/(?:RichMedia|Flash|Movie)\b", heads) and re.search(rb"\.swf|x-shockwave", heads): flag(out, 30, "Has Flash content, which was a common way to attack Adobe Reader")
    bad = [u for u in links if re.search(rf"(?i)^(?:https?|ftp)://{IP}(?:[:/]|$)|^(?:file:|\\\\|search-ms:|ms-)", u)]
    if bad: flag(out, 45 if any(re.search(r"(?i)\.(?:exe|scr|hta|js|vbs|lnk|zip|iso|img|msi|bat)(?:$|\?)|^(?:file:|\\\\|search-ms:|ms-)", u) for u in bad) else 25, f"Links to an address that hides who owns it: {shown(bad[0])}")
    out["text"] = sorted(clean(u) for u in links)
    if links: out["facts"].append(("Links", f"{len(links)} found"))
    tail = data[data.rfind(b"%%EOF") + 5:] if b"%%EOF" in data else b""
    if b"ActiveMime"[:6] in tail or b"QWN0aXZlTWlt" in tail or re.search(rb"(?i)MIME-Version:", tail):
        flag(out, 45, "This PDF is also a Word web document, a trick to get macros past scanners")
        written(out, tail.decode("latin-1"), "PDF")


# ---------- Word, Excel, Outlook: the old format ----------
AUTORUN = re.compile(r"(?i)\b(?:Auto_?Open|Auto_?Close|Auto_?Exec|Auto_?New|Document_(?:Open|Close|New|ContentControlOnEnter)|Workbook_(?:Open|Activate|BeforeClose)|\w+_(?:Layout|Painted|MouseMove|GotFocus|BeforeNavigate2|DocumentComplete))\b")
WEAK = re.compile(r"(?i)CreateObject|\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)|GetObject\s*\(|\bEnviron|CallByName|\.Run\b|MacScript|MSXML2")
ACTS = re.compile(r"(?i)\bShell\b\s*[(\s\"]|URLDownloadToFile|WScript\.|powershell|ADODB\.Stream|ExecuteExcel4Macro|ShellExecute|winmgmts|Shell\.Application|CreateThread|VirtualAlloc|RtlMoveMemory|CreateObject\s*\(\s*(?![\s\"])|\bcmd(?:\.exe)?\s*/c|mshta")


def look_ole(data, name, out):
    import formats, olefile
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        paths = ole.listdir()[:3000]
        mods = formats.vba_modules(ole)
        if mods: formats.macro_flags(mods, out)
        elif any(p[-1].upper() == "_VBA_PROJECT" for p in paths): flag(out, 20, "Has a macro project whose source could not be read")
        if any(p[0].startswith("__substg1.0_") for p in paths): return outlook(ole, paths, out)
        spent = 0
        for p in paths:
            low = p[-1].lower()
            if low in ("encryptedpackage", "encryptioninfo") or spent > 60_000_000: continue
            b = ole.openstream(p).read(MOST)
            spent += len(b)
            if low.endswith("ole10native"): package(out, b, "document")
            elif low == "equation native": equation(out, b)
            elif low in ("workbook", "book"): excel(out, b, name)
            elif p[-2:-1] and p[-2].upper() == "VBA": continue
            elif len(b) > 200: streams(out, b, "document")
            if low == "\x01ole" and (u := re.search(rb"(?:h\0t\0t\0p\0|f\0i\0l\0e\0|\\\0\\\0)(?:[\x20-\x7e]\0){6,400}", b)): outside(out, u[0].decode("utf-16-le"), "linked object")
        if ole.exists("EncryptedPackage"):
            real = None
            try: real = codes.office_open(ole.openstream("EncryptionInfo").read(100_000), ole.openstream("EncryptedPackage").read(MOST))
            except (KeyError, ValueError, struct.error, IndexError, OSError): pass
            if real and real[:2] == b"PK":
                out["facts"].append(("Locked", "It opens with a password built into Excel, so it was opened and read"))
                layer(out, "The real document behind the lock." + ("xlsx" if "xl" in name[-4:].lower() else "docx"), real)
                out["locked_open"] = True
            else:
                out["missed"].append(["locked", name, 0])
                flag(out, 10, "Password-protected, so the contents can't be checked")


def streams(out, b, where):
    """Programs and machine code kept in a part of the document that Word itself doesn't read."""
    for at, w, blob in list(hide.programs(b, 0))[:4]: inside(out, f"Program hidden in the {where} at {at:#x}", blob, where)
    if len(b) > 1000:
        import insight, malpeel
        for h in malpeel.hidden_programs(b[:20_000_000])[:4]:
            if h["xor_key"] and (x := insight.carve(b, h["offset"], h["xor_key"])):
                layer(out, f"Program hidden in the {where}, scrambled with XOR key {h['xor_key']:#x}.exe", x)
                flag(out, 60, f"A scrambled program is hidden in the {where}", "hidden")
    for at, z in list(hide.zips(b))[:3]:
        if at: layer(out, f"Zip archive hidden in the {where}.zip", z)
    if codes.is_code(b.lstrip(b"\0")): raw_code(out, b.lstrip(b"\0"), where)


def package(out, b, where):
    """A file dropped into a document. Double-clicking it opens it."""
    flag(out, 15, f"Has a file attached inside the {where}")
    m = re.match(rb"(?s)(?:.{4})?\x02\0([^\0]{0,260})\0([^\0]{0,520})\0.{4}(.{4})([^\0]{0,520})\0", b)
    if m:
        n, at = struct.unpack("<I", m[3])[0], m.end()
        if n != len(m[4]) + 1: at = b.find(b"\0", m.end()) + 1 if n > len(m[4]) + 1 else at
        size = struct.unpack("<I", b[at:at + 4].ljust(4, b"\0"))[0]
        fn, body = clean((m[2] or m[1]).decode("latin-1").replace("\\", "/").rsplit("/", 1)[-1])[-80:] or "file", b[at + 4:at + 4 + size]
        if body:
            layer(out, f"Attached inside the {where}: {fn}", body)
            if re.search(r"(?i)\.(?:exe|scr|com|pif|jse?|vb[se]|ws[fh]|hta|lnk|bat|cmd|ps1|msi|jar|dll|cpl|sct|reg|iqy|settingcontent-ms)$", fn) or what(body) == "program": flag(out, 25 if fn.lower().endswith(".lnk") else 50, f"Has a program or script tucked inside it: {fn}")
            return
    k = re.search(rb"MZ|PK\x03\x04|%PDF|\x7fELF|L\0\0\0\x01\x14", b)
    layer(out, f"File attached inside the {where}", b[k.start():] if k else b)


def equation(out, b):
    """Real formulas are harmless. The attacks put a command or machine code where a font name belongs."""
    t = "".join(chr(c) if 32 <= c < 127 else "\n" for c in b)
    long = re.search(rb"\x08.{1,2}[^\0]{34,}", b[28:], re.S)
    if re.search(rf"(?i){TOOL}|https?://|\\\\\w", t) or long and not b[28:2000].isalpha() and (codes.CODE.search(b) or len(long[0]) > 44):
        flag(out, 60, "Attacks the old Equation Editor, a well-known way to run code when a document opens")
        if (m := re.search(rf"(?i)[^\n]{{0,80}}{TOOL}[^\n]{{0,300}}", t)): layer(out, "Command inside the formula.bat", m[0].encode())
        if codes.CODE.search(b): raw_code(out, b[codes.CODE.search(b).start():], "formula")


def outside(out, u, how):
    """An address the document loads by itself."""
    u = html.unescape(html.unescape(u)).strip()
    if not re.match(r"(?i)(?:x-usc:)?(?:https?:|mhtml:|ftp:|file:|\\\\|//)", u) or re.match(r"(?i)file:/*(?:localhost(?![\w.])|\w:|\w\||~|Users/|home/|Volumes/)", u): return      # a file on the writer's own computer
    worse = re.search(rf"(?i)^(?:mhtml|x-usc):|![^/]*$|\.(?:hta|sct|exe|vbs|js|ps1|html?)(?:$|[?!])|//{IP}(?:[:/]|$)", u)
    leak = re.match(r"(?i)file:/+(?!/?[a-z]:)[\w.-]+|\\\\|//", u)
    flag(out, 60 if worse and how != "picture" else 45, (f"Connects to an outside computer when opened, which can leak your Windows sign-in ({how}: {shown(u)})" if leak else f"Loads outside content when opened ({how}: {shown(u)})"))
    out["text"].append(u)


EXCEL4 = {110: "EXEC", 149: "REGISTER", 150: "CALL", 87: "FORMULA", 96: "FORMULA.FILL", 53: "GOTO", 54: "HALT", 133: "FOPEN", 137: "FWRITELN", 122: "SEND.KEYS"}


def excel(out, b, name):
    """Old Excel workbooks: sheets, hidden sheets, names that start by themselves, and Excel 4 macros."""
    at, sheets, auto, calls, strings, macro = 0, [], False, set(), [], False
    for _ in range(600_000):
        if at + 4 > len(b): break
        t, n = struct.unpack("<HH", b[at:at + 4])
        d = b[at + 4:at + 4 + n]
        at += 4 + n
        if t == 0x2F: out["missed"].append(["locked", name, 0]); flag(out, 10, "Password-protected, so the contents can't be checked"); return
        if t == 0x85 and n > 6: sheets.append((d[4] & 3, d[5]))
        elif t == 0x18 and n > 15 and (struct.unpack("<H", d[:2])[0] & 0x20 and d[3] == 1 and d[15:16] in (b"\1", b"\2") or re.search(rb"(?i)auto_?(?:open|close)", d[14:].replace(b"\0", b""))): auto = True
        elif t in (6, 0x406) and n > 22:
            f = d[22:]
            calls |= {EXCEL4[c] for m in re.finditer(rb"[\x22\x42\x62].(..)", f, re.S) if (c := struct.unpack("<H", m[1])[0]) in EXCEL4}
            strings += [m[1].decode("latin-1") for m in re.finditer(rb"\x17.\0([\x20-\x7e]{3,255})", f, re.S)]
        elif t in (0xFC, 0x207) and len(strings) < 5000: strings += [m.decode("latin-1") for m in re.findall(rb"[\x20-\x7e]{6,}", d)]
    macro = any(k == 1 for _, k in sheets)
    if not macro: return
    t = "\n".join(strings)
    out["facts"].append(("Excel 4 macros", ", ".join(sorted(calls)) or "present"))
    flag(out, 25, "Has old-style Excel 4 macros, a common way to hide malware")
    if any(v and k == 1 for v, k in sheets): flag(out, 15, "The macro sheet is hidden")
    if calls & {"EXEC", "CALL", "REGISTER"} or re.search(rf"(?i){TOOL}|URLDownloadToFile|\bEXEC\(", t): flag(out, 45, "Its Excel 4 macro can start programs or download files")
    if auto: flag(out, 20 if calls & {"EXEC", "CALL", "REGISTER"} or re.search(rf"(?i){TOOL}|URLDownload", t) else 5, "The macro starts by itself")
    layer(out, "Text from the Excel 4 macro.bat", t.encode("utf-8", "replace"))


def outlook(ole, paths, out):
    """A saved Outlook message: who, what, and every attachment."""
    get = lambda p: ole.openstream(p).read(MOST)
    for p in paths:
        if len(p) == 1 and p[0][12:16] in ("0037", "0C1A", "0C1F") and p[0].endswith("001F"): out["facts"].append(({"0037": "Subject", "0C1A": "From", "0C1F": "From"}[p[0][12:16]], clean(get(p).decode("utf-16-le", "replace"))[:300]))
        if len(p) == 1 and p[0][12:16] in ("1000", "1013"):
            b = get(p)
            t = b.decode("utf-16-le", "replace") if p[0].endswith("001F") else b.decode("utf-8", "replace")
            out["text"] += re.findall(r"https?://[^\s\"'<>)]{4,500}", t)[:200]
            if p[0][12:16] == "1013": out["layers"].append(("Message.html", t.encode("utf-8", "replace")))
    for f in sorted({p[0] for p in paths if p[0].startswith("__attach")})[:60]:
        own = [p for p in paths if p[0] == f and len(p) == 2]
        fn = next((get(p).decode("utf-16-le", "replace") for k in ("3707", "3704", "3001") for p in own if p[1][12:20] == k + "001F"), "file")
        for p in own:
            if p[1][12:20] == "37010102": out["layers"].append((f"Attached: {clean(fn)[-100:]}", get(p)))
    out["label"] = "a saved Outlook message"


# ---------- Word and Excel: the new format ----------
def look_office(data, name, out):
    z = zipfile.ZipFile(io.BytesIO(data))
    import formats
    files, spent, auto_name, pictures = z.namelist()[:3000], 0, False, 0
    for n in files:
        low = n.lower()
        if spent > 120_000_000: out["missed"].append(["big", n, 0]); break
        b = formats.read_zip(data, n, MOST)
        spent += len(b)
        if low.endswith(".rels"):
            t = b.decode("utf-8", "replace")
            for m in re.finditer(r"<Relationship\b[^<>]{0,9000}>", t):
                tag = m.group()
                u, kind = re.search(r"Target=[\"']([^\"']+)", tag), re.search(r"Type=[\"'][^\"']*/(\w+)[\"']", tag)
                if re.search(r"TargetMode=[\"']External", tag) and u:
                    kind, u = kind.group(1) if kind else "?", html.unescape(html.unescape(u.group(1)))
                    if kind in ("attachedTemplate", "oleObject", "frame", "subDocument", "aFChunk"): outside(out, u, kind)
                    elif kind == "externalLinkPath" and re.match(r"(?i)https?:|\\\\|file:/+[^/]", u): flag(out, 10, f"Takes numbers from another file ({shown(u)})")
                    elif kind == "image" and re.match(r"(?i)file:/+(?!/?[a-z]:)|\\\\", u): outside(out, u, "picture")
                    elif kind == "hyperlink":
                        out["text"].append(u)
                        if re.match(r"(?i)\\\\|file:/{2,5}(?!/?[a-z]:)[\w.]|search-ms:|ms-", u): flag(out, 30, f"Links straight to a file on another computer: {shown(u)}")
        elif low.endswith((".xml", ".vml")) or b[:5] == b"<?xml":
            office_xml(out, low, b.decode("utf-8", "replace"))
        elif (k := what(b)) == "ole": look_ole(b, n, out)
        elif k in ("program", "rtf", "page", "script", "shortcut", "pdf", "archive", "zip") and not (k == "zip" and "embeddings" in low):
            layer(out, f"Stored in the document: {clean(n)}" + ("" if n.lower().endswith(ENDING.get(k, ".")) else ENDING.get(k, "")), b)
            if k == "program": flag(out, 60 if not low.endswith((".exe", ".dll")) else 45, f"A program is stored in the document, named {clean(n)}", "disguise")
        elif k == "zip" or re.search(r"\.(?:exe|dll|js|vbs|ps1|bat|cmd|scr|hta|lnk|jar|mht|mhtml|html?|rtf|docm?|xlsm?)$", low): layer(out, f"Stored in the document: {clean(n)}", b)
        elif low.endswith((".png", ".jpg", ".jpeg", ".gif", ".bmp")) and pictures < 25 and len(b) < 8_000_000:
            pictures += 1
            extra, flags, _ = hide.find(b, "png" if b[:2] == b"\x89P" else "jpeg" if b[:2] == b"\xff\xd8" else "unknown")
            for x in extra: layer(out, *x)
            for f in flags: flag(out, *f)
        elif len(b) > 200: streams(out, b, "document")


def office_xml(out, low, t):
    if "instr" in t:
        f = " ".join(html.unescape(x) for x in re.findall(r"instr=\"([^\"]*)\"|instr='([^']*)'", t) for x in x if x) + " " + "".join(html.unescape(x) for x in re.findall(r"<w:instrText\b[^>]*>([^<]*)", t))
        f = re.sub(r"(?i)\bQUOTE((?:\s+\d{1,3}){4,})", lambda m: "".join(chr(int(x) & 255) for x in m[1].split()), f)
        if re.search(rf"(?is)\bDDE(?:AUTO)?\b.{{0,400}}?{TOOL}", f):
            flag(out, 60, "Uses a DDE field to start a program when opened")
            layer(out, "Command inside the field.bat", re.search(r"(?is)\bDDE(?:AUTO)?\b.{0,2000}", f)[0].encode("utf-8", "replace"))
        for u in re.findall(r"(?i)\bINCLUDE(?:PICTURE|TEXT)\s+\"?(\\\\[^\s\"]+|file:[^\s\"]+)", f): outside(out, u.replace("\\\\", "\\") if u.startswith("\\\\\\\\") else u, "picture")
    if "ddeLink" in t or "ddeService" in t:
        for s, a in re.findall(r"ddeService=\"([^\"]*)\"[^>]*ddeTopic=\"([^\"]*)\"", t):
            if re.search(rf"(?i){TOOL}|^cmd|mshta", s + " " + a): flag(out, 60, f"Uses a data link to start a program: {clean(html.unescape(s + ' ' + a))[:100]}"); layer(out, "Command inside the data link.bat", html.unescape(s + " " + a).encode())
    if "macrosheets/" in low:
        flag(out, 25, "Has old-style Excel 4 macros, a common way to hide malware")
        f = "\n".join(html.unescape(x) for x in re.findall(r"<f\b[^<>]*>([^<]+)", t))
        if re.search(r"(?i)\b(?:EXEC|CALL|REGISTER(?:\.ID)?|FORMULA(?:\.FILL)?|FOPEN)\s*\(", f):
            flag(out, 45, "Its Excel 4 macro can start programs or download files")
            layer(out, "Excel 4 macro.bat", f.encode("utf-8", "replace"))
    if low.endswith("workbook.xml"):
        if re.search(r"(?i)definedName[^<>]{0,500}name=\"(?:_xlnm\.)?Auto_?(?:Open|Close)", t): flag(out, 20, "The macro starts by itself")
        if re.search(r"state=\"veryHidden\"", t): flag(out, 5, "Has a sheet that Excel won't list")
    if (m := re.search(r"(?i)\bonLoad\s*=\s*\"((?:https?:|\\\\|file:)[^\"]+)", t)): outside(out, m[1], "toolbar")
    if re.search(r"[A-Za-z0-9+/]{400}|(?:[0-9a-fA-F]{2}){400}", t): written(out, t, "document")


# ---------- RTF ----------
def rtf_objects(data):
    """Every embedded object, read the way Word does: other groups and control words in between are skipped."""
    for m in list(re.finditer(rb"\\objdata\b", data))[:40]:
        i, deep, skip, h, out = m.end(), 0, None, [], []
        end = min(len(data), i + 60_000_000)
        while i < end:
            c = data[i]
            if c == 123:
                deep += 1
                if skip is None and data[i + 1:i + 3] == b"\\*": skip = deep
                i += 1
            elif c == 125:
                if deep == 0: break
                if skip == deep: skip = None
                deep -= 1; i += 1
            elif c == 92:
                w = re.compile(rb"\\(?:'..|([a-zA-Z]{1,40})(-?\d{1,10})? ?|.)", re.S).match(data, i)
                if not w: break
                i = w.end()
                if w[1] == b"bin" and w[2] and int(w[2][:9]) > 0:
                    n = min(int(w[2][:9]), end - i)
                    if skip is None: out.append(half(h)); h = []; out.append(data[i:i + n])
                    i += n
            else:
                e = re.compile(rb"[^{}\\]+").match(data, i)
                if skip is None: h.append(re.sub(rb"[^0-9a-fA-F]", b"", e[0]))
                i = e.end()
        out.append(half(h))
        yield b"".join(out)


def half(parts):
    h = b"".join(parts)
    return bytes.fromhex(h[:len(h) // 2 * 2].decode())


def look_rtf(data, name, out):
    if re.search(rb"\\objupdate|\\objautlink", data): flag(out, 40, "Opens an embedded object by itself")
    for b in rtf_objects(data):
        if len(b) < 20: continue
        flag(out, 15, "Has an embedded object")
        cls = b[12:12 + struct.unpack("<I", b[8:12])[0]].rstrip(b"\0") if len(b) > 12 and struct.unpack("<I", b[8:12])[0] < 100 else b""
        if re.search(rb"(?i)equation", cls) or b"Equation" in b[:200] or b"\x02\xce\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46" in b or b"E\0q\0u\0a\0t\0i\0o\0n\0 \0N" in b: flag(out, 50, "Uses the old Equation Editor, a well-known attack method")
        if (at := b.find(b"\xd0\xcf\x11\xe0\xa1\xb1")) >= 0:
            try: look_ole(b[at:], name, out)
            except Exception: layer(out, "Object embedded in the document", b[at:])
        elif cls.lower().startswith(b"package") or b"\x02\0" in b[12:60] and re.search(rb"\x02\0[^\0]{3,200}\0", b[12:300]):
            k = re.search(rb"\x02\0[\x20-\x7e\x80-\xff]{3,}\0", b[12:400])
            package(out, b[12 + k.start():] if k else b, "document")
        else:
            k = re.search(rb"MZ|PK\x03\x04", b)
            if k: inside(out, "Object embedded in the document", b[k.start():], "document") or layer(out, "Object embedded in the document", b[k.start():])
            else: layer(out, "Object embedded in the document", b)
        if codes.CODE.search(b) and not out.get("ole"): raw_code(out, b[codes.CODE.search(b).start():], "document")
    plain = lambda g: re.sub(rb"\\'([0-9a-fA-F]{2})", lambda x: bytes([int(x[1], 16)]), re.sub(rb"\\u(-?\d+) ?\??", lambda x: chr((int(x[1]) & 0xFFFF) - 0xF000 if (int(x[1]) & 0xFFFF) > 0xF000 else int(x[1]) & 0xFF).encode("latin-1", "replace"), g))
    for m in list(re.finditer(rb"\\template\b\s*((?:[^{}]|\{[^{}]*\}){1,2000})", data))[:5]: outside(out, plain(m[1]).decode("latin-1").strip(), "template") or template(out, plain(m[1]))
    for m in list(re.finditer(rb"\\fldinst\b((?:[^{}]|\{[^{}]*\}){1,4000})", data))[:200]:
        t = re.sub(r"\\[a-z]+-?\d* ?|[{}]", "", plain(m[1]).decode("latin-1").replace("\\\\", "/"))
        if re.search(rf"(?is)\bDDE(?:AUTO)?\b.{{0,400}}?{TOOL}", t): flag(out, 60, "Uses a DDE field to start a program when opened"); layer(out, "Command inside the field.bat", t.encode("utf-8", "replace"))
        if (u := re.search(r"(?i)INCLUDE(?:PICTURE|TEXT)\s+\"?((?:https?:)?//[^\s\"]+)", t)) and (u[1].startswith("//") or re.search(IP, u[1])): outside(out, u[1], "picture")
    for m in list(re.finditer(rb"(?:[0-9a-fA-F]{2}[\r\n]*){300,}", data))[:20]:
        h = re.sub(rb"[\r\n]", b"", m[0])
        b = bytes.fromhex(h[:len(h) // 2 * 2].decode())
        if what(b) == "program": inside(out, "Program written as numbers in the document", b, "document")


def template(out, b):
    if (m := re.search(rb"(?i)https?://[^\s{}\\]{4,300}|(?<=[\x80-\xff])ttps?://[^\s{}\\]{4,300}|[^\x20-\x7e]{1,3}ttps?://[^\s{}\\]+", b)): outside(out, "http" + m[0].decode("latin-1").split("ttp", 1)[1], "template")


# ---------- web pages ----------
def look_page(t, name, out):
    """What a page can hide that a quick read misses. The page's own scripts run on the VM elsewhere."""
    u = html.unescape(t[:5_000_000])
    if (m := re.search(r"(?i)ms-msdt:[^\"'<>]{0,2000}", u)): flag(out, 60, "Attacks a hole in the Windows help tool (Follina) to run a command"); layer(out, "Command inside the link.bat", m[0].encode("utf-8", "replace"))
    if (m := re.search(r"(?i)\bsearch(?:-ms)?:[^\"'<>]{0,300}location:[^\"'<>]{3,300}", u)): flag(out, 60, f"Opens a stranger's folder in Windows so it looks like your own Downloads: {shown(m[0])}")
    if (m := re.search(r"(?i)\bms-(?:word|excel|powerpoint|officecmd|appinstaller):[^\"'<>\s]{4,300}", u)): flag(out, 25, f"Opens a file straight in a Windows app: {shown(m[0])}")
    if re.search(r"(?i)CreateObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application|MSXML2|Microsoft\.XMLHTTP|ADODB\.Stream|Scripting\.FileSystemObject)|new\s+ActiveXObject\s*\(\s*[\"'](?:WScript\.Shell|Shell\.Application|ADODB\.Stream)", u): flag(out, 50, "The page tries to use Windows itself, to run programs or change files")
    for m in list(re.finditer(r"(?i)\bsrcdoc\s*=\s*(?:\"([^\"]{10,3000000})\"|'([^']{10,3000000})')", t))[:10]: layer(out, "Page hidden in a frame.html", html.unescape(m[1] or m[2]).encode("utf-8", "replace"))
    for m in list(re.finditer(r"(?i)data:([\w/+.-]{0,60})(?:;[\w=-]{1,40})*;base64,([A-Za-z0-9+/=\s%]{40,})", t))[:40]:
        b = hide.zlib_free(re.sub(r"\s|%0[aAdD]", "", m[2]).replace("%2B", "+").replace("%2F", "/").replace("%3D", "=").encode())
        if re.search(r"(?i)html|svg|xml", m[1]) and "script" in b.decode("latin-1").lower() or what(b) in ("program", "page", "script", "zip", "ole", "shortcut", "archive"): layer(out, "File written into the page" + ENDING.get(what(b), ".html"), b)
        if what(b) == "program": flag(out, 45, "A Windows program is written into the page", "hidden")
    for m in list(re.finditer(r"(?i)data:text/(?:html|xml)[^,\"'>]{0,40},(%3C[^\"'>\s]{20,})", t))[:10]:
        import urllib.parse
        layer(out, "Page hidden in a link.html", urllib.parse.unquote(m[1]).encode("utf-8", "replace"))
    if re.search(r"(?i)<input\b[^>]{0,500}?type\s*=\s*[\"']?password", t):
        if (m := re.search(rf"(?i)<form\b[^>]{{0,1500}}?action\s*=\s*[\"']?(https?://{IP}[^\"'\s>]*)", u)): flag(out, 60, f"Sends the password you type to an address that hides who owns it: {shown(m[1])}")
        if (m := re.search(r"(?i)api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|formspree\.io|submit-form\.com|formsubmit\.co", u)): flag(out, 60 if "telegram" in m[0].lower() or "discord" in m[0].lower() else 40, f"Sends the password you type to a chat or form service ({shown(m[0])}), a common way to steal sign-ins")
    if len(t) < 20_000_000: written(out, t, "page")


# ---------- the small ones ----------
def look_small(data, name, kind, out):
    """File types that look like plain text but make Windows, Excel or Linux do something."""
    import formats
    ext, t = name.rsplit(".", 1)[-1].lower() if "." in name else "", formats.text_of(data[:6_000_000])
    if ext in ("csv", "tsv", "tab", "slk", "iqy", "dif") or t.startswith("ID;P") or re.match(r"WEB\r?\n1\r?\n", t):
        if (m := re.search(rf"(?im)(?:^|[,;\t\"])[ \t]{{0,50}}[=+@-][^\r\n]{{0,300}}?\b(?:{TOOL}|msexcel|dde)\s*\|[^\r\n]{{0,300}}", re.sub(r"[^\S\r\n]{20,}", " ", t))): flag(out, 60, "A cell starts a program when the file is opened in Excel"); layer(out, "Command inside the cell.bat", m[0].encode("utf-8", "replace"))
        elif re.search(r"(?i)[=+@-]\s*(?:HYPERLINK|WEBSERVICE|IMPORT\w+)\s*\(\s*\"{1,2}https?://[^\r\n]{0,200}&", t): flag(out, 30, "A cell can send the sheet's contents to a website")
        if t.startswith("ID;P") and re.search(r"(?i);E(?:EXEC|CALL|REGISTER)\(", t):
            flag(out, 60, "Has an old Excel macro that starts programs"); layer(out, "Excel 4 macro.bat", "\n".join(re.findall(r";E([^\r\n]+)", t)).encode("utf-8", "replace"))
        if (m := re.match(r"\s*WEB\r?\n1\r?\n(\S+)", t)): flag(out, 45 if re.search(IP, m[1]) else 25, f"Makes Excel fetch and use data from {shown(m[1])}"); out["text"].append(m[1])
    if ext in ("url", "website") or "[InternetShortcut]" in t[:3000]:
        if (m := re.search(r"(?im)^[ \t]*URL[ \t]*=[ \t]*(.+)$", t)):
            out["text"].append(m[1].strip())
            if re.match(r"(?i)file:/*(?!/*[a-z]:)[\w\\/.]|\\\\|search-ms:|ms-", m[1]): flag(out, 60 if re.search(rf"(?i)@\d+|{IP}|davwww|\.(?:exe|cmd|bat|js|vbs|hta|lnk|cpl|msc|zip)\b", m[1]) else 45, f"This web shortcut runs a file from another computer: {shown(m[1].strip())}")
        if (m := re.search(r"(?im)^[ \t]*(?:IconFile|WorkingDirectory)\s*=\s*(\\\\\S+|file:/+[^/\sa-z][^\s]*)", t)): flag(out, 30, f"Loads its picture from another computer, which can leak your Windows sign-in: {shown(m[1])}")
    if ext in ("library-ms", "searchconnector-ms") or re.search(r"<(?:libraryDescription|searchConnectorDescription)\b", t[:3000]):
        if (m := re.search(r"(?i)<url>\s*((?:\\\\|https?:|file:)[^<]+)", t)): flag(out, 60 if re.search(rf"(?i){IP}|davwww|@\d", m[1]) else 45, f"Makes a stranger's folder look like one of your own: {shown(m[1])}")
    if ext == "desktop" or t.lstrip().startswith("[Desktop Entry]"):
        for m in re.finditer(r"(?im)^[ \t]*Exec[ \t]*=[ \t]*(.+)$", t):
            if re.search(r"(?i)\b(?:ba|z|da)?sh\s+-c|\bcurl\b|\bwget\b|base64|python[\d.]*\s+-c|/tmp/|/dev/shm", m[1]): flag(out, 45, "This Linux shortcut runs a hidden command"); layer(out, "Command inside the shortcut.sh", m[1].encode("utf-8", "replace"))
            if re.search(r"(?im)^[ \t]*Name[ \t]*=.{0,500}\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|mp4)[ \t]{0,50}\r?$", t): flag(out, 40, "This Linux shortcut pretends to be a document", "disguise")
    if ext == "jnlp" or "<jnlp" in t[:3000]:
        if "<all-permissions" in t and (m := re.search(r"codebase\s*=\s*[\"'](https?://[^\"']+)", t)): flag(out, 45 if re.search(IP, m[1]) else 25, f"Downloads and runs a Java program with full access from {shown(m[1])}")
    if t.lstrip("\ufeff \r\n\t")[:1] == "<" and kind != "html":
        u = html.unescape(t)
        if re.search(r"apds\.dll/redirect\.html\?target=javascript", u): flag(out, 60, "Uses a Windows console file to run hidden script (GrimResource)")
        if re.search(r"(?i)<(?:ms|msxsl|\w+):script\b", t) and "xslt" in t.lower(): flag(out, 45, "This style sheet runs script. Real ones hardly ever do")
        if re.search(r"(?i)<scriptlet\b", t): flag(out, 40, "This is a Windows scriptlet, a script that other tools can load")
        if (m := re.search(r"(?i)<DeepLink>\s*([^<]{3,5000})", t)): flag(out, 50 if re.search(rf"(?i){TOOL}", m[1]) else 20, "This settings shortcut starts a program"); layer(out, "Command inside the shortcut.bat", html.unescape(m[1]).encode("utf-8", "replace"))
        for i, m in enumerate(re.finditer(r"(?is)<(?:\w+:)?script\b([^>]{0,300})>(.{20,2000000}?)</(?:\w+:)?script", t)):
            if i > 9: break
            layer(out, f"Script inside the file {i + 1}." + ("vbs" if re.search(r"(?i)vb", m[1]) else "js"), html.unescape(re.sub(r"^\s*<!\[CDATA\[|\]\]>\s*$", "", m[2])).encode("utf-8", "replace"))
        if ext == "msc" and re.search(r"ActiveXObject|WScript\.Shell", u): flag(out, 50, "This Windows console file carries script that uses Windows itself")
    if "#@~^" in t and (d := codes.script_decode(t)) != t: flag(out, 20, "The script was encoded to hide what it does"); layer(out, "The script with its encoding undone." + ("js" if ext == "jse" else "vbs"), d.encode("utf-8", "replace"))
    if ext not in ("md", "log") and len(t) > 200: written(out, t, "file")


def look_one(data, out):
    """OneNote pages: every file dropped into them."""
    out["label"], n = "a OneNote file", 0
    for m in re.finditer(re.escape(bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")), data):
        size = struct.unpack("<Q", data[m.end():m.end() + 8].ljust(8, b"\0"))[0]
        b = data[m.end() + 20:m.end() + 20 + min(size, MOST)]
        n += 1
        if n > 60 or not b: break
        if hide.media(b) and hide.media(b)[0] == "picture":
            extra, flags, _ = hide.find(b, "unknown")
            for x in extra: layer(out, *x)
            for f in flags: flag(out, *f)
            continue
        k = what(b)
        t = b[:4000]
        if not k and not t.translate(None, hide.TEXT) and re.search(rb"(?i)@echo|\bset \w+=|WScript|function\b|\bSub\b|powershell|\bvar\b", t): k = "script"
        layer(out, f"Attached inside the OneNote page, file {n}" + ({"page": ".hta", "script": ".bat"}.get(k) or ENDING.get(k, "")), b)
        if k in ("program", "page", "script", "shortcut"): flag(out, 50, "Has a program or script tucked inside the page. OneNote is often misused for this")
    if n: out["facts"].append(("Files inside", str(n)))


def look_open(data, out):
    """LibreOffice documents."""
    import formats
    code = ""
    for n in zipfile.ZipFile(io.BytesIO(data)).namelist()[:2000]:
        if re.search(r"(?i)^(?:Basic|Scripts)/.*\.(?:xml|py|js|bsh)$", n) and not re.search(r"script-l[bc]\.xml$", n): code += html.unescape(re.sub(r"<[^<>]+>", "", formats.read_zip(data, n).decode("utf-8", "replace"))) + "\n"
    if not code.strip(): return
    t = formats.read_zip(data, "content.xml").decode("utf-8", "replace") + formats.read_zip(data, "settings.xml").decode("utf-8", "replace")
    auto = re.search(r"event-name=\"(?:dom:load|office:start-app|office:document-loaded|dom:mouseover)|OnLoad|OnStartApp", t)
    act = re.search(r"(?i)\bShell\s*\(|os\.system|subprocess|CreateUnoService\(\s*\"com\.sun\.star\.system|DownloadString|\bcurl\b", code)
    flag(out, 10, "Contains macros (small programs inside the document)")
    if act: flag(out, 60 if auto else 30, ("Macro starts by itself and can run or download things" if auto else "Macro can run or download things") + f" ({clean(act[0])})")
    out["layers"].append(("Macro source code.bas", code.encode("utf-8", "replace")))
