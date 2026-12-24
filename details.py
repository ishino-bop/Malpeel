"""The file facts VirusTotal lists on its Details tab, worked out here: signatures, fingerprints, build traces, authorship and structure.

ssdeep, telfhash and permhash are written anew from their open definitions, so the codes match and can be looked up elsewhere:
ssdeep (Andrew Tridgell, Jesse Kornblum), telfhash (Trend Micro, Apache-2.0), permhash (Google Mandiant, Apache-2.0). Nothing is run."""
import base64, datetime, hashlib, io, json, re, struct, zipfile

RUN = None          # function(bytes) -> ssdeep code, set by the web page, where it is much faster
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def clean(s, n=300):
    return "".join(c if c.isprintable() else "?" for c in str(s))[:n]


# ---------- fingerprints ----------
def ssdeep(data):
    if RUN:
        return RUN(data)
    if len(data) > 3_000_000:
        return ""
    size = 3
    while size * 64 < len(data):
        size *= 2
    while True:
        h1 = h2 = 0x27
        r1 = r2 = r3 = rh = 0
        win, n, s1, s2, l1, l2 = [0] * 7, 0, "", "", "", ""
        for b in data:
            h1, h2 = (h1 * 19 ^ b) & 63, (h2 * 19 ^ b) & 63
            r2 += 7 * b - r1
            r1 += b - win[n]
            win[n] = b
            n = n + 1 if n < 6 else 0
            r3 = (r3 << 5) & 0xFFFFFFFF ^ b
            rh = (r1 + r2 + r3) & 0xFFFFFFFF
            if rh % size == size - 1:
                l1 = B64[h1]
                if len(s1) < 63:
                    s1, h1, l1 = s1 + B64[h1], 0x27, ""
                if rh % (2 * size) == 2 * size - 1:
                    l2 = B64[h2]
                    if len(s2) < 31:
                        s2, h2, l2 = s2 + B64[h2], 0x27, ""
        if size > 3 and len(s1) < 32:
            size //= 2
            continue
        return f"{size}:{s1 + (B64[h1] if rh else l1)}:{s2 + (B64[h2] if rh else l2)}"


SKIP = re.compile(r"^[_.]|64$|^str|^mem")
SKIP_TOO = {"__libc_start_main", "main", "abort", "cachectl", "cacheflush", "puts", "atol", "malloc_trim"}


def telfhash(data):
    """Like an import hash, for Linux programs: a TLSH of the public function names. "" when there are too few."""
    import similar
    x64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    shoff, = struct.unpack(e + ("Q" if x64 else "I"), data[40:48] if x64 else data[32:36])
    shsz, shn = struct.unpack(e + "HH", data[58:62] if x64 else data[46:50])
    S = [struct.unpack(e + ("IIQQQQIIQQ" if x64 else "IIIIIIIIII"), b) for k in range(min(shn, 5000)) if len(b := data[shoff + k * shsz:][:64 if x64 else 40]) == (64 if x64 else 40)]
    s = next((s for s in S if s[1] in (11, 2) and s[5]), None)
    if not s or s[6] >= len(S):
        return ""
    tab, blob, fmt = data[S[s[6]][4]:][:S[s[6]][5]], data[s[4]:s[4] + s[5]], e + ("IBBHQQ" if x64 else "IIIBBH")
    names = []
    for x in struct.iter_unpack(fmt, blob[:len(blob) // struct.calcsize(fmt) * struct.calcsize(fmt)]):
        at, info, other = (x[0], x[1], x[2]) if x64 else (x[0], x[3], x[4])
        n = tab[at:tab.find(b"\0", at)].decode("latin-1").split("@")[0]
        if info == 0x12 and not other & 3 and n and n not in SKIP_TOO and not SKIP.search(n):
            names.append(n.lower())
    text = ",".join(sorted(names)).encode("ascii", "ignore")
    return similar.plain(text) if len(text) >= 50 else ""


def perm_code(L):
    return hashlib.sha256("".join(L).encode()).hexdigest() if L else ""


def extension_perms(man):
    out = []
    for p in man.get("permissions") or [] if isinstance(man.get("permissions"), list) else []:
        if isinstance(p, str):
            out.append(p)
        elif isinstance(p, dict) and p:
            k, v = next(iter(p.items()))
            for q in v if isinstance(v, list) else []:
                if isinstance(q, str): out.append(f"{k}.{q}")
                elif isinstance(q, dict) and q: out.append("{}.{}.{}".format(k, *next(iter(q.items()))))
    return out


# ---------- Android's packed XML ----------
ATTR = {0x01010003: "name", 0x0101021B: "versionCode", 0x0101021C: "versionName", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion", 0x01010010: "exported"}


def axml(b):
    """[(element, {attribute: value})] from an AndroidManifest.xml in its packed form."""
    if len(b) < 8 or struct.unpack("<H", b[:2])[0] != 3:
        return []
    at, text, ids, out = 8, [], [], []
    while at + 8 <= len(b) and len(out) < 20000:
        kind, head, size = struct.unpack("<HHI", b[at:at + 8])
        if size < 8:
            break
        c = b[at:at + size]
        if kind == 1:
            n, _, flags, start, _ = struct.unpack("<5I", c[8:28])
            for k in range(min(n, 200_000)):
                o = start + struct.unpack("<I", c[28 + 4 * k:32 + 4 * k])[0]
                if flags & 256:                                  # UTF-8: length in characters, then in bytes
                    o += 2 if c[o] & 128 else 1
                    m = c[o] if not c[o] & 128 else (c[o] & 127) << 8 | c[o + 1]
                    o += 2 if c[o] & 128 else 1
                    text.append(c[o:o + m].decode("utf-8", "replace"))
                else:
                    m, = struct.unpack("<H", c[o:o + 2])
                    if m & 0x8000:
                        m, o = (m & 0x7FFF) << 16 | struct.unpack("<H", c[o + 2:o + 4])[0], o + 2
                    text.append(c[o + 2:o + 2 + 2 * m].decode("utf-16-le", "replace"))
        elif kind == 0x180:
            ids = [x[0] for x in struct.iter_unpack("<I", c[8:size // 4 * 4])]
        elif kind == 0x102:
            w = lambda i: text[i] if i < len(text) else ""
            name, start, step, count = struct.unpack("<IHHH", c[20:30])
            A = {}
            for k in range(min(count, 500)):
                a = c[16 + start + k * step:][:20]
                if len(a) < 20:
                    break
                _, key, raw, _, _, typ, val = struct.unpack("<IIIHBBI", a)
                A[ATTR.get(ids[key]) if key < len(ids) and ids[key] in ATTR else w(key)] = w(raw) if raw != 0xFFFFFFFF else w(val) if typ == 3 else str(bool(val)) if typ == 0x12 else str(val)
            out.append((w(name), A))
        at += size
    return out


# ---------- signatures ----------
OIDS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.6": "C"}
HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512", "1.2.840.113549.2.5": "md5",
          "1.2.840.113549.1.1.5": "sha1", "1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512", "1.2.840.113549.1.1.4": "md5"}
PREFIX = {"md5": "3020300c06082a864886f70d020505000410", "sha1": "3021300906052b0e03021a05000414", "sha256": "3031300d060960864801650304020105000420", "sha384": "3041300d060960864801650304020205000430", "sha512": "3051300d060960864801650304020305000440"}


def der(b, at=0):
    """(tag, content, whole, next) for one ASN.1 item."""
    tag, n, h = b[at], b[at + 1], 2
    if n & 128:
        k = n & 127
        if not 0 < k < 5: raise ValueError("odd length")
        n, h = int.from_bytes(b[at + 2:at + 2 + k], "big"), 2 + k
    if at + h + n > len(b): raise ValueError("cut short")
    return tag, b[at + h:at + h + n], b[at:at + h + n], at + h + n


def kids(b):
    at, out = 0, []
    while at < len(b) and len(out) < 5000:
        t, c, w, at = der(b, at)
        out.append((t, c, w))
    return out


def oid(b):
    n, out, v = b[0], [], 0
    out = [min(n // 40, 2), n - 40 * min(n // 40, 2)]
    for x in b[1:]:
        v = v << 7 | x & 127
        if not x & 128: out.append(v); v = 0
    return ".".join(map(str, out))


def when(t, c):
    s = c.decode("ascii", "replace").rstrip("Z")
    if t == 0x17: s = ("20" if s[:2] < "50" else "19") + s
    return datetime.datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc)


def person(b):
    got = {}
    for _, rdn, _ in kids(b):
        for _, pair, _ in kids(rdn):
            k, v = kids(pair)[:2]
            got.setdefault(OIDS.get(oid(k[1]), ""), v[1].decode("utf-16-be" if v[0] == 0x1E else "utf-8", "replace"))
    return clean(got.get("CN") or got.get("O") or "?", 120)


def certificate(b):
    tbs, alg, sig = kids(kids(b)[0][1])[:3]
    P = kids(tbs[1])
    if P[0][0] == 0xA0: P = P[1:]
    serial, _, issuer, life, subject, key = P[:6]
    a, z = kids(life[1])[:2]
    c = {"serial": serial[1].hex(), "issuer": person(issuer[1]), "subject": person(subject[1]), "from": when(a[0], a[1]), "to": when(z[0], z[1]), "sha1": hashlib.sha1(b, usedforsecurity=False).hexdigest(),
         "issuer_raw": issuer[2], "subject_raw": subject[2], "tbs": tbs[2], "alg": oid(kids(alg[1])[0][1]), "sig": sig[1][1:], "key": None}
    kalg, bits = kids(key[1])[:2]
    if oid(kids(kalg[1])[0][1]) == "1.2.840.113549.1.1.1":
        n, e = kids(kids(bits[1][1:])[0][1])[:2]
        c["key"] = (int.from_bytes(n[1], "big"), int.from_bytes(e[1], "big"))
    return c


def rsa_ok(key, sig, digest, name):
    """Does this key really make this signature? None when the kind isn't one we can work out."""
    if not key or name not in PREFIX or key[1] > 1 << 33 or key[0].bit_length() > 16384 or not key[0]:
        return None
    size = (key[0].bit_length() + 7) // 8
    m = pow(int.from_bytes(sig, "big"), key[1], key[0]).to_bytes(size, "big")
    tail = bytes.fromhex(PREFIX[name]) + digest
    return m == b"\0\1" + b"\xff" * (size - len(tail) - 3) + b"\0" + tail


def authenticode(blob):
    """Checks a Windows signature by its math: does the signer's key fit, and does each certificate fit the one above it?"""
    if len(blob) < 100: return None
    size, _, kind = struct.unpack("<IHH", blob[:8])
    if kind != 2: return None
    top = kids(kids(blob[8:size])[0][1] if blob[8] != 0x30 else der(blob, 8)[1])
    sd = kids(kids(top[1][1])[0][1])
    content = kids(sd[2][1])
    certs = []
    for t, c, _ in sd:
        if t == 0xA0:
            for tt, _, w in kids(c):
                if tt == 0x30: certs.append(certificate(w))
    infos = [c for t, c, _ in sd if t == 0x31][-1]
    s = kids(kids(infos)[0][1])
    issuer, serial = kids(s[1][1])[:2]
    name = HASHES.get(oid(kids(s[2][1])[0][1]))
    signer = next((c for c in certs if c["serial"] == serial[1].hex() and c["issuer_raw"] == issuer[2]), None)
    attrs = next((x for x in s if x[0] == 0xA0), None)
    sig = next(x[1] for x in s if x[0] == 4)
    good, time = None, None
    if signer and attrs and name:
        said = next((kids(kids(a)[1][1])[0][1] for _, a, _ in kids(attrs[1]) if oid(kids(a)[0][1]) == "1.2.840.113549.1.9.4"), b"")
        inner = kids(content[1][1])[0][1]
        fits = rsa_ok(signer["key"], sig, hashlib.new(name, b"\x31" + attrs[2][1:]).digest(), name)
        good = None if fits is None else fits and said == hashlib.new(name, inner).digest()
    late = next((x[1] for x in s if x[0] == 0xA1), b"")
    if (m := re.search(rb"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05\x31\x0f\x17\x0d(\d{12}Z)", late)): time = when(0x17, m[1])
    elif (m := re.search(rb"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04.{4,200}?\x18[\x0f-\x17](20\d{12})", late, re.S)): time = when(0x18, m[1])
    chain, c = [], signer
    while c and len(chain) < 8:
        up = next((x for x in certs if x["subject_raw"] == c["issuer_raw"]), None)
        fits = rsa_ok(up["key"], c["sig"], hashlib.new(HASHES[c["alg"]], c["tbs"]).digest(), HASHES[c["alg"]]) if up and c["alg"] in HASHES else None
        chain.append({**c, "fits": fits})
        c = up if up is not c and up not in [x for x in certs if any(y["sha1"] == x["sha1"] for y in chain)] else None
    return {"good": good, "time": time, "chain": chain, "hash": name, "self": bool(signer and signer["issuer_raw"] == signer["subject_raw"])}


ROOTS = None
SIGNS_CODE = b"\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x03"        # "this certificate may sign programs"


def wrap(b):
    return struct.pack("<IHH", len(b) + 8, 0x200, 2) + b


def vouched(a):
    """Does the signature lead, step by step and by its math, to an issuer we know? Answers the signer's name, or ""."""
    global ROOTS
    if ROOTS is None:
        from pathlib import Path
        try: ROOTS = [(r["sha1"], base64.b64decode(r["subject"]), (int(r["n"], 16), r["e"])) for r in json.loads((Path(__file__).resolve().parent / "rules/roots.json").read_text())["roots"]]
        except (OSError, ValueError, KeyError): ROOTS = []
    if not a or a["good"] is not True or a["self"] or len(a["chain"]) < 2 or any(x["fits"] is False for x in a["chain"]): return ""
    me, top = a["chain"][0], a["chain"][-1]
    if SIGNS_CODE not in me["tbs"] or not me["from"] <= (a["time"] or datetime.datetime.now(datetime.timezone.utc)) <= me["to"]: return ""
    if any(x["fits"] is not True for x in a["chain"][:-1]): return ""
    if any(x["sha1"] in {r[0] for r in ROOTS} for x in a["chain"][1:]): return me["subject"]
    if top["alg"] in HASHES and any(s == top["issuer_raw"] and rsa_ok(k, top["sig"], hashlib.new(HASHES[top["alg"]], top["tbs"]).digest(), HASHES[top["alg"]]) for _, s, k in ROOTS): return me["subject"]
    return ""


def package(data):
    """A Windows app package (.msix, .appx) signs a list of fingerprints of every file in it. Check the signature, the list and the files."""
    z = zipfile.ZipFile(io.BytesIO(data))
    N = {i.filename: i for i in z.infolist()}
    if "AppxSignature.p7x" not in N or "AppxBlockMap.xml" not in N or N["AppxBlockMap.xml"].file_size > 80_000_000: return None, False
    sig, plan = z.read("AppxSignature.p7x"), z.read("AppxBlockMap.xml")
    if sig[:4] != b"PKCX": return None, False
    a = authenticode(wrap(sig[4:]))
    m = re.search(rb"AXBM(.{32})", sig, re.S)
    whole = bool(m) and m[1] == hashlib.sha256(plan).digest() and b"xmlenc#sha256" in plan
    from urllib.parse import unquote
    if (t := re.search(rb"AXCT(.{32})", sig, re.S)) and "[Content_Types].xml" in N: whole = whole and t[1] == hashlib.sha256(z.read("[Content_Types].xml")).digest()
    seen, real = {"AppxSignature.p7x", "AppxBlockMap.xml", "[Content_Types].xml", "AppxMetadata/CodeIntegrity.cat"}, {unquote(n): n for n in N}
    for piece in plan.decode("utf-8", "replace").split("<File ")[1:]:
        head, _, rest = piece.partition(">")
        f = re.search(r'\bName="([^"]+)"', head)
        name = f and real.get(f[1].replace("\\", "/").replace("&amp;", "&").replace("&apos;", "'"))
        if name is None or name in seen:          # missing, or listed twice to waste time
            whole = False
            continue
        seen.add(name)
        with z.open(name) as h:
            got = [base64.b64encode(hashlib.sha256(b).digest()).decode() for b in iter(lambda: h.read(65536), b"")]
        whole = whole and got == re.findall(r'<Block\s[^<>]{0,300}?\bHash="([^"<>]{1,200})"', "" if head.endswith("/") else rest.partition("</File>")[0])
    return a, whole and len(real) == len(N) and all(n in seen or n.endswith("/") for n in N)      # one file that isn't on the signed list spoils it


# ---------- one section per kind of file ----------
RT = {1: "Cursor", 2: "Bitmap", 3: "Icon", 4: "Menu", 5: "Dialog", 6: "Text table", 9: "Shortcut keys", 10: "Raw data", 11: "Message table", 12: "Cursor group", 14: "Icon group", 16: "Version", 21: "Animated cursor", 23: "HTML", 24: "Manifest"}
LANGS = {0: "Neutral", 1: "Arabic", 2: "Bulgarian", 4: "Chinese", 5: "Czech", 6: "Danish", 7: "German", 8: "Greek", 9: "English", 10: "Spanish", 11: "Finnish", 12: "French", 13: "Hebrew", 14: "Hungarian", 16: "Italian", 17: "Japanese", 18: "Korean", 19: "Dutch", 20: "Norwegian",
         21: "Polish", 22: "Portuguese", 24: "Romanian", 25: "Russian", 29: "Swedish", 30: "Thai", 31: "Turkish", 33: "Indonesian", 34: "Ukrainian", 35: "Belarusian", 41: "Persian", 42: "Vietnamese", 57: "Hindi"}
BAD_PDB = re.compile(r"(?i)(?<![a-z])(?:stealer|keylog(?:ger)?|ransom(?:ware)?|crypter|trojan|backdoor|rootkit|botnet|shellcode|fud|asyncrat|(?:dll|process)[-_ ]?inject(?:ion|or)?)(?![a-z])")
day = lambda d: d.strftime("%Y-%m-%d")


def windows(data, r, add):
    p, out = r["pe"], []
    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=True)
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        blob = data[d[4].VirtualAddress:d[4].VirtualAddress + d[4].Size] if d[4].Size else b""
    except Exception:
        return []
    head = [("Processor", p["cpu"]), ("Starts at", p["entry_point"]), ("Kind", "Library (DLL)" if p["is_dll"] else "Program")]
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    s = next((s for s in pe.sections if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)), None)
    head.append(("Starts in section", clean(s.Name.rstrip(b"\0").decode("latin-1")) if s else "None. It starts outside every section"))
    if d[9].VirtualAddress: head.append(("Early code", "Has thread start code (TLS), which can run before the normal start"))
    if (m := re.search(rb"RSDS.{20}([^\0]{4,400})\0", data, re.S)):
        path = m[1].decode("utf-8", "replace")
        head.append(("Build path", clean(path)))
        if (b := BAD_PDB.search(path)): add(25, f'The path left by its maker names it: "{clean(b.group())}" in {clean(path)[-80:]}', "structure")
    out.append(["Program", head])
    if blob:
        rows = []
        try:
            a = authenticode(blob)
        except Exception:
            a, rows = None, [("Certificates", "Could not be read")]
        if a and a["chain"]:
            c = a["chain"][0]
            whole = p["signature"].get("intact")
            if whole and (n := vouched(a)): r["signed_by"] = n
            rows = [("Issuer known to malpeel", "Yes. The name was checked by a company that Windows and browsers rely on" if r.get("signed_by") else "No. The name may be made up"),
                    ("File unchanged since signing", {True: "Yes", False: "No"}.get(whole, "Not checked")), ("Signer's key fits", {True: "Yes, checked by its math", False: "No. The signature is false", None: "Not checked. This kind of key can't be worked out here"}[a["good"]]),
                    ("Signed", day(a["time"]) if a["time"] else "No time stamp")]
            for i, x in enumerate(a["chain"]):
                rows.append(("Signer" if not i else "Issued by", f"{x['subject']}. Valid {day(x['from'])} to {day(x['to'])}. Serial {x['serial']}. Thumbprint {x['sha1']}" + (". Doesn't fit the certificate above it" if x["fits"] is False else "")))
            if a["chain"][-1]["issuer_raw"] != a["chain"][-1]["subject_raw"]: rows.append(("Issued by", a["chain"][-1]["issuer"] + ". That certificate isn't inside the file"))
            rows.append(("Not checked", "Whether Windows trusts the last issuer, or whether the certificate was cancelled"))
            if a["good"] is False or any(x["fits"] is False for x in a["chain"]): add(45, f"Carries a false signature: the math does not fit the name {c['subject'][:60]}", "cert")
            elif a["self"]: add(20, f"Signed by itself, so nobody vouches for the name {c['subject'][:60]}", "cert")
        elif a: rows = [("Certificates", "The signer's certificate is missing")]
        if rows: out.append(["Signature", rows])
    out.append(["Sections", [(x["name"] or "(no name)", f"{x['size']:,} bytes, entropy {x['entropy']}, MD5 {x.get('md5', '')}") for x in p["sections"][:30]]])
    if p.get("exports"): out.append([f"Functions it offers ({len(p['exports'])})", [("", ", ".join(p["exports"][:150]))]])
    if p["imports"]: out.append([f"Libraries it uses ({len(p['imports'])})", [(k, f"{len(v)}: " + ", ".join(v[:40]) + (" and more" if len(v) > 40 else "")) for k, v in list(p["imports"].items())[:60]]])
    if p["resources"]:
        kinds, langs = {}, {}
        for x in p["resources"]:
            q = x["path"].split("/")
            k = RT.get(int(q[0]), f"Type {q[0]}") if q[0].isdigit() else q[0]
            kinds[k] = kinds.get(k, 0) + 1
            if q[-1].isdigit(): l = LANGS.get(int(q[-1]) & 1023, f"Code {q[-1]}"); langs[l] = langs.get(l, 0) + 1
        out.append(["Resources", [("Kinds", ", ".join(f"{k} ({n})" for k, n in kinds.items())), ("Languages", ", ".join(f"{k} ({n})" for k, n in langs.items()) or "None")] + ([("Icon MD5", p["icon"])] if p.get("icon") else [])])
    return out


def linux(data, r, add):
    import formats
    e = formats.elf(data)
    kind = {1: "Unlinked part", 2: "Program", 3: "Program or library", 4: "Memory dump"}.get(e["type"], str(e["type"]))
    rows = [("Processor", e["cpu"]), ("Kind", kind), ("Starts at", hex(e["entry"])), ("Names removed (stripped)", "No" if ".symtab" in e["secs"] else "Yes"), ("Needs", ", ".join(map(clean, e["libs"][:40])) or "Nothing. Everything is built in")]
    try: t = telfhash(data)
    except (struct.error, IndexError, ValueError): t = ""
    if t: r["telfhash"] = t; rows.append(("telfhash", t))
    S = [(clean(n) or "(first)", f"{s[5]:,} bytes at {s[4]:#x}") for n, s in list(e["secs"].items())[:40] if n]
    return [["Program", rows]] + ([["Sections", S]] if S else [])


def mac(data, r, add):
    rows = []
    if (i := data.find(b"\xfa\xde\x0c\x02")) > 0 and len(data) > i + 60:
        _, _, ver, flags, _, ident = struct.unpack(">6I", data[i:i + 24])
        text = lambda o: clean(data[i + o:data.find(b"\0", i + o)].decode("utf-8", "replace"), 120)
        rows.append(("Signed as", text(ident)))
        team = struct.unpack(">I", data[i + 48:i + 52])[0] if ver >= 0x20200 else 0
        rows.append(("Developer team", text(team) if team else "None"))
        rows.append(("Signature", "Made on the computer itself (ad hoc). Nobody vouches for it" if flags & 2 else "From a developer. Not verified here"))
        if (j := data.find(b"\xfa\xde\x71\x71")) > 0:
            n, = struct.unpack(">I", data[j + 4:j + 8])
            keys = re.findall(r"<key>([^<]{1,120})</key>", data[j + 8:j + min(n, 200_000)].decode("utf-8", "replace"))
            if keys: rows.append(("Special rights", ", ".join(map(clean, keys[:40]))))
    else: rows.append(("Signature", "Not signed"))
    return [["Mac signature", rows]]


def pdf(data, r, add):
    t = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), data)
    n = lambda k: len(re.findall(rb"/" + k + rb"(?![A-Za-z0-9])", t))
    rows = [("Version", clean((re.search(rb"%PDF-([\d.]{1,5})", data[:1024]) or [b"", b"?"])[1].decode())), ("Objects", f"{len(re.findall(rb'(?<![a-z])obj(?![a-z])', data)):,}"), ("Streams", f"{len(re.findall(rb'(?<![a-z])stream(?![a-z])', data)):,}")]
    rows += [(w, str(n(k))) for w, k in (("Pages", b"Page"), ("JavaScript", b"JavaScript"), ("JS", b"JS"), ("Opens by itself (OpenAction)", b"OpenAction"), ("Reacts to events (AA)", b"AA"), ("Starts programs (Launch)", b"Launch"), ("Files attached", b"EmbeddedFile"), ("Forms (AcroForm)", b"AcroForm"),
                                         ("Forms (XFA)", b"XFA"), ("Rich media", b"RichMedia"), ("Packed objects (ObjStm)", b"ObjStm"), ("JBIG2 pictures", b"JBIG2Decode"), ("Links", b"URI"), ("Encrypted", b"Encrypt"))]
    out = [["PDF parts", rows]]
    who = []
    for k in (b"Title", b"Author", b"Creator", b"Producer", b"CreationDate", b"ModDate"):
        if (m := re.search(rb"/" + k + rb"\s*\(((?:[^()\\]|\\.){1,300})\)", data)):
            v = m[1]
            who.append((k.decode().replace("Date", " date"), clean(v.decode("utf-16") if v[:2] in (b"\xfe\xff", b"\xff\xfe") else v.decode("latin-1"))))
    return out + ([["Who made it"] + [who]] if who else [])


def office(data, r, add):
    rows, parts = [], []
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data))
        N = z.namelist()
        for n in ("docProps/core.xml", "docProps/app.xml"):
            if n in N and z.getinfo(n).file_size < 1_000_000:
                for k, v in re.findall(r"<(?:\w{1,20}:)?(\w{1,30})(?:\s[^<>]{0,300})?>([^<]{1,300})</", z.read(n).decode("utf-8", "replace")):
                    if k in ("creator", "lastModifiedBy", "created", "modified", "title", "subject", "revision", "Application", "AppVersion", "Template", "Company", "Pages", "Words", "TotalTime", "keywords", "description"): rows.append((k, clean(v)))
        parts = [("Parts", f"{len(N):,}"), ("Macros", "Yes" if any(n.lower().endswith("vbaproject.bin") for n in N) else "No"), ("Embedded files", str(sum("embeddings/" in n.lower() for n in N))), ("ActiveX controls", str(sum("activex/" in n.lower() and n.endswith(".xml") for n in N)))]
    else:
        import olefile
        with olefile.OleFileIO(io.BytesIO(data)) as o:
            basic, left = o._parse_property_basic, [5000]
            def few(*a, **k):                         # a broken file can claim millions of values
                left[0] -= 1
                if left[0] < 0: raise ValueError("too many values")
                return basic(*a, **k)
            o._parse_property_basic = few
            m = o.get_metadata()
            for k in ("title", "subject", "author", "last_saved_by", "template", "creating_application", "create_time", "last_saved_time", "revision_number", "company"):
                v = getattr(m, k, None)
                if v: rows.append((k.replace("_", " "), clean(v.decode("utf-8", "replace") if isinstance(v, bytes) else v)))
            parts = [("Streams", ", ".join(clean("/".join(p)) for p in o.listdir()[:60]))]
    return ([["Who made it", rows]] if rows else []) + [["Document parts", parts]]


def android(data, r, add):
    z = zipfile.ZipFile(io.BytesIO(data))
    X = axml(z.read("AndroidManifest.xml")) if z.getinfo("AndroidManifest.xml").file_size < 20_000_000 else []
    if not X: return []
    top, sdk = next((a for n, a in X if n == "manifest"), {}), next((a for n, a in X if n == "uses-sdk"), {})
    perms = [a.get("name", "") for n, a in X if n == "uses-permission" and a.get("name")]
    r["permhash"] = perm_code(perms)
    rows = [("App id", clean(top.get("package", "?"))), ("Version", clean(top.get("versionName", "?"))), ("Oldest Android level", clean(sdk.get("minSdkVersion", "Not stated"))), ("Made for Android level", clean(sdk.get("targetSdkVersion", "Not stated"))), ("permhash", r["permhash"] or "No permissions")]
    out = [["App", rows], [f"Permissions ({len(perms)})", [("", ", ".join(map(clean, perms[:150])) or "None")]]]
    for k, w in (("activity", "Screens"), ("service", "Background services"), ("receiver", "Event listeners"), ("provider", "Data providers")):
        L = [clean(a.get("name", "?"), 120) for n, a in X if n == k]
        if L: out.append([f"{w} ({len(L)})", [("", ", ".join(L[:80]))]])
    return out


def extension(data, r, add):
    z = zipfile.ZipFile(io.BytesIO(data))
    man = json.loads(z.read("manifest.json").decode("utf-8-sig"))
    r["permhash"] = perm_code(extension_perms(man))
    return [["Extension", [("Name", clean(man.get("name", "?"), 100)), ("Version", clean(man.get("version", "?"), 40)), ("Manifest version", clean(man.get("manifest_version", "?"), 10)), ("permhash", r["permhash"] or "No permissions")]]]


CODE = re.compile(rb"<\?php\b|<\?=\s*[$@a-z`]|<%\s*(?:eval|execute|@\s*page)|\beval\(\s*(?:base64_decode|\$_(?:POST|GET|REQUEST))", re.I)


def picture(data, r, add):
    rows, end, text = [], 0, b""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        rows.append(("Size", "{} x {}".format(*struct.unpack(">II", data[16:24]))))
        at = 8
        while at + 12 <= len(data):
            n, k = struct.unpack(">I4s", data[at:at + 8])
            if k in (b"tEXt", b"iTXt", b"eXIf"): text += data[at + 8:at + 8 + min(n, 1 << 20)] + b"\n"
            if k == b"tEXt": rows.append((clean(data[at + 8:at + 8 + n].split(b"\0")[0].decode("latin-1"), 40), clean(data[at + 8:at + 8 + n].partition(b"\0")[2].decode("latin-1"))))
            at += n + 12
            if k == b"IEND": end = at; break
    elif data[:2] == b"\xff\xd8":
        at = 2
        while at + 4 <= len(data) and data[at] == 0xFF:
            m, n = data[at + 1], struct.unpack(">H", data[at + 2:at + 4])[0]
            if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC): h, w = struct.unpack(">HH", data[at + 5:at + 9]); rows.append(("Size", f"{w} x {h}"))
            if m in (0xE1, 0xFE, 0xED): text += data[at + 4:at + 2 + n] + b"\n"
            if m == 0xFE: rows.append(("Comment", clean(data[at + 4:at + 2 + n].decode("latin-1"))))
            if m == 0xDA:
                end = data.find(b"\xff\xd9", at)
                while 0 < end and (k := re.compile(rb"\xff\xda").search(data, end + 2, end + 200_000)) and data[end + 2:end + 3] == b"\xff": end = data.find(b"\xff\xd9", k.end())
                end = end + 2 if end > 0 else 0
                break
            at += 2 + n
    elif data[:4] == b"GIF8": rows.append(("Size", "{} x {}".format(*struct.unpack("<HH", data[6:10]))))
    extra = len(data) - end if end else 0
    if extra > 0: rows.append(("After the picture ends", f"{extra:,} bytes of other data"))
    if (m := CODE.search(data)): 
        rows.append(("Code inside", clean(data[m.start():m.start() + 100].decode("latin-1")))); add(60, "Website code is hidden inside a picture", "disguise")
    return [["Picture", rows]] if rows else []


def script(data, r, add):
    t = (r.get("source") or data[:2_000_000].decode("utf-8", "replace"))
    out = []
    if re.search(r"(?i)\$\w+\s*=|\bparam\s*\(|Write-Host|\bNew-Object\b", t) and (c := sorted({m for m in re.findall(r"(?<![\w-])([A-Z][a-z]+-[A-Z][A-Za-z]{2,40})\b", t)})):
        out.append(["PowerShell", [("Commands used", ", ".join(c[:80])), ("Windows parts used", ", ".join(sorted(set(re.findall(r"\[((?:System|Net|IO|Text|Reflection|Runtime|Microsoft)[\w.]{2,80})\]", t)))[:40]) or "None")]])
    if re.search(r"(?i)<html|<body|<!doctype|<script|<iframe", t[:200_000]):
        u = lambda rx: list(dict.fromkeys(clean(x, 150).replace("http", "hxxp") for x in re.findall(rx, t, re.I)))
        fr, sc, fo = u(r"<i?frame\b[^>]{0,1000}?\bsrc\s*=\s*[\"']?([^\"'\s>]+)"), u(r"<script\b[^>]{0,1000}?\bsrc\s*=\s*[\"']?([^\"'\s>]+)"), u(r"<form\b[^>]{0,1000}?\baction\s*=\s*[\"']?([^\"'\s>]+)")
        ti = re.search(r"(?is)<title[^>]{0,300}>([^<]{1,300})", t)
        out.append(["Web page", [("Title", clean(ti[1].strip()) if ti else "None"), (f"Pages inside it ({len(fr)})", ", ".join(fr[:20]) or "None"), (f"Scripts from elsewhere ({len(sc)})", ", ".join(sc[:30]) or "None"), (f"Forms send to ({len(fo)})", ", ".join(fo[:20]) or "None")]])
    return out


def archive(data, r, add):
    if data[:2] != b"PK": return []
    z = zipfile.ZipFile(io.BytesIO(data))
    sign = []
    if "AppxSignature.p7x" in z.namelist():
        try: a, whole = package(data)
        except Exception: a, whole = None, False
        if a and a["chain"]:
            if whole and (n := vouched(a)): r["signed_by"] = n
            sign = [["Signature", [("Signer", a["chain"][0]["subject"]), ("Signer's key fits", {True: "Yes, checked by its math", False: "No. The signature is false", None: "Not checked"}[a["good"]]), ("Files unchanged since signing", "Yes, every file" if whole else "No, or some could not be matched"),
                    ("Issuer known to malpeel", "Yes" if r.get("signed_by") else "No. The name may be made up"), ("Issued by", ", ".join(x["subject"] for x in a["chain"][1:]))]]]
            if a["good"] is False: add(45, f"Carries a false signature: the math does not fit the name {a['chain'][0]['subject'][:60]}", "cert")
    I = [i for i in z.infolist() if not i.is_dir()]
    if not I: return []
    ext = {}
    for i in I: e = i.filename.rsplit(".", 1)[-1].lower()[:12] if "." in i.filename else "none"; ext[e] = ext.get(e, 0) + 1
    rows = [("Files", f"{len(I):,}"), ("Unpacked size", f"{sum(i.file_size for i in I):,} bytes"), ("Oldest file", "%04d-%02d-%02d" % min(i.date_time for i in I)[:3]), ("Newest file", "%04d-%02d-%02d" % max(i.date_time for i in I)[:3]), ("Locked with a password", str(sum(i.flag_bits & 1 for i in I))), ("Endings", ", ".join(f"{clean(k)} ({n})" for k, n in sorted(ext.items(), key=lambda x: -x[1])[:25]))]
    out = sign + [["Archive", rows]]
    if "META-INF/MANIFEST.MF" in z.namelist() and z.getinfo("META-INF/MANIFEST.MF").file_size < 1_000_000:
        m = [tuple(clean(y.strip()) for y in l.split(":", 1)) for l in z.read("META-INF/MANIFEST.MF").decode("utf-8", "replace").replace("\r", "").split("\n\n")[0].split("\n") if ":" in l]
        out.append(["Java manifest", m[:40]])
    return out


KIND = {"exe": windows, "elf": linux, "macho": mac, "pdf": pdf, "ole": office, "office": office, "apk": android, "extension": extension, "png": picture, "jpeg": picture, "gif": picture, "script": script, "html": script, "zip": archive, "jar": archive}


def look(data, r, add, top=True):
    """Fills r["details"] with [title, [[name, value]]], and adds to the score where a fact is a warning by itself."""
    out = []
    f = KIND.get(r["real_type"]) or (archive if data[:4] == b"PK\x03\x04" else picture if data[:4] == b"GIF8" else None)
    if f and not (f is windows and not r.get("pe")):
        try:
            out = f(data, r, add)
        except Exception as e:                      # broken on purpose or not, the scan goes on and says so
            out = [["Details", [("Could not be read", type(e).__name__)]]]
    if top and len(data) and (h := ssdeep(data)): r["ssdeep"] = h
    r["details"] = [[clean(t, 80), [[clean(k, 80), clean(v, 4000)] for k, v in L if v not in (None, "")]] for t, L in out if L]
    return r["details"]
