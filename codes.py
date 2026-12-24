"""The small decoders that document formats need: AES, RC4, PDF and Office password checks with the passwords everybody has (blank, or
Excel's built-in one), encoded Windows scripts, and raw machine code wrapped as a program so the VM and Ghidra can read it."""
import hashlib, re, struct

VBE = bytes.fromhex("576e7b4a4c410b0b0b0c0c0c4a4c410e0e0e0f0f0f1010101111111212121313131414141515151616161717171818181919191a1a1a1b1b1b1c1c1c1d1d1d1e1e1e1f1f1f2e2d324775307a522156602942715b6a5e382f4933265c3d496258417d3a3429353236655b2039767c5c727a56437f73386b6639634e703345452b6b6868627151594f667809765e62317d44644a23546d7543714a4c417e3a604a4c415e7e53404c407745424a2c27612a485d74722227754b37316f44374e794d3b59524c2f22506f5467266a2a72477d6a6474392d547b202b3f7f2d382e2c774c30675d6e537e6b476c66346f357879255d742130436423264d5a76525b25636c243f482b7b5528787023296941282e34734c0959212a3324447f4e3f6d507755093b5356557c73693a35615f6163654b50465867583b5131574969224f6c6d465a4d6848257c2728365c46703d4a6e24327a79412f373d5f605f4b514f5a20422c366557")      # from decode-vbe.py by Didier Stevens, public domain
TURN = "0120121221210212021200122102122100212120200120210212001220012021"
MOST = 6_000_000      # bytes of AES undone per scan. More would take minutes

# ---------- AES and RC4 ----------
_T = {}


def tables():
    if _T: return _T
    box, p, q = [0x63] * 256, 1, 1
    while True:
        p = p ^ p << 1 & 255 ^ (0x1B if p & 128 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255
        if q & 128: q ^= 9
        r = lambda n: (q << n | q >> 8 - n) & 255
        box[p] = q ^ r(1) ^ r(2) ^ r(3) ^ r(4) ^ 0x63
        if p == 1: break
    inv = [0] * 256
    for i, x in enumerate(box): inv[x] = i
    x2 = lambda a: a << 1 ^ (0x11B if a & 128 else 0)

    def mul(a, b):
        r = 0
        while b:
            if b & 1: r ^= a
            a, b = x2(a), b >> 1
        return r
    turn = lambda w, n: (w >> 8 * n | w << 32 - 8 * n) & 0xFFFFFFFF
    d = [mul(inv[i], 14) << 24 | mul(inv[i], 9) << 16 | mul(inv[i], 13) << 8 | mul(inv[i], 11) for i in range(256)]
    e = [mul(box[i], 2) << 24 | box[i] << 16 | box[i] << 8 | mul(box[i], 3) for i in range(256)]
    _T.update(box=box, inv=inv, D=[[turn(w, n) for w in d] for n in range(4)], E=[[turn(w, n) for w in e] for n in range(4)])
    return _T


def schedule(key):
    box, n = tables()["box"], len(key) // 4
    w, c = list(struct.unpack(f">{n}I", key)), 1
    sub = lambda t: box[t >> 24] << 24 | box[t >> 16 & 255] << 16 | box[t >> 8 & 255] << 8 | box[t & 255]
    for i in range(n, 4 * (n + 7)):
        t = w[-1]
        if i % n == 0: t = sub((t << 8 | t >> 24) & 0xFFFFFFFF) ^ c << 24; c = c << 1 ^ (0x11B if c & 128 else 0)
        elif n > 6 and i % n == 4: t = sub(t)
        w.append(w[-n] ^ t)
    return w


def aes_decrypt(key, data, iv=None):
    """CBC with an iv, ECB without."""
    T, w = tables(), schedule(key)
    (A, B, C, D), inv, box, R = T["D"], T["inv"], T["box"], len(w) // 4 - 1
    K = w[4 * R:]
    for r in range(R - 1, 0, -1): K += [A[box[x >> 24]] ^ B[box[x >> 16 & 255]] ^ C[box[x >> 8 & 255]] ^ D[box[x & 255]] for x in w[4 * r:4 * r + 4]]
    K += w[:4]
    data = data[:len(data) // 16 * 16]
    out, last = [], struct.unpack(">4I", iv) if iv else (0, 0, 0, 0)
    for blk in struct.iter_unpack(">4I", data):
        a, b, c, d = blk[0] ^ K[0], blk[1] ^ K[1], blk[2] ^ K[2], blk[3] ^ K[3]
        for i in range(4, 4 * R, 4):
            a, b, c, d = (A[a >> 24] ^ B[d >> 16 & 255] ^ C[c >> 8 & 255] ^ D[b & 255] ^ K[i], A[b >> 24] ^ B[a >> 16 & 255] ^ C[d >> 8 & 255] ^ D[c & 255] ^ K[i + 1],
                          A[c >> 24] ^ B[b >> 16 & 255] ^ C[a >> 8 & 255] ^ D[d & 255] ^ K[i + 2], A[d >> 24] ^ B[c >> 16 & 255] ^ C[b >> 8 & 255] ^ D[a & 255] ^ K[i + 3])
        f = lambda p, q, r, s, k: (inv[p >> 24] << 24 | inv[q >> 16 & 255] << 16 | inv[r >> 8 & 255] << 8 | inv[s & 255]) ^ k
        e = 4 * R
        out.append(struct.pack(">4I", f(a, d, c, b, K[e]) ^ last[0], f(b, a, d, c, K[e + 1]) ^ last[1], f(c, b, a, d, K[e + 2]) ^ last[2], f(d, c, b, a, K[e + 3]) ^ last[3]))
        if iv: last = blk
    return b"".join(out)


def aes_encrypt(key, data, iv):
    T, w = tables(), schedule(key)
    (A, B, C, D), box, R = T["E"], T["box"], len(w) // 4 - 1
    out, last = [], struct.unpack(">4I", iv)
    for blk in struct.iter_unpack(">4I", data):
        a, b, c, d = (x ^ y ^ k for x, y, k in zip(blk, last, w))
        for i in range(4, 4 * R, 4):
            a, b, c, d = (A[a >> 24] ^ B[b >> 16 & 255] ^ C[c >> 8 & 255] ^ D[d & 255] ^ w[i], A[b >> 24] ^ B[c >> 16 & 255] ^ C[d >> 8 & 255] ^ D[a & 255] ^ w[i + 1],
                          A[c >> 24] ^ B[d >> 16 & 255] ^ C[a >> 8 & 255] ^ D[b & 255] ^ w[i + 2], A[d >> 24] ^ B[a >> 16 & 255] ^ C[b >> 8 & 255] ^ D[c & 255] ^ w[i + 3])
        f = lambda p, q, r, s, k: (box[p >> 24] << 24 | box[q >> 16 & 255] << 16 | box[r >> 8 & 255] << 8 | box[s & 255]) ^ k
        e = 4 * R
        last = f(a, b, c, d, w[e]), f(b, c, d, a, w[e + 1]), f(c, d, a, b, w[e + 2]), f(d, a, b, c, w[e + 3])
        out.append(struct.pack(">4I", *last))
    return b"".join(out)


def rc4(key, data):
    S, j = list(range(256)), 0
    for i in range(256):
        j = j + S[i] + key[i % len(key)] & 255
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(len(data))
    for n, c in enumerate(data):
        i = i + 1 & 255
        a = S[i]
        j = j + a & 255
        S[i], S[j] = b, _ = S[j], a
        out[n] = c ^ S[a + b & 255]
    return bytes(out)


# ---------- PDF files locked with a blank password ----------
PAD = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")


def hash_2b(pw, salt, extra=b""):
    k, i = hashlib.sha256(pw + salt + extra).digest(), 0
    while True:
        e = aes_encrypt(k[:16], (pw + k + extra) * 64, k[16:32])
        k = (hashlib.sha256, hashlib.sha384, hashlib.sha512)[sum(e[:16]) % 3](e).digest()
        i += 1
        if i >= 64 and e[-1] <= i - 32: return k[:32]


def pdf_key(d, first_id):
    """The file key when no password is needed, or None. d: what the /Encrypt entry holds."""
    if d["R"] >= 5:
        U, UE = d["U"], d["UE"]
        h = hash_2b if d["R"] == 6 else lambda p, s: hashlib.sha256(p + s).digest()
        return aes_decrypt(h(b"", U[40:48]), UE[:32], bytes(16)) if h(b"", U[32:40]) == U[:32] else None
    n = d["Length"] // 8 if d["R"] > 2 else 5
    k = hashlib.md5(PAD + d["O"][:32] + struct.pack("<I", d["P"] & 0xFFFFFFFF) + first_id + (b"" if d.get("meta", True) or d["R"] < 4 else b"\xff" * 4), usedforsecurity=False).digest()
    for _ in range(50 if d["R"] > 2 else 0): k = hashlib.md5(k[:n], usedforsecurity=False).digest()
    k = k[:n]
    if d["R"] == 2: ok = rc4(k, PAD) == d["U"][:32]
    else:
        x = rc4(k, hashlib.md5(PAD + first_id, usedforsecurity=False).digest())
        for i in range(1, 20): x = rc4(bytes(c ^ i for c in k), x)
        ok = x == d["U"][:16]
    return k if ok else None


def pdf_open(key, how, num, gen, b):
    if how == "none": return b
    if how == "aes256": return unpad(aes_decrypt(key, b[16:], b[:16])) if len(b) >= 32 else b""
    k = hashlib.md5(key + struct.pack("<I", num)[:3] + struct.pack("<I", gen)[:2] + (b"sAlT" if how == "aes" else b""), usedforsecurity=False).digest()[:min(16, len(key) + 5)]
    if how == "aes": return unpad(aes_decrypt(k, b[16:], b[:16])) if len(b) >= 32 else b""
    return rc4(k, b)


def unpad(b):
    return b[:-b[-1]] if b and 0 < b[-1] <= 16 else b


# ---------- Office files locked with Excel's built-in password ----------
def office_open(info, package, words=("VelvetSweatshop", "")):
    """The real document out of an 'encrypted' one, when it opens without asking anybody. None when it has a real password."""
    import base64
    major, minor = struct.unpack("<HH", info[:4])
    size = struct.unpack("<Q", package[:8])[0]
    body = package[8:]
    if len(body) > MOST: return None
    if (major, minor) == (4, 4):
        t = info[8:].decode("utf-8", "replace")
        g = lambda tag: dict(re.findall(r'(?<!\w)(\w{1,60})="([^"]*)"', (re.search(rf"<(?:\w+:)?{tag}\b([^>]*)>", t) or [0, ""])[1]))
        kd, ek, un = g("keyData"), g("encryptedKey"), base64.b64decode
        spin, H = int(ek["spinCount"]), {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA384": hashlib.sha384, "SHA512": hashlib.sha512}[ek["hashAlgorithm"].replace("-", "")]
        if ek["cipherAlgorithm"] != "AES" or spin > 200_000: return None
        fit = lambda h, n: h[:n].ljust(n, b"\x36")
        for w in words:
            h = H(un(ek["saltValue"]) + w.encode("utf-16-le")).digest()
            for i in range(spin): h = H(struct.pack("<I", i) + h).digest()
            n = int(ek["keyBits"]) // 8
            key = lambda b: fit(H(h + bytes.fromhex(b)).digest(), n)
            iv = fit(un(ek["saltValue"]), 16)
            check = aes_decrypt(key("fea7d2763b4b9e79"), un(ek["encryptedVerifierHashInput"]), iv)[:int(ek["saltSize"])]
            if H(check).digest() != aes_decrypt(key("d7aa0f6d3061344e"), un(ek["encryptedVerifierHashValue"]), iv)[:H().digest_size]: continue
            real = aes_decrypt(key("146e0be7abacd0d6"), un(ek["encryptedKeyValue"]), iv)[:int(kd["keyBits"]) // 8]
            out = [aes_decrypt(real, body[i:i + 4096], fit(H(un(kd["saltValue"]) + struct.pack("<I", i // 4096)).digest(), 16)) for i in range(0, len(body), 4096)]
            return b"".join(out)[:size]
    elif minor == 2 and major in (2, 3, 4):
        n = struct.unpack("<I", info[8:12])[0]
        bits = struct.unpack("<I", info[12 + 16:12 + 20])[0] or 128
        v = info[12 + n:]
        salt, test, want = v[4:20], v[20:36], v[40:72]
        for w in words:
            h = hashlib.sha1(salt + w.encode("utf-16-le")).digest()
            for i in range(50_000): h = hashlib.sha1(struct.pack("<I", i) + h).digest()
            h = hashlib.sha1(h + bytes(4)).digest()
            x = lambda c: hashlib.sha1(bytes(a ^ c for a in h.ljust(20, b"\0")) + bytes([c]) * 44).digest()
            k = (x(0x36) + x(0x5C))[:bits // 8]
            if hashlib.sha1(aes_decrypt(k, test)).digest() == aes_decrypt(k, want)[:20]: return aes_decrypt(k, body)[:size]
    return None


# ---------- encoded Windows scripts (.vbe, .jse) ----------
def script_decode(t):
    """Undo Microsoft's Script Encoder wherever it was used in this text."""
    def one(m):
        out, s, i = [], re.sub("@&", "\n", m[1]).replace("@#", "\r").replace("@*", ">").replace("@!", "<").replace("@$", "@"), 0
        for c in s:
            o = ord(c)
            if o < 128: i += 1
            out.append(chr(VBE[(o - 9) * 3 + int(TURN[(i - 1) % 64])]) if (o == 9 or 31 < o < 128) and c not in "<>@" else c)
        return "".join(out)
    return re.sub(r"(?s)#@~\^[A-Za-z0-9+/=]{6}==((?:(?!#@~\^).)*?)[A-Za-z0-9+/=]{6}==\^#~@", one, t)


# ---------- raw machine code ----------
CODE = re.compile(rb"\xfc\xe8[\x40-\x9f]\0\0\0|\xfc\x48\x83\xe4\xf0|\x64\x8b(?:[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]\x30\0\0\0|[\x40-\x7f]\x30)|\x64\xa1\x30\0\0\0|\x65\x48\x8b(?:\x04|\x0c|\x14|\x1c)\x25\x60\0\0\0|\x65\x48\x8b[\x40-\x7f]\x60|\xd9\x74\x24\xf4[\x58-\x5f]|\xe8\0\0\0\0[\x58-\x5f]|\xe8\xff\xff\xff\xff\xc0|\x31[\xc0\xc9\xd2\xdb\xf6\xff]\x64\x8b")


def is_code(b, near=600):
    """Does this data start like code made to be dropped into another program? It has to find out where it is, or where Windows is."""
    b = b.lstrip(b"\x90\x0c\0")[:near] if b[:4] in (b"\x90" * 4, b"\x0c" * 4) else b[:near]
    m = CODE.search(b)
    return bool(m) and len(b) >= 40 and (m.start() < 64 or b[:1] in (b"\xeb", b"\xe8", b"\xfc", b"\xd9", b"\x90", b"\x31", b"\x33", b"\x60", b"\x55", b"\x48"))


def wrap(code):
    """The same bytes as the only code of a small Windows program. Nothing is added that runs."""
    wide = code[:5] == b"\xfc\x48\x83\xe4\xf0" or b"\x65\x48\x8b" in code[:600]
    n = (len(code) + 511) // 512 * 512
    room = (len(code) + 0xFFFF) // 0x1000 * 0x1000
    top = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0"
    if wide:
        top += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x22) + struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 1, 0, n, 0, 0, 0x1000, 0x1000, 0x140000000, 0x1000, 512, 6, 0, 0, 0, 6, 0, 0, 0x1000 + room, 512, 0, 2, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    else:
        top += struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x102) + struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 1, 0, n, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 512, 4, 0, 0, 0, 4, 0, 0, 0x1000 + room, 512, 0, 2, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    top += bytes(128) + b".text\0\0\0" + struct.pack("<IIIIIIHHI", room, 0x1000, n, 512, 0, 0, 0, 0, 0xE0000020)
    return top.ljust(512, b"\0") + code.ljust(n, b"\0")


def code_in_text(t):
    """Machine code written out as numbers in a script, macro or page: %u9090, \\x90, 0x90, or a plain list of numbers."""
    for m in list(re.finditer(r"(?:%u[0-9a-fA-F]{4}|\\u[0-9a-fA-F]{4}){20,}", t))[:10]:
        yield b"".join(struct.pack("<H", int(x, 16)) for x in re.findall(r"[%\\]u([0-9a-fA-F]{4})", m[0]))
    for m in list(re.finditer(r"(?:(?:\\x|%)[0-9a-fA-F]{2}(?:[\"']\s{0,20}[+&.\\_]{0,4}\s{0,20}[\"'])?){40,}", t))[:10]:
        yield bytes(int(x, 16) for x in re.findall(r"(?:\\x|%)([0-9a-fA-F]{2})", m[0]))
    for m in list(re.finditer(r"(?:(?:0x|&[hH])[0-9a-fA-F]{1,2}\s*,[\s_]*){40,}(?:0x|&[hH])[0-9a-fA-F]{1,2}", t))[:10]:
        yield bytes(int(x, 16) for x in re.findall(r"(?:0x|&[hH])([0-9a-fA-F]{1,2})", m[0]))
    for m in list(re.finditer(r"(?:-?\d{1,3}\s*,[\s_]*){40,}-?\d{1,3}", t))[:10]:
        L = [int(x) for x in re.findall(r"-?\d+", m[0])]
        if all(-128 <= x < 256 for x in L): yield bytes(x & 255 for x in L)
