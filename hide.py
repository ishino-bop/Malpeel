"""Files hidden inside other files. One file can be a picture, a web page, a zip and a disk image at the same time, and a scanner that
stops at "picture" misses the rest. This looks for a second format anywhere in pictures, sound, video, PDFs and unknown data, and for programs
stored in a picture's pixels. Data that was encrypted, or spread over the pixels by a secret key, looks like noise and can't be read by anyone without the key."""
import re, struct, zlib
from itertools import accumulate

MOST = 100_000_000
PIXELS = 12_000_000      # pixel bytes unpacked at most
FIRST = 140_000          # pixel bytes unpacked to see whether anything is there
SCRIPT = re.compile(rb"(?i)powershell|<script|cmd(?:\.exe)?\s*/c|\beval\s*\(|#!/|WScript\.|https?://|\bfunction\b|\bimport\s")
GIFJS = re.compile(rb"GIF8[79]a(?:\s*=|/\*)")
PAGE = re.compile(rb"(?i)<!doctype\s+html|<html[\s>]|<script[\s>]|<hta:")
WRAPPED = ((b"7z\xbc\xaf\x27\x1c\0", "a 7z archive"), (b"Rar!\x1a\x07", "a RAR archive"), (b"MSCF\0\0\0\0", "a CAB archive"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "an Office or MSI file"), (b"%PDF-1.", "a PDF"))


def media(data):
    """(what it is in plain words, where its own data ends or 0) when this is a picture, sound, video or PDF."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        at = 8
        while at + 12 <= len(data):
            n, k = struct.unpack(">I4s", data[at:at + 8])
            at += n + 12
            if k == b"IEND": return "picture", at
        return "picture", 0
    if data[:3] == b"\xff\xd8\xff":
        at = 2
        while at + 4 <= len(data) and data[at] == 0xFF and data[at + 1] != 0xDA: at += 2 + struct.unpack(">H", data[at + 2:at + 4])[0]
        end = data.find(b"\xff\xd9", at)
        return "picture", end + 2 if end > 0 else 0
    if data[:6] in (b"GIF87a", b"GIF89a"): return "picture", 0
    if data[:2] == b"BM" and data[6:10] == b"\0" * 4 and len(data) > 54: return "picture", n if 54 < (n := struct.unpack("<I", data[2:6])[0]) <= len(data) else 0
    if data[:4] == b"RIFF" and data[8:12] in (b"WAVE", b"AVI ", b"WEBP"):
        n = struct.unpack("<I", data[4:8])[0] + 8
        return {b"WAVE": "sound file", b"AVI ": "video", b"WEBP": "picture"}[data[8:12]], n if n <= len(data) and data[8:12] != b"AVI " else 0
    if data[4:8] == b"ftyp": return "picture" if data[8:12] in (b"avif", b"heic", b"heix", b"mif1") else "video or sound file", 0
    if data[:4] in (b"II*\0", b"MM\0*", b"8BPS") or data[:4] == b"\0\0\1\0" and 0 < data[4] < 64: return "picture", 0
    if data[:3] == b"ID3" or data[:4] in (b"OggS", b"fLaC") or data[:1] == b"\xff" and data[1:2] in (b"\xfb", b"\xf3", b"\xfa"): return "sound file", 0
    if data[:4] == b"\x1aE\xdf\xa3": return "video", 0
    if data[:4] == b"%PDF": return "PDF", 0
    return None


def zips(data):
    """Whole zip files at any place, with their inner addresses put right."""
    at, tries = 0, 0
    while (at := data.find(b"PK\x05\x06", at)) >= 0 and tries < 20:
        tries += 1
        if at + 22 > len(data): return
        n, size, off, note = struct.unpack("<HIIH", data[at + 10:at + 22])
        head = at - size
        if n and head > 0 and data[head:head + 4] == b"PK\x01\x02":
            start = head - off
            if start >= 0 and data[start:start + 2] == b"PK":
                yield start, data[start:at + 22 + note]
            elif off == head:                                      # addresses count from the start of the outer file
                spots, i = [], head
                while i + 46 <= at and data[i:i + 4] == b"PK\x01\x02":
                    a, b, c = struct.unpack("<HHH", data[i + 28:i + 34])
                    spots.append((i, struct.unpack("<I", data[i + 42:i + 46])[0]))
                    i += 46 + a + b + c
                low = min(s for _, s in spots)
                b = bytearray(data[low:at + 22 + note])
                for i, s in spots: b[i - low + 42:i - low + 46] = struct.pack("<I", s - low)
                b[at - low + 16:at - low + 20] = struct.pack("<I", off - low)
                yield low, bytes(b)
        at += 22


def dmgs(data):
    at, tries = 0, 0
    while (at := data.find(b"koly\0\0\0\x04\0\0\x02\0", at)) >= 0 and tries < 5:
        tries += 1
        if at + 512 > len(data): return
        off, size = struct.unpack(">QQ", data[at + 24:at + 40])
        xml = struct.unpack(">Q", data[at + 216:at + 224])[0]
        if off + size <= at and off <= xml < at:
            k = bytearray(data[at:at + 512])
            k[24:32], k[216:224] = struct.pack(">Q", 0), struct.pack(">Q", xml - off)
            yield off, data[off:at] + bytes(k)
        at += 512


def programs(data, lo=1):
    """Windows, Linux and Mac programs stored as they are."""
    import insight
    done = tries = 0
    for m in re.finditer(rb"MZ(?=[\s\S]{58}[\s\S]{0,2}\0\0[\s\S]{4})|\x7fELF[\x01\x02][\x01\x02]\x01|[\xce\xcf]\xfa\xed\xfe[\x07\x0c]\0\0[\0\x01]", data):
        if m.start() < lo or m.start() < done: continue
        if tries > 40: return                                      # a file full of fakes must not cost minutes
        if m[0] == b"MZ":
            e = struct.unpack("<I", data[m.start() + 60:m.start() + 64])[0]
            if not 64 <= e <= 4096 or data[m.start() + e:m.start() + e + 4] != b"PE\0\0": continue
            tries += 1
            if not (b := insight.carve(data, m.start(), 0)): continue
            done = m.start() + len(b)
            yield m.start(), "a Windows program", b
        else:
            done = len(data)
            yield m.start(), "a Linux program" if m[0][:1] == b"\x7f" else "a Mac program", data[m.start():m.start() + MOST]


# ---------- undoing simple scrambling ----------
STRONG = re.compile(rb"(?i)powershell(?:\.exe)?\s+-|\bIEX\b\s*\(|Invoke-Expression|WScript\.Shell|ActiveXObject|cmd(?:\.exe)?\s*/c\s|<\?php|\beval\s*\(\s*(?:atob|base64_decode|unescape|String\.)|\bmshta\b|<script[\s>]|#!/(?:usr/)?bin/|DownloadString|vssadmin\s+delete|\bcurl\b[^\n]{0,200}\|\s*(?:ba)?sh\b")
TEXT = bytes(c for c in range(256) if 32 <= c < 127 or c in b"\r\n\t")
B64 = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}")


def xor(b, key):
    n = len(b)
    k = (key * (n // len(key) + 1))[:n]
    return (int.from_bytes(b, "big") ^ int.from_bytes(k, "big")).to_bytes(n, "big")


def told(b):
    """What this data is when it starts with a program, an archive or a script (a length may stand in front of it)."""
    for m in re.finditer(rb"MZ|\x7fELF[\x01\x02][\x01\x02]\x01|PK\x03\x04|Rar!\x1a\x07|7z\xbc\xaf\x27\x1c", b[:40]):
        at, k = m.start(), m[0][:2]
        if k == b"MZ":
            e = struct.unpack("<I", b[at + 60:at + 64])[0] if len(b) >= at + 64 else 0
            if 64 <= e <= 1024 and b[at + e:at + e + 4] == b"PE\0\0": return at, "a Windows program"
        else: return at, {b"\x7fE": "a Linux program", b"PK": "a zip archive"}.get(k, "an archive")
    at = next((i for i in (0, 1, 2, 3, 4, 8) if b[i:i + 1] and b[i] in TEXT and not b[i + 1:i + 12].translate(None, TEXT)), None)
    if at is not None:
        t = b[at:at + 4000]
        t = t[:len(t) - len(t.lstrip(TEXT))]
        if len(t) >= 24 and STRONG.search(t): return at, "a script"
    return None


def keys(b):
    """Repeating keys, found from the empty part that every Windows program has near its start. Text gets one-letter keys only."""
    zero = b[30:58]                                    # always 0 in an ordinary program, so what stands here is the key itself
    for n in range(1, 15):
        if len(zero) == 28 and zero[:28 - n] == zero[n:]:
            if any(zero): yield "xor", bytes(zero[(i - 30) % n] for i in range(n))
            break
    if len(zero) == 28 and len(set(zero)) == 1 and zero[0]: yield "add", zero[0]
    h = b[:48]
    if len(h) == 48:
        c = max(set(h), key=h.count)
        for guess in (c ^ 32, c ^ 101):                # the most common letter of a script is a space or an e
            if guess and not xor(h, bytes([guess])).translate(None, TEXT): yield "xor", bytes([guess])


def undo(b, depth=0):
    """(what it is, how it was scrambled, the real bytes) for data that turns into a program, archive or script. None for anything else."""
    if len(b) < 24: return None
    if (hit := told(b[:4096])):
        w = b[hit[0]:]
        return hit[1], "", w[:len(w) - len(w.lstrip(TEXT))] if hit[1] == "a script" else w
    if depth > 2: return None
    tries = []
    for at in (0, 4, 8):
        if b[at:at + 3] == b"\x1f\x8b\x08" or b[at:at + 1] == b"\x78" and b[at + 1:at + 2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            try: tries.append(("compressed", zlib.decompressobj(47).decompress(b[at:], MOST // 4)))
            except zlib.error: pass
    head = b[:400]
    if not head.translate(None, TEXT):
        if (m := re.compile(rb"\s*(?:0x)?([0-9a-fA-F\s]{80,})").match(b)):
            h = re.sub(rb"\s", b"", m[1])
            tries.append(("written as hex", bytes.fromhex(h[:len(h) // 2 * 2].decode())))
        body = re.sub(rb"^\W*[A-Za-z0-9_]{0,30}\W{1,6}(?=[A-Za-z0-9+/])|[\r\n]", b"", b) if head[:1] in b"<-[#{" else re.sub(rb"[\r\n]", b"", b)
        odd = set(body[:4000]) - set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        if len(odd) == 1 and len(body) > 100: body = body.replace(bytes(odd), b"A")      # one letter swapped to fool scanners
        if (m := B64.match(body.lstrip(b"="))):
            for way, t in (("written as Base64", m[0]), ("written as Base64, backwards", body.rstrip()[::-1])):
                if (n := B64.match(t)):
                    d = zlib_free(n[0])
                    tries.append((way, d))
                    if d[1:2] == b"\0" and d[3:4] == b"\0": tries.append((way, d.decode("utf-16-le", "replace").encode("utf-8", "replace")))
    else:
        for how, k in keys(b):
            tries.append(("scrambled with a key", xor(b, k) if how == "xor" else b.translate(bytes((i - k) & 255 for i in range(256)))))
        if b[-2:] == b"ZM" or b[-4:-3] == b"\1" and b[-4:] == b"\1\1\1\x7f"[:4]: tries.append(("backwards", b[::-1]))
    for way, d in tries:
        if d and (x := undo(d, depth + 1)): return x[0], ", ".join(w for w in (way, x[1]) if w), x[2]
    return None


def zlib_free(t):
    import base64
    t = t.rstrip(b"=")
    return base64.b64decode(t[:len(t) // 4 * 4] + (t[len(t) // 4 * 4:] + b"==" if len(t) % 4 > 1 else b""))


# ---------- the parts of a picture that nobody sees ----------
def gif_parts(data):
    """(notes and extra blocks, where the picture ends, [(width, packed pixels)])"""
    at, notes, shots = 13 + (3 << (data[10] & 7) + 1 if data[10] & 128 else 0), [], []

    def blocks(at):
        out = []
        while at < len(data) and data[at]:
            out.append(data[at + 1:at + 1 + data[at]])
            at += data[at] + 1
        return b"".join(out), at + 1
    while at < len(data):
        if data[at] == 0x3B: return notes, at + 1, shots
        if data[at] == 0x21:
            b, end = blocks(at + 2)
            if data[at + 1] in (0xFE, 0xFF): notes.append(b)
        elif data[at] == 0x2C and at + 11 < len(data):
            w, f = struct.unpack("<H", data[at + 5:at + 7])[0], data[at + 9]
            lines = at + 7
            at += 10 + (3 << (f & 7) + 1 if f & 128 else 0)
            b, end = blocks(at + 1)
            if len(shots) < 2: shots.append((w, data[at], b, struct.unpack("<H", data[lines:lines + 2])[0] if f & 64 else 0))
        else: return notes, 0, shots
        at = end
    return notes, 0, shots


def parts(data):
    """(pieces of data a viewer ignores, where the picture ends or 0)"""
    out, end = [], (media(data) or ("", 0))[1]
    if data[:4] == b"\x89PNG":
        at = 8
        while at + 12 <= len(data) and len(out) < 200:
            n, k = struct.unpack(">I4s", data[at:at + 8])
            b = data[at + 8:at + 8 + n]
            at += n + 12
            if k == b"IEND": break
            if k in (b"IHDR", b"PLTE", b"IDAT", b"fdAT"): continue
            if k in (b"zTXt", b"iCCP", b"iTXt", b"tEXt"):
                b = b.partition(b"\0")[2]
                if k == b"iTXt": b = b[2:].partition(b"\0")[2].partition(b"\0")[2]
                elif k != b"tEXt": b = b[1:]
                if k != b"tEXt" and b[:1] == b"\x78":
                    try: b = zlib.decompressobj().decompress(b, 30_000_000)
                    except zlib.error: pass
            out.append(b)
    elif data[:3] == b"\xff\xd8\xff":
        at, icc = 2, b""
        while at + 4 <= len(data) and data[at] == 0xFF and data[at + 1] != 0xDA and len(out) < 200:
            n = struct.unpack(">H", data[at + 2:at + 4])[0]
            b = data[at + 4:at + 2 + n]
            if data[at + 1] == 0xE2 and b[:12] == b"ICC_PROFILE\0": icc += b[14:]
            elif data[at + 1] >= 0xE0: out.append(b)
            at += 2 + n
        out.append(icc)
    elif data[:4] == b"GIF8":
        out, end, _ = gif_parts(data)
    elif data[:4] == b"RIFF":
        at = 12
        while at + 8 <= len(data) and len(out) < 200:
            k, n = struct.unpack("<4sI", data[at:at + 8])
            if k not in (b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANMF", b"data", b"fmt ", b"LIST"): out.append(data[at + 8:at + 8 + n])
            at += 8 + n + (n & 1)
    elif data[4:8] == b"ftyp":
        at = 0
        while at + 8 <= len(data):
            n, k = struct.unpack(">I4s", data[at:at + 8])
            if n == 1 and at + 16 <= len(data): n = struct.unpack(">Q", data[at + 8:at + 16])[0]
            if n < 8 or at + n > len(data) or not re.fullmatch(rb"[\x20-\x7e\xa9]{4}", k): break
            if k in (b"free", b"skip", b"uuid"): out.append(data[at + 8:at + n])
            at += n
        end = at if 0 < at < len(data) else 0
    elif data[:4] == b"\0\0\1\0":
        n = struct.unpack("<H", data[4:6])[0]
        end = max((sum(struct.unpack("<II", data[14 + i * 16:22 + i * 16])) for i in range(min(n, 64)) if len(data) >= 22 + i * 16), default=0)
        end = end if end < len(data) else 0
    elif data[:4] in (b"II*\0", b"MM\0*"):
        end = tiff(data)[1]
    return [b for b in out if len(b) >= 24], end


def tiff(data):
    """({tag: values}, where the last known byte lies)"""
    E = "<" if data[:2] == b"II" else ">"
    at, end, first = struct.unpack(E + "I", data[4:8])[0], 8, {}
    for _ in range(30):
        if not 8 <= at <= len(data) - 2: break
        n, T = struct.unpack(E + "H", data[at:at + 2])[0], {}
        for i in range(n):
            e = data[at + 2 + i * 12:at + 14 + i * 12]
            if len(e) < 12: return first, 0
            tag, kind, count = struct.unpack(E + "HHI", e[:8])
            size = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 10: 8, 12: 8}.get(kind, 1) * count
            o = struct.unpack(E + "I", e[8:])[0] if size > 4 else 0
            if size > 4: end = max(end, o + size)
            if kind in (3, 4) and count < 200_000: T[tag] = struct.unpack(E + str(count) + ("H" if kind == 3 else "I"), (data[o:o + size] if size > 4 else e[8:8 + size]).ljust(size, b"\0"))
        end = max(end, at + 6 + n * 12)
        for a, b in ((273, 279), (324, 325), (513, 514)):
            if a in T and b in T: end = max([end] + [x + y for x, y in zip(T[a], T[b])])
        first = first or T
        at = struct.unpack(E + "I", data[at + 2 + n * 12:at + 6 + n * 12].ljust(4, b"\0"))[0]
    return first, end if end < len(data) else 0


# ---------- pixels ----------
FAST = None        # the web page puts a quick version of `unfilter` here
WHOLE = 1_500_000  # pixel bytes unpacked when only this slow version is there


def unfilter(raw, row, ch):
    """PNG stores each row as differences. This turns them back into colors."""
    if FAST: return FAST(raw, row, ch)
    out, up, low, high = [], bytes(row), int.from_bytes(b"\x7f" * row, "big"), int.from_bytes(b"\x80" * row, "big")
    for i in range(0, len(raw) - row, row + 1):
        f, c = raw[i], raw[i + 1:i + 1 + row]
        if f == 2:                                      # whole row at once
            a, b = int.from_bytes(c, "big"), int.from_bytes(up, "big")
            c = ((a & low) + (b & low) ^ (a ^ b) & high).to_bytes(row, "big")
        elif f == 1:
            c = bytearray(c)
            for k in range(ch): c[k::ch] = bytes(x & 255 for x in accumulate(c[k::ch]))
        elif f == 3:
            c = bytearray(c)
            for x in range(row): c[x] = c[x] + ((c[x - ch] if x >= ch else 0) + up[x] >> 1) & 255
        elif f == 4:
            c = bytearray(c)
            for x in range(min(ch, row)): c[x] = c[x] + up[x] & 255
            for x in range(ch, row):
                a, b, e = c[x - ch], up[x], up[x - ch]
                pa, pb, pe = abs(b - e), abs(a - e), abs(a + b - 2 * e)
                c[x] = c[x] + (a if pa <= pb and pa <= pe else b if pb <= pe else e) & 255
        up = bytes(c)
        out.append(up)
    return b"".join(out)


def lzw(b, bits, most, tiff_way=False):
    """The packing inside GIF and some TIFF pictures."""
    out, clear, size, at, have, acc = [], 1 << bits, bits + 1, 0, 0, 0
    book, old, total = [bytes([i]) for i in range(clear)] + [b"", b""], None, 0
    for c in b:
        acc, have = (acc << 8 | c, have + 8) if tiff_way else (acc | c << have, have + 8)
        while have >= size:
            if tiff_way: k, acc = acc >> have - size, acc & (1 << have - size) - 1
            else: k, acc = acc & (1 << size) - 1, acc >> size
            have -= size
            if k == clear: book, size, old = book[:clear + 2], bits + 1, None; continue
            if k == clear + 1 or k > len(book): return b"".join(out)
            s = book[k] if k < len(book) else (old or b"") + (old or b"")[:1]
            out.append(s); total += len(s)
            if old is not None and len(book) < 4096: book.append(old + s[:1])
            if len(book) + tiff_way >= 1 << size and size < 12: size += 1
            old = s
            if total > most: return b"".join(out)
    return b"".join(out)


def picture(data, limit):
    """(bytes a pixel takes, bytes in a row, colors row by row from the top) or None."""
    if data[:4] == b"\x89PNG":
        w, h, deep, color, _, _, lace = struct.unpack(">IIBBBBB", data[16:29])
        ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
        if lace or not ch or not 0 < w < 60_000: return None
        row, step = (w * ch * deep + 7) // 8, max(1, ch * deep // 8)
        want, d, raw, at, got = (row + 1) * min(h, limit // row + 1), zlib.decompressobj(), [], 8, 0
        while at + 12 <= len(data) and got < want:
            n, k = struct.unpack(">I4s", data[at:at + 8])
            if k == b"IDAT":
                try: raw.append(d.decompress(data[at + 8:at + 8 + n], want - got))
                except zlib.error: break
                got += len(raw[-1])
            elif k == b"IEND": break
            at += n + 12
        return step, row, unfilter(b"".join(raw), row, step)
    if data[:2] == b"BM":
        off, w, h, bits, how = struct.unpack("<I", data[10:14])[0], *struct.unpack("<ii", data[18:26]), struct.unpack("<H", data[28:30])[0], struct.unpack("<I", data[30:34])[0]
        if bits not in (8, 24, 32) or how not in (0, 3) or not 0 < w < 60_000: return None
        ch, line = bits // 8, (w * bits // 8 + 3) & ~3
        R = [data[off + line * i:off + line * i + w * ch] for i in range(min(abs(h), PIXELS // line + 1))]
        R = b"".join(R[::-1] if h > 0 else R)
        if ch >= 3:                                     # stored blue first
            b = bytearray(R[:len(R) // ch * ch])
            b[0::ch], b[2::ch] = b[2::ch], b[0::ch]
            R = bytes(b)
        return ch, w * ch, R
    if data[:4] == b"GIF8":
        shots = gif_parts(data)[2]
        if not shots or not 2 <= shots[0][1] <= 8 or not shots[0][0]: return None
        w, deep, b, h = shots[0]
        px = lzw(b, deep, WHOLE)
        if h:                                           # rows stored in four passes
            spots = [y for a, s in ((0, 8), (4, 8), (2, 4), (1, 2)) for y in range(a, h, s)]
            R = dict(zip(spots, (px[i:i + w] for i in range(0, len(px), w))))
            px = b"".join(R.get(y, b"").ljust(w, b"\0") for y in range(h))
        return 1, w, px
    if data[:4] in (b"II*\0", b"MM\0*"):
        T = tiff(data)[0]
        g = lambda k, d=0: T.get(k, (d,))[0]
        if g(258, 1) != 8 or g(259, 1) not in (1, 5, 8, 32946) or not 0 < g(256) < 60_000 or 273 not in T or 279 not in T or g(284, 1) != 1: return None
        ch, out = g(277, 1), []
        for a, n in zip(T[273], T[279]):
            b = data[a:a + n]
            out.append(b if g(259, 1) == 1 else lzw(b, 8, limit, True) if g(259) == 5 else zlib.decompressobj().decompress(b, limit))
            if sum(map(len, out)) > limit: break
        px = b"".join(out)
        return (ch, g(256) * ch, unfilter(b"".join(b"\1" + px[i:i + g(256) * ch] for i in range(0, len(px), g(256) * ch)), g(256) * ch, ch) if g(317, 1) == 2 else px)
    return None


def orders(ch, row, px, whole):
    """The ways a program can walk over the pixels."""
    yield "", px
    if ch in (3, 4):
        n = len(px) // ch * ch
        pick = lambda p: b"".join(zip_bytes([px[i:n:ch] for i in p]))
        if ch == 4:
            yield "", pick((0, 1, 2))
            yield "", pick((2, 1, 0, 3))
            yield "", pick((3, 0, 1, 2))
        yield "", pick((2, 1, 0))
    if 1 < ch <= 4:
        for i in range(ch): yield f" of color {i + 1}", px[i::ch]
    if whole and row:
        n = len(px) // row
        yield " from the bottom up", b"".join(px[i * row:i * row + row] for i in range(n - 1, -1, -1))
        yield " column by column", b"".join(b"".join(zip_bytes([px[x + k:n * row:row] for k in range(ch)])) for x in range(0, min(row, ch * (FIRST // max(1, n * ch) + 2) if whole == 1 else row), ch))


def zip_bytes(L):
    if len(L) == 1: return L
    b = bytearray(len(L[0]) * len(L))
    for i, x in enumerate(L): b[i::len(L)] = x[:len(L[0])].ljust(len(L[0]), b"\0")
    return [bytes(b)]


DIGITS = {(n, up): bytes(b"0123456789abcdef"[(i >> (8 - n) if up else i) & (1 << n) - 1] for i in range(256)) for n in (1, 2, 4) for up in (0, 1)}
SWAP = {n: bytes(sum(((i >> k) & (1 << n) - 1) << 8 - n - k for k in range(0, 8, n)) for i in range(256)) for n in (1, 2, 4)}


def bits(b, n, top=0):
    """The lowest (or highest) n bits of every byte, joined together."""
    b = b[:len(b) // (8 // n) * (8 // n)]
    return int(b.translate(DIGITS[n, top]), 1 << n).to_bytes(len(b) * n // 8, "big") if b else b""


def ways(b):
    yield "in the pixels", lambda x: x
    for n in (1, 2, 4):
        name = "in the lowest bit of the pixels" if n == 1 else f"in the lowest {n} bits of the pixels"
        yield name, lambda x, n=n: bits(x, n)
        yield name, lambda x, n=n: bits(x, n).translate(SWAP[n])
    yield "in the highest bit of the pixels", lambda x: bits(x, 1, 1)


def pixels(data):
    """(what, where, bytes) of something hidden in the pixels. Encrypted data and data spread out by a secret key can't be told from noise."""
    most = PIXELS if FAST else WHOLE
    got = picture(data, FIRST)
    if not got or not got[2]: return
    ch, row, px = got
    full = None

    def look(px, whole):
        for i, (o, b) in enumerate(orders(ch, row, px, whole)):
            for j, (way, f) in enumerate(ways(b)):
                if undo(f(b[:FIRST if j == 0 else 40_000 * (8 if way.startswith("in the") and " bit " in way else 4)])[:40_000]): return i, j, way + o
        if ch >= 3:                                     # Invoke-PSImage: half of each byte in blue, half in green
            n = len(px) // ch * ch
            a, g = px[2:n:ch], px[1:n:ch]
            t = int(b"".join(zip_bytes([a.translate(DIGITS[4, 0]), g.translate(DIGITS[4, 0])])) or b"0", 16).to_bytes(len(a), "big")
            if undo(t[:40_000]): return -1, 0, "in the lowest 4 bits of the pixels"
        return None
    hit = look(px, 0)
    if not hit or len(px) < most:
        full = picture(data, most)[2]
        if not hit: hit = look(full, 1)
    if not hit:
        for at, what, b in programs(full):
            yield what, "in the pixels", b
            return
        if (x := undo(full[::-1])): yield x[0], "backwards in the pixels", x[2]
        return
    i, j, way = hit
    if i < 0:
        n = len(full) // ch * ch
        a, g = full[2:n:ch], full[1:n:ch]
        b = int(b"".join(zip_bytes([a.translate(DIGITS[4, 0]), g.translate(DIGITS[4, 0])])), 16).to_bytes(len(a), "big")
    else:
        b = next(x for k, (_, x) in enumerate(orders(ch, row, full, 2)) if k == i)
        b = [f for _, f in ways(b)][j](b)
    if (x := undo(b)): yield x[0], way + (f", {x[1]}" if x[1] else ""), x[2]


def note(b):
    """A command or script inside a picture's text notes."""
    for t in (b, b.replace(b"\0", b"") if b.count(b"\0") > len(b) // 3 else b""):
        if (m := STRONG.search(t)):
            a, z = m.start(), m.end()
            while a > 0 and t[a - 1] in TEXT and m.start() - a < 4000: a -= 1
            while z < len(t) and t[z] in TEXT and z - m.start() < 200_000: z += 1
            if z - a >= 24: return "a script", "", t[a:z]
    for m in list(B64.finditer(b))[:20]:
        if (x := undo(m[0])): return x
    return None


def known_tail(t):
    """Camera makers put their own data after a photo: Samsung, Google and Apple motion photos, a second picture, a depth map."""
    return t[-4:] in (b"SEFT", b"MPFK") or b"\xff\xd8\xff" in t[:4096] or b"ftyp" in t[:4096] or b"SEFH" in t[-4096:]


def tricks(data, name, kind):
    """Pictures made to attack the program that opens them, and drawings that run code."""
    out, head = [], data[:200_000]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if b"push graphic-context" in head and re.search(rb"(?i)url\([^()]{0,2000}[|`$]|(?:ephemeral|msl|label|text):[@/]", head) or re.search(rb"<image>\s{0,200}<read\s{1,200}filename=[^<>]{1,2000}>\s{0,200}<write\s{1,200}filename=", head):
        out.append((60, "Made to attack picture tools on web servers (ImageTragick)", "document"))
    if head[:4] in (b"\xd7\xcd\xc6\x9a", b"\1\0\x09\0", b"\2\0\x09\0"):
        at = 40 if head[:1] == b"\xd7" else 18
        for _ in range(100_000):
            if at + 8 > len(data): break
            n, f, sub = struct.unpack("<IHH", data[at:at + 8])
            if f == 0x0626 and sub == 9: out.append((60, "Uses an old Windows picture bug that runs code when the picture is shown (MS06-001)", "document")); break
            if n < 3: break
            at += n * 2
    if head[:4] == b"\x89PNG" and len(head) > 29:
        w, h = struct.unpack(">II", head[16:24])
        if w * h > 1 << 30 and w * h // len(data) > 20_000: out.append((30, f"Claims to be {w:,} x {h:,} but is nearly empty. Made to choke picture viewers", "document"))
    if kind in ("html", "text", "script") and re.search(rb"(?i)<svg[\s>]", head[:20_000]) and (ext == "svg" or not re.search(rb"(?i)<html[\s>]|<body[\s>]", head[:20_000])):
        if re.search(rb"(?i)<!ENTITY\s+[^>]{0,200}\b(?:SYSTEM|PUBLIC)\b", head): out.append((45, "This drawing tries to read files or addresses from the computer that opens it", "document"))
        if re.search(rb"(?i)<foreignObject[\s\S]{0,5000}<(?:\w+:)?(?:iframe|form|object|embed)\b", head): out.append((45, "This drawing shows another web page or a form inside itself", "document"))
        if re.search(rb"(?i)<(?:\w+:)?script[\s>]|\son(?:load|error|begin|click)\s*=", head): out.append((20, "This drawing runs code when it is opened", "document"))
    elif kind in ("html", "script") and ext in ("png", "jpg", "jpeg", "gif", "bmp", "webp", "ico", "tif", "tiff", "avif", "heic") and re.search(rb"(?i)<script[\s>]|\bfunction\b|ActiveX", head):
        out.append((45, f"It is really a web page or script, but it is named .{ext}", "disguise"))
    return out


# ---------- all of it ----------
def find(data, kind):
    """([(how it was hidden, bytes)], [(points, reason, check)], what the outer file is or None)"""
    m = media(data)
    if not m and kind != "unknown": return [], [], None
    outer, end = m or ("data file", 0)
    out, soft, hard, deep, unknown, flags = [], [], [], [], 0, []
    for at, what, b in programs(data):
        if len(out) >= 8: break
        out.append((f"Program hidden in the {outer} at {at:#x}", b)); hard.append(what)
    if m and data[0x8001:0x8006] == b"CD001": out.append((f"Disk image hidden in the {outer}.iso", bytes(0x8000) + data[0x8000:])); soft.append("a disk image")
    for at, b in dmgs(data):
        if at or m: out.append((f"Mac disk image hidden in the {outer}.dmg", b)); soft.append("a Mac disk image")
    for at, b in zips(data):
        if at: out.append((f"Zip archive hidden in the {outer} at {at:#x}.zip", b)); soft.append("a zip archive")
    for magic, what in WRAPPED:
        at = data.find(magic, 1)
        if at > 0 and not (outer == "PDF" and what == "a PDF"): out.append((f"{what[0].upper() + what[1:]} hidden in the {outer} at {at:#x}", data[at:at + MOST])); soft.append(what)
    if m and outer != "PDF":
        if GIFJS.match(data): out.append((f"Script that starts like a {outer}.js", data)); hard.append("a script")
        elif (p := PAGE.search(data)):
            stop = re.compile(rb"\0{4}").search(data, p.start())
            out.append((f"Web page hidden in the {outer}.html", data[p.start():stop.start() if stop else p.start() + 5_000_000])); soft.append("a web page")
        extra, end = parts(data)
        tail = data[end:].lstrip(b"\r\n\0") if end else b""
        if len(tail) >= 24 and not out:
            if (x := undo(tail)):
                out.append((f"{x[0][0].upper() + x[0][1:]} after the {outer} ends" + (f", {x[1]}" if x[1] else ""), x[2])); (deep if x[1] else hard).append(f"{x[0]} after its end" + (f", {x[1]}" if x[1] else ""))
            elif tail[:2] == b"\x1f\x8b": out.append((f"Data after the {outer} ends.gz", tail)); soft.append("a gzip archive")
            elif len(tail) > 1000:
                import malpeel, insight
                for h in malpeel.hidden_programs(b"\0" + tail[:20_000_000])[:3]:
                    if h["xor_key"] and (b := insight.carve(tail, h["offset"] - 1, h["xor_key"])): out.append((f"Program hidden after the {outer}, scrambled with XOR key {h['xor_key']:#x}", b)); deep.append("a scrambled program after its end"); break
                else:
                    if len(tail) > 4000 and malpeel.entropy(tail[:100_000]) > 7.9 and not media(tail) and not known_tail(tail): unknown = len(tail)
        for b in extra:
            if (x := undo(b)) or (x := note(b)):
                if x[2] in [y for _, y in out]: continue
                out.append((f"{x[0][0].upper() + x[0][1:]} hidden in the {outer}'s notes" + (f", {x[1]}" if x[1] else ""), x[2])); (deep if x[1] else hard).append(f"{x[0]} in its notes" + (f", {x[1]}" if x[1] else ""))
                if len(out) > 8: break
        if outer == "picture" and len(data) < MOST:
            try:
                for what, way, b in pixels(data):
                    out.append((f"{what[0].upper() + what[1:]} hidden {way}", b)); deep.append(f"{what} {way}")
            except (struct.error, ValueError, IndexError, TypeError, zlib.error): pass          # a broken picture shows nothing, and what was found before still counts
    if m:
        names = lambda L: ", ".join(dict.fromkeys(L))
        if unknown: flags.append((30, f"{unknown:,} bytes of scrambled data follow the {outer}. They can't be read, so nobody can say what they are", "disguise"))
        if deep: flags.append((60, f"This {outer} secretly holds {names(deep)}", "disguise"))
        elif hard: flags.append((45, f"This {outer} has {names(hard + soft)} hidden inside", "disguise"))
        elif soft and outer != "PDF": flags.append((30, f"This {outer} is also {names(soft)}. That is a trick for hiding files", "disguise"))
    return out[:12], flags, outer if m else None
