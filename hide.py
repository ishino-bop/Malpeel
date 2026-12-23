"""Files hidden inside other files. One file can be a picture, a web page, a zip and a disk image at the same time, and a scanner that
stops at "picture" misses the rest. This looks for a second format anywhere in pictures, sound, video, PDFs and unknown data, and for programs
stored in a picture's pixels. Only simple pixel hiding is found: plain bytes, or the lowest bit of each color."""
import re, struct, zlib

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


# ---------- pixels ----------
def rows_png(data, limit):
    """(channels, pixel bytes) of an ordinary 8-bit PNG, up to about `limit` bytes."""
    w, h, deep, color, _, _, lace = struct.unpack(">IIBBBBB", data[16:29])
    ch = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
    if deep != 8 or lace or not ch or not 0 < w < 60_000: return 0, b""
    d, row, want, raw, at = zlib.decompressobj(), w * ch, 0, b"", 8
    want = (row + 1) * min(h, limit // row + 1)
    while at + 12 <= len(data) and len(raw) < want:
        n, k = struct.unpack(">I4s", data[at:at + 8])
        if k == b"IDAT":
            try: raw += d.decompress(data[at + 8:at + 8 + n], want - len(raw))
            except zlib.error: break
        elif k == b"IEND": break
        at += n + 12
    out, up = bytearray(), bytearray(row)
    for i in range(0, len(raw) - row, row + 1):
        f, c = raw[i], bytearray(raw[i + 1:i + 1 + row])
        if f == 1:
            for x in range(ch, row): c[x] = c[x] + c[x - ch] & 255
        elif f == 2:
            c = bytearray(a + b & 255 for a, b in zip(c, up))
        elif f == 3:
            for x in range(row): c[x] = c[x] + ((c[x - ch] if x >= ch else 0) + up[x] >> 1) & 255
        elif f == 4:
            for x in range(row):
                a, b, e = c[x - ch] if x >= ch else 0, up[x], up[x - ch] if x >= ch else 0
                p = a + b - e
                pa, pb, pe = abs(p - a), abs(p - b), abs(p - e)
                c[x] = c[x] + (a if pa <= pb and pa <= pe else b if pb <= pe else e) & 255
        out += c
        up = c
    return ch, bytes(out)


def rows_bmp(data, limit):
    off, w, h, bits, how = struct.unpack("<I", data[10:14])[0], *struct.unpack("<ii", data[18:26]), struct.unpack("<H", data[28:30])[0], struct.unpack("<I", data[30:34])[0]
    if bits not in (24, 32) or how not in (0, 3) or not 0 < w < 60_000: return 0, b""
    ch, row = bits // 8, (w * bits // 8 + 3) & ~3
    return ch, b"".join(data[off + row * i:off + row * i + w * ch] for i in range(min(abs(h), limit // row + 1)))


BIT = bytes(48 + (i & 1) for i in range(256))
FLIP = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def orders(ch, px):
    yield "", px
    if ch == 4:
        n = len(px) // 4 * 4
        b = bytearray(n // 4 * 3)
        for i in range(3): b[i::3] = px[i:n:4]
        yield "without see-through", bytes(b)
    if ch >= 3:
        n = len(px) // ch * ch
        b = bytearray(n // ch * 3)
        for i in range(3): b[i::3] = px[2 - i:n:ch]
        yield "colors reversed", bytes(b)
        for i in range(ch): yield f"color {i + 1} only", px[i::ch]


def low_bits(b):
    b = b[:len(b) // 8 * 8]
    return int(b.translate(BIT), 2).to_bytes(len(b) // 8, "big") if b else b""


def told(b):
    """What starts within the first bytes of data taken out of pixels, if anything."""
    for off in range(0, 33):
        h = b[off:off + 4]
        if h[:2] == b"MZ" and len(b) > off + 64:
            e = struct.unpack("<I", b[off + 60:off + 64])[0]
            if 64 <= e <= 1024 and b[off + e:off + e + 4] == b"PE\0\0": return off, "a Windows program"
        if h == b"\x7fELF": return off, "a Linux program"
        if h == b"PK\x03\x04": return off, "a zip archive"
        if h in (b"Rar!", b"7z\xbc\xaf"): return off, "an archive"
    t = b[:200].lstrip(b"\0").split(b"\0")[0]
    if len(t) > 24 and all(32 <= c < 127 or c in b"\r\n\t" for c in t[:-1]) and SCRIPT.search(b[:4000]): return 0, "a script"
    return None


def pixels(data):
    read = rows_png if data[:4] == b"\x89PNG" else rows_bmp if data[:2] == b"BM" else None
    if not read: return
    ch, px = read(data, FIRST)
    if not ch: return
    for i, (order, b) in enumerate(orders(ch, px)):
        for way, f in (("in the pixels", lambda x: x), ("in the lowest bit of the pixels", low_bits), ("in the lowest bit of the pixels", lambda x: low_bits(x).translate(FLIP))):
            if (hit := told(f(b))):
                whole = f(next(x for j, (_, x) in enumerate(orders(*read(data, PIXELS))) if j == i))[hit[0]:]
                if hit[1] == "a script": whole = whole.lstrip(b"\0").split(b"\0")[0]
                yield hit[1], way, whole
                return


# ---------- all of it ----------
def find(data, kind):
    """([(how it was hidden, bytes)], [(points, reason, check)], what the outer file is or None)"""
    m = media(data)
    if not m and kind != "unknown": return [], [], None
    outer, end = m or ("data file", 0)
    out, soft, hard, deep = [], [], [], []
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
        tail = data[end:] if end else b""
        if len(tail) > 16 and not out:
            if tail[:2] == b"\x1f\x8b": out.append((f"Data after the {outer} ends.gz", tail)); soft.append("a gzip archive")
            elif all(c in b"\t\r\n" or 32 <= c < 127 for c in tail[:4000]) and SCRIPT.search(tail): out.append((f"Data after the {outer} ends", tail)); hard.append("a script")
            elif len(tail) > 1000:
                import malpeel, insight
                for h in malpeel.hidden_programs(b"\0" + tail[:20_000_000])[:3]:
                    if h["xor_key"] and (b := insight.carve(tail, h["offset"] - 1, h["xor_key"])): out.append((f"Program hidden after the {outer}, scrambled with XOR key {h['xor_key']:#x}", b)); deep.append("a scrambled program after its end"); break
        if outer == "picture" and len(data) < MOST:
            try:
                for what, way, b in pixels(data): out.append((f"{what[0].upper() + what[1:]} hidden {way}", b)); deep.append(f"{what} {way}")
            except (struct.error, ValueError, IndexError): pass          # a broken picture shows nothing, and what was found before still counts
    flags = []
    if m:
        names = lambda L: ", ".join(dict.fromkeys(L))
        if deep: flags.append((60, f"This {outer} secretly holds {names(deep)}", "disguise"))
        elif hard: flags.append((45, f"This {outer} has {names(hard + soft)} hidden inside", "disguise"))
        elif soft and outer != "PDF": flags.append((30, f"This {outer} is also {names(soft)}. That is a trick for hiding files", "disguise"))
    return out[:12], flags, outer if m else None
