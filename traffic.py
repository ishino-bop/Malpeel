"""Captured network traffic (pcap and pcapng): who was contacted, what was sent, and the files that came down."""
import re, struct, zlib
from papers import clean, flag, layer

MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def is_capture(b): return b[:4] in MAGIC or b[:4] == b"\n\r\r\n" and b[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d")


def packets(b, most=400_000):
    """(link type, bytes) for each packet."""
    n = 0
    if b[:4] in MAGIC:
        e, at = MAGIC[b[:4]], 24
        link = struct.unpack(e + "I", b[20:24])[0] & 0xFFFF
        while at + 16 <= len(b) and n < most:
            size = struct.unpack(e + "I", b[at + 8:at + 12])[0]
            if size > 300_000: return
            yield link, b[at + 16:at + 16 + size]
            at += 16 + size; n += 1
        return
    e, at, links = "<", 0, []
    while at + 12 <= len(b) and n < most:
        kind = b[at:at + 4]
        if kind == b"\n\r\r\n": e, links = "<" if b[at + 8:at + 12] == b"\x4d\x3c\x2b\x1a" else ">", []
        size = struct.unpack(e + "I", b[at + 4:at + 8])[0]
        if size < 12 or size % 4: return
        k = struct.unpack(e + "I", kind)[0]
        if k == 1: links.append(struct.unpack(e + "H", b[at + 8:at + 10])[0])
        elif k == 6 and size >= 32:
            i, _, _, c = struct.unpack(e + "4I", b[at + 8:at + 24])
            yield links[i] if i < len(links) else 1, b[at + 28:at + 28 + min(c, size - 32)]
            n += 1
        elif k == 3: yield links[0] if links else 1, b[at + 12:at + size - 4]; n += 1
        at += size


def ip(link, p):
    """(from, to, protocol, inside) of a packet, or nothing."""
    if link == 1:
        t, at = p[12:14], 14
        while t in (b"\x81\0", b"\x88\xa8") and at < 30: t, at = p[at + 2:at + 4], at + 4
        if t not in (b"\x08\0", b"\x86\xdd"): return
        p = p[at:]
    elif link == 113: p = p[16:]
    elif link == 276: p = p[20:]
    elif link == 0: p = p[4:]
    elif link not in (12, 14, 101, 228, 229): return
    if len(p) < 20: return
    if p[0] >> 4 == 4:
        h = (p[0] & 15) * 4
        if struct.unpack(">H", p[6:8])[0] & 0x1FFF: return
        end = struct.unpack(">H", p[2:4])[0] or len(p)
        return ".".join(map(str, p[12:16])), ".".join(map(str, p[16:20])), p[9], p[h:end]
    if p[0] >> 4 == 6 and len(p) > 40:
        six = lambda b: ":".join(f"{x:x}" for x in struct.unpack(">8H", b))
        return six(p[8:24]), six(p[24:40]), p[6], p[40:]


def dns_name(b, at):
    out = []
    while at < len(b) and b[at] and b[at] < 64 and len(out) < 60: out.append(b[at + 1:at + 1 + b[at]].decode("latin-1")); at += b[at] + 1
    return ".".join(out)


def sni(b):
    """The website name in an encrypted hello."""
    if b[:1] != b"\x16" or b[5:6] != b"\1": return ""
    try:
        at = 43; at += 1 + b[at]; at += 2 + struct.unpack(">H", b[at:at + 2])[0]; at += 1 + b[at]
        end = at + 2 + struct.unpack(">H", b[at:at + 2])[0]; at += 2
        while at + 4 <= min(end, len(b)):
            k, n = struct.unpack(">HH", b[at:at + 4])
            if k == 0: return b[at + 9:at + 4 + n].decode("latin-1")
            at += 4 + n
    except (IndexError, struct.error): pass
    return ""


WEB = re.compile(rb"(GET|POST|PUT|HEAD|DELETE|OPTIONS|CONNECT|PATCH) (\S{1,8000}) HTTP/1\.[01]\r\n((?:[^\r\n]{1,8000}\r\n){0,200}?)\r\n")


def answers(b):
    """The files in one side of a web conversation."""
    at, n = 0, 0
    while n < 60 and (m := re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]*\r\n((?:[^\r\n]{1,8000}\r\n){0,200}?)\r\n").search(b, at)):
        n += 1
        H = {k.strip().lower(): v.strip() for k, _, v in (l.partition(b":") for l in m[2].split(b"\r\n"))}
        at = m.end()
        if b"chunked" in H.get(b"transfer-encoding", b"").lower():
            out = []
            while (c := re.compile(rb"([0-9a-fA-F]{1,8})[^\r\n]{0,100}\r\n").match(b, at)) and int(c[1], 16): k = int(c[1], 16); out.append(b[c.end():c.end() + k]); at = c.end() + k + 2
            body = b"".join(out)
        else:
            k = int(H[b"content-length"]) if H.get(b"content-length", b"").isdigit() else max(0, (b.find(b"HTTP/1.", at) if b.find(b"HTTP/1.", at) > 0 else len(b)) - at)
            body = b[at:at + k]; at += k
        try:
            if b"gzip" in H.get(b"content-encoding", b""): body = zlib.decompressobj(31).decompress(body, 40_000_000)
            elif b"deflate" in H.get(b"content-encoding", b""): body = zlib.decompressobj().decompress(body, 40_000_000)
        except zlib.error: pass
        yield body


def look(data, name, out):
    out["label"] = "captured network traffic"
    sides, names, hellos, n, kept, asks = {}, {}, {}, 0, 0, []
    for link, p in packets(data):
        n += 1
        if not (x := ip(link, p)): continue
        a, z, kind, b = x
        if kind == 17 and len(b) > 8:
            s, d = struct.unpack(">HH", b[:4])
            if d in (53, 5353) and len(b) > 20 and (h := dns_name(b, 20)): names.setdefault(h.lower(), 0); names[h.lower()] += 1
        elif kind == 6 and len(b) >= 20:
            s, d, seq = struct.unpack(">HHI", b[:8])
            body = b[(b[12] >> 4) * 4:]
            if body and kept < 200_000_000: sides.setdefault((a, s, z, d), {}).setdefault(seq, body); kept += len(body)
    files = 0
    for (a, s, z, d), parts in list(sides.items())[:20_000]:
        first = min(parts)
        if max(parts) - first > 1 << 31: first = min(q for q in parts if q >= 1 << 31)                    # the counter went past its end
        flow, at = bytearray(), None
        for q in sorted(parts, key=lambda q: (q - first) & 0xFFFFFFFF):
            b = parts[q]
            at = q if at is None else at
            skip = (at - q) & 0xFFFFFFFF
            if skip < 1 << 31: b = b[skip:]
            flow += b; at = (max(at, q) + len(b)) & 0xFFFFFFFF if skip >= 1 << 31 else (at + len(b)) & 0xFFFFFFFF
        flow = bytes(flow)
        if (h := sni(flow)): hellos[h.lower()] = f"{z}:{d}"
        for m in list(WEB.finditer(flow))[:200]:
            H = m[3].decode("latin-1")
            host = (re.search(r"(?im)^Host:\s*(\S+)", H) or ["", z])[1]
            size = re.search(r"(?im)^Content-Length:\s*(\d+)", H)
            asks.append({"url": f"http://{host if ':' in host or d == 80 else f'{host}:{d}'}{m[2].decode('latin-1')}" if m[2][:1] == b"/" else m[2].decode("latin-1"), "method": m[1].decode(), "headers": H, "body": flow[m.end():m.end() + int(size[1])].decode("latin-1")[:20_000] if size else ""})
        if flow[:7] == b"HTTP/1.":
            for body in answers(flow):
                if len(body) > 60 and files < 60: files += 1; layer(out, f"Downloaded from {clean(a)}, file {files}", body)
    asks += [{"url": f"dns://{h}", "method": "", "body": ""} for h in list(names)[:3000]] + [{"url": f"https://{h}", "method": "", "body": ""} for h in list(hellos)[:3000]]
    out["requests"] = asks
    out["facts"] += [("Packets", f"{n:,}"), ("Conversations", f"{len({tuple(sorted(((k[0], k[1]), (k[2], k[3])))) for k in sides}):,}"), ("Names looked up", clean(", ".join(list(names)[:40])) or "none"), ("Websites", clean(", ".join(dict.fromkeys([re.sub(r'^http://([^/]+).*', r'\1', q["url"], flags=re.S) for q in asks if q["method"]] + list(hellos)))[:600]) or "none"), ("Files downloaded", str(files))]
    import formats, links
    bad = formats.bad_list() or {}
    seen = [x for x in dict.fromkeys(list(names) + list(hellos) + [k[2] for k in sides] + [re.sub(r"^http://([^/:]+).*", r"\1", q["url"], flags=re.S) for q in asks if q["method"]]) if x in bad or links.owner(x) in bad]
    if seen: flag(out, 60, f"Talks to a server known for malware: {', '.join(clean(x).replace('.', '[.]') for x in seen[:4])}", "server")
    long = [h for h in names if len(h) > 90 or any(len(x) > 45 for x in h.split("."))]
    per = {}
    for h in long: per[links.owner(h)] = per.get(links.owner(h), 0) + 1
    if per and max(per.values()) >= 20: flag(out, 45, f"Hides data in hundreds of name lookups for {clean(max(per, key=per.get))}")
