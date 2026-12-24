"""Network attack rules from Emerging Threats, in Suricata's format, which VirusTotal runs too. They are matched against the
requests a file made on the VM. Nothing is sent. A rule that asks about something the VM did not see never matches.

This is a small reader for those rules, not Suricata itself. Rules that need answers from a server, several packets or raw
encrypted traffic are left out when the list is made."""
import json, re, time, warnings
from pathlib import Path
from urllib.parse import unquote_to_bytes

RULES = None            # [{"t": title, "i": number, "l": "high" or "medium", "p": ports, "m": [[part, steps]]}]
PARTS = {"http.method", "http.uri", "http.uri.raw", "http.host", "http.host.raw", "http.user_agent", "http.request_body", "http.request_line", "http.protocol", "http.cookie", "http.referer", "http.content_type", "http.accept", "dns.query", "tls.sni"}
OLD = {"http_method": "http.method", "http_uri": "http.uri", "http_raw_uri": "http.uri.raw", "http_host": "http.host", "http_raw_host": "http.host.raw", "http_user_agent": "http.user_agent", "http_client_body": "http.request_body", "http_cookie": "http.cookie",
       "http_request_line": "http.request_line", "dns_query": "dns.query", "tls_sni": "tls.sni", "http_protocol": "http.protocol", "http_referer": "http.referer", "http_accept": "http.accept", "http_content_type": "http.content_type"}
STICKY = {"http_request_line", "dns_query", "tls_sni", "http_protocol", "http_referer", "http_accept", "http_content_type"}      # written before the text, not after it
IGNORE = {"msg", "reference", "classtype", "sid", "rev", "metadata", "threshold", "fast_pattern", "priority", "gid", "target", "rawbytes", "noalert_"}
REGEX_PART = {"U": "http.uri", "I": "http.uri.raw", "P": "http.request_body", "M": "http.method", "C": "http.cookie", "V": "http.user_agent", "W": "http.host", "Z": "http.host.raw"}
KEEP = re.compile(r"^ET (MALWARE|TROJAN|PHISHING|MOBILE_MALWARE|EXPLOIT_KIT|COINMINER|WORM|CURRENT_EVENTS|ADWARE_PUP|USER_AGENTS|ATTACK_RESPONSE)\b")
LOW = {c: c + 32 for c in range(65, 91)}      # only A to Z, like Suricata
MOST = 2048             # longest piece of traffic a pattern gets to see


# ---------- reading rules (only when the list is made) ----------
def options(t):
    out, cur, quoted, i = [], "", False, 0
    while i < len(t):
        c = t[i]
        if c == "\\" and i + 1 < len(t):
            cur += c + t[i + 1]
            i += 2
            continue
        if c == '"': quoted = not quoted
        if c == ";" and not quoted:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    return [tuple(x.strip() for x in o.partition(":")[::2]) for o in out if o]


def unhex(s):
    """content:"a|0d 0a|b" as text with one character per byte."""
    out, i = "", 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out += s[i + 1]
            i += 2
        elif s[i] == "|":
            j = s.index("|", i + 1)
            out += bytes.fromhex(s[i + 1:j]).decode("latin-1")
            i = j + 1
        else:
            out += s[i].encode("utf-8").decode("latin-1")
            i += 1
    return out


def number(v):
    m = re.fullmatch(r"(<=|>=|<|>|!)?\s*(\d+)(?:\s*(?:<>|-)\s*(\d+))?", v)
    if not m: raise ValueError("size " + v)
    return ["<>", int(m[2]), int(m[3])] if m[3] else [m[1] or "=", int(m[2]), 0]


def ports(p):
    if p in ("any", "$HTTP_PORTS") or p.startswith("$"): return None
    keep, avoid = [], []
    for x in re.sub(r"[\[\] ]", "", p).split(","):
        if x.startswith("$") or not x: return None
        no, x = x.startswith("!"), x.lstrip("!")
        a, _, b = x.partition(":")
        if x.startswith("$"): return None
        (avoid if no else keep).append([int(a or 0), int(b or 65535) if ":" in x else int(a)])
    return [keep, avoid]


def parse(line):
    """One rule as a small list of steps, or None when this reader can't answer it."""
    m = re.match(r"alert\s+(\w+)\s+(\S+|\[[^\]]*\])\s+(\S+|\[[^\]]*\])\s+(->|<>)\s+(\S+|\[[^\]]*\])\s+(\S+|\[[^\]]*\])\s+\((.*)\)\s*$", line)
    if not m or m[1] not in ("http", "http1", "dns", "tls", "tcp", "udp", "ip"): return None
    if re.match(r"\[?!?\d", m[5]): return None                   # lists of bare addresses are handled as addresses
    if re.search(r"\$(?:HOME_NET|\w*SERVERS)", m[5]) and m[4] == "->": return None      # an attack arriving at a server, not something a file sends out
    O = options(m[7])
    D = {k: v for k, v in O}
    title = D.get("msg", "").strip('"').replace("\\", "")
    if not KEEP.match(title) or "sid" not in D or 2800000 <= int(D["sid"]) <= 2900000: return None      # that range is the paid list, which may not be shared
    if re.search(r"type\s+(?:threshold|both)", D.get("threshold", "") + D.get("detection_filter", "")) and not re.search(r"count\s+1\b", D["threshold"]): return None      # only counts when it happens many times
    order, body, part, last = [], {}, None, None
    for k, v in O:
        if k in IGNORE: continue
        if k == "flow":
            if "to_client" in v or "from_server" in v: return None
            continue
        if k == "flowbits":
            if v.startswith(("isset", "isnotset", "noalert")): return None
            continue
        name = k if k in PARTS else OLD[k] if k in STICKY else None
        if name:
            part, last = name, None
            if part not in body: body[part] = []; order.append(part)
        elif k in ("dotprefix", "to_lowercase"):
            if part is None or body[part]: return None
            body[part].append([{"dotprefix": "dot", "to_lowercase": "low"}[k]])
        elif k == "content":
            no = v.startswith("!")
            s = v[1:].strip() if no else v
            if len(s) < 3 or s[0] != '"' or s[-1] != '"': return None
            last = ["text", unhex(s[1:-1]), {"no": 1} if no else {}]
            if not last[1]: return None
            body.setdefault(part, []).append(last)
            if part not in order: order.append(part)
        elif k in ("nocase", "startswith", "endswith"):
            if not last or last[0] != "text": return None
            last[2][k] = 1
        elif k in ("depth", "offset", "distance", "within"):
            if not last or last[0] != "text": return None
            last[2][k] = int(v)
        elif k in OLD:                                         # old style: the part is named after its text
            if not last or last[0] != "text" or part is not None: return None
            body[None].remove(last)
            body.setdefault(OLD[k], []).append(last)
            if OLD[k] not in order: order.append(OLD[k])
        elif k == "pcre":
            no = v.startswith("!")
            s = (v[1:].strip() if no else v).strip('"')
            r = re.fullmatch(r"/(.*)/([A-Za-z]*)", s, re.S)
            if not r: return None
            fl, where = r[2], part
            for c in fl:
                if c in REGEX_PART: where = REGEX_PART[c]
                elif c not in "ismAERGOBx": return None
            if "G" in fl or where is None or where not in PARTS: return None
            rx = r[1].replace("\\/", "/").replace('\\"', '"').replace("\\;", ";")
            if re.search(r"[+*]\)[+*{]|\(\?(?:R|\d|&|P>|\|)|\\[KRXGhHvVNpP]|\[\[:", rx): return None      # not the same in this engine, or could take forever
            rx = re.sub(r"(?<!\\)\$$", r"\\n?\\Z" if "E" not in fl else r"\\Z", rx)
            with warnings.catch_warnings():
                warnings.simplefilter("error")                  # a pattern this engine finds doubtful is left out
                re.compile(rx, re.A)
            last = ["find", rx, {**({"no": 1} if no else {}), **({"near": 1} if "R" in fl else {}), **({"start": 1} if "A" in fl else {}), "fl": "".join(c for c in fl if c in "ismx")}]
            body.setdefault(where, []).append(last)
            if where not in order: order.append(where)
        elif k == "bsize":
            if part is None: return None
            body[part].append(["size", *number(v)])
        elif k == "urilen":
            v, _, kind = v.partition(",")
            w = "http.uri" if kind.strip() == "norm" else "http.uri.raw"
            body.setdefault(w, []).append(["size", *number(v)])
            if w not in order: order.append(w)
        elif k == "isdataat":
            n, _, rel = v.partition(",")
            if part is None or not re.fullmatch(r"!?\d+", n.strip()) or rel.strip() not in ("", "relative"): return None
            body[part].append(["more", int(n.strip().lstrip("!")), {**({"no": 1} if n.strip().startswith("!") else {}), **({"near": 1} if rel else {})}])
        else:
            return None
    if body.get(None) or not order or None in order and body.get(None): return None
    order = [p for p in order if p]
    kinds = {p.split(".")[0] for p in order}
    if len(kinds) != 1 or not any(s[0] in ("text", "find") and not s[2].get("no") for p in order for s in body[p]): return None
    meta = D.get("metadata", "").lower()
    if "signature_severity informational" in meta or title.startswith("ET USER_AGENTS") and "signature_severity minor" in meta: return None      # says what a program is, not that it is bad
    weak = re.search(r"(?i)\b(?:possible|suspicious|generic|potential|probable|likely|observed user-agent|dyndns|dynamic dns|test)\b", title) or title.startswith(("ET ADWARE_PUP", "ET USER_AGENTS", "ET CURRENT_EVENTS")) or "signature_severity minor" in meta or "confidence low" in meta
    return {"t": title[3:], "i": int(D["sid"]), "l": "medium" if weak else "high", "p": ports(m[6]), "m": [[p, body[p]] for p in order]}


def only_host(r):
    """The address, when the rule is nothing more than "contacts this address". (address, also everything under it)"""
    if len(r["m"]) != 1 or r["m"][0][0] not in ("dns.query", "tls.sni", "http.host") or r["p"]: return None
    S = r["m"][0][1]
    dot = [s for s in S if s[0] == "dot"]
    T = [s for s in S if s[0] == "text"]
    rest = [s for s in S if s[0] not in ("dot", "text", "size", "low")]
    if len(T) != 1 or rest or T[0][2].get("no"): return None
    t, f, size = T[0][1].lower(), T[0][2], next((s for s in S if s[0] == "size"), None)
    if set(f) - {"nocase", "startswith", "endswith", "depth"}: return None
    whole = size and size[1:3] == ["=", len(t)] or f.get("endswith") and (f.get("startswith") or f.get("depth") == len(t))
    under = dot and t.startswith(".") and f.get("endswith")
    t = t.lstrip(".")
    return (t, bool(under)) if (whole and not dot or under) and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9_-]+)+", t) else None


def pack(text):
    """All rules this reader can answer, and the addresses that have a rule of their own."""
    rules, hosts, seen = [], {}, 0
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("alert "): continue
        seen += 1
        try:
            r = parse(line)
        except (ValueError, re.error, KeyError, IndexError, OverflowError, Warning):
            r = None
        if not r: continue
        h = only_host(r)
        if h: hosts.setdefault(h[0], [r["t"], r["i"], r["l"], h[1]])
        else: rules.append({k: v for k, v in r.items() if v is not None})
    return rules, hosts, seen


# ---------- matching ----------
def load(path):
    global RULES
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if not all(isinstance(r["m"][0][0], str) and isinstance(r["t"], str) for r in d["rules"]) or not isinstance(d["hosts"], dict): raise ValueError("network list")
    RULES = {"rules": d["rules"], "hosts": d["hosts"]}
    return len(d["rules"]) + len(d["hosts"])


def size_ok(n, op, a, b):
    return {"=": n == a, "!": n != a, "<": n < a, ">": n > a, "<=": n <= a, ">=": n >= a, "<>": a < n < b}[op]


def walk(S, i, buf, low, at, fuel):
    """Do steps i and later fit this text, with the last find ending at `at`? Tries the next place when a later step fails, like Suricata."""
    if i == len(S): return True
    fuel[0] -= 1
    if fuel[0] < 0: return False
    s = S[i]
    k = s[0]
    if k == "size": return size_ok(len(buf), *s[1:4]) and walk(S, i + 1, buf, low, at, fuel)
    if k == "more":
        ok = (at + s[1] <= len(buf)) if s[2].get("near") else s[1] < len(buf)
        return ok != bool(s[2].get("no")) and walk(S, i + 1, buf, low, at, fuel)
    if k == "text":
        t, f = s[1], s[2]
        hay, t = (low, t.translate(LOW)) if f.get("nocase") else (buf, t)
        a, z = 0, len(buf)
        if "distance" in f or "within" in f:
            a = max(0, at + f.get("distance", 0))
            if "within" in f: z = min(z, at + f.get("distance", 0) + f["within"])
            if "offset" in f: a = max(a, f["offset"])
            if "depth" in f: z = min(z, f["depth"])
        else:
            a = f.get("offset", 0)
            if "depth" in f: z = min(z, a + f["depth"])
        if f.get("startswith"): z = min(z, a + len(t))
        if f.get("endswith"): a = max(a, len(buf) - len(t))
        p = hay.find(t, a, z) if a <= z else -1
        if f.get("no"): return p < 0 and walk(S, i + 1, buf, low, at, fuel)
        while p >= 0:
            if walk(S, i + 1, buf, low, p + len(t), fuel): return True
            p = hay.find(t, p + 1, z)
            if fuel[0] < 0: return False
        return False
    f = s[2]
    rx = s[3] if len(s) > 3 else None
    if rx is None:
        rx = re.compile(s[1], re.A | sum({"i": re.I, "s": re.S, "m": re.M, "x": re.X}[c] for c in f.get("fl", "")))
        s.append(rx)
    base = at if f.get("near") else 0
    hay = buf[base:base + MOST]
    m = (rx.match if f.get("start") else rx.search)(hay)
    if f.get("no"): return not m and walk(S, i + 1, buf, low, at, fuel)
    while m:
        if walk(S, i + 1, buf, low, base + m.end(), fuel): return True
        if m.end() == m.start() or f.get("start") or fuel[0] < 0: return False
        m = rx.search(hay, m.start() + 1)
    return False


def fits(r, view, port):
    if r.get("p") and port:
        keep, avoid = r["p"]
        if keep and not any(a <= port <= b for a, b in keep) or any(a <= port <= b for a, b in avoid): return False
    for part, S in r["m"]:
        buf = view.get(part)
        if buf is None: return False
        while S and S[0][0] in ("dot", "low"):
            buf = "." + buf if S[0][0] == "dot" else buf.lower()
            S = S[1:]
        if not walk(S, 0, buf, buf.translate(LOW), 0, [3000]): return False
    return True


def tidy(raw):
    """A web path the way a server reads it: %41 undone, doubled slashes and /../ steps removed."""
    raw = raw.encode("utf-8", "replace").decode("latin-1")
    t, mark, ask = unquote_to_bytes(raw.encode("latin-1")).decode("latin-1").partition("?") if "?" in raw else (unquote_to_bytes(raw.encode("latin-1")).decode("latin-1"), "", "")
    out = []
    for i, p in enumerate(t.split("/")):
        if p == "." or not p and i: continue
        if p == "..": out = out[:-1] or [""]
        else: out.append(p)
    end = "/" if t.endswith("/") else ""
    path = "/".join(out)
    return (path + end if path or end else "/").replace("//", "/") + mark + ask


def views(q):
    """One request as Suricata would see it: a name lookup, an encrypted hello and a web request. Unknown parts are left out."""
    m = re.match(r"(?i)([a-z][\w+.-]*)://([^/?#\s]*)([^\s]*)", q.get("url", ""))
    if not m: return []
    way, place, path = m[1].lower(), m[2].split("@")[-1], m[3].split("#")[0]
    host, _, port = place.partition(":") if place.count(":") < 2 else (place, "", "")
    host = host.lower().rstrip(".")
    port = int(port) if port.isdigit() and int(port) < 65536 else {"http": 80, "ws": 80, "https": 443, "wss": 443}.get(way, 0)
    out = []
    if host and not re.fullmatch(r"[\d.]+|\[.*\]", host):
        out.append(({"dns.query": host}, 53))
        if way in ("https", "wss") or port == 443: out.append(({"tls.sni": host}, port))
    if way in ("http", "https") and q.get("method"):
        raw = (path if path.startswith("/") else "/" + path)[:MOST]
        v = {"http.method": q["method"].upper(), "http.uri.raw": raw, "http.uri": tidy(raw), "http.host": host, "http.host.raw": place, "http.request_line": f"{q['method'].upper()} {raw} HTTP/1.1", "http.protocol": "HTTP/1.1"}
        H = {k.strip().lower(): x.strip() for k, _, x in (l.partition(":") for l in (q.get("headers") or "").splitlines()) if x}
        for k, p in (("cookie", "http.cookie"), ("referer", "http.referer"), ("content-type", "http.content_type"), ("accept", "http.accept"), ("user-agent", "http.user_agent")):
            if k in H: v[p] = H[k]
        if q.get("agent") and "http.user_agent" not in v: v["http.user_agent"] = q["agent"]
        if q.get("body"): v["http.request_body"] = q["body"][:MOST]
        out.append((v, port))
    return out


def find(requests):
    """[{title, id, level, saw}] for everything a file sent on the VM, worst first."""
    hits, seen, end = [], set(), time.time() + 20
    for q in requests[:3000]:
        for v, port in views(q):
            host = v.get("dns.query") or v.get("tls.sni")
            if host:
                parts = host.split(".")
                for i in range(len(parts) - 1):
                    h = RULES["hosts"].get(".".join(parts[i:]))
                    if h and (not i or h[3]) and h[1] not in seen:
                        seen.add(h[1])
                        hits.append({"title": h[0], "id": h[1], "level": h[2], "saw": q["url"][:200]})
            for r in RULES["rules"]:
                if r["i"] not in seen and r["m"][0][0] in v and fits(r, v, port):
                    seen.add(r["i"])
                    hits.append({"title": r["t"], "id": r["i"], "level": r["l"], "saw": (q.get("method") + " " if q.get("method") else "") + q["url"][:200]})
            if time.time() > end: raise TimeoutError("the network rules ran out of time")
    return sorted(hits, key=lambda h: h["level"] != "high")


def from_rows(rows):
    """Requests that a script or web page made, from the VM's own notes."""
    out = []
    for x in rows:
        if x["kind"] == "connect" and (m := re.match(r"([A-Z]+) (\S+://\S+)(?: sending: (.*))?", x["detail"], re.S)):
            web = m[1] not in ("TCP", "LOOKUP", "WEBSOCKET")
            out.append({"url": m[2], "method": m[1] if web else "", "body": m[3] or ""})
        elif x["kind"] == "goes" and (m := re.search(r"https?://\S+", x["detail"])):
            out.append({"url": m[0], "method": "GET", "body": ""})
    return out


# ---------- only when the list is made ----------
def steady(rules, most=0.04):
    """The rules without those that a nasty request could make slow. Each one is tried on long, awkward text."""
    import signal
    class Slow(BaseException): pass
    def stop(*_): raise Slow
    old = signal.signal(signal.SIGALRM, stop)
    good, slow = [], []
    try:
        for r in rules:
            try:
                for part, S in r["m"]:
                    lead = "".join(s[1] for s in S if s[0] == "text" and not s[2].get("no"))
                    words = "".join(re.sub(r"\\[a-zA-Z]|[\\^$()\[\]{}?*+|]", "", s[1])[:80] for s in S if s[0] == "find")
                    for fill in ("a", "A", "0", "/", ".", " ", "=", "&", "a1", "/a", "a=1&", "a.", "a,", "\r\n", "%20", "\xff", "\x00", lead or "z", words or "z"):
                        for text in (fill * (MOST // len(fill)), (lead + fill * MOST)[:MOST - 1] + "!", (lead + words + fill * MOST)[:MOST - 1] + "!"):
                            signal.setitimer(signal.ITIMER_REAL, most)
                            fits({"m": [[part, S]]}, {part: text}, 0)
                            signal.setitimer(signal.ITIMER_REAL, 0)
                good.append(r)
            except Slow:
                slow.append(r)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, old)
    for r in good:                                              # forget the compiled patterns, they can't be saved
        for _, S in r["m"]:
            for s in S:
                if s[0] == "find": del s[3:]
    return good, slow
