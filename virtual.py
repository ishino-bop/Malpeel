"""Makes sense of what a page or script did inside the sealed virtual machine (web/vm.js), and rates connections."""
import html, ipaddress, re
import links

RUN = None         # function(list of scripts, page info) -> [[kind, detail]], set by the web page
COMMAND = re.compile(r"(?i)powershell|pwsh|\bcmd(?:\.exe)?\b\s*/|mshta|\bcurl\b|\bwget\b|osascript|bash|base64|certutil|rundll32|regsvr32|msiexec|\biex\b|\biwr\b")
OWN = {d for v in links.BRANDS.values() for d in v.split()} | set("""w3.org mozilla.org digicert.com verisign.com symantec.com globalsign.com sectigo.com comodoca.com usertrust.com letsencrypt.org lencr.org entrust.net
    cloudflare.com jsdelivr.net unpkg.com jquery.com bootstrapcdn.com gstatic.com googletagmanager.com google-analytics.com doubleclick.net python.org pypi.org nodejs.org npmjs.org npmjs.com rust-lang.org crates.io golang.org debian.org ubuntu.com
    gnu.org kernel.org apache.org openssl.org curl.se sourceforge.net gitlab.com stackoverflow.com wikipedia.org akamai.net akamaihd.net cloudfront.net msftconnecttest.com windowsupdate.com nvidia.com intel.com amd.com oracle.com java.com
    openxmlformats.org purl.org xmlsoap.org ietf.org iana.org unicode.org json-schema.org schema.org electronjs.org qt.io sqlite.org zlib.net libpng.org freetype.org""".split())


HOME = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")]


def at_home(n):
    """Really a home or office address. Python's is_private also covers ranges that belong to no home."""
    return any(n.version == h.version and n in h for h in HOME)


def rate(address, bad_hosts=None):
    """(level, reason) for one address: bad, warn, known or unknown."""
    a = address.replace("[.]", ".").replace("hxxp", "http").strip()
    if re.match(r"(?i)(?:blob|data|about):", a):
        return "unknown", "Made inside the page itself"
    host = re.sub(r"^[a-z]+://", "", a, flags=re.I).split("/")[0].split("@")[-1]
    ip = host.strip("[]") if host.count(":") > 1 else host.split(":")[0]
    try:
        n = ipaddress.ip_address(ip)
        if n.is_loopback or n.is_unspecified:
            return "known", "This computer itself"
        if at_home(n):
            return "known", "Inside a home or office network"
        if n.is_multicast or not n.is_global:
            return "unknown", "A reserved address that isn't used on the internet"
    except ValueError:
        n = None
    if host.endswith((".invalid", ".test", ".localhost")):
        return "unknown", "The page itself"
    c = links.check(a, bad_hosts)
    if c["score"] >= 60:
        return "bad", c["why"][0][1]
    if c["score"] >= 30:
        return "warn", c["why"][0][1]
    if c["owner"] in OWN:
        return "known", f"Belongs to a well-known name ({c['owner']}). Attackers can still misuse big services"
    return "unknown", c["why"][0][1] if c["why"] else "Not on any list here, good or bad"


def page_info(t, name=""):
    """Scripts in the page, and the text of elements they may read."""
    low, at, scripts, ids = t.lower(), 0, [], {}
    while len(scripts) < 60 and (a := low.find("<script", at)) >= 0:
        b = low.find("</script", a)
        b = len(t) if b < 0 else b
        head, _, body = t[a:b].partition(">")
        kind = re.search(r"(?i)\btype\s*=\s*[\"']?([\w/+-]+)", head)
        if body.strip() and not (kind and not re.search(r"(?i)javascript|module|ecmascript|jscript", kind.group(1))) and "vbscript" not in head.lower():
            scripts.append(re.sub(r"^\s*<!--|--!?>\s*$", "", body))
        at = b + 8
    for m in re.finditer(r"<\w{1,20}\b[^<>]{0,500}?\bid\s*=\s*[\"']?([\w-]{1,80})[^<>]{0,2000}>([^<]{1,200000})", t):
        if len(ids) < 300:
            ids.setdefault(m.group(1), m.group(2).strip())
    for m in list(re.finditer(r"(?i)<body\b[^>]{0,3000}?\bonload\s*=\s*(?:\"([^\"]+)\"|'([^']+)')|\bon(?:click|error|submit|load|toggle|begin|focus|pageshow|mouseover|animationstart)\s*=\s*(?:\"([^\"]{2,60000})\"|'([^']{2,60000})')", t))[:60]:
        scripts.append("(function(){" + html.unescape(next(g for g in m.groups() if g)) + "\n}).call(document.body)")
    return scripts, {"ids": ids, "name": name}


LABEL = {"tampers": "Tampers with the VM", "marks": "Marks the computer so only one copy runs", "connect": "Contacts a server", "goes": "Sends you to another page", "clipboard": "Puts text on your clipboard", "command": "Starts a program or command", "node-command": "Starts a program or command", "file": "Saves a file (kept in the sealed folder)",
         "download": "Downloads a file by itself", "builds": "Builds a file inside the page", "registry": "Changes the Windows registry", "startup": "Sets itself up to start again", "deletes": "Deletes a file", "reads": "Reads", "asks": "Asks for permission", "wallet": "Contacts your crypto wallet",
         "calls": "System call", "sends": "Tried to send data out", "hidden": "Looks up a system call only while running", "checks": "Checks", "waits": "Waits before acting", "listens": "Waits for others to connect in", "patches": "Changes Windows in memory", "popup": "Shows a message", "uses": "Uses", "worker": "Starts a background script", "note": "Note", "error": "Note"}


def judge(events, out, windows=False, bad_hosts=None):
    """Add what happened to the results: a list for people, flags for the score, and unpacked code for more scanning."""
    rows, fl, unpacked = [], out["flags"], []
    for kind, d in events:
        d = "".join(c if c.isprintable() else " " for c in d)
        level, note = "info", ""
        if kind == "kill":
            if d == "wrecked" or d == "lag" and out.get("size", 0) > 2_000_000:       # big scripts are slow without meaning to be
                out.setdefault("missed", []).append(["wrecked" if d == "wrecked" else "stalled", "", 0])
            elif d in ("lag", "overload"):
                out["kill"] = d
            continue
        if kind == "note" and "not available" in d:
            out.setdefault("missed", []).append(["wrecked", "", 0])
        if kind in ("unpacks", "writes"):
            if len(d) > 60 and d not in unpacked and len(unpacked) < 8:
                unpacked.append(d)
                out["layers"].append(("Code it unpacked while running." + ("html" if re.search(r"(?i)<\w{1,30}[^<>]{0,2000}>", d) and kind == "writes" else "js"), d.encode("utf-8", "replace")))
            continue
        if kind in ("connect", "goes"):
            u = re.search(r"(?<![\w+.-])[a-z][\w+.-]{0,30}://[^\s]+", d, re.I)
            level, note = rate(u.group(), bad_hosts) if u else ("unknown", "")
            out.setdefault("contacts", []).append((u.group() if u else d, level, note))
            if level == "bad":
                fl.append((40, f"In the virtual run it contacted a dangerous address: {note}", "virtual"))
            if re.search(r"(?i)passw|cookie|token|seed|card", d.partition("sending:")[2]):
                level = "bad"
                fl.append((35, "In the virtual run it tried to send login or card details", "virtual"))
        elif kind == "clipboard":
            level = "bad" if COMMAND.search(d) else "warn"
            if level == "bad":
                fl.append((70, "In the virtual run it secretly put a command on the clipboard for you to paste (known as ClickFix)", "virtual"))
        elif kind == "command":
            level = "bad"
            fl.append((50, f"In the virtual run it started a program: {d[:100]}", "virtual"))
        elif kind == "node-command":
            level = "bad" if COMMAND.search(d) else "warn"
            fl.append((35 if level == "bad" else 5, f"In the virtual run it started a program: {d[:100]}", "virtual"))
        elif kind == "download":
            level = "bad" if links.PROGRAM.search(d.split(" from ")[0]) else "warn"
            fl.append((45 if level == "bad" else 20, f"In the virtual run it downloaded a file by itself: {d.split(' from ')[0][:80]}", "virtual"))
        elif kind == "builds":
            level = "bad" if "Windows program" in d else "warn" if "zip" in d else "info"
            if level == "bad":
                fl.append((45, "In the virtual run it built a Windows program inside the page", "virtual"))
        elif kind in ("registry", "startup", "file") and windows:
            level = "warn"
            if kind != "file":
                fl.append((25, f"In the virtual run it changed Windows settings: {d[:100]}", "virtual"))
        elif kind == "reads":
            level = "bad" if re.search(r"(?i)Login Data|wallet|leveldb|Outlook|\.ssh|Local State", d) else "warn" if "secret" in d or "clipboard" in d else "info"
            if level == "bad":
                fl.append((40, f"In the virtual run it read private data: {d[:80]}", "virtual"))
        elif kind == "wallet":
            level = "bad" if re.search(r"sign|sendTransaction|approve", d) else "warn"
            fl.append((40 if level == "bad" else 15, "In the virtual run it contacted a crypto wallet", "virtual"))
        elif kind == "asks":
            level = "warn"
        elif kind == "tampers":
            level = "bad"
            fl.append((35, "In the virtual run it broke the tools that watch it", "virtual"))
            out.setdefault("missed", []).append(["wrecked", "", 0])
        rows.append({"kind": kind, "what": LABEL.get(kind, kind), "detail": d[:400], "level": level, "note": note})
    # The same reason counts once, however often it happened.
    seen, keep = set(), []
    for f in fl:
        k = (f[2], re.sub(r":.*", "", f[1])) if f[2] == "virtual" else f
        if k not in seen:
            seen.add(k)
            keep.append(f)
    out["flags"][:] = keep
    rank = {"bad": 0, "warn": 1, "unknown": 2, "known": 3, "info": 4}
    out["virtual"] = sorted(rows, key=lambda x: rank[x["level"]])[:120]


def judge_program(events, bad_hosts=None):
    """What a program did on the VM: rows for people, points for the score, and who it contacted."""
    rows, fl, contacts = [], {}, []
    def hit(key, points, why): fl.setdefault(key, (points, why, "virtual"))
    for kind, d in events:
        level, note = "info", ""
        if kind == "connect":
            u = re.search(r"(?<![a-z])[a-z]{1,20}://\S+", d)
            level, note = rate(u.group(), bad_hosts) if u else ("unknown", "")
            contacts.append((u.group() if u else d, level, note))
            if level == "bad":
                hit("addr", 40, f"On the VM it contacted a dangerous address: {note}")
        elif kind == "direct":
            level = "bad"
            hit("direct", 40, "On the VM it skipped the Windows calls that security tools watch and asked the core of Windows directly")
        elif kind == "command":
            bad = COMMAND.search(d) and re.search(r"(?i)hidden|bypass|exclusion|-enc|iex|http|vssadmin|schtasks|mppreference|base64", d)
            level = "bad" if bad else "warn"
            hit("cmd", 45 if bad else 10, f"On the VM it started a program: {d[:100]}")
        elif kind == "registry":
            run = re.search(r"(?i)currentversion\\run", d)
            level = "warn" if run else "info"
            if run: hit("run", 20, "On the VM it set itself to start with Windows")
        elif kind == "reads" and re.search(r"(?i)Login Data|Local State|Cookies|key4|wallet|leveldb|\.ssh|tdata", d):
            level = "bad"
            hit("steal", 45, f"On the VM it opened private data: {d[:90]}")
        elif kind == "checks":
            level = "warn"
            hit("vm", 15, "It checked whether it was being studied")
        elif kind == "calls":
            level = "bad" if re.search(r"Writes (?:code )?into another|Unlocks passwords|Watches the keyboard", d) else "warn" if re.search(r"inside another|Stops another|screenshots|clipboard|more power|service|Lists running", d) else "info"
            if "nto another program" in d: hit("inject", 35, "On the VM it put code into another program")
            if "Unlocks passwords" in d: hit("dpapi", 25, "On the VM it unlocked passwords saved in Windows")
        elif kind == "sends":
            level = "bad" if re.search(r"(?i)passw|cookie|login|token|wallet|PK\.\.", d) else "warn"
            if level == "bad": hit("sends", 40, "On the VM it tried to send out login data")
        elif kind == "hidden":
            continue                                    # the unlocked code's own report covers these better
        elif kind in ("waits", "listens", "deletes", "startup"):
            level = "warn"
        elif kind == "patches" and re.search(r"(?i)amsi|etw|ntdll|kernel", d):
            level = "bad"
            hit("patch", 30, f"It changed Windows in memory: {d[:80]}")
        elif kind == "patches":
            continue
        rows.append({"kind": kind, "what": LABEL.get(kind, kind), "detail": d[:400], "level": level, "note": note})
    rank = {"bad": 0, "warn": 1, "unknown": 2, "known": 3, "info": 4}
    return sorted(rows, key=lambda x: rank[x["level"]])[:120], list(fl.values()), contacts


def connections(r, contacts, bad_hosts, defang):
    """Every address in the file with a rating, worst first."""
    rows, seen = [], set()

    def add(way, a, level, note, basis):
        k = re.sub(r"^\w+://|/$", "", a.replace("[.]", ".")).lower()
        if k in seen or len(rows) > 400:
            return
        seen.add(k)
        rows.append({"way": way, "address": a if "[.]" in a else defang(a), "level": level, "note": note, "basis": basis})
    for a, level, note in contacts:
        add("Out", a, level, note, "Seen while it ran in the VM")
    for x in r.get("iocs", {}).get("urls", []) + r.get("iocs", {}).get("ips", []):
        add("Out", x, *rate(x, bad_hosts), "Written in the file")
    hosts = {re.sub(r"^\w+://", "", x["address"]).split("/")[0].split(":")[0] for x in rows}
    for x in r.get("iocs", {}).get("domains", []):
        if x not in hosts:
            add("Out", x, *rate(x, bad_hosts), "Written in the file")
    b = r.get("native") or {}
    names = {n for v in ((r.get("pe") or {}).get("imports") or {}).values() for n in v} | set(b.get("imports", []))
    if "listen" in names or "#13" in ((r.get("pe") or {}).get("imports") or {}).get("WS2_32.dll", []):
        rows.append({"way": "In", "address": "Can wait for incoming connections", "level": "warn", "note": "Normal for servers, games and sharing tools. Unusual for a simple program. The code check can show the port", "basis": "System calls"})
    rank = {"bad": 0, "warn": 1, "unknown": 2, "known": 3}
    return sorted(rows, key=lambda x: rank[x["level"]])[:150]


# ---------- weak spots ----------
OLD = [(re.compile(r"OpenSSL (1\.0\.\d\w?|0\.9\.\w+|1\.1\.[01]\w?)\b"), "OpenSSL {0}", "This version of the encryption library no longer gets free security updates"),
       (re.compile(r"(?:inflate|deflate) (1\.(?:[01]\.\d+|2\.(?:\d|1[0-2]))(?:\.\d+)?) Copyright"), "zlib {0}", "Older than 1.2.13, which fixed known holes"),
       (re.compile(r"log4j-core-(2\.(?:\d|1[0-6])(?:\.\d+)?)\.jar"), "Log4j {0}", "Affected by Log4Shell or related holes. Update to 2.17.1 or later")]


def weak_spots(data, r, strings):
    """Missing protections and outdated parts. These help attackers break INTO a program. They don't mean it is malware."""
    out = []
    add = lambda ok, what, why: out.append({"state": "clear" if ok else "warn", "what": what, "why": why})
    if r["real_type"] == "exe":
        import pefile
        try:
            pe = pefile.PE(data=data, fast_load=True)
        except pefile.PEFormatError:
            return out
        c = pe.OPTIONAL_HEADER.DllCharacteristics
        add(c & 0x40, "Moves around in memory (ASLR)", "Makes attacks on the program harder" if c & 0x40 else "Missing. Attackers can predict where its code is")
        add(c & 0x100, "Data can't run as code (DEP)", "Blocks a common attack" if c & 0x100 else "Missing. Planted data could be run as code")
        add(c & 0x4000, "Control flow guard", "Checks jumps before taking them" if c & 0x4000 else "Missing. Many good programs lack it too")
        s = (r.get("pe") or {}).get("signature") or {}
        add(s.get("intact"), "Signed and unchanged", "The file matches its signature. The signer is not verified here" if s.get("intact") else "Changed after signing" if s else "Not signed, so nobody vouches for it")
    elif r["real_type"] == "elf":
        import formats
        try:
            e = formats.elf(data)
        except Exception:
            return out
        n = r.get("native", {}).get("imports", [])
        add(e["type"] == 3, "Moves around in memory (PIE)", "Makes attacks on the program harder" if e["type"] == 3 else "Missing. Attackers can predict where its code is")
        add(any(x.startswith("__stack_chk_fail") for x in n), "Stack guard", "Notices a common kind of overflow" if any(x.startswith("__stack_chk_fail") for x in n) else "Not seen. Some languages, such as Go and Rust, don't need it")
    elif r["real_type"] == "macho":
        import formats, struct
        try:
            d, _ = formats.macho_slice(data)
            pie, typ = struct.unpack("<I", d[24:28])[0] & 0x200000, struct.unpack("<I", d[12:16])[0]
        except Exception:
            return out
        if typ == 2:
            add(pie, "Moves around in memory (PIE)", "Makes attacks on the program harder" if pie else "Missing. Attackers can predict where its code is")
    seen = set()
    for t in strings:
        for rx, label, why in OLD:
            if (m := rx.search(t)) and label.format(m.group(1)) not in seen:
                seen.add(label.format(m.group(1)))
                add(False, "Outdated part: " + label.format(m.group(1)), why)
    for c in r.get("contents", []):
        if (m := OLD[2][0].search(c["name"])):
            add(False, f"Outdated part: Log4j {m.group(1)}", OLD[2][2])
    return out[:20]
