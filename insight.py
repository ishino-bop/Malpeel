"""The parts of a security firm's report: hidden layers, a forecast of what the
file would do, ATT&CK techniques, response steps and a detection rule.

The forecast is worked out from text and Windows calls. Nothing is run."""
import base64, binascii, re, zlib

MAX_LAYERS, MAX_LAYER = 12, 100 * 1024 * 1024

TECH = {   # check label or ability -> ATT&CK technique
    "inject code into other programs": ("T1055", "Process Injection"),
    "talk to the network": ("T1071", "Application Layer Protocol"),
    "decrypt saved secrets": ("T1555", "Credentials from Password Stores"),
    "watch keys, screen or clipboard": ("T1056", "Input Capture"),
    "change privileges or impersonate": ("T1134", "Access Token Manipulation"),
    "detect debuggers": ("T1622", "Debugger Evasion"),
    "list other programs": ("T1057", "Process Discovery"),
    "install services": ("T1543.003", "Windows Service"),
    "start programs": ("T1106", "Native API"),
    "turns off or edits Defender": ("T1685", "Disable or Modify Tools"),
    "hidden PowerShell": ("T1059.001", "PowerShell"),
    "scheduled task or autorun": ("T1053.005", "Scheduled Task"),
    "UAC bypass object": ("T1548.002", "Bypass User Account Control"),
    "AMSI tampering target": ("T1685", "Disable or Modify Tools"),
    "browser password files": ("T1555.003", "Credentials from Web Browsers"),
    "crypto wallet files": ("T1005", "Data from Local System"),
    "chat, game or AI tool data": ("T1528", "Steal Application Access Token"),
    "virtual machine checks": ("T1497", "Virtualization/Sandbox Evasion"),
    "downloads and runs a script": ("T1105", "Ingress Tool Transfer"),
    "reverse shell": ("T1059.004", "Unix Shell"),
    "startup entry on Linux or Mac": ("T1543", "Create or Modify System Process"),
    "hides from the system with ld.so.preload": ("T1574.006", "Dynamic Linker Hijacking"),
    "fake Mac password box": ("T1056.002", "GUI Input Capture"),
    "Mac keychain theft": ("T1555.001", "Keychain"),
    "removes the Mac download warning": ("T1553.001", "Gatekeeper Bypass"),
    "crypto miner": ("T1496", "Resource Hijacking"),
    "server and cloud keys": ("T1552.001", "Credentials In Files"),
    "browser data on Linux or Mac": ("T1555.003", "Credentials from Web Browsers"),
    "wipes disks or logs": ("T1485", "Data Destruction"),
    "script": ("T1059", "Command and Scripting Interpreter"),
    "ransomware wording or backup deletion": ("T1486", "Data Encrypted for Impact"),
    "disguise": ("T1036", "Masquerading"),
    "packing": ("T1027", "Obfuscated Files or Information"),
}

RE_PATH = re.compile(r"(?:[A-Za-z]:\\|%[A-Za-z()0-9]{3,24}%\\|\\(?:AppData|ProgramData|Users|Windows|Temp|Start Menu)\\)[^\r\n\"'<>|*?]{2,180}", re.I)
RE_REG = re.compile(r"(?:HKEY_[A-Z_]{1,30}|HKLM|HKCU|SOFTWARE|SYSTEM\\CurrentControlSet)\\[^\r\n\"'<>|*?]{3,180}", re.I)
RE_CMD = re.compile(r"\b(?:curl -|wget -|osascript |launchctl |crontab -|systemctl enable|chmod \+x |security find-|cmd(?:\.exe)? /[ck]|powershell(?:\.exe)? |schtasks(?:\.exe)? |reg(?:\.exe)? add|netsh |vssadmin |wmic |bcdedit |taskkill |rundll32(?:\.exe)? |mshta(?:\.exe)? |bitsadmin |certutil |gpupdate )[^\r\n]{0,180}", re.I)
RE_UNIX = re.compile(r"(?:~|\$HOME|/Users/[\w.$]+|/home/[\w.$]+|/root)/[\w. /+-]{3,120}|/(?:etc|tmp|var/tmp|dev/shm|Library|opt|var/spool/cron|usr/local/bin)/[\w./+-]{3,120}")
RE_BORING = re.compile(r"/(?:rustc|build|cargo|\.cargo|runner|work|src)/|\.(?:c|cc|cpp|h|hpp|rs|go|py|pyx)$|/etc/(?:ssl|pki|localtime|ld\.so\.c)|/Users/runner")
BUILD = re.compile(r"\\(?:\.cargo|rustc|agent\\_work|a\\_work|vctools|Projects?|src|source|build)\\|\.(?:pdb|cpp|cc|c|h|hpp|rs|go|py|pyx)\b|/rustc/", re.I)


def carve(data, start, key):
    """Cut out a program stored at `start`, undoing a one-byte XOR if needed."""
    import pefile
    blob = data[start:start + MAX_LAYER]
    if key:
        blob = blob.translate(bytes(i ^ key for i in range(256)))
    try:
        pe = pefile.PE(data=blob, fast_load=True)
        end = max([s.PointerToRawData + s.SizeOfRawData for s in pe.sections] + [pe.OPTIONAL_HEADER.SizeOfHeaders])
    except (pefile.PEFormatError, ValueError):
        return None
    return blob[:end] if 512 <= end else None


def plain(b):
    return len(b) > 60 and all(c in b"\t\r\n" or 32 <= c < 127 for c in b[:4096])


def inflate(b):
    for wbits in (47, -15):       # gzip or zlib, then raw deflate
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(b, MAX_LAYER)
            if len(out) > 64 and (d.eof or len(out) > 4096):
                return out
        except zlib.error:
            pass
    return None


def peel(data, hidden, pe, kind_of):
    """Return [(how it was stored, bytes)] for everything we can unwrap one level down."""
    out, covered = [], []
    for h in sorted(hidden, key=lambda h: h["offset"]):
        if any(a <= h["offset"] < b for a, b in covered) or len(out) >= MAX_LAYERS:
            continue
        blob = carve(data, h["offset"], h["xor_key"])
        if blob:
            covered.append((h["offset"], h["offset"] + len(blob)))
            out.append((f"Program stored at {h['offset']:#x}" + (f", hidden with XOR key {h['xor_key']:#x}" if h["xor_key"] else ""), blob))
            tail = h["offset"] + len(blob)
            stop = min([x["offset"] for x in hidden if x["offset"] > tail] + [len(data), tail + MAX_LAYER])
            if h["xor_key"] and stop - tail > 32:      # the same XOR often covers data stored right after it
                rest = data[tail:stop].translate(bytes(i ^ h["xor_key"] for i in range(256)))
                if len(re.findall(rb"[A-Za-z]{5}[\\ ./:_][A-Za-z]{5}", rest)) > 1:
                    out.append(("Data after that program, with the same XOR undone", rest))
    if pe:
        extra = pe.get("extra_data_at_end")
        if extra and not any(a <= extra["offset"] < b for a, b in covered):
            b = data[extra["offset"]:extra["offset"] + extra["size"]]
            k = kind_of(b)
            if k in ("zip", "7z", "rar", "gzip"):
                out.append((f"{k} archive attached to the end", b))
    if data[:2] == b"\x1f\x8b" and (b := inflate(data)):
        out.append(("Unzipped (gzip)", b))
    for m in re.finditer(rb"(?:[A-Za-z0-9+/]{4}){75,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", data):
        if len(out) >= MAX_LAYERS:
            break
        try:
            b = base64.b64decode(m.group(), validate=True)
        except (binascii.Error, ValueError):
            continue
        if b[:2] == b"\x1f\x8b" or b[:1] == b"\x78":
            b = inflate(b) or b
        k = kind_of(b)
        if k in ("exe", "zip", "7z", "rar", "script") or plain(b):
            out.append((f"Base64 text at {m.start():#x}", b))
    for m in re.finditer(rb"-e(?:nc|ncodedcommand)?\s+([A-Za-z0-9+/]{40,}={0,2})", data, re.I):
        try:
            t = base64.b64decode(m.group(1) + b"=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
            if t.isprintable() or "\n" in t:
                out.append(("Encoded PowerShell command", t.encode()))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    return out[:MAX_LAYERS]


def forecast(r, strings, defang, clean):
    """Where it would go and what it would touch, with how we know."""
    out = []

    def add(where, what, basis):
        if what and not any(o["where"] == where and o["what"] == what for o in out) and \
                sum(o["where"] == where for o in out) < 12:
            out.append({"where": where, "what": what, "basis": basis})

    for m in r["family_matches"]:
        for where, what in m.get("behavior", []):
            add(where, what, f"Documented for {m['family']}")
    if r["real_type"] != "text" and "iocs" in r:
        for s in strings:
            if len(s) > 400 or BUILD.search(s):
                continue
            if r["real_type"] in ("elf", "macho", "script", "unknown") and (m := RE_UNIX.search(s)) and not RE_BORING.search(m.group()):
                add("Files and folders", clean(m.group().strip()), "Text in the file")
            if (m := RE_CMD.search(s)):
                add("Commands it could run", clean(m.group().strip()), "Text in the file")
            elif (m := RE_REG.search(s)):
                add("Registry", clean(m.group().strip()), "Text in the file")
            elif (m := RE_PATH.search(s)):
                add("Files and folders", clean(m.group().strip()), "Text in the file")
        for x in r["iocs"]["urls"] + r["iocs"]["ips"]:
            add("Network", x, "Text in the file")
    for g, apis in (r.get("pe") or r.get("native") or {}).get("abilities", {}).items():
        add("What its code can do", g[0].upper() + g[1:], "Windows calls: " + ", ".join(apis[:4]))
    for x in r.get("layers", []):
        for f in x["forecast"]:
            add(f["where"], f["what"], f["basis"] + f" (inside: {x['how']})")
    return out


def attack(r):
    keys = list((r.get("pe") or r.get("native") or {}).get("abilities", {})) + [t["what"] for t in r["text_findings"]]
    keys += [k for k in ("disguise", "packing", "script") if any(w["check"] == k for w in r["why"])]
    seen = {}
    for k in keys:
        if k in TECH:
            seen.setdefault(TECH[k], []).append(k)
    for x in r.get("layers", []):
        for a in x["attack"]:
            seen.setdefault((a["id"], a["name"]), ["found in a hidden layer"])
    for f in r.get("abilities", []):
        for t in f["attack"]:
            if (m := re.fullmatch(r"(?:[^:]*::)?(.+?)\s*\[(T[\d.]+)\]", str(t)[:300])):
                i, n = m.group(2), m.group(1).split("::")[-1]
                if i in ("T1562", "T1562.001"):       # renumbered in ATT&CK v19
                    i, n = "T1685", "Disable or Modify Tools"
                if not i.startswith("T1562"):
                    k = next((k for k in seen if k[0] == i), (i, n))
                    seen.setdefault(k, []).append(f["name"])
    return [{"id": i, "name": n, "because": ", ".join(b)} for (i, n), b in sorted(seen.items())]


def advice(r):
    if r["verdict"] in ("KNOWN MALWARE", "HIGHLY SUSPICIOUS"):
        return {"If you never ran it": ["Delete the file, then empty the Trash or Recycle Bin.", "Don't rename it or open it to check.", "If your antivirus finds it too, let the antivirus remove it."],
                "If you ran it": ["Disconnect that computer from the internet.",
                    "From a different, clean device, change passwords. Start with email, then banking.",
                    "Sign out of all sessions everywhere. Stolen sessions can get past passwords and 2FA.",
                    "Watch your bank, email and other accounts for anything you don't recognize. If money is missing, call your bank right away.",
                    "Move any crypto to a brand-new wallet and replace API keys.",
                    "Reinstall your operating system (Windows, macOS or Linux). Save only your own files first, wipe the drive, and install from a USB made on a clean computer. Cleaning alone is not enough for most malware. A repair shop you trust can do this for you.",
                    "If this is a work computer, tell your IT team before you wipe it."]}
    if r["verdict"] == "SUSPICIOUS":
        return {"Before you run it": ["Look the fingerprint up on VirusTotal.", "Download it again from the maker's own site and compare fingerprints.",
                                       "If you can't confirm where it came from, delete it."]}
    if r["verdict"] == "NOT FULLY CHECKED":
        return {"Before you open it": ["If it is an archive with a password, unlock it and drop the files inside here one by one. Don't open them.",
                                       "Look the fingerprint up on VirusTotal.", "A stranger sending a locked file along with its password is a common malware trick. Delete it.",
                                       "If you can't confirm where it came from, delete it."]}
    return {"Before you run it": ["Look the fingerprint up on VirusTotal. This scan can miss packed malware.",
                                  "Only run it if you trust where it came from."]}


def service_checklists(r):
    """The same things the big three report on, answered from this scan. "away" means only their site can answer."""
    b = r.get("pe") or r.get("native") or {}
    pe = r.get("pe") or {}
    n = lambda x, one, many=None: f"{x:,} {one if x == 1 else many or one + 's'}"
    iocs = r.get("iocs", {})
    net = sum(len(v) for v in iocs.values())
    inside = len(r["layers"]) + len(r.get("contents", []))
    where = lambda *w: [f["what"] for f in r["forecast"] if f["where"] in w]
    flags = {k: [c for c in r["checks"] if c["state"] == k] for k in ("bad", "warn", "clear")}
    risk = "bad" if r["score"] >= 60 else "warn" if r["score"] >= 30 else "clear"
    fams = ", ".join(m["family"] for m in r["family_matches"])
    some = lambda x, none="None found": ("info", "; ".join(x[:3]) + (f" and {len(x) - 3} more" if len(x) > 3 else "")) if x else ("clear", none)
    sig = pe.get("signature", {})
    signed = ("bad", "Changed after it was signed") if sig.get("intact") is False else ("info", "Signed. Names in it: " + (", ".join(sig.get("names", [])[:3]) or "none readable") + ". Not verified") if sig else \
        ("info", next((v for k, v in r["facts"] if k == "Signature"), "Not signed" if pe else "Not that kind of file"))
    away = lambda t: ("away", t)
    code = r["real_type"] in ("exe", "elf", "macho")
    vt = [("Antivirus brands", *away("70+ brands, only on VirusTotal")), *([("ClamAV", "bad" if r["clamav"] else "clear", r["clamav"] or "Clean")] if r.get("clamav") is not None else []), ("Popular threat name", "bad" if fams else "clear", fams or "None matched"),
          ("Hashes", "info", "SHA-256, SHA-1, MD5" + (", import hash, Authentihash" if pe.get("imphash") else "")),
          ("File type and size", "info", f"{r['label'][0].upper() + r['label'][1:]}, {r['size']:,} bytes"), ("Signature", *signed),
          ("Built", "info", pe["built"][:10] + " (can be faked)" if pe.get("built") else "Not recorded"),
          ("Sections", "info", n(len(b.get("sections", [])), "section") if b else "Not that kind of file"),
          ("Imports", "info", n(sum(map(len, b["imports"].values())) if isinstance(b.get("imports"), dict) else len(b.get("imports", [])), "system call") if b else "Not that kind of file"),
          ("Relations: addresses", "info" if net else "clear", n(net, "address", "addresses") + " in the file"), ("Relations: files inside", "info" if inside else "clear", n(inside, "file") + " found"),
          ("Rules (YARA)", "bad" if r.get("yara") or r.get("rules") else "clear", ", ".join([y["rule"] for y in r.get("yara", [])] + [y["rule"] for y in r.get("rules", [])][:4]) or "No match"),
          ("Behavior", "info" if r["forecast"] else "clear", n(len(r["forecast"]), "forecast item") + ", not a recording"), ("Community votes", *away("Only on VirusTotal"))]
    ha = [("Threat score", risk, f"{r['score']} of 100"), ("Malicious indicators", "bad" if flags["bad"] else "clear", ", ".join(c["check"] for c in flags["bad"]) or "None"),
          ("Suspicious indicators", "warn" if flags["warn"] else "clear", ", ".join(c["check"] for c in flags["warn"]) or "None"), ("ATT&CK techniques", *some([a["id"] + " " + a["name"] for a in r["attack"]])),
          ("Extracted text", "warn" if r["text_findings"] else "clear", ", ".join(t["what"] for t in r["text_findings"]) or "Nothing suspicious"), ("Extracted files", "info" if inside else "clear", n(inside, "file")),
          ("Network", "info" if net else "clear", n(net, "address", "addresses") + " in the file"), ("Processes and screenshots", *away("Needs a real run, only on Hybrid Analysis"))]
    if r.get("abilities"):
        ha.insert(4, ("Abilities", "info", n(len(r["abilities"]), "ability", "abilities") + " found in the code"))
    tri = [("Score", risk, f"{max(1, round(r['score'] / 10))} of 10"), ("Family", "bad" if fams else "clear", fams or "None matched"),
           ("Signatures", "warn" if r["why"] else "clear", n(len(r["why"]), "match", "matches")), ("Startup", *some(where("Startup") + [x for x in where("Registry") if "\\Run" in x])),
           ("Files it touches", *some(where("Files and folders"))), ("Registry it touches", *some(where("Registry"))), ("Commands", *some(where("Commands it could run"))),
           ("Data it takes", *some(where("Data it takes"))), ("Readable code", "info", "See Details" if code else "Not that kind of file"), ("Live recording and memory dumps", *away("Needs a real run, only on Triage"))]
    row = lambda L: [{"item": i, "state": s, "result": t} for i, s, t in L]
    return {"VirusTotal": row(vt), "Hybrid Analysis": row(ha), "Triage": row(tri)}


def yara_rule(r):
    name = "malpeel_" + r["sha256"][:12]
    imp = (r.get("pe") or r.get("native") or {}).get("imphash")
    lines = ['import "hash"'] + (['import "pe"'] if imp else [])
    lines += ["", f"rule {name}", "{", "    meta:", f'        sha256 = "{r["sha256"]}"', '        source = "Generated by malpeel"',
              "    condition:", f'        hash.sha256(0, filesize) == "{r["sha256"]}"']
    if imp:
        lines += ['        // Catches rebuilt copies, but can also match harmless programs. Test it first:',
                  f'        // or pe.imphash() == "{imp}"']
    return "\n".join(lines + ["}"])


def md(s):
    return re.sub(r"([|`*_<>])", r"\\\1", str(s))


def code(s):
    return "`" + str(s).replace("`", "'").replace("|", "\\|") + "`"


def iocs_csv(r):
    """Indicators for a blocklist or SIEM. Addresses stay defanged, and may include harmless ones."""
    import csv, io
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["type", "value", "source"])
    w.writerows([[k, r[k], r["name"].lstrip("=+-@")] for k in ("sha256", "sha1", "md5")])

    def walk(x, src):
        for k, v in x.get("iocs", {}).items():
            w.writerows([[k.rstrip("s"), i, src] for i in v])
        for y in x.get("layers", []) + x.get("contents", []):
            if "sha256" in y:
                w.writerow(["sha256", y["sha256"], y.get("how", "inside the archive")])
                walk(y, y.get("how", "inside the archive"))
    walk(r, "text in the file")
    return b.getvalue()


STEALS = ("Login Data", "Local State", "Cookies", "key4", "wallet", "keychain", ".ssh", "id_rsa", "tdata", "credential", "password")

BEHAVIORS = {
    "steal": "Opens your saved passwords, browser logins or crypto wallet",
    "send": "Tries to send your data out to a server",
    "callhome": "Calls home to a server on the internet",
    "defender_off": "Turns off Windows Defender",
    "command": "Runs a hidden command",
    "persist": "Sets itself to start every time the computer turns on",
    "inject": "Injects itself into another running program to hide",
    "backdoor": "Opens a back door and waits for a remote connection",
    "read_private": "Reads private data it has no reason to touch",
    "hard_remove": "Makes itself hard to remove",
    "clickfix": "Secretly copies a command for you to paste, a trick known as ClickFix",
    "download": "Downloads and saves another file",
    "wallet": "Goes after crypto wallets",
}
def defang(s):
    return str(s).replace("http", "hxxp").replace("://", ":/\u200b/").replace(".", "[.]", 2)


def _plain_behaviors(r):
    """The strongest things it does, as (code, English text, extra). The page translates by code."""
    out, seen = [], set()
    def add(code, extra=""):
        if code not in seen and len(out) < 7:
            seen.add(code); out.append(("raw" if code.startswith("raw:") else code, extra if code.startswith("raw:") else BEHAVIORS.get(code, code), extra))
    for x in r.get("virtual", []):
        if x["level"] in ("bad", "warn"):
            d, k = x["detail"], x["kind"]
            if k == "reads" and any(w.lower() in d.lower() for w in STEALS): add("steal")
            elif k == "sends": add("send")
            elif k == "connect": add("callhome", defang(d.split("//")[-1][:40]))
            elif k == "command" and ("defender" in d.lower() or "mppreference" in d.lower()): add("defender_off")
            elif k == "command": add("command", defang(d[:50]))
            elif k in ("registry", "startup"): add("persist")
            elif k == "calls" and "nother program" in d: add("inject")
            elif k == "listens": add("backdoor")
            elif k == "clipboard": add("clickfix")
            elif k == "download": add("download")
            elif k == "wallet": add("wallet")
            elif x["level"] == "bad" and k not in ("calls", "reads", "patches"): add("raw:" + k, f"{x['what']}: {defang(d[:60])}")
    names = " ".join(f.get("name", "") for f in r.get("abilities", [])).lower()
    if "steal" in names or "credential" in names or "dpapi" in names: add("read_private")
    if "persist" in str({f.get("group", "") for f in r.get("abilities", [])}).lower(): add("hard_remove")
    if not out:                                   # nothing above fits: say the main reasons in malpeel's own words
        for n, w in enumerate(r["why"][:3]):
            add(f"raw:why{n}", (lambda x: x[:1].upper() + x[1:])(re.sub(r"^(On the VM it|In the virtual run it|Text suggests:)\s*", "", w["reason"])[:110]))
    return out

CONTROL = re.compile(r"waits for others to connect|port \d+$|listens? |reverse shell|back ?door|remote desktop|cmd\.exe /c whoami|execute shell command")
NET = re.compile(r"tcp://|udp://|https?://|http request|connect to|asks the server")


def _what_it_is(r):
    if r["family_matches"]:
        m = r["family_matches"][0]; return f"{m['family']} — {m['about']}"
    v = " ".join(x["detail"].lower() for x in r.get("virtual", [])) + " " + " ".join(f.get("name", "").lower() for f in r.get("abilities", []))
    kind = []
    if any(w in v for w in ("login data", "wallet", "keychain", "id_rsa", "cookies", "password", "credential", "dpapi")): kind.append("steals saved passwords and personal data")
    if CONTROL.search(v): kind.append("lets someone control the computer from afar")
    elif NET.search(v): kind.append("contacts a server on the internet")
    if any(w in v for w in ("run key", "currentversion\\run", "crontab", "launch", "startup", "start every")): kind.append("reinstalls itself on startup")
    packed = any(w["check"] == "packing" for w in r["why"]) or (r.get("unlock") or {}).get("unlocked")
    base = {"a Windows program": "A Windows program", "a Linux program": "A Linux program", "a Mac program": "A Mac program"}.get(r["label"], r["label"].capitalize())
    if not kind:
        return base + (", packed to hide what it does" if packed else "")
    return base + " that " + ", and ".join(kind) + ("; it is packed to hide from scanners" if packed else "")

MISSED = {"many": "It holds too many files to open them all. {n} that could be harmful were not opened", "deep": "It has too many layers of archives inside each other", "big": "Too big to unpack: {name}",
          "locked": "Locked with a password, or damaged: {name}", "installer": "An installer that malpeel can't open: {name}", "long": "Very long, so only the parts that looked odd were unscrambled: {name}", "stalled": "It kept the VM busy until its time or memory ran out, so its ending was not seen. Malware can do this on purpose",
          "early": "It broke off partway on the VM, so what it does after that was not seen: {name}",
          "wrecked": "The VM broke or could not start, so this was only read: {name}", "broken": "Damaged, or broken on purpose: {name}"}
def missed_text(m):
    return MISSED[m[0]].format(name=m[1] or "a file inside", n=f"{m[2]:,}" if m[2] else "Some")


def tldr(r):
    """Plain-English assessment plus language-neutral keys so the page can translate it."""
    score, verdict = r["score"], r["verdict"]
    state_key = {"KNOWN MALWARE": "known", "HIGHLY SUSPICIOUS": "unsafe", "SUSPICIOUS": "careful", "NOT FULLY CHECKED": "partial", "NOTHING OBVIOUS": "clean"}.get(verdict, "careful")
    safe = state_key == "clean"
    head = {"known": ("Unsafe", "This is known malware. Do not run it."),
            "unsafe": ("Unsafe", "This looks like malware. Do not run it."),
            "careful": ("Be careful", "This has some traits of malware. Treat it as unsafe unless you are sure what it is."),
            "partial": ("Not fully checked", "Some of this file could not be opened, so this is not a clean result. Treat it as unsafe unless you trust where it came from."),
            "clean": ("Looks clean", "Nothing obvious was found. That is not proof it is safe.")}[state_key]
    behaviors = _plain_behaviors(r) if not safe else []
    # "what it is" as structure the page can reassemble in-language
    base_key = {"a Windows program": "windows", "a Linux program": "linux", "a Mac program": "mac"}.get(r["label"], "other")
    v = " ".join(x["detail"].lower() for x in r.get("virtual", [])) + " " + " ".join(f.get("name", "").lower() for f in r.get("abilities", []))
    traits = []
    if any(w in v for w in ("login data", "wallet", "keychain", "id_rsa", "cookies", "password", "credential", "dpapi")): traits.append("steal")
    if CONTROL.search(v): traits.append("control")
    elif NET.search(v): traits.append("net")
    if any(w in v for w in ("run key", "currentversion\\run", "crontab", "launch", "startup", "start every")): traits.append("persist")
    packed = bool(any(w["check"] == "packing" for w in r["why"]) or (r.get("unlock") or {}).get("unlocked"))
    adv_key = "malware" if state_key in ("known", "unsafe") else "suspicious" if state_key == "careful" else "partial" if state_key == "partial" else "clean"
    return {"state": head[0], "safe": safe, "line": head[1], "score": score, "state_key": state_key, "adv_key": adv_key,
            "what": _what_it_is(r) if not safe else f"{r['label'].capitalize()}. malpeel found nothing that behaves like malware.",
            "missed": r.get("missed", []), "killed": (r.get("vmkill") or {}).get("kind", ""), "missed_text": [missed_text(m) for m in r.get("missed", [])],
            "what_base": base_key, "what_label": r["label"], "what_traits": traits, "packed": packed,
            "does": [t for _, t, _ in behaviors], "does_codes": [[c, e] for c, _, e in behaviors], "ran": bool(r.get("virtual")),
            "remove": advice(r)}


REPORTING = [       # checked 22 December 2026
    ("Worldwide", [("VirusTotal page for this file", "https://www.virustotal.com/gui/file"), ("MalwareBazaar (sign-in needed)", "https://bazaar.abuse.ch/upload/")]),
    ("United States", [("FBI IC3", "https://www.ic3.gov/"), ("CISA", "https://www.cisa.gov/report")]),
    ("United Kingdom", [("Report Fraud", "https://www.reportfraud.police.uk/")]),
    ("European Union", [("Europol: find your country", "https://www.europol.europa.eu/report-a-crime/report-cybercrime-online")]),
    ("Canada", [("Report Cybercrime and Fraud", "https://reportcyberandfraud.canada.ca/")]),
    ("Australia", [("ReportCyber", "https://www.cyber.gov.au/submit-a-report")]),
    ("New Zealand", [("NCSC", "https://www.ncsc.govt.nz/report/")]),
    ("India", [("National Cyber Crime Portal", "https://cybercrime.gov.in/")]),
    ("Anywhere else", [("Find your national team (FIRST)", "https://www.first.org/members/teams/")]),
]
def reporting_lines(sha=""):
    L = []
    for region, links in REPORTING:
        L.append(f"{region}:")
        L += [f"  {n}: {u}" + (f"/{sha}" if "virustotal" in u and sha else "") for n, u in links]
    return L


def report(r):
    """A readable incident-style report in Markdown."""
    flagged = [c for c in r["checks"] if c["state"] in ("bad", "warn")]
    t = tldr(r)
    L = [f"# File analysis: {md(r['name'])}", "", f"**{t['state']}.** {md(t['line'])} Risk score {r['score']} of 100.", "",
         "## In plain words", "", f"**What it is:** {md(t['what'])}", ""]
    if t["does"]:
        L += ["**What it does:**", ""] + [f"- {md(x)}" for x in t["does"]] + [""]
    if t["missed_text"]:
        L += ["**Not checked:**", ""] + [f"- {md(x)}" for x in t["missed_text"]] + [""]
    if r.get("hunt"): L += [f"**On your hunt list:** {md(', '.join(x for _, x in r['hunt']))}", ""]
    if r.get("private"): L += [f"**Holds private data:** {md(', '.join(f'{k} ({v})' for k, v in r['private'].items()))}. Check this before you share the file.", ""]
    L += ["**What to do:**", ""]
    for head, steps in t["remove"].items():
        L += [f"*{head}*", ""] + [f"{i}. {md(s)}" for i, s in enumerate(steps, 1)] + [""]
    import lab
    rep = r.get("lab") or lab.attach(r)
    L += ["---", "", "# For technical readers", ""] + (lab.to_md(rep, md, code) if rep else []) + ([x for t, L in r.get("details", []) for x in ["", f"### {md(t)}", "", "| | |", "|---|---|"] + [f"| {md(k)} | {md(v[:1500])} |" for k, v in L]] and ["", "## File details", ""] + [x for t, L in r.get("details", []) for x in ["", f"### {md(t)}", "", "| | |", "|---|---|"] + [f"| {md(k)} | {md(v[:1500])} |" for k, v in L]]) + ["", "# Evidence", "", "## Summary", ""]
    if r["family_matches"]:
        L += [f"Matches **{md(m['family'])}** ({m['strength']}). {md(m['about'])}" for m in r["family_matches"]]
    elif flagged:
        L += [f"{len(flagged)} checks raised a flag. The strongest reason: {md(r['why'][0]['reason'])}."]
    else:
        L += ["No check raised a flag. That does not prove the file is safe."]
    L += ["", "## What to do", ""]
    for head, steps in advice(r).items():
        L += [f"**{head}**", ""] + [f"{i}. {s}" for i, s in enumerate(steps, 1)] + [""]
    L += ["## Findings", "", "| Check | Result | Detail |", "|---|---|---|"]
    L += [f"| {c['check']} | {({'bad': 'Flagged', 'warn': 'Caution', 'clear': 'Clear', 'skipped': 'Skipped'})[c['state']]} | {md(c['detail'])} |" for c in r["checks"]]
    word = {"bad": "Unsafe", "warn": "Careful", "unknown": "Unknown", "known": "Known name", "info": "Info", "clear": "Good"}
    if r.get("vmkill"):
        L += ["", "## The VM was killed", "", f"{r['vmkill']['what']}. The task was killed successfully after the threat was detected. The VM was destroyed, and the rest of the scan finished normally."]
    if r.get("virtual"):
        L += ["", "## What happened in the virtual run", "", "The scripts ran in a sealed virtual machine with a virtual browser and Windows. Nothing real was contacted.", "", "| Rating | What | Detail |", "|---|---|---|"]
        L += [f"| {word[x['level']]} | {md(x['what'])} | {code(x['detail'].replace('http', 'hxxp'))} |" for x in r["virtual"]]
    if r.get("connections"):
        L += ["", "## Connections", "", "| Rating | Way | Address | Why |", "|---|---|---|---|"] + [f"| {word[c['level']]} | {c['way']} | {code(c['address'])} | {md(c['note'])}. {md(c['basis'])} |" for c in r["connections"]]
    if r.get("weak"):
        L += ["", "## Weak spots", "", "These help attackers break into a program. They don't mean it is malware.", "", "| Result | Protection or part | Meaning |", "|---|---|---|"] + [f"| {'Good' if w['state'] == 'clear' else 'Weak'} | {md(w['what'])} | {md(w['why'])} |" for w in r["weak"]]
    L += ["", "## Checklists in the style of the big three", "", "Answered by malpeel, not by these services.", ""]
    for svc, rows in service_checklists(r).items():
        L += [f"### {svc}", "", "| Item | Result |", "|---|---|"] + [f"| {x['item']} | {md(x['result'])} |" for x in rows] + [""]
    if r["forecast"]:
        L += ["", "## Where it would go", "", "Worked out without running the file. Text in a file shows what it could do, not proof that it does it.", "",
              "| Where | What | How we know |", "|---|---|---|"]
        L += [f"| {f['where']} | {code(f['what'])} | {md(f['basis'])} |" for f in r["forecast"]]
    if r["layers"]:
        L += ["", "## Layers", ""]

        def walk(ls, d=0):
            for x in ls:
                L.append("  " * d + f"- {md(x['how'])}: {x['real_type']}, {x['size']:,} bytes, {x['verdict'].lower()}. SHA-256 {x['sha256']}")
                walk(x["layers"], d + 1)
        walk(r["layers"])
    if r.get("rules"):
        L += ["", "## Expert rules that matched", ""] + [f"- **{md(x['rule'])}** (score {x['score']}, by {md(x['author'])}): {md(x['about'])}" for x in r["rules"]]
        L += ["", "Rules from Signature-Base, Detection Rule License 1.1, https://github.com/Neo23x0/signature-base"]
    if r.get("abilities"):
        L += ["", "## What its code can do", ""] + [f"- {md(f['name'])} ({md(f['group'])})" for f in r["abilities"]] + ["", "Found with Mandiant's capa rules, Apache License 2.0. Ordinary programs have many of these."]
    if r["attack"]:
        L += ["", "## MITRE ATT&CK techniques suggested", ""] + [f"- {a['id']} {a['name']} ({a['because']})" for a in r["attack"]]
    L += ["", "## Indicators", "", f"- SHA-256: {r['sha256']}", f"- SHA-1: {r['sha1']}", f"- MD5: {r['md5']}", f"- Size: {r['size']:,} bytes", f"- Type: {r['label']}"]
    if (r.get("pe") or r.get("native") or {}).get("imphash"):
        L.append(f"- Import hash: {r['pe']['imphash']}")
    L += [f"- {code(x)}" for v in r.get("iocs", {}).values() for x in v[:40]]
    u = r.get("unlock") or {}
    if u.get("calllog"):
        L += ["", "## Every call it made in the VM", "", f"{len(u['calllog'])} calls, in the order they happened. Calls repeated more than 50 times are listed 50 times.", "", "```"]
        L += [f"{i:>4}. {dll}!{name}" for i, (dll, name) in enumerate(u["calllog"], 1)] + ["```"]
    if r["score"] >= 30:
        L += ["", "## Report this malware", ""] + [f"- **{region}:** " + ", ".join(f"[{n}]({ur}{'/' + r['sha256'] if 'virustotal' in ur else ''})" for n, ur in links) for region, links in REPORTING]
    L += ["", "## Detection rule (YARA)", "", "```", yara_rule(r), "```", "", "## Limits", "",
          "This is an automated static scan, not a review by a human analyst. It can miss packed or encrypted malware and can flag legitimate programs. "
          "ATT&CK entries are suggestions based on what the file contains, not observed activity."]
    return "\n".join(L) + "\n"
