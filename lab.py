"""The lab report: every question a malware lab answers, in one fixed order.

Each line says how it is known. A question with no evidence stays empty, and the page prints "Not Identified".
Nothing here is guessed from what a kind of malware usually does. Nothing is run."""
import re

ORDER = ["id", "kind", "entry", "runs", "stays", "hides", "power", "looks", "data", "sends", "servers", "ports", "spread", "damage", "files", "registry", "marks", "crypto", "rules", "attack"]
TITLE = {"id": "Identification", "kind": "Type of malware", "entry": "How it gets you to open it", "runs": "What it runs", "stays": "How it starts again after a restart", "hides": "How it hides",
         "power": "How it gets more control", "looks": "What it looks up about the computer", "data": "Data it goes after", "sends": "Data it sends out", "servers": "Outside servers", "ports": "Ports and ways it talks",
         "spread": "Risk to other devices", "damage": "Damage it can do", "files": "Files it saves, opens or deletes", "registry": "Windows registry changes", "marks": "Names it marks the computer with (mutexes)",
         "crypto": "Encryption and encoding", "rules": "Detection rules that matched", "attack": "MITRE ATT&CK techniques"}
HOW = {"seen": "Seen on the VM", "code": "In its code", "text": "Written in the file", "list": "On a threat list", "doc": "Published research on this family", "rule": "Detection rule", "infer": "Worked out from the findings above", "file": "Read from the file"}
RANK = ["seen", "list", "doc", "rule", "code", "text", "infer", "file"]
NONE = "Not Identified"
MOST = 15

# What readable text in the file points to. (question, what it means, pattern)
HINTS = [(q, w, re.compile(p, re.I)) for q, w, p in [
    ("spread", "Copies itself or runs through hidden Windows shares", r"\\\\[\w.%{}*-]+\\(?:admin|ipc|c)\$"),
    ("spread", "Connects to or lists shared folders on the network", r"\bnet1?(?:\.exe)?\s+(?:use|view)\b"),
    ("spread", "Runs commands on other computers", r"\bpsexe(?:c|svc)\b|\bwmic\b[^\n]{0,40}/node:|\bwinrs\s+-|Invoke-Command\b[^\n]{0,60}-ComputerName|New-PSSession\b[^\n]{0,60}-ComputerName"),
    ("spread", "Mentions a hole that lets worms jump between Windows computers", r"eternal ?blue|\bms17[-_ ]?010\b|doublepulsar"),
    ("spread", "Prepares USB drives to start it", r"\bautorun\.inf\b"),
    ("spread", "Signs in to other machines with SSH without asking", r"StrictHostKeyChecking[= ]no"),
    ("spread", "Scans networks for other machines", r"\b(?:masscan|zmap)\b\s+-|\bnmap\b\s+-|/proc/net/arp|\barp(?:\.exe)?\s+-a\b"),
    ("spread", "Sends email through Outlook", r"Outlook\.Application"),
    ("damage", "Deletes Windows backups or restore points", r"vssadmin(?:\.exe)?\s+(?:delete|resize)|wbadmin(?:\.exe)?\s+delete|shadowcopy\s+delete|Win32_ShadowCopy|bcdedit[^\n]{0,60}(?:recoveryenabled|bootstatuspolicy)"),
    ("damage", "Holds a ransom message about encrypted files", r"(?:your|all)\s[^\n]{0,40}files[^\n]{0,40}\b(?:have been|are|were)\b[^\n]{0,20}encrypted|decrypt(?:ion)? (?:your files|key)[^\n]{0,80}(?:bitcoin|monero|pay|tor browser)"),
    ("damage", "Uses the computer to mine cryptocurrency", r"stratum\+(?:tcp|ssl)://|\bxmrig\b|\brandomx\b|\bminerd\b|\bcryptonight\b"),
    ("damage", "Writes straight to the disk, which can wipe it", r"\\\\\.\\PhysicalDrive\d|\bdd\s+if=/dev/(?:zero|u?random)\s+of=/dev/|\bmkfs\.\w+\s+/dev/|rm\s+-rf\s+(?:--no-preserve-root\s+)?/(?:\s|$|\*)"),
    ("damage", "Force-closes other programs", r"\btaskkill(?:\.exe)?\s[^\n]{0,40}/f\b|\bpkill\s+-9\b|\bkillall\s+-9\b"),
    ("damage", "Overloads websites or networks (denial of service)", r"\b(?:syn|udp|http|ack)[ _-]?flood\b|\bslowloris\b"),
    ("power", "Skips the Windows permission box", r"\bfodhelper(?:\.exe)?\b|\bcomputerdefaults\.exe\b|ms-settings\\shell\\open|Elevation:Administrator!new"),
    ("power", "Asks for administrator rights", r"-Verb\s+RunAs|\bwith administrator privileges\b|requireAdministrator|\bsudo\s+-S\b"),
    ("looks", "Looks up your internet address or rough location", r"(?:api\.ipify\.org|ipinfo\.io|ip-api\.com|icanhazip\.com|ifconfig\.me|checkip\.amazonaws\.com|ipapi\.co)"),
    ("looks", "Reads system details", r"\bsysteminfo(?:\.exe)?\b|\bwhoami\b\s*(?:/|\||$)|\bipconfig(?:\.exe)?\s+/all|system_profiler\s+SP|Win32_(?:ComputerSystem|OperatingSystem|Processor|VideoController)\b"),
    ("looks", "Checks which antivirus is installed", r"AntiVirusProduct\b|SecurityCenter2"),
    ("sends", "Can send data to a Telegram bot", r"api\.telegram\.org/bot"),
    ("sends", "Can send data to a Discord webhook", r"discord(?:app)?\.com/api/webhooks"),
]]
TEXTUAL = {"browser password files": ("data", "Browser passwords and logins"), "crypto wallet files": ("data", "Crypto wallets"), "chat, game or AI tool data": ("data", "Chat, game or AI tool logins"), "Mac keychain theft": ("data", "Mac keychain passwords"),
           "fake Mac password box": ("data", "Your Mac password, with a fake password box"), "server and cloud keys": ("data", "Server and cloud keys"), "browser data on Linux or Mac": ("data", "Browser data"),
           "scheduled task or autorun": ("stays", "Scheduled task or startup entry"), "startup entry on Linux or Mac": ("stays", "Startup entry"), "hides from the system with ld.so.preload": ("hides", "Hides itself from system tools"),
           "turns off or edits Defender": ("hides", "Turns off or edits Windows Defender"), "AMSI tampering target": ("hides", "Targets the Windows script scanner (AMSI)"), "virtual machine checks": ("hides", "Checks for a virtual machine"),
           "removes the Mac download warning": ("hides", "Removes the Mac download warning"), "hidden PowerShell": ("runs", "Hidden PowerShell"), "downloads and runs a script": ("runs", "Downloads and runs a script"), "reverse shell": ("ports", "Gives someone a remote command line (reverse shell)"),
           "crypto miner": ("damage", "Uses the computer to mine cryptocurrency"), "wipes disks or logs": ("damage", "Wipes disks or logs"), "ransomware wording or backup deletion": ("damage", "Ransom wording or backup deletion"), "UAC bypass object": ("power", "Skips the Windows permission box")}
CALLS = {"inject code into other programs": ("hides", "Can put its code inside another program"), "talk to the network": ("ports", "Can use the network"), "decrypt saved secrets": ("data", "Can unlock passwords saved in Windows"),
         "watch keys, screen or clipboard": ("data", "Can watch keys, the screen or the clipboard"), "change privileges or impersonate": ("power", "Can raise its own rights or act as another user"), "detect debuggers": ("hides", "Can notice that it is being studied"),
         "list other programs": ("looks", "Can list running programs"), "install services": ("stays", "Can install a Windows service"), "start programs": ("runs", "Can start other programs")}
# capa's rule folders -> question
CAPA = [("persistence", "stays"), ("anti-analysis", "hides"), ("host-interaction/process/inject", "hides"), ("host-interaction/service/create", "stays"), ("host-interaction/mutex", "marks"), ("collection", "data"), ("impact", "damage"), ("exploitation", "power"),
        ("host-interaction/session", "looks"), ("host-interaction/os/info", "looks"), ("host-interaction/uac", "power"), ("communication", "ports"), ("c2", "ports"), ("data-manipulation/encryption", "crypto"), ("data-manipulation/encoding", "crypto"),
        ("data-manipulation/hashing", "crypto"), ("lateral-movement", "spread"), ("load-code", "runs")]
SHARE_PORTS = {22: "SSH", 23: "Telnet", 135: "Windows remote calls", 139: "Windows file sharing", 445: "Windows file sharing", 3389: "Remote Desktop", 5555: "Android debugging", 5900: "VNC", 5985: "Windows remote management", 5986: "Windows remote management"}
USUAL = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "dns": 53}

# The kinds explained on the "Types of malware" page. (kind, words in names of families and rules)
KINDS = [("ransomware", r"ransom\w*|lockbit|wannacry|cryptolocker"), ("wiper", r"wiper"), ("webshell", r"web ?shell\w*"), ("rootkit", r"rootkit|bootkit"), ("banker", r"banker|banking"),
         ("stealer", r"\w*stealer\w*|infostealer|redline|lumma\w*|vidar|raccoon|stealc"), ("rat", r"rat|remote access|backdoor|cobalt ?strike|beacon|meterpreter|asyncrat|njrat|dcrat|remcos|quasar|nanocore|darkcomet|venomrat"), ("spyware", r"key ?log\w*|spyware|stalkerware|spy"),
         ("botnet", r"botnet|mirai|gafgyt|bashlite|ddos"), ("miner", r"miner|xmrig|coinminer|cryptominer"), ("worm", r"worm|usbworm"), ("loader", r"loader|dropper|downloader"), ("adware", r"adware|hijacker|pup|pua")]
KIND_NAME = {"ransomware": "Ransomware", "wiper": "Wiper", "webshell": "Web backdoor", "rootkit": "Rootkit", "banker": "Banking trojan", "stealer": "Password and crypto stealer", "rat": "Remote access trojan (backdoor)", "spyware": "Spyware or keylogger",
             "botnet": "Botnet", "miner": "Crypto miner", "worm": "Worm", "loader": "Loader or dropper", "adware": "Adware or browser hijacker", "clickfix": "Fake check that makes you paste a command", "phishing": "Fake sign-in page"}


SECRETS = [(n, re.compile(p, re.I)) for n, p in [("Opens crypto wallet files", r"wallet|exodus|electrum|nkbihfbeogaeaoehlefnkodbefgpgknn"), ("Opens saved browser passwords", r"Login Data|key4|logins\.json|Local State"), ("Opens browser cookies (your sign-ins)", r"cookies"),
           ("Opens SSH keys", r"\.ssh|id_rsa"), ("Opens Telegram logins", r"tdata"), ("Opens email data", r"outlook"), ("Opens browser storage", r"leveldb"), ("Reads the clipboard", r"clipboard")]]


def everything(r, where=""):
    yield r, where
    for x in r.get("layers", []) + r.get("contents", []):
        n = x.get("how") or x.get("name", "")
        yield from everything(x, (where + " > " if where else "") + n[:60])


def hints(strings, clean):
    """Runs once per file while its text is at hand. Keeps the matching piece of text as proof."""
    out = []
    for q, what, rx in HINTS:
        for s in strings:
            m = rx.search(s[:20000])
            if m:
                a = max(0, m.start() - 20)
                out.append([q, what, clean(s[a:m.end() + 60].strip())[:140]])
                break
    return out


def words(t):
    return " " + re.sub(r"[^a-z0-9]+", " ", re.sub(r"([a-z])([A-Z])", r"\1 \2", t).lower()) + " "


def host_port(address):
    a = address.replace("[.]", ".").replace("hxxp", "http").replace("wxs://", "ws://")
    m = re.match(r"(?i)(?:([a-z][a-z0-9+.-]*)://)?([^/\s?#]+)", a)
    if not m:
        return "", "", 0
    way, host = (m.group(1) or "").lower(), m.group(2).split("@")[-1]
    p = re.fullmatch(r"(\[[^\]]+\]|[^:]+):(\d{1,5})", host)
    return way, (p.group(1) if p else host), (int(p.group(2)) if p and 0 < int(p.group(2)) < 65536 else 0)


def private(host):
    import ipaddress, virtual
    try:
        return virtual.at_home(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return False


def kinds(r, rows):
    """Which kinds of malware the evidence supports, each with its reason. Empty when nothing clearly points to one."""
    if r["score"] < 30:
        return []
    out = {}

    def add(k, why, how):
        out.setdefault(k, (why, how))
    for m in r["family_matches"]:
        t = words(m["family"] + " " + m["about"])
        for k, rx in KINDS:
            if re.search(rf"(?<= )(?:{rx})(?= )", t):
                add(k, f"Matches {m['family']}", "list")
    for x, _ in everything(r):
        for y in x.get("rules", []):
            t = words(y["rule"] + " " + y["about"])
            for k, rx in KINDS:
                if y["score"] >= 60 and (re.search(rf"(?<= )(?:{rx})(?= )", t)):
                    add(k, f"Expert rule {y['rule']}", "rule")
    strong = lambda q, *words_: next((x for x in rows[q] if x["how"] == "seen" and any(w in x["what"].lower() for w in words_)), None)
    any_ = lambda q, *words_: next((x for x in rows[q] if any(w in x["what"].lower() for w in words_)), None)
    if (h := strong("data", "wallet", "browser passwords", "cookies", "unlocks passwords", "keychain", "telegram")) or (h := any_("data", "fake password box")):
        add("stealer", h["what"], h["how"])
    if (h := strong("ports", "waits for others")) or (h := any_("ports", "reverse shell")):
        add("rat", h["what"], h["how"])
    if (h := any_("damage", "ransom message")):
        add("ransomware", h["what"], h["how"])
    if (h := any_("damage", "mine cryptocurrency")):
        add("miner", h["what"], h["how"])
    if any(v["kind"] == "clipboard" and v["level"] == "bad" for x, _ in everything(r) for v in x.get("virtual", [])):
        add("clickfix", "It secretly put a command on the clipboard", "seen")
    if r["real_type"] in ("script", "html") and any(re.search(r"(?i)phish|password (?:box|field|form)|sign-?in (?:page|form)|login (?:page|form)", w["reason"]) for w in r["why"]):
        add("phishing", next(w["reason"] for w in r["why"] if re.search(r"(?i)phish|password (?:box|field|form)|sign-?in (?:page|form)|login (?:page|form)", w["reason"])), "file")
    return [{"kind": k, "why": w, "how": h} for k, (w, h) in out.items()][:4]


def build(r):
    rows = {q: [] for q in ORDER}

    def add(q, what, detail="", how="file", level="info", src=""):
        what, detail = str(what)[:200], str(detail)[:300]
        k = (what.lower(), detail.lower())
        for x in rows[q]:
            if (x["what"].lower(), x["detail"].lower()) == k:
                if RANK.index(how) < RANK.index(x["how"]):
                    x["how"] = how
                return
        rows[q].append({"what": what, "detail": detail, "how": how, "level": level, "src": src[:120]})

    top = r.get("pe") or r.get("native") or {}
    add("id", "Name", r["name"]); add("id", "Type", r["label"]); add("id", "Size", f"{r['size']:,} bytes")
    add("id", "SHA-256", r["sha256"]); add("id", "SHA-1", r["sha1"]); add("id", "MD5", r["md5"])
    if top.get("imphash"): add("id", "Import hash", top["imphash"])
    if r.get("tlsh"): add("id", "TLSH", r["tlsh"])
    if r.get("ssdeep"): add("id", "ssdeep", r["ssdeep"])
    if r.get("telfhash"): add("id", "telfhash", r["telfhash"])
    if r.get("permhash"): add("id", "permhash", r["permhash"])
    if top.get("built"): add("id", "Built", top["built"][:19].replace("T", " ") + " (the maker can fake this)")
    made = [f["name"].replace("compiled with ", "").replace("compiled from ", "") for x, _ in list(everything(r))[:1] for f in x.get("abilities", []) if f["group"].startswith("compiler")]
    if made: add("id", "Made with", ", ".join(made))
    if (r.get("pe") or {}).get("has_signature_block") or r.get("signed_by"): add("id", "Really signed by", r.get("signed_by") or "Not proven. See File details")
    names = [m["family"] for m in r["family_matches"]]
    add("id", "Known name", ", ".join(names[:4]) if names else NONE, "list" if names else "file")
    claims = (r.get("pe") or {}).get("claims_to_be") or {}
    if claims: add("id", "Says it is", ", ".join(dict.fromkeys(str(claims[k]) for k in ("ProductName", "FileDescription", "CompanyName") if claims.get(k))) or NONE)
    for k, v in r["facts"]:
        if k in ("Packed with", "Signature", ".NET", "Language", "Made with"): add("id", k, v)

    for x, src in everything(r):
        for v in x.get("virtual", []):
            k, d, lv = v["kind"], v["detail"], v["level"]
            q = {"command": "runs", "node-command": "runs", "worker": "runs", "unpacks": "runs", "clipboard": "entry", "popup": "entry", "asks": "entry", "goes": None, "connect": None, "sends": "sends", "registry": "registry", "startup": "stays",
                 "file": "files", "download": "files", "builds": "files", "deletes": "files", "waits": "hides", "checks": "hides", "patches": "hides", "direct": "hides", "listens": "ports", "wallet": "data", "marks": "marks"}.get(k, "")
            w = v["what"]
            if k == "calls":
                t = d.lower()
                q = "hides" if "another program" in t and "stops" not in t else "damage" if "stops another" in t else "data" if re.search(r"password|keyboard|screenshot|clipboard", t) else "power" if "more power" in t else "stays" if "service" in t else "looks" if "running programs" in t else "ports" if "asks the server" in t else ""
                w, d = d, ""
            elif k == "reads":
                q = "data" if lv in ("bad", "warn") else "files"
                w = next((n for n, rx in SECRETS if rx.search(d)), "Opens a private file") if q == "data" else "Opens a file"
            elif k == "marks":
                w, d = d, ""
            if k == "registry" and re.search(r"(?i)currentversion\\run|\\winlogon\\|\\services\\", d):
                add("stays", "Startup entry in the registry", d, "seen", "warn", src)
            if k in ("command", "node-command"):
                for hq, hw, rx in HINTS:
                    if rx.search(d): add(hq, hw, d, "seen", "bad", src)
                if re.search(r"(?i)schtasks[^\n]*/create|currentversion\\run|\bcrontab\b|\blaunchctl\b|\bsc(?:\.exe)?\s+create\b", d): add("stays", "Sets up a task or startup entry with a command", d, "seen", "bad", src)
                if re.search(r"(?i)mppreference|disablerealtimemonitoring|\bnetsh\b[^\n]*firewall|sc(?:\.exe)?\s+(?:stop|delete)\s+windefend", d): add("hides", "Weakens Windows security with a command", d, "seen", "bad", src)
            if q: add(q, w, d.replace("http", "hxxp"), "seen", lv, src)
        if x["real_type"] == "text":
            continue                         # a note about malware is not malware
        for q, w, proof in x.get("hints", []):
            add(q, w, proof.replace("http", "hxxp"), "text", "warn", src)
        for t in x.get("text_findings", []):
            if t["what"] in TEXTUAL:
                q, w = TEXTUAL[t["what"]]
                add(q, w, t["examples"][0] if t["examples"] else "", "text", "warn", src)
        b = x.get("pe") or x.get("native") or {}
        for g, api in (b.get("abilities") or {}).items():
            if g in CALLS and set(api) - {"SetThreadContext"}:
                add(CALLS[g][0], CALLS[g][1], ", ".join(api[:5]), "code", "info", src)
        if x["real_type"] == "exe":
            have = {n for v in ((x.get("pe") or {}).get("imports") or {}).values() for n in v}
            if (h := sorted(n for n in have if re.match(r"(?:WNet(?:AddConnection|OpenEnum|EnumResource)|NetShareEnum|NetServerEnum|NetScheduleJobAdd)", n))):
                add("spread", "Can list or connect to shared folders and other computers", ", ".join(h[:5]), "code", "warn", src)
        for f in x.get("abilities", []):
            g = f["group"]
            q = "spread" if re.search(r"(?i)network share|removable|lateral|remote (?:service|scheduled)", f["name"]) else next((q for p, q in CAPA if g.startswith(p)), "")
            if q: add(q, f["name"][:1].upper() + f["name"][1:], f"at {f['where'][0]}" if f.get("where") else "", "code", "info", src)
        for y in x.get("rules", []): add("rules", y["rule"], y["about"], "rule", "bad", src)
        for y in x.get("sigma", []): add("rules", y["title"], "Behavior rule by " + y["author"], "rule", "bad" if y["level"] in ("critical", "high") else "warn", src)
        for y in x.get("network", []): add("rules", y["title"], "Network rule %d by Emerging Threats, matched on %s" % (y["id"], y["saw"].replace("http", "hxxp").replace(".", "[.]")), "rule", "bad" if y["level"] == "high" else "warn", src)
        for q in x.get("requests", []):
            if q.get("agent"): add("ports", "Calls itself (browser name)", q["agent"], "seen", "info", src)
            if q.get("method"): add("ports", f"Web request ({q['method']})", q["url"].replace("http", "hxxp").replace(".", "[.]"), "seen", "info", src)
        for w in x["why"]:
            if w["check"] in ("disguise", "document", "email"): add("entry", w["reason"], "", "file", "warn", src)
            elif w["check"] == "packing": add("hides", w["reason"], "", "file", "warn", src)
            elif w["check"] == "hidden" and w["reason"][:1].isdigit(): add("hides", w["reason"], "", "file", "warn", src)
    for m in r["family_matches"]:
        for where, what in m.get("behavior", []):
            q = {"Network": "servers", "Startup": "stays", "Data it takes": "data", "Files and folders": "files", "Registry": "registry", "Commands it could run": "runs"}.get(where)
            if q: add(q, f"Documented for {m['family']}", what, "doc", "warn")

    usual, met = 0, set()
    for c in sorted(r.get("connections", []), key=lambda c: not c["basis"].startswith("Seen while")):     # what was seen comes first, so plain text can't repeat it
        ran = c["basis"].startswith("Seen while")
        if c["way"] == "In":
            add("ports", "Can wait for incoming connections" + ("" if any(x["what"].startswith("Waits for others") for x in rows["ports"]) else ". The port was not seen"), "", "code", "warn"); continue
        way, host, port = host_port(c["address"])
        if not host:
            continue
        lan = private(host)
        if not ran and (host, port) in met or not ran and not port and any(h == host for h, _ in met):
            continue
        met.add((host, port or USUAL.get(way, 0)))
        if c["level"] == "known" and not ran and not lan:
            usual += 1; continue
        how, src = "seen" if ran else "text", c["basis"].partition(", inside ")[2]
        if c["level"] == "bad" and "list" in c["note"].lower(): how = "seen" if ran else "list"
        if not lan and c["note"] not in ("This computer itself", "The page itself", "Made inside the page itself"):
            add("servers", c["address"], c["note"], how, c["level"], src)
        if port:
            add("ports", f"Port {port}" + (f" ({SHARE_PORTS[port]})" if port in SHARE_PORTS else ""), c["address"], "seen" if ran else "text", "warn" if c["level"] in ("bad", "warn") or port in SHARE_PORTS else "info", src)
        elif ran and way in USUAL and way != "dns":
            add("ports", f"Port {USUAL[way]} (the standard one for {way})", c["address"], "seen", "info", src)
        elif ran and way == "dns":
            add("ports", "Looks up an address by name (DNS, port 53)", c["address"], "seen", "info", src)
        if lan:
            add("spread", "Contacts a device inside the home or office network" if ran else "Holds the address of a device inside a home or office network", c["address"], "seen" if ran else "text", "bad" if ran else "info", src)
        elif ran and port in SHARE_PORTS:
            add("spread", f"Uses a port made for reaching other computers ({SHARE_PORTS[port]})", c["address"], "seen", "bad", src)
    for a in r["attack"]:
        add("attack", f"{a['id']} {a['name']}", "Because of: " + a["because"], "infer", "info")

    for k in (found := kinds(r, rows)):
        add("kind", KIND_NAME[k["kind"]], k["why"], k["how"], "bad")
    lv = {"bad": 0, "warn": 1}
    blocks = []
    for q in ORDER:
        L = rows[q] if q in ("id", "kind") else sorted(rows[q], key=lambda x: (lv.get(x["level"], 2), RANK.index(x["how"])))
        blocks.append({"id": q, "title": TITLE[q], "rows": L[:40], "more": max(0, len(L) - 40)})
    kill, u = r.get("vmkill"), [x.get("unlock") or {} for x, _ in everything(r)]
    ran = any("virtual" in x for x, _ in everything(r))
    exam = {"ran": ran, "calls": sum(len(x.get("calllog", [])) for x in u), "killed": (kill or {}).get("what", ""), "parts": sum(1 for _ in everything(r)), "missed": len(r.get("missed", [])),
            "engines": [sum(e["state"] in ("bad", "warn") for e in r.get("engines", [])), sum(e["state"] != "skipped" for e in r.get("engines", []))], "usual": usual}
    return {"blocks": blocks, "kinds": found, "exam": exam, "glance": glance(r, rows, found)}


def attach(r):
    """Adds the report to a finished scan. If it ever fails, the scan itself still stands and says so."""
    try:
        r["lab"] = build(r)
    except Exception as e:
        r["lab"] = None
        r["notes"].append(f"The lab report could not be written: {type(e).__name__}")
    return r["lab"]


def glance(r, rows, found):
    """The six answers people ask first. An empty list means Not Identified."""
    def short(q, pick=lambda x: x["what"], ok=lambda x: True):
        L = list(dict.fromkeys(pick(x) for x in rows[q] if ok(x)))
        return {"list": L[:3], "more": max(0, len(L) - 3)}
    real = lambda x: x["how"] != "code" or x["level"] in ("bad", "warn")
    return [["kind", {"list": [k["kind"] for k in found], "more": 0}], ["data", short("data", ok=real)],
            ["servers", short("servers", ok=lambda x: x["how"] != "text" or x["level"] in ("bad", "warn", "unknown"))],
            ["ports", short("ports", ok=lambda x: x["what"].startswith(("Port ", "Waits for others", "Gives someone")), pick=lambda x: x["what"] if x["what"] != "Waits for others to connect in" else f"Waits on {x['detail']}")],
            ["spread", short("spread", ok=lambda x: x["level"] in ("bad", "warn"))], ["stays", short("stays", ok=real)]]


def to_text(lab):
    L = ["LAB REPORT", f'"{NONE}" means no evidence was found. It does not mean the file can\'t do it.']
    for i, b in enumerate(lab["blocks"], 1):
        L += ["", f"{i}. {b['title']}"] + ([f"   {x['what']}" + (f": {x['detail'][:140]}" if x["detail"] else "") + ("" if x["how"] == "file" else f"  [{HOW[x['how']]}]") for x in b["rows"][:12]] or [f"   {NONE}"])
        if len(b["rows"]) > 12: L.append(f"   {len(b['rows']) - 12 + b['more']} more in the saved report")
    return L


def to_md(lab, md, code):
    """The report as Markdown, for the saved file."""
    e = lab["exam"]
    L = ["## Lab report", "", f'"{NONE}" means malpeel found no evidence for it. It does not mean the file can\'t do it.', "",
         "| Examination | |", "|---|---|", f"| Run on the VM | {'Yes' if e['ran'] else 'No. It was read, not run'} |", f"| Calls recorded | {e['calls']:,} |" if e["calls"] else f"| Calls recorded | {NONE} |",
         f"| Files examined | {e['parts']:,} |", f"| Engines that flagged it | {e['engines'][0]} of {e['engines'][1]} |", f"| Stopped by the VM guard | {md(e['killed']) or 'No'} |", f"| Parts that could not be checked | {e['missed']} |"]
    for i, b in enumerate(lab["blocks"], 1):
        L += ["", f"### {i}. {b['title']}", ""]
        if not b["rows"]:
            L.append(NONE); continue
        L += ["| Finding | Detail | How we know |", "|---|---|---|"]
        L += [f"| {md(x['what'])} | {code(x['detail']) if x['detail'] else ''} | {HOW[x['how']]}{', inside ' + md(x['src']) if x['src'] else ''} |" for x in b["rows"]]
        if b["more"]: L.append(f"\n{b['more']} more not listed.")
    if e["usual"]: L += ["", f"{e['usual']} addresses of well-known companies were left out of the server list. They are under Connections."]
    return L
