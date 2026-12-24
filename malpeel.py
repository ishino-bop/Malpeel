#!/usr/bin/env python3
"""malpeel: take a suspicious file apart WITHOUT running it.

Static analysis only. This program never executes, loads or uploads a sample,
and contains no network code. It reads bytes and writes reports.
"""
import argparse, collections, datetime, hashlib, io, json, math, os, re
import sys, zipfile, zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
MAX_FILE = 300 * 1024 * 1024      # refuse bigger inputs
MAX_MEMBER = 100 * 1024 * 1024    # per file inside a zip
MAX_TOTAL = 400 * 1024 * 1024     # per zip, unpacked (zip-bomb guard)
MAX_MEMBERS = 500
MAX_DEPTH = 6
MAX_WORK = 1500                   # files opened in one scan, however they are nested
WORK = {"files": 0, "bytes": 0, "vouched": []}

MAGIC = [(b"MZ", "exe"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
         (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
         (b"\x7fELF", "elf"), (b"%PDF", "pdf"), (b"\x1f\x8b", "gzip"),
         (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
         (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"L\0\0\0\x01\x14\x02\0", "lnk")]
PROGRAMS = ("exe", "elf", "macho")
ZIPS = ("zip", "apk", "jar", "extension")
HARMLESS_EXT = set("zip 7z rar iso z64 n64 sfc smc gb gba nds nes cia nsp xci pdf jpg jpeg png gif webp doc docx xls xlsx ppt pptx txt md mp3 mp4 wav avi mkv csv json html htm log".split())
PROGRAM_EXT = {"exe", "dll", "scr", "sys", "com", "cpl", "ocx", "pyd", "efi", "mui", "drv", "ax",
               "node", "vst3", "8bf", "acm", "tsp", "ime", "winmd", "rll", "bpl"}      # add-ons for other programs are ordinary Windows libraries too

# Imported Windows functions grouped by what they let a program do.
APIS = {
    "inject code into other programs": ["WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtMapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "VirtualAllocEx",
        "RtlCreateUserThread", "NtWriteVirtualMemory"],
    "talk to the network": ["InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW",
        "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
        "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "WSAConnect", "WSASocketW", "getaddrinfo",
        "DnsQuery_A", "DnsQuery_W"],
    "decrypt saved secrets": ["CryptUnprotectData", "NCryptDecrypt", "CredEnumerateA", "CredEnumerateW",
        "CredReadA", "CredReadW"],
    "watch keys, screen or clipboard": ["SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
        "GetKeyboardState", "RegisterRawInputDevices", "BitBlt", "GetClipboardData"],
    "change privileges or impersonate": ["AdjustTokenPrivileges", "ImpersonateLoggedOnUser",
        "DuplicateTokenEx", "CreateProcessWithTokenW", "CreateProcessAsUserW", "SetThreadToken"],
    "detect debuggers": ["CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread"],
    "list other programs": ["CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "Process32Next",
        "Process32NextW", "EnumProcesses"],
    "install services": ["CreateServiceA", "CreateServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW"],
    "start programs": ["CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "WinExec"],
}
WEIGHT = {"inject code into other programs": 15, "decrypt saved secrets": 15,
          "watch keys, screen or clipboard": 5, "install services": 5,
          "change privileges or impersonate": 5, "talk to the network": 3,
          "detect debuggers": 3, "list other programs": 3, "start programs": 0}
API_GROUP = {a: g for g, names in APIS.items() for a in names}

# Text patterns: (what it suggests, regex, points)
TEXT = [
    ("turns off or edits Defender", r"Add-MpPreference|Set-MpPreference|DisableRealtimeMonitoring|ExclusionPath", 25),
    ("hidden PowerShell", r"-WindowStyle\s+Hidden|-ExecutionPolicy\s+Bypass|-EncodedCommand|FromBase64String", 15),
    ("scheduled task or autorun", r"schtasks(\.exe)?\s+/create|CurrentVersion\\Run\b", 15),
    ("UAC bypass object", r"3E5FC7F9-9A51-4367-9063-A120244FBEC7|Elevation:Administrator!new", 25),
    ("AMSI tampering target", r"AmsiScanBuffer", 15),
    ("browser password files", r"\\Login Data|\\Local State|logins\.json|key4\.db|os_crypt", 20),
    ("crypto wallet files", r"wallet\.dat|\\Exodus\\|\\Electrum\\|nkbihfbeogaeaoehlefnkodbefgpgknn", 20),
    ("chat, game or AI tool data", r"\\tdata\b|\\Steam\\config|discord\\Local Storage|\\\.claude\b|\\\.codex\b|\\\.gemini\b", 15),
    ("virtual machine checks", r"VBoxGuest|VBoxService|vmtoolsd|VMwareVMware|SbieDll|VBoxHook", 10),
    ("downloads and runs a script", r"(?:curl|wget)\b[^|;\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", 25),
    ("reverse shell", r"/dev/tcp/\d|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bbash\s+-i\s+[>&]", 60),
    ("startup entry on Linux or Mac", r"crontab\s+-(?!l)|/etc/cron\.|/etc/systemd/system/|Library/Launch(?:Agents|Daemons)/|launchctl\s+(?:load|bootstrap)", 12),
    ("hides from the system with ld.so.preload", r"/etc/ld\.so\.preload", 25),
    ("fake Mac password box", r"display dialog[^\n]{0,300}hidden answer|dscl\s+\S*\s*-?authonly|-authonly\b", 45),
    ("Mac keychain theft", r"security\s+(?:find-internet-password|dump-keychain|unlock-keychain)|find-generic-password[^\n]{0,120}(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|Safe Storage)|login\.keychain-db", 25),
    ("removes the Mac download warning", r"xattr\s+-\w*[dc]\w*\s[^\n]{0,80}|spctl\s+--master-disable|com\.apple\.quarantine", 15),
    ("crypto miner", r"stratum\+(?:tcp|ssl)://|\bxmrig\b|--donate-level", 40),
    ("server and cloud keys", r"\.ssh/(?:id_|authorized_keys)|\.aws/credentials|\.kube/config|\.docker/config\.json", 20),
    ("browser data on Linux or Mac", r"Application Support/(?:Google/Chrome|Firefox|BraveSoftware|Microsoft Edge)|\.mozilla/firefox|\.config/(?:google-chrome|chromium)", 20),
    ("wipes disks or logs", r"\brm\s+-\w*r\w*\s+(?:--no-preserve-root\s+)?/(?:\s|\*|var/log)|dd\s+if=/dev/(?:zero|u?random)\s+of=/dev/(?:sd|nvme|disk|mmcblk)|\bHISTFILE=/dev/null|unset HISTFILE", 25),
    ("ransomware wording or backup deletion", r"vssadmin(\.exe)?\s+delete\s+shadows|your files (have been|are) encrypted", 40),
]
SOFT = {"packing", "abilities", "structure"}
WEAK = ("hidden PowerShell", "scheduled task or autorun", "virtual machine checks", "startup entry on Linux or Mac", "server and cloud keys", "removes the Mac download warning", "wipes disks or logs", "AMSI tampering target", "downloads and runs a script")      # admin tools say these too
CHECKS = [("hash", "Known malware hash"), ("family", "Malware family markers"), ("rules", "Expert detection rules"), ("sigma", "Behavior rules"), ("network", "Network attack rules"), ("similar", "Near-copy of known malware"), ("clam", "ClamAV antivirus"), ("servers", "Known attack servers"), ("disguise", "Disguised as something else"),
          ("driver", "Drivers attackers abuse"), ("abilities", "Risky abilities"), ("text", "Suspicious text"), ("packing", "Packed or encrypted parts"),
          ("script", "Script behavior"), ("document", "Document tricks"), ("virtual", "Virtual run"), ("app", "App permissions"), ("email", "Email tricks"),
          ("hidden", "Programs hidden inside"), ("structure", "Program structure"), ("cert", "Signature"), ("archive", "Files inside the archive")]
TEXT = [(n, re.compile(p, re.I), w) for n, p, w in TEXT]
TLD = "com|net|org|io|cc|cv|to|ru|cn|xyz|top|sbs|je|info|biz|site|online|pro|me|co|tk|su|pw|click|shop|app|dev|gg|in|de|uk|lol|icu"
RE_URL = re.compile(r"(?:https?|ftp|wss?)://[^\s\"'<>\\^`{|}]{4,300}", re.I)
RE_IP = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{2,5}))?(?![\d.])")
RE_DOM = re.compile(r"(?<![\w.@-])((?:[a-z0-9][a-z0-9-]{1,62}\.){1,4}(?:%s))(?![\w.-])" % TLD, re.I)


def clean(s):
    """Make sample text safe to print: no terminal escapes, no odd unicode."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in s)


def defang(s):
    return clean(s).replace("http", "hxxp").replace("ws://", "wxs://").replace(".", "[.]")


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def kind_of(data):
    for magic, k in MAGIC:
        if data.startswith(magic):
            return k
    if data[:2] == b"#!":
        return "script"
    head = data[:4096]
    if head and all(c in b"\t\r\n\f" or 32 <= c < 256 and c != 127 for c in head):
        return "text"
    return "unknown"


def get_strings(data, minlen=5, limit=400_000):
    out = {}
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, data):
        out.setdefault(m.group()[:2000].decode("ascii"), m.start())
        if len(out) >= limit:
            break
    for m in re.finditer(rb"(?:[\x20-\x7e]\0){%d,}" % minlen, data):
        out.setdefault(m.group()[:4000].decode("utf-16-le"), m.start())
        if len(out) >= limit * 2:
            break
    return out


def find_iocs(strings, own_versions=()):
    urls, ips, doms = set(), set(), set()
    for s in strings:
        urls.update(RE_URL.findall(s))
        for ip, port in RE_IP.findall(s):
            parts = [int(x) for x in ip.split(".")]
            if max(parts) > 255 or parts[0] in (0, 127) or parts[0] >= 224 or ip in own_versions:
                continue
            if parts[0] < 11 and max(parts[1:]) < 10 and not port:   # 6.0.0.0 is a version number
                continue
            ips.add(ip + (":" + port if port else ""))
        doms.update(d.lower() for d in RE_DOM.findall(s))
    return {"urls": sorted(urls)[:200], "ips": sorted(ips)[:200], "domains": sorted(doms)[:200]}


def page_code(t):
    """The lines of a web page that can run: its scripts and its click handlers. Walks the page once, so no page can slow it down."""
    low, at, out = t.lower(), 0, []
    while len(out) < 200_000 and (a := low.find("<script", at)) >= 0:
        b = low.find("</script", a)
        b = len(t) if b < 0 else b
        out += [x for x in t[a:b].splitlines() if x.strip()]
        at = b + 8
    return out + [m[1] or m[2] for m in re.finditer(r"""\bon[a-z]{3,20}\s?=\s?(?:"([^"]{8,5000})"|'([^']{8,5000})')""", low)][:5000]


def hidden_programs(data):
    """Find other programs stored inside this one, plain or single-byte XOR'd."""
    text = b"This program cannot be run in DOS mode"
    found = []
    for key in range(256):
        needle = bytes(c ^ key for c in text)
        pos = data.find(needle)
        while pos != -1 and len(found) < 20:
            start = data.rfind(bytes((0x4D ^ key, 0x5A ^ key)), max(0, pos - 512), pos)
            if start > 0:
                found.append({"offset": start, "xor_key": key})
            pos = data.find(needle, pos + 1)
    return found


def signature(pe, data):
    """Names in a Windows signature, and whether the file still matches it. Does NOT prove the signer is genuine."""
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    blob = data[d.VirtualAddress:d.VirtualAddress + d.Size]
    chk = pe.OPTIONAL_HEADER.get_file_offset() + 64
    ent = d.get_file_offset()
    end = d.VirtualAddress if len(blob) > 8 else len(data)
    body = data[:chk] + data[chk + 4:ent] + data[ent + 8:end]
    after = data[d.VirtualAddress + d.Size:] if len(blob) > 8 else b""
    body += after + b"\0" * (-(end + len(after)) % 8 if len(blob) > 8 else 0)
    h = {n: hashlib.new(n, body).digest() for n in ("sha256", "sha1", "sha384", "sha512", "md5")}
    if len(blob) <= 8:
        return h["sha256"].hex(), {}
    names = []
    for m in re.finditer(rb"\x06\x03\x55\x04\x03[\x0c\x13\x16\x14](.)", blob, re.S):
        n = clean(blob[m.end():m.end() + m.group(1)[0]].decode("utf-8", "replace"))
        if n not in names:
            names.append(n)
    issuers = [n for n in names if re.search(r"(?i)\bCA\b|\broot\b|time.?stamp|certificat|\bPCA\b|signing \d|TSA", n)]
    return h["sha256"].hex(), {"names": ([n for n in names if n not in issuers] or names)[:6], "intact": any(x in blob for x in h.values())}


def look_at_pe(data):
    import pefile
    r = {}
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY[x] for x in (
        "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_RESOURCE",
        "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT")])
    r["cpu"] = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
    r["is_dll"] = bool(pe.is_dll())
    try:
        r["built"] = datetime.datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp, datetime.timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        r["built"] = "invalid"
    r["imphash"] = pe.get_imphash()
    try:
        r["richhash"] = pe.get_rich_header_hash() or ""
    except Exception:
        r["richhash"] = ""
    r["dotnet"] = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
    r["has_signature_block"] = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
    r["authentihash"], r["signature"] = signature(pe, data)
    r["sections"] = [{"name": clean(s.Name.rstrip(b"\0").decode("latin-1")), "size": s.SizeOfRawData,
                      "entropy": round(entropy(s.get_data()), 2), "md5": hashlib.md5(s.get_data(), usedforsecurity=False).hexdigest(), "runs": bool(s.Characteristics & 0x20000000),
                      "writable_and_executable": bool(s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000)}
                     for s in pe.sections]
    entries = list(getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])) + list(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []))
    r["imports"] = {clean(e.dll.decode("latin-1")): [clean(i.name.decode("latin-1")) if i.name else f"#{i.ordinal}"
                    for i in e.imports] for e in entries if e.dll}
    r["exports"] = [clean(x.name.decode("latin-1")) if x.name else f"#{x.ordinal}" for x in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])][:2000]
    names = {n for v in r["imports"].values() for n in v}
    r["abilities"] = {g: hit for g, a in APIS.items() if (hit := sorted(names & set(a)))}
    off = pe.get_overlay_data_start_offset()
    if off is not None:
        sig = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        end = sig.VirtualAddress if sig.Size and sig.VirtualAddress >= off else len(data)
        if end > off:
            r["extra_data_at_end"] = {"offset": off, "size": end - off, "entropy": round(entropy(data[off:end]), 2)}
    res = []

    def walk(d, path):
        for e in d.entries:
            label = clean(str(e.name)) if e.name else str(e.id)
            if hasattr(e, "directory"):
                walk(e.directory, path + [label])
            elif len(res) < 200:
                blob = pe.get_data(e.data.struct.OffsetToData, e.data.struct.Size)
                if path[:1] == ["3"] and "icon" not in r: r["icon"] = hashlib.md5(blob, usedforsecurity=False).hexdigest()
                res.append({"path": "/".join(path + [label]), "size": len(blob), "entropy": round(entropy(blob), 2)})
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        walk(pe.DIRECTORY_ENTRY_RESOURCE, [])
    r["resources"] = sorted(res, key=lambda x: -x["size"])[:25]
    info = {}
    for block in getattr(pe, "FileInfo", None) or []:
        for item in block:
            for table in getattr(item, "StringTable", []):
                info.update({clean(k.decode("latin-1")): clean(v.decode("latin-1")) for k, v in table.entries.items()})
    r["claims_to_be"] = info
    r["entry_point"] = hex(pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    return r


def check_list(r, exact):
    """One line per check, VirusTotal style."""
    import engines
    k = r["real_type"]
    exe, zipped = k in PROGRAMS, "contents" in r
    applies = {"abilities": exe, "packing": exe, "hidden": k == "exe" or bool(r["layers"]), "structure": k not in ("text", "script"),
               "script": k == "script", "document": k in ("office", "ole", "rtf", "pdf", "lnk", "html"), "email": k == "email", "virtual": "virtual" in r, "app": k in ("apk", "extension", "crx"), "rules": engines.RULES is not None, "sigma": bool(r.get("sigma")) or "virtual" in r or k == "script", "similar": bool(DB.get("similar") or DB.get("imphash")) and exe, "clam": r.get("clamav") is not None,
               "cert": bool((r.get("pe") or {}).get("has_signature_block")) or "signed_by" in r, "network": bool(r.get("requests")) and "network" in r, "driver": k == "exe" and bool(DB["hashes"]), "archive": zipped, "text": "iocs" in r, "servers": "iocs" in r and bool(DB["addresses"])}
    out = []
    for key, name in CHECKS:
        hits = [w for w in r["why"] if w["check"] == key]
        pts = sum(w["points"] for w in hits)
        if key == "hash":
            state, detail = ("bad", "Exact match") if exact else ("clear", "Not in the built-in list" + (f" or the online list of {len(DB['hashes']):,} files" if DB["hashes"] else ""))
        elif not applies.get(key, True):
            state, detail = "skipped", "Does not apply to this file type"
        elif not hits:
            state, detail = "clear", "Nothing found"
        else:
            state, detail = ("bad" if pts >= 30 else "warn"), "; ".join(w["reason"] for w in hits)
        out.append({"check": name, "state": state, "detail": detail})
    return out


# Every engine gets its own line, like the vendors on VirusTotal: (key, name, what it is, the checks it answers for)
ENGINES = [("list", "Fingerprint lists", "Known malware files and abused drivers, from public research labs", ("hash", "driver")),
           ("yara", "YARA-X", "Expert detection rules, on VirusTotal's own open-source engine", ("rules",)),
           ("sigma", "Sigma", "Behavior rules by the SigmaHQ project, matched against what it did and the commands in it", ("sigma",)),
           ("network", "Suricata rules", "Network attack rules by Emerging Threats, matched against what it sent on the VM", ("network",)),
           ("similar", "TLSH and imphash", "Is it a near-copy of recent malware?", ("similar",)),
           ("family", "malpeel families", "Marks that belong to certain malware families", ("family",)),
           ("servers", "Attack server list", "Addresses that criminals are known to use", ("servers",)),
           ("capa", "capa", "Reads what the program's code is able to do", ("abilities",)),
           ("vm", "Program VM", "Runs Windows programs on a sealed VM and watches", ("virtual",)),
           ("script", "Script VM", "Runs scripts and web pages on a sealed VM and watches", ("virtual",)),
           ("cert", "Signature check", "Works out by its math who signed the program, and whether it was changed", ("cert",)),
           ("build", "Program structure", "Packing, broken parts and programs hidden inside", ("packing", "hidden", "structure")),
           ("reader", "Document and script reader", "Macros, scripts, emails, shortcuts and app permissions", ("script", "document", "app", "email")),
           ("text", "Text reader", "Words and commands inside the file", ("text",)),
           ("disguise", "Disguise check", "Is it really what its name says?", ("disguise",)),
           ("clam", "ClamAV", "Open-source antivirus, when it is installed", ("clam",))]


def engine_list(r):
    """One line per engine for the whole file, everything inside it included. Only real findings count as flagged, small notes don't."""
    import engines
    parts, out = list(everything(r)), []
    for key, name, about, checks in ENGINES:
        if key == "vm":
            mine = [x for x in parts if x.get("unlock")]
        elif key == "script":
            mine = [x for x in parts if "virtual" in x and not x.get("unlock")]
        elif key == "yara":
            mine = parts if engines.RULES is not None else []
        elif key == "sigma":
            import sigma
            mine = [x for x in parts if "virtual" in x or x["real_type"] == "script"] if sigma.RULES else []
        elif key == "network":
            import network
            mine = [x for x in parts if x.get("requests")] if network.RULES else []
        elif key == "similar":
            mine = [x for x in parts if x.get("tlsh")] if DB.get("similar") or DB.get("imphash") else []
        elif key == "clam":
            mine = [x for x in parts if x.get("clamav") is not None]
        elif key == "servers":
            mine = [x for x in parts if "iocs" in x] if DB["addresses"] else []
        elif key in ("capa", "build"):
            mine = [x for x in parts if x["real_type"] in PROGRAMS]
        elif key == "reader":
            mine = [x for x in parts if x["real_type"] in ("script", "office", "ole", "rtf", "pdf", "lnk", "html", "email", "apk", "extension", "crx")]
        elif key == "cert":
            mine = [x for x in parts if (x.get("pe") or {}).get("has_signature_block") or "signed_by" in x]
        elif key == "text":
            mine = [x for x in parts if "iocs" in x]
        else:
            mine = parts
        hits = sorted((w for x in mine for w in x["why"] if w["check"] in checks and not w["reason"].startswith("A hidden layer is ")), key=lambda w: -w["points"])
        pts = max((sum(w["points"] for w in x["why"] if w in hits) for x in mine), default=0)
        cut = key in ("vm", "script") and any(m[0] in ("early", "wrecked", "stalled") for x in mine for m in x["missed"])
        state = "skipped" if not mine else "bad" if pts >= 30 else "warn" if pts >= 15 else "cut" if cut else "info" if hits else "clear"
        out.append({"key": key, "engine": name, "about": about, "state": state, "detail": hits[0]["reason"] if hits else f"Really signed by {next(x['signed_by'] for x in mine if x.get('signed_by'))}" if key == "cert" and any(x.get("signed_by") for x in mine) else ""})
    if r.get("vmkill"):                                 # killed from outside, so the VM could not write its own line
        e = next((e for e in out if e["key"] in ("vm", "script") and e["state"] == "bad"), None) or next(e for e in out if e["key"] == ("vm" if r["real_type"] == "exe" else "script"))
        e.update(state="bad", detail=r["vmkill"]["what"])
    return out


USE_CLAM = True
ABILITY_RISK = {"malware-family": 40, "anti-analysis/anti-av": 15, "load-code/shellcode": 15, "host-interaction/process/inject": 15, "collection/browser": 15, "collection/password-manager": 15,
                "collection/crypto": 15, "communication/c2": 15, "impact/": 15, "collection/keylog": 10, "host-interaction/uac": 15, "targeting": 10}
DB = {"updated": None, "hashes": {}, "addresses": {}}


def load_db(path):
    """Optional list of recent malware hashes, made by tools/update_db.py."""
    global DB
    d = json.loads(Path(path).read_text())
    if isinstance(d.get("hashes"), dict) and isinstance(d.get("addresses"), dict):
        DB = d
    return DB


def load_families():
    return json.loads((HERE / "rules" / "families.json").read_text())


def run_yara(data):
    try:
        import yara
    except ImportError:
        return None
    files = {p.stem: str(p) for p in sorted((HERE / "rules").glob("*.yar"))}
    if not files:
        return []
    return [{"rule": m.rule, "about": m.meta.get("description", "")}
            for m in yara.compile(filepaths=files).match(data=data, timeout=60)]


PROGS = []         # programs seen in the last scan, for the deep scan: (score, name, bytes)


def looks_worth(why):
    """The VM never started. Unsupported processors are fine to read only, anything else means the run is missing."""
    return not re.search("only Intel|not available|too large", why)


def full():
    return WORK["files"] >= MAX_WORK or WORK["bytes"] > 3 * MAX_TOTAL


def analyze(data, name, depth=0):
    """Scan one file. Whatever goes wrong inside, there is always an answer, and it keeps what was found up to then."""
    so_far = []
    try:
        import formats
        if data[:4] == b"PK\3\4":
            if (mended := formats.repaired(data)):
                so_far.append({"points": 20, "reason": "Its list of contents is damaged, which hides it from many scanners. Office and archive programs still repair and open it", "check": "disguise"})
                return take_apart(mended, name, depth, so_far, data)
        return take_apart(data, name, depth, so_far)
    except unlock_breach():
        raise
    except Exception as e:                       # a file made to trip one part of the scanner must not get away without a result
        r = take_apart(b"", name, max(depth, 1), [])
        r.update(size=len(data), sha256=hashlib.sha256(data).hexdigest(), sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(), md5=hashlib.md5(data, usedforsecurity=False).hexdigest(), real_type=kind_of(data), label="a file that stopped the scan early")
        r["why"] = sorted(so_far + [{"points": 10, "reason": "Part of the scan failed on this file, so it was not fully checked", "check": "structure"}], key=lambda w: -w["points"])
        r["score"] = min(100, sum(w["points"] for w in r["why"]))
        r["notes"].append(f"The scan stopped early: {clean(type(e).__name__ + ': ' + str(e))[:150]}")
        r["missed"] = [["broken", clean(name)[-120:], 0]]
        r["verdict"] = "HIGHLY SUSPICIOUS" if r["score"] >= 60 else "SUSPICIOUS" if r["score"] >= 30 else "NOT FULLY CHECKED"
        r["checks"] = check_list(r, False)
        import insight, setups
        r["advice"] = insight.advice(r)
        if depth: return r
        r["services"], r["engines"], r["weak"] = insight.service_checklists(r), engine_list(r), []
        return setups.cover(r)


def unlock_breach():
    import unlock
    return unlock.Breach


def take_apart(data, name, depth, why, whole=None):
    if depth == 0:
        import setups
        WORK.update(files=0, bytes=0, vouched=[])
        setups.VALUES.clear()
    WORK["files"] += 1
    WORK["bytes"] += len(data)
    if depth == 0:
        PROGS.clear()
    r = {"name": clean(name), "size": len(whole or data), "sha256": hashlib.sha256(whole or data).hexdigest(),
         "sha1": hashlib.sha1(whole or data, usedforsecurity=False).hexdigest(), "md5": hashlib.md5(whole or data, usedforsecurity=False).hexdigest(),
         "real_type": kind_of(data), "entropy": round(entropy(data), 2), "notes": []}
    score, matches = sum(w["points"] for w in why), []

    def add(points, reason, check):
        nonlocal score
        score += points
        why.append({"points": points, "reason": reason, "check": check})

    import formats
    try:
        import unpack  # noqa: F401  (adds 7-Zip when it is installed)
    except ImportError:
        pass
    look = formats.look(data, name, r["real_type"])
    r["real_type"], r["label"], r["facts"] = look["kind"], look["label"], look["facts"]
    if depth and name.startswith("Data after ") and r["real_type"] == "text":
        r["real_type"], r["label"] = "unknown", "hidden data"      # text someone hid counts in full
    if len(data) < 130 and data.startswith(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"):
        r["label"] = "the standard antivirus test file (EICAR). It is harmless and only checks that a scanner works. This one does"
    for f in look["flags"]:
        add(*f)
    if look.get("source"):
        r["source"] = "".join(c if c.isprintable() or c in "\n\t" else "" if c == "\r" else "?" for c in look["source"])
    if "virtual" in look:
        r["virtual"] = [{k: clean(v) for k, v in x.items()} for x in look["virtual"]]
    if look.get("native"):
        r["native"] = look["native"]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if r["real_type"] == "exe" and ext in HARMLESS_EXT:            # an unknown ending is not a disguise: installers and add-ons use hundreds of them
        add(60, f"It is really a Windows program, but it is named .{clean(ext)}", "disguise")
    if r["real_type"] in ("elf", "macho", "lnk", "script") and ext in HARMLESS_EXT and not (r["real_type"] == "script" and ext in ("txt", "md", "json", "html", "htm", "csv", "log")):
        add(60, f"It is really {r['label']}, but it is named .{clean(ext)}", "disguise")
    if re.search(r"\.(zip|7z|rar|iso|z64|n64|sfc|smc|gba?|nds|pdf|jpe?g|png|docx?|txt|mp[34])\.(exe|scr|com|js|vbs|bat|cmd|ps1|hta|lnk|pif|sh|command|app|desktop)$", name, re.I):
        add(50, "Double file extension hides what it really is", "disguise")

    strings = get_strings(data)
    for t in look["text"]:
        strings.setdefault(t, 0)
    versions = set()
    pe = None
    # Changing a thread's state only harms another program together with writing into it. Alone it is part of Go, GCC and Rust programs.
    alone = {"SetThreadContext"}
    for g, hit in (look.get("native") or {}).get("abilities", {}).items():
        if WEIGHT[g] and not set(hit) <= alone:
            add(WEIGHT[g], f"Can {g} ({', '.join(hit[:4])})", "abilities")
    if r["real_type"] == "exe":
        try:
            pe = r["pe"] = look_at_pe(data)
        except Exception as e:
            r["notes"].append(f"Could not read the program header: {clean(str(e))}")
            add(10, "Broken or unusual program header", "structure")
    if pe:
        versions = {v for v in pe["claims_to_be"].values()}
        for g, hit in pe["abilities"].items():
            if WEIGHT[g] and not set(hit) <= alone:
                add(WEIGHT[g], f"Can {g} ({', '.join(hit[:4])})", "abilities")
        if any(s["writable_and_executable"] for s in pe["sections"]):
            add(10, "Has memory that is both writable and executable, common in packed programs", "packing")
        packed = [s["name"] for s in pe["sections"] if s["entropy"] > 7.3 and s["size"] > 50_000 and s.get("runs", True)]      # packed data is everyday. Packed code is not
        if packed:
            add(15, "Section looks encrypted or compressed: " + ", ".join(packed[:4]), "packing")
        big = [x for x in pe["resources"] if x["entropy"] > 7.8 and x["size"] > 100_000]
        if big:
            add(10, f"Large encrypted-looking resource ({big[0]['path']}, {big[0]['size']:,} bytes)", "packing")
        extra = pe.get("extra_data_at_end")
        if extra and extra["size"] > 100_000 and extra["entropy"] > 7.5:
            add(10, f"{extra['size']:,} bytes of encrypted-looking data after the program ends", "packing")
        if pe["signature"].get("intact") is False:
            add(30, "It was changed after it was signed, so its signature is no longer valid", "cert")
        claims = pe["claims_to_be"]
        if "microsoft" in claims.get("CompanyName", "").lower() and not pe["has_signature_block"]:
            add(20, "Claims to be from Microsoft but carries no signature "
                    "(some real Windows files are signed separately)", "disguise")
        hidden = [h for h in hidden_programs(data) if h["offset"] > 0]
        if hidden:
            r["hidden_programs"] = hidden
            xored = [h for h in hidden if h["xor_key"]]
            add(30 if xored else 10, f"{len(hidden)} other program(s) stored inside" + (", disguised with XOR" if xored else ""), "hidden")
        if pe["dotnet"]:
            try:
                net = r["dotnet"] = formats.dotnet(data)
                r["facts"].append((".NET", f"{net['methods']:,} methods"))
                for g, hit in net["abilities"].items():
                    if g not in pe["abilities"]:
                        pe["abilities"][g] = hit
                        if WEIGHT[g]:
                            add(WEIGHT[g], f"Can {g} ({', '.join(hit[:4])})", "abilities")
                if net["scrambled"]:
                    add(15, "Names inside it are deliberately scrambled", "packing")
            except Exception as e:
                r["notes"].append(f".NET details could not be read: {clean(str(e))[:120]}")

    import details
    details.look(data, r, add, depth == 0)
    if r.get("signed_by"):
        WORK["vouched"].append(r["signed_by"])
    r["text_findings"] = []
    if r["real_type"] not in ("zip", "png", "jpeg") and r["real_type"] not in formats.ARCHIVES:
        spoken = strings
        if r["real_type"] == "html":                      # what a page tells its reader is not something it does. Its scripts are
            spoken = page_code(data[:20_000_000].decode("utf-8", "replace"))
        for label, rx, w in TEXT:
            hits = [s for s in spoken if rx.search(s)]
            if (pe or {}).get("dotnet"):                  # an everyday .NET call, not a sign of PowerShell
                hits = [s for s in hits if s.strip() != "FromBase64String"]
            hits = hits[:5]
            if hits:
                r["text_findings"].append({"what": label, "examples": [defang(h[:160]) for h in hits]})
                # A plain text file can't do anything, so it only gets a hint of the score.
                add(w // 5 if r["real_type"] == "text" else w, f"Text suggests: {label}", "text")
        r["iocs"] = {k: [defang(x) for x in v] for k, v in find_iocs(strings, versions).items()}
        import lab
        r["hints"] = lab.hints(spoken, clean)

    for fam in load_families():
        proof, pts = [], 0
        if r["sha256"] in fam.get("sha256", {}):
            pts, proof = 100, [f"exact hash: {fam['sha256'][r['sha256']]}"]
        if pe and pe["imphash"] in fam.get("imphash", {}):
            pts += 60
            proof.append(f"import fingerprint: {fam['imphash'][pe['imphash']]}")
        for m in fam.get("markers", []):
            if any(m["text"].lower() in s.lower() for s in strings):
                pts += m["points"]
                proof.append(f"text: {defang(m['text'])}")
        for rx in fam.get("regex", []):
            if any(re.search(rx, s, re.I) for s in strings):
                pts += 60
                proof.append("known server name pattern")
        if pts >= 40:
            matches.append({"family": fam["name"], "strength": "exact" if pts >= 100 and "exact" in proof[0] else
                            "strong" if pts >= 80 else "possible", "proof": proof, "about": fam["about"], "links": fam["links"]})
            # Reports about malware also contain these markers, so plain text scores low.
            matches[-1]["behavior"] = fam.get("behavior", [])
            add(10 if r["real_type"] == "text" else 25 if r["real_type"] == "script" and pts < 100 else min(pts, 100), f"Matches known malware: {fam['name']}", "family")
    import engines
    if engines.RULES and len(data) >= 12:              # a working web backdoor fits in 30 bytes, so only skip what is truly too small
        try:
            r["rules"] = [{k: clean(v) if isinstance(v, str) else v for k, v in x.items()} for x in engines.RULES(data, name)]
        except Exception as e:
            r["rules"] = []
            r["notes"].append(f"Expert rules could not finish: {clean(str(e))[:100]}")
        if r["rules"]:
            top = sorted((engines.points(x["score"]) for x in r["rules"]), reverse=True)
            pts = min(100, top[0] + sum(t // 3 for t in top[1:4]))
            add(pts // 5 if r["real_type"] == "text" else pts, "Matches expert rules: " + ", ".join(f"{x['rule']} (by {x['author']})" for x in r["rules"][:3]), "rules")
    import similar
    if depth < 2 and (pe or r.get("native") or r["real_type"] in ("script", "office", "ole", "pdf")) and (h := similar.code(data)):
        r["tlsh"] = h
        near = similar.nearest(h, DB.get("similar") or [])
        same = (DB.get("imphash") or {}).get((pe or {}).get("imphash") or "-")
        if near and near[0] <= 50:
            add(60 if near[0] <= 30 else 35, f"Nearly the same file as recent malware: {clean(near[1]) or 'no name given'} (difference {near[0]}, 0 is identical)", "similar")
        elif same:
            add(25, f"Uses Windows calls in exactly the same order as recent malware: {clean(same)}", "similar")
    if depth == 0 and USE_CLAM and (c := engines.clam(data)) is not None:
        r["clamav"] = clean(c)
        if c:
            add(35 if c.startswith("PUA.") or "Heuristics" in c else 90, f"ClamAV calls it {clean(c)}", "clam")
    if pe and (p := engines.packer(s["name"] for s in pe["sections"])):
        r["facts"].append(("Packed with", p))
        if p == "UPX":                       # one well-known, open packer. Its packed parts are the same fact, so they don't count again
            for w in [w for w in why if w["reason"].startswith(("Section looks encrypted", "Has memory that is both"))]:
                why.remove(w)
                score -= w["points"]
        add(10 if p == "UPX" else 20, f"Packed with {p}, so its real contents are hidden", "packing")
    if (pe or r.get("native")) and depth < 2 and len(data) < 40_000_000 and not (pe or {}).get("dotnet"):
        import abilities, readcode
        if abilities.RULES:
            try:
                b, kind = pe or r["native"], r["real_type"]
                prog = readcode.Program(data) if pe else readcode.NativeProgram(data, kind)
                if kind != "macho":          # the rules cover Windows and Linux
                    r["abilities"] = abilities.find(prog, "windows" if pe else "linux", "aarch64" if prog.arm else "amd64" if prog.x64 else "i386",
                                                    "pe" if pe else "elf", [s["name"] for s in b["sections"]], set(strings))
            except Exception:
                pass                          # unusual processors and broken headers
            if set(((pe or r["native"]).get("abilities") or {}).get("inject code into other programs", ())) <= alone:
                r["abilities"] = [f for f in r.get("abilities", []) if f["name"] != "hijack thread execution"]
            heavy = {g for f in r.get("abilities", []) for g in ABILITY_RISK if f["group"].startswith(g)}
            if heavy:
                add(min(40, sum(ABILITY_RISK[g] for g in heavy)), "Code has abilities common in malware: " + ", ".join(f["name"] for f in r["abilities"] if f["group"].startswith(tuple(heavy)))[:300], "abilities")
    hit = next((DB["hashes"][r[k][:32]] for k in ("sha256", "sha1", "md5") if r[k][:32] in DB["hashes"]), None)
    if hit:
        name, src, seen = (clean(x) for x in hit[:3])
    if hit and len(hit) > 3 and hit[3] == "driver":
        add(45, f"{name}: a real driver with a known hole that attackers use to switch off security software", "driver")
    elif hit and not any(m["strength"] == "exact" for m in matches):
        matches.insert(0, {"family": name or "Unnamed malware", "strength": "exact", "links": [], "behavior": [],
                           "proof": [f"listed by {src}" + (f", first seen {seen}" if seen else "")],
                           "about": f"This exact file is on {src}'s threat list."})
        add(100, f"On {src}'s threat list: {name or 'unnamed'}", "hash")
    bad = {}
    for x in (r["iocs"]["domains"] + r["iocs"]["ips"] if "iocs" in r else []):
        host = x.replace("[.]", ".").split(":")[0].lower()
        if host in DB["addresses"]:
            bad[x] = DB["addresses"][host]
    if bad:
        add(6 if r["real_type"] == "text" else 50 if any(not k.replace("[.]", "").split(":")[0].isdigit() for k in bad) else 30,      # a plain list, such as an ad blocker's, contacts nobody
            "Contains an address on a list of attack servers: " + ", ".join(f"{k} ({clean(v)})" for k, v in list(bad.items())[:4]), "servers")
    r["family_matches"] = matches
    y = run_yara(data)
    if y is None:
        r["notes"].append("yara-python is not installed, so YARA rules were skipped")
    elif y:
        r["yara"] = y
        if not matches:
            add(30, "YARA rule match: " + ", ".join(x["rule"] for x in y[:4]), "family")

    import insight, unlock, virtual
    freed = []

    def killed(kind, detail=""):
        points, what = unlock.KILLS[kind]
        r["vmkill"] = {"kind": kind, "what": what, "detail": clean(detail)[:200]}
        look["missed"].append(["stalled", name, 0])
        if not (kind == "lag" and len(data) > 20_000_000):          # huge files are slow without meaning to be
            add(points, f"The VM was killed to stop it: {what[0].lower() + what[1:]}", "virtual")
    if look.get("kill"):
        killed(look["kill"])
    r["why"], r["score"] = why, score                 # what is known so far decides whether unlocking is worth the time
    if depth < 2 and unlock.ENABLED and unlock.RUN and (seconds := unlock.time_for(r, data, depth)):
        u = unlock.RUN(data, name, seconds)
        r["unlock"] = {"requests": u.get("requests", []), "unlocked": u["unlocked"], "calls": u["calls"], "why": clean(u["why"]), "breach": u.get("breach", ""), "files": [[clean(k), n] for k, n in u.get("files", [])], "calllog": [[clean(d), c] for d, c in u.get("calllog", [])]}
        if u["calls"] > 2 or u["unlocked"]:
            rows, flags, contacts = virtual.judge_program([[k, clean(d)] for k, d in u["events"]], DB["addresses"])
            r["virtual"] = rows
            look.setdefault("contacts", []).extend(contacts)
            for f in flags:
                add(*f)
        freed = u["layers"]
        if u.get("absent"):
            r["notes"].append("It needs other files to run, so scan those too: " + ", ".join(clean(x) + ".dll" for x in u["absent"][:6]))
        if (k := unlock.kill_kind(u["why"])):
            killed(k)
        elif u.get("early"):
            look["missed"].append(["early", name, 0])
        elif "wrecked" in u["why"] or "could not start" in u["why"] and looks_worth(u["why"]):
            look["missed"].append(["wrecked", name, 0])
    r["layers"] = []
    if depth < MAX_DEPTH and r["real_type"] not in ZIPS and r["real_type"] not in formats.ARCHIVES:
        seen, peeled = {r["sha256"]}, freed + look["layers"] + insight.peel(data, r.get("hidden_programs", []), pe, kind_of)
        for how, blob in peeled:
            h = hashlib.sha256(blob).hexdigest()
            if h in seen or not blob:
                continue
            seen.add(h)
            if full():
                look["missed"].append(["many", name, 0])
                break
            x = analyze(blob, how, depth + 1)
            x["how"] = how
            r["layers"].append(x)
        worst = max(r["layers"], key=lambda x: x["score"], default=None)
        if worst and worst["score"] >= 60:
            add(worst["score"], f"A hidden layer is {worst['verdict'].lower()}: {worst['how']}", "hidden")
        elif worst and worst["score"] >= 30 and re.search(r"hidden in |^(?:Attached|Stored in|The real document|Command inside|Raw machine)", worst["how"]):
            add(30, f"What is hidden inside looks bad too: {worst['how']}", "hidden")

    if whole is not None: look.setdefault("missed", []).append(["broken", name, 0])          # a repaired copy may lack something
    missed = list(look.get("missed", []))                 # what this scan could not open. Never call a file clean while hiding this
    if r["real_type"] in ZIPS or r["real_type"] in formats.ARCHIVES:
        r["contents"] = []
        if depth >= MAX_DEPTH:
            r["notes"].append("Nested too deep, stopped here")
            missed.append(["deep", name, 0])
        elif r["real_type"] in formats.ARCHIVES:
            got = look.get("contents", [])
            pick, left = formats.first([n for n, _ in got], MAX_MEMBERS, lambda i: got[i][1][:8])
            if left:
                missed.append(["many", name, left])
            for n, blob in (got[i] for i in pick):
                if full():
                    missed.append(["many", name, 0])
                    break
                r["contents"].append(analyze(blob, n, depth + 1))
        else:
            total = 0
            try:
                z = zipfile.ZipFile(io.BytesIO(data))
                files = [i for i in z.infolist() if not i.is_dir() or i.file_size]

                def head(k):
                    with z.open(files[k]) as f:
                        return f.read(8)
                pick, left = formats.first([i.filename for i in files], MAX_MEMBERS, head)
                if left:
                    missed.append(["many", name, left])
                for i in (files[k] for k in pick):
                    if full():
                        missed.append(["many", name, 0])
                        break
                    if i.file_size > MAX_MEMBER or total + i.file_size > MAX_TOTAL:
                        r["notes"].append(f"Skipped {clean(i.filename)}: too large")
                        missed.append(["big", i.filename, 0])
                        continue
                    blob = None
                    for pw in (None, b"infected", b"2026"):
                        try:
                            with z.open(i, pwd=pw) as f:
                                blob = formats.salvage(f, MAX_MEMBER + 1)
                            break
                        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, OSError, EOFError, ValueError, zlib.error):
                            continue
                    if blob is None or len(blob) > MAX_MEMBER:
                        r["notes"].append(f"Could not open {clean(i.filename)} (password or unsupported format)")
                        missed.append(["locked", i.filename, 0])
                        continue
                    total += len(blob)
                    r["contents"].append(analyze(blob, i.filename, depth + 1))
            except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError) as e:
                r["notes"].append(f"Broken zip: {clean(str(e))}")
                missed.append(["broken", name, 0])
        worst = max(r["contents"], key=lambda c: c["score"], default=None)
        if worst and worst["score"] >= 30:
            add(worst["score"], f"Contains {worst['name']}: {worst['verdict']}", "archive")

    for x in r["layers"] + r.get("contents", []):          # name what is hiding inside, at the top
        for fm in x["family_matches"]:
            if not any(q["family"] == fm["family"] for q in matches):
                matches.append({**fm, "proof": [f"found inside: {x.get('how', x['name'])}"] + fm["proof"]})
    import sigma
    if sigma.RULES and ("virtual" in r or r["real_type"] == "script"):
        try:
            r["sigma"] = [{k: clean(v) if isinstance(v, str) else v for k, v in h.items()} for h in sigma.find({**r, "source": look.get("source") or ""}, name)]
        except Exception as e:                       # a rule must never cost the whole scan
            r["sigma"] = []
            missed.append(["long", name, 0])
            r["notes"].append(f"Behavior rules could not finish: {clean(str(e))[:80]}")
        if r["sigma"]:
            worth = lambda h: {"critical": 50, "high": 35, "medium": 8}[h["level"]] if h["sure"] else {"critical": 40, "high": 20, "medium": 5}[h["level"]]
            L = sorted(map(worth, r["sigma"]), reverse=True)
            add(min(60, L[0] + sum(x // 3 for x in L[1:4])), "Behavior rules: " + "; ".join(h["title"] for h in r["sigma"][:3]), "sigma")
    import network
    r["requests"] = look.get("requests") or [{k: clean(str(v)) for k, v in q.items()} for q in (r.get("unlock") or {}).get("requests", [])] or network.from_rows(r.get("virtual", []))
    if network.RULES and r["requests"]:
        try:
            r["network"] = [{k: clean(v) if isinstance(v, str) else v for k, v in h.items()} for h in network.find(r["requests"])]
        except Exception as e:                       # a rule must never cost the whole scan
            r["network"] = []
            missed.append(["long", name, 0])
            r["notes"].append(f"Network rules could not finish: {clean(str(e))[:80]}")
        if r["network"]:
            L = sorted((45 if h["level"] == "high" else 8 for h in r["network"]), reverse=True)
            add(min(60, L[0] + sum(x // 3 for x in L[1:4])), "Network attack rules: " + "; ".join(h["title"] for h in r["network"][:3]), "network")
    r["requests"] = [{k: clean(str(v))[:2000] for k, v in q.items() if k != "headers"} if look.get("requests") else q for q in r["requests"][:200]]
    import hunt, setups
    r["hunt"] = [[k, clean(x)] for k, x in hunt.find(data, r)]
    if r["real_type"] in ("text", "script", "html", "email") and (p := setups.tally(formats.text_of(data[:3_000_000]))):
        r["private"] = p
        r["facts"].append(("Private data inside", ", ".join(f"{k} ({v})" for k, v in p.items())))
    for x in r["layers"] + r.get("contents", []):
        r["hunt"] += [h for h in x.get("hunt", []) if h not in r["hunt"]]
        for k, v in x.get("private", {}).items(): r.setdefault("private", {}); r["private"][k] = max(v, r["private"].get(k, 0))
    for x in r["layers"] + r.get("contents", []):
        missed += x.get("missed", [])
        if x.get("vmkill") and not r.get("vmkill"):
            r["vmkill"] = x["vmkill"]
    seen = []
    for m in missed:
        m = [m[0], clean(str(m[1]))[-120:], int(m[2])]
        if m not in seen:
            seen.append(m)
    r["missed"] = seen[:12]
    # Odd is not the same as harmful. Packing, powerful calls and a slow VM run also fit thousands of honest programs, so alone they
    # reach "Be careful" at most. "Unsafe" needs something that shows harm.
    soft = lambda w: w["check"] in SOFT or w["check"] == "hidden" and w["points"] <= 10 or w["check"] == "virtual" and "The VM was killed" in w["reason"] and "break out" not in w["reason"] or w["check"] == "text" and r["real_type"] in PROGRAMS and w["reason"].removeprefix("Text suggests: ") in WEAK
    hard = sum(w["points"] for w in why if not soft(w))
    if hard < 20:
        able = sum(w["points"] for w in why if w["check"] == "abilities")
        said = sum(w["points"] for w in why if w["check"] == "text" and soft(w))
        easy = sum(w["points"] for w in why if soft(w) and w["check"] not in ("abilities", "text")) + min(min(able, 14) + said, 29)
        r["signer_helped"] = bool(WORK["vouched"]) and easy >= 30
        score = hard + min(easy, 9 if WORK["vouched"] and r["signer_helped"] else 55)
    if r.get("signed_by"):
        WORK["vouched"].pop()
    r["score"] = min(score, 100)
    r["verdict"] = ("KNOWN MALWARE" if any(m["strength"] == "exact" for m in matches) or
                    any(c["verdict"] == "KNOWN MALWARE" for c in r.get("contents", []) + r["layers"])
                    else "HIGHLY SUSPICIOUS" if r["score"] >= 60 else "SUSPICIOUS" if r["score"] >= 30
                    else "NOT FULLY CHECKED" if r["missed"] else "NOTHING OBVIOUS")
    r["why"] = sorted(why, key=lambda x: -x["points"])
    r["forecast"] = insight.forecast(r, strings, defang, clean)
    r["attack"] = insight.attack(r)
    r["advice"] = insight.advice(r)
    r["checks"] = check_list(r, any(m["strength"] == "exact" for m in matches))
    if r["real_type"] in PROGRAMS and not (pe or {}).get("dotnet") and len(PROGS) < 40:
        PROGS.append((r["score"], r["name"], data))
    r["connections"] = virtual.connections(r, look.get("contacts", []), DB["addresses"], defang)
    if depth == 0:
        for x in r["layers"] + r.get("contents", []):         # what hidden parts contact belongs in the main list too
            have = {c["address"] for c in r["connections"]}
            r["connections"] += [{**c, "basis": f"{c['basis']}, inside {x.get('how', x['name'])[:60]}"} for c in x["connections"] if c["address"] not in have]
        r["connections"] = sorted(r["connections"], key=lambda c: ["bad", "warn", "unknown", "known"].index(c["level"]))[:200]
        r["weak"] = virtual.weak_spots(data, r, strings)
        PROGS.sort(key=lambda x: -x[0])
        r["services"] = insight.service_checklists(r)
        r["engines"] = engine_list(r)
    return r if depth else setups.cover(r)          # nothing after this point ever sees a password


def everything(r):
    """The file and all that was found inside it."""
    yield r
    for x in r.get("layers", []) + r.get("contents", []):
        yield from everything(x)


def to_text(r, indent=0):
    L = []
    if indent == 0:                       # plain-English TLDR on top; nested layers skip it
        import insight
        t = insight.tldr(r)
        L = [f"=== {t['state'].upper()} === {t['line']}", "", f"In plain words: {t['what']}"]
        if t["does"]:
            L += ["", "What it does:"] + [f"  - {x}" for x in t["does"]]
        if t["missed_text"]:
            L += ["", "Not checked:"] + [f"  - {x}" for x in t["missed_text"]]
        L += [""]
        for head, steps in t["remove"].items():
            L += [f"{head}:"] + [f"  {i}. {s}" for i, s in enumerate(steps, 1)]
        if r.get("lab"):
            import lab
            L += ["", "-" * 60] + lab.to_text(r["lab"])
        L += ["", "-" * 60, "FULL DETAIL (for technical readers)", ""]
    L += [f"{r['verdict']}  (score {r['score']}/100)", f"File:      {r['name']}",
          f"Real type: {r['label']}   Size: {r['size']:,} bytes", f"SHA-256:   {r['sha256']}"]
    for m in r["family_matches"]:
        L += ["", f"FAMILY: {m['family']} ({m['strength']} match)", f"  {m['about']}"] + [f"  - {p}" for p in m["proof"]]
    ran = [c for c in r["checks"] if c["state"] != "skipped"]
    if indent == 0 and (S := [h for x in everything(r) for h in x.get("network", [])]):
        L += ["", "Network attack rules that matched (Emerging Threats):"] + [f"  {h['level']:<9}{h['title']}  [rule {h['id']}]\n           saw: {defang(h['saw'])[:140]}" for h in S[:15]]
    if indent == 0 and (S := [h for x in everything(r) for h in x.get("sigma", [])]):
        L += ["", "Behavior rules that matched (Sigma):"] + [f"  {h['level']:<9}{h['title']}  [{h['author'][:50]}]" + (f"\n           saw: {defang(h['saw'])[:120]}" if h["saw"] != "script text" else "") for h in S[:15]]
    if r.get("engines"):
        used = [e for e in r["engines"] if e["state"] != "skipped"]
        word = {"bad": "FLAGGED", "warn": "SUSPECT", "info": "noted", "clear": "nothing", "cut": "cut short"}
        L += ["", f"Engines: {sum(e['state'] in ('bad', 'warn') for e in used)} of {len(used)} flagged this file"] + [f"  {word[e['state']]:<10}{e['engine']}" + (f": {e['detail'][:110]}" if e["detail"] else "") for e in used]
    L += ["", f"Checks: {sum(c['state'] != 'clear' for c in ran)} of {len(ran)} raised a flag"]
    L += [f"  {({'bad': 'FLAG', 'warn': 'warn', 'clear': 'ok', 'skipped': '-'})[c['state']]:<5} {c['check']}" for c in r["checks"]]
    L += ["", "Look it up (sends only the hash): https://www.virustotal.com/gui/file/" + r["sha256"]]
    if r["why"]:
        L += ["", "Why:"] + [f"  +{w['points']:<3} {w['reason']}" for w in r["why"]]
    for k, v in r["facts"]:
        L += ["", f"{k}: {v}"]
    pe = r.get("pe")
    if pe:
        L += ["", f"Program: {pe['cpu']}{' DLL' if pe['is_dll'] else ''}, built {pe['built']} (can be faked)",
              f"  Import fingerprint: {pe['imphash'] or 'none'}",
              f"  Signature block: {'none' if not pe['signature'] else ', '.join(pe['signature']['names'][:3]) + (', file unchanged since' if pe['signature']['intact'] else ', FILE CHANGED SINCE') + ' (signer NOT verified)'}"]
        for k in ("CompanyName", "ProductName", "OriginalFilename"):
            if pe["claims_to_be"].get(k):
                L.append(f"  Claims {k}: {pe['claims_to_be'][k]}")
        L.append("  Sections: " + ", ".join(f"{s['name'] or '(blank)'} {s['entropy']}" for s in pe["sections"][:12]) + "  (near 8 = encrypted)")
    for t in r["text_findings"]:
        L += ["", f"Text: {t['what']}"] + [f"  {e}" for e in t["examples"]]
    if any(r.get("iocs", {}).values()):
        L += ["", "Addresses found in the text (harmless ones are normal):"]
        L += [f"  {x}" for k in ("urls", "ips", "domains") for x in r["iocs"][k][:15]]
    for h in r.get("hidden_programs", [])[:10]:
        L.append(f"  Hidden program at offset {h['offset']:#x}" + (f", XOR key {h['xor_key']:#x}" if h["xor_key"] else ""))
    for n in r["notes"]:
        L += ["", f"Note: {n}"]
    RATE = {"bad": "UNSAFE ", "warn": "careful", "unknown": "unknown", "known": "known  "}
    if indent == 0 and r.get("connections"):
        L += ["", "Connections:"] + [f"  {RATE[c['level']]} {c['way']:<3} {c['address'][:90]}  ({c['note']})" for c in r["connections"][:40]]
    if r.get("unlock"):
        L += ["", "VM: " + ("it unlocked itself, and the hidden code was scanned" if r["unlock"]["unlocked"] else "nothing new was unlocked") + f". It ended because {r['unlock']['why']}."]
    if indent == 0 and r.get("vmkill"):
        L += ["", f"VM KILLED: {r['vmkill']['what']}.", "The task was killed successfully after the threat was detected. The VM was destroyed, and the rest of the scan finished normally."]
    if r.get("virtual"):
        L += ["", "What it did there (nothing real was touched):"] + [f"  {RATE.get(v['level'], '       ')} {v['what']}: {defang(v['detail'])[:150]}" for v in r["virtual"][:30]]
    if any(w["state"] == "warn" for w in r.get("weak", [])):
        L += ["", "Weak spots (these don't mean it is malware):"] + [f"  {w['what']}: {w['why']}" for w in r["weak"] if w["state"] == "warn"]
    if r["forecast"]:
        L += ["", "Where it would go (worked out, not run):"] + [f"  {f['where']}: {f['what']}  [{f['basis']}]" for f in r["forecast"]]
    u = r.get("unlock") or {}
    if indent == 0 and u.get("calllog"):
        L += ["", f"Every call on the sealed PC ({len(u['calllog'])}, in order):"] + [f"  {i:>4}. {dll}!{name}" for i, (dll, name) in enumerate(u["calllog"], 1)]
    if indent == 0:
        import insight
        L += ["", "Report this malware (pick your region):"]
        for region, links in insight.REPORTING:
            L += [f"  {region}:"] + [f"    {n}: {ur}" + (f"/{r['sha256']}" if 'virustotal' in ur else '') for n, ur in links]
    if r["attack"]:
        L += ["", "ATT&CK techniques suggested:"] + [f"  {a['id']} {a['name']}" for a in r["attack"]]
    if r.get("rules"):
        L += ["", "Expert rules that matched:"] + [f"  {x['rule']} (score {x['score']}, by {x['author']}): {x['about']}" for x in r["rules"]]
    if r.get("abilities"):
        L += ["", "Abilities (capa rules by Mandiant):"] + [f"  {f['name']}  [{f['group']}] at {f['where'][0]}" for f in r["abilities"]]
    for x in r["layers"]:
        L += ["", f"--- layer: {x['how']} ---", to_text(x, indent + 2)]
    for d in r.get("deep") or []:
        import deep
        L += ["", f"CODE CHECK of {d['name']}: {d['lines']:,} lines in {d['functions']:,} functions. {d['bad']} dangerous, {d['warn']} to be careful with, {d['info']} for information"] + ["  " + (deep.UNLOCKED if d.get("unlocked") else deep.WRAPPED).replace("**", "")] * d["wrapped"]
        for s in deep.SECTIONS:
            rows = [x for x in d["items"] if x["section"] == s]
            L += [f"  {s}:"] * bool(rows) + [f"    {({'bad': '!!', 'warn': '! ', 'info': '  '})[x['level']]} {x['what']}: {deep.safe(x)}  ({x['function']} line {x['line']})" for x in rows[:12]] + [f"    and {len(rows) - 12} more in the report"] * (len(rows) > 12)
    if r.get("code"):
        L += ["", "Code:"] + [f"  {c}" for c in r["code"]]
    for c in r.get("contents", []):
        L += ["", f"--- inside {r['name']} ---", to_text(c, indent + 2)]
    if indent == 0:
        L += ["", "NOTHING OBVIOUS does not mean safe. Packed malware hides from static scans."]
    return "\n".join(" " * indent + x if x else x for x in "\n".join(L).split("\n"))


def deep_scan(stem, limit, say=None, code=False, unlocked=False):
    """Read every function of up to 5 programs found in the last scan. Slow and thorough."""
    import concurrent.futures as cf, tempfile, time
    import deep, readcode
    if not readcode.ENGINE.exists():
        return None, ["The deep scan needs Ghidra's engine. See the README."]
    done, src, end = [], [], time.time() + limit
    for score, name, blob in PROGS[:5]:
        with tempfile.TemporaryDirectory() as tmp, cf.ThreadPoolExecutor(os.cpu_count() or 2) as pool:
            try:
                d = deep.Deep(blob, name, API_GROUP, WEIGHT, TEXT, None)
            except Exception as e:
                src.append(f"/* {clean(name)}: {clean(str(e))} */")
                continue

            def job(f):
                if time.time() > end:
                    return None
                try:
                    _, refs, calls = readcode.instructions(d.prog, f)
                    own = Path(tempfile.mkdtemp(dir=tmp))
                    return readcode.ghidra_one(d.prog, f, refs, calls, own, 90)
                except Exception:
                    return None
            jobs = {f["start"]: pool.submit(job, f) for f in d.todo}
            d.decompile = lambda prog, f, refs, calls: jobs[f["start"]].result()
            while d.todo and time.time() < end:
                d.step()
                if say:
                    say(name, d.total - len(d.todo), d.total)
            for j in jobs.values():
                j.cancel()
        done.append(d.result())
        done[-1]["unlocked"] = unlocked and done[-1]["wrapped"]
        src.append(f"/* ######## {clean(name)} ######## */\n" + d.source())
    Path(f"{stem}.deep.md").write_text(deep.report(done))
    if code:                      # only when a developer asks for it with --code
        Path(f"{stem}.deep.code.txt").write_text("\n\n".join(src))
    return done, [f"Deep scan: {stem}.deep.md"] + [f"Rebuilt code: {stem}.deep.code.txt"] * code


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(description="Take a suspicious file apart without running it.")
    p.add_argument("path", nargs="?", help="file or folder to scan, or a link with --link")
    p.add_argument("--link", action="store_true", help="judge a link by its text, without visiting it")
    p.add_argument("-o", "--out", default="malpeel-reports", help="report folder")
    p.add_argument("--code", action="store_true", help="for developers: also save the rebuilt code")
    p.add_argument("--engine", choices=["auto", "ghidra", "angr"], default="auto", help="which decompiler to use")
    p.add_argument("--functions", type=int, default=40, help="how many functions to decompile")
    p.add_argument("--timeout", type=int, default=600, help="decompiler time limit in seconds")
    p.add_argument("--deep", action="store_true", help="read every function, however long it takes (automatic when a single file looks unsafe)")
    p.add_argument("--no-deep", action="store_true", help="never do the deep scan by itself")
    p.add_argument("--deep-limit", type=int, default=7200, help="deep scan time limit in seconds")
    p.add_argument("--threats", default=str(HERE / "threats"), help="folder made by tools/update_db.py")
    p.add_argument("--restore", metavar="LOCKED", help="get back a file that the breach guard locked away")
    p.add_argument("--no-unlock", action="store_true", help="don't let packed programs unlock themselves on the VM")
    p.add_argument("--hunt", metavar="LIST", help="a text file with fingerprints, websites, addresses or words to look for, one per line")
    p.add_argument("--no-clamav", action="store_true", help="skip ClamAV even if it is installed")
    a = p.parse_args(argv)
    if a.hunt:
        import hunt
        print(f"Hunting for {sum(hunt.read(Path(a.hunt).read_text(encoding='utf-8', errors='replace')).values())} things")
    if a.restore:
        import unlock
        print("Got it back. Don't open it unless you trust it:", unlock.restore(a.restore))
        return 0
    if not a.path:
        p.error("give a file or folder to scan")
    global USE_CLAM
    USE_CLAM = not a.no_clamav
    # Run as a script, this file is "__main__". The other parts import it as "malpeel", so share one copy.
    sys.modules.setdefault("malpeel", sys.modules[__name__])
    import engines
    ready = engines.load(a.threats)
    import importlib.util, unlock
    unlock.ENABLED = not a.no_unlock
    if importlib.util.find_spec("unicorn"):
        unlock.RUN = unlock.isolated
        ready.append("VM")
    print("Engines: malpeel checks" + "".join(", " + x for x in ready) + (", ClamAV" if engines.CLAM and USE_CLAM else ""), file=sys.stderr)
    if a.link:
        import links
        c = links.lookup(a.path, DB)
        print(f"{c['verdict']}  (score {c['score']}/100)\nReally goes to: {defang(c['owner']) or 'not a website'}\n" + "\n".join(f"  {defang(w)}" for _, w in c["why"]))
        return 2 if c["score"] >= 60 else 1 if c["score"] >= 30 else 0
    root = Path(a.path)
    if not root.exists():
        p.error("no such file or folder")
    files = [root] if root.is_file() else sorted(f for f in root.rglob("*") if f.is_file() and not f.is_symlink())
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    worst, partial = 0, False
    for f in files:
        try:
            if f.stat().st_size > MAX_FILE:
                print(f"SKIPPED {clean(str(f))}: over {MAX_FILE // 1024 // 1024} MB")
                partial = True
                continue
            data = f.read_bytes()
        except OSError as e:
            print(f"COULD NOT READ {clean(str(f))}: {clean(str(e))} (antivirus may have blocked it)")
            continue
        import checkup
        if checkup.is_report(data):
            c = checkup.read(data, DB, defang)
            text = checkup.to_text(c)
            (out / "checkup.txt").write_text(text + "\n")
            print(text)
            worst = max(worst, c["score"])
            continue
        try:
            r = analyze(data, f.name)
            if r["hunt"]: print("ON YOUR HUNT LIST " + clean(str(f)) + ": " + ", ".join(x for _, x in r["hunt"]))
            if r.get("private"): print("HOLDS PRIVATE DATA " + clean(str(f)) + ": " + ", ".join(f"{k} ({v})" for k, v in r["private"].items()))
        except unlock.Breach as e:
            where = unlock.quarantine(f, data)
            print(f"BREACH GUARD: {e}.\nThe file was locked away so it can't run: {where}")
            return 3
        stem = out / r["sha256"][:16]
        if a.code and r["real_type"] in PROGRAMS:
            if (r.get("pe") or {}).get("dotnet"):
                try:
                    import formats
                    Path(f"{stem}.asm.txt").write_text(formats.dotnet(data, True)["code"])
                    r["code"] = [f".NET instructions: {stem}.asm.txt"]
                except Exception as e:
                    r["code"] = [f"Could not read the .NET code: {clean(str(e))}"]
            else:
                import readcode
                try:
                    r["code"] = readcode.read_code(f, data, stem, a.functions, a.timeout, a.engine, API_GROUP, WEIGHT, TEXT)
                except Exception as e:
                    r["code"] = [f"Could not read the code: {clean(str(e)) or type(e).__name__}"]
        if PROGS and (a.deep or len(files) == 1 and (r["score"] >= 60 or r["score"] >= 30 and r["size"] < 3_000_000) and not a.no_deep):
            print("Deep scan: reading every function. This can take a while. Ctrl+C stops the program.", file=sys.stderr)
            say = (lambda n, i, t: print(f"\r  {clean(n)[:40]}: {i:,} of {t:,} functions ", end="", file=sys.stderr, flush=True)) if sys.stderr.isatty() else None
            r["deep"], notes = deep_scan(stem, a.deep_limit, say, a.code, (r.get("unlock") or {}).get("unlocked", False))
            r["code"] = r.get("code", []) + notes
        if a.code and (src := [(x.get("how", x["name"]), x["source"]) for x in everything(r) if x.get("source")]):
            Path(f"{stem}.code.txt").write_text("\n\n".join(f"==== {n} (text only, do not run) ====\n{t}" for n, t in src))
            r["code"] = r.get("code", []) + [f"Script text: {stem}.code.txt"]
        import lab
        lab.attach(r)
        Path(f"{stem}.json").write_text(json.dumps(r, indent=1))
        text = to_text(r)
        Path(f"{stem}.txt").write_text(text + "\n")
        import insight
        Path(f"{stem}.report.md").write_text(insight.report(r))
        print(text if len(files) == 1 else f"{r['verdict']:<18} {r['score']:>3}  {clean(str(f))}")
        worst, partial = max(worst, r["score"]), partial or bool(r["missed"])
    print(f"\nReports saved in {out}")
    return 2 if worst >= 60 else 1 if worst >= 30 or partial else 0


if __name__ == "__main__":
    sys.exit(main())
