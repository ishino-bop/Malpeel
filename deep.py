"""Deep scan: rebuild every function as readable code, then list everything the code does, with the line that shows it.

Slow on purpose. Nothing is run. Each finding points at a function and a line, so a person can check it.
"""
import re

UNLOCKED = "**This is only the outer wrapper.** It unlocked itself on the VM, and the program that was hidden inside is checked separately in this report."
WRAPPED = ("**This program is packed, so only its outer wrapper could be read.** The real code is locked inside. A short or clean list here is not good news. "
           "Unless you trust where it came from, treat it as unsafe.")
SECTIONS = ["Outgoing connections", "Ports", "Web and server addresses", "Data at risk", "Files", "Registry", "Programs and commands", "Starts by itself", "Other programs it touches",
            "Watches you", "Defenses it uses", "Encryption", "Hidden text it unscrambles", "System calls it hides", "Deletes or wipes"]

CALLS = [   # (section, what it does, names)
    ("Outgoing connections", "Connects to a server", "connect WSAConnect ConnectEx InternetConnect WinHttpConnect InternetOpenUrl URLDownloadToFile URLDownloadToCacheFile HttpSendRequest HttpOpenRequest WinHttpSendRequest WinHttpOpenRequest curl_easy_perform sendto"),
    ("Outgoing connections", "Looks up a server name", "getaddrinfo GetAddrInfo GetAddrInfoEx gethostbyname DnsQuery_ DnsQuery"),
    ("Ports", "Waits for others to connect in", "bind listen accept WSAAccept"),
    ("Files", "Opens or creates a file", "CreateFile CreateFile2 fopen fopen64 _wfopen open openat NtCreateFile"), ("Files", "Copies or moves a file", "CopyFile CopyFileEx MoveFile MoveFileEx rename"),
    ("Files", "Searches folders", "FindFirstFile FindFirstFileEx opendir readdir ftw nftw"), ("Files", "Creates a folder", "CreateDirectory CreateDirectoryEx mkdir"), ("Files", "Hides or changes a file's settings", "SetFileAttributes chmod fchmod chattr"),
    ("Deletes or wipes", "Deletes files", "DeleteFile RemoveDirectory unlink unlinkat rmdir remove"),
    ("Registry", "Writes to the registry", "RegSetValue RegSetValueEx RegCreateKey RegCreateKeyEx RegSetKeyValue"), ("Registry", "Reads the registry", "RegOpenKey RegOpenKeyEx RegQueryValueEx RegGetValue RegEnumKeyEx RegEnumValue"), ("Registry", "Deletes from the registry", "RegDeleteKey RegDeleteValue RegDeleteTree RegDeleteKeyEx"),
    ("Programs and commands", "Starts a program", "CreateProcess CreateProcessAsUser CreateProcessWithToken CreateProcessWithLogon ShellExecute ShellExecuteEx WinExec system _wsystem popen _popen execve execv execvp execl execlp posix_spawn posix_spawnp"),
    ("Starts by itself", "Installs a service", "CreateService ChangeServiceConfig"),
    ("Other programs it touches", "Lists running programs", "CreateToolhelp32Snapshot Process32First Process32Next EnumProcesses"), ("Other programs it touches", "Opens another program", "OpenProcess ptrace task_for_pid"),
    ("Other programs it touches", "Writes into another program", "WriteProcessMemory NtWriteVirtualMemory VirtualAllocEx CreateRemoteThread CreateRemoteThreadEx QueueUserAPC SetThreadContext NtMapViewOfSection NtUnmapViewOfSection process_vm_writev mach_vm_write"), ("Other programs it touches", "Stops another program", "TerminateProcess kill"),
    ("Watches you", "Watches the keyboard or mouse", "SetWindowsHookEx GetAsyncKeyState GetKeyState GetKeyboardState RegisterRawInputDevices CGEventTapCreate XQueryKeymap"), ("Watches you", "Takes screenshots", "BitBlt StretchBlt PrintWindow CGWindowListCreateImage CGDisplayCreateImage"), ("Watches you", "Reads or changes the clipboard", "GetClipboardData SetClipboardData"),
    ("Data at risk", "Unlocks passwords saved in Windows", "CryptUnprotectData CredEnumerate CredRead NCryptDecrypt"), ("Data at risk", "Reads the Mac keychain", "SecItemCopyMatching SecKeychainFindGenericPassword SecKeychainFindInternetPassword SecKeychainItemCopyContent"),
    ("Defenses it uses", "Checks if it is being studied", "IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess NtSetInformationThread OutputDebugString"), ("Defenses it uses", "Gives itself more power", "AdjustTokenPrivileges ImpersonateLoggedOnUser DuplicateTokenEx SetThreadToken setuid setresuid AuthorizationExecuteWithPrivileges"),
    ("Defenses it uses", "Makes hidden code runnable", "VirtualProtect VirtualProtectEx NtProtectVirtualMemory mprotect"),
    ("Encryption", "Encrypts or decrypts data", "CryptEncrypt CryptDecrypt BCryptEncrypt BCryptDecrypt CryptDeriveKey BCryptGenerateSymmetricKey EVP_EncryptInit_ex EVP_DecryptInit_ex EVP_CipherInit_ex"),
]
API = {n: (s, w) for s, w, names in CALLS for n in names.split()}
PORT_ARG = {"InternetConnect": 2, "WinHttpConnect": 2, "htons": 0}
TARGET = [   # (section, what, pattern in text the code uses)
    ("Data at risk", "Browser logins, cookies or history", r"Login Data|\\Cookies\b|/Cookies\b|Web Data|Local State|key4\.db|logins\.json|cookies\.sqlite|\\User Data\b|places\.sqlite|os_crypt|encrypted_key"),
    ("Data at risk", "Crypto wallets", r"wallet\.dat|Exodus|Electrum|Atomic\\|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn|Ledger Live|Coinomi|\bseed phrase\b"),
    ("Data at risk", "Discord, Telegram or other chat accounts", r"discord(?:canary|ptb)?\\|Local Storage\\leveldb|\\tdata\b|Telegram Desktop|\\Signal\\|\.config/discord"),
    ("Data at risk", "Game accounts", r"\\Steam\\|loginusers\.vdf|ssfn|\\\.minecraft|Epic Games|Battle\.net|RiotGames|\bRoblox\b"),
    ("Data at risk", "Server, cloud and developer keys", r"\.ssh[\\/]|id_rsa|\.aws[\\/]|\.kube[\\/]|\.git-credentials|\.npmrc|\.docker[\\/]|\.env\b"),
    ("Data at risk", "AI tool accounts", r"[\\/]\.(?:claude|codex|gemini)\b"), ("Data at risk", "Password managers", r"KeePass|\.kdbx|Bitwarden|1Password|LastPass|Dashlane"),
    ("Data at risk", "Email, FTP, VPN and remote access logins", r"Thunderbird|Outlook\\Profiles|FileZilla|recentservers\.xml|WinSCP|OpenVPN|NordVPN|ProtonVPN|AnyDesk|TeamViewer"),
    ("Data at risk", "Your documents", r"\\(?:Desktop|Documents|Downloads)\b|/(?:Desktop|Documents|Downloads)\b|\*\.(?:docx?|pdf|txt|xlsx?|jpe?g|png)\b"),
    ("Data at risk", "Passwords stored by the system", r"/etc/shadow|\\config\\SAM\b|login\.keychain|lsass"),
    ("Starts by itself", "Adds itself to startup", r"CurrentVersion\\Run|schtasks|\\Start Menu\\Programs\\Startup|crontab|/etc/cron|LaunchAgents|LaunchDaemons|/etc/systemd|\.bashrc|\\Winlogon"),
    ("Defenses it uses", "Interferes with antivirus", r"MpPreference|DisableAntiSpyware|DisableRealtimeMonitoring|AmsiScanBuffer|EtwEventWrite|MsMpEng|\bExclusionPath"),
    ("Defenses it uses", "Checks for a test machine", r"VBox|VMware|vmtoolsd|SbieDll|QEMU|\bXen\b|Hyper-V|wireshark|procmon|x64dbg|ollydbg|fiddler"),
    ("Deletes or wipes", "Removes backups or logs", r"vssadmin|shadowcopy|wbadmin|bcdedit|wevtutil|\bHISTFILE\b|/var/log"),
    ("Programs and commands", "Runs a system command", r"(?i:\bcmd(?:\.exe)?\s+/[ck]|powershell|\bwmic\b|\bnetsh\b|\brundll32\b|\bmshta\b|\bcertutil\b|\bcurl\s|\bwget\s|/bin/(?:ba)?sh\b|osascript)"),
]
TARGET = [(s, w, re.compile(p)) for s, w, p in TARGET]
URL = re.compile(r"(?:https?|ftp|wss?|tcp)://[^\s\"'<>|]{4,200}", re.I)
HOST = re.compile(r"^(?:[a-z0-9-]{1,63}\.)+(?:com|net|org|io|cc|cv|to|ru|cn|xyz|top|su|info|biz|site|online|pro|me|co|tk|pw|click|shop|app|dev|gg|duckdns\.org|onion)$|^(?:\d{1,3}\.){3}\d{1,3}$", re.I)
NUM = r"-?(?:0x[0-9a-f]+|\d+)"
USUAL = {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "email", 53: "name lookups", 80: "web", 110: "email", 143: "email", 443: "secure web", 445: "Windows file sharing", 465: "email", 587: "email", 993: "email", 1080: "proxy",
         1433: "database", 3306: "database", 3389: "Remote Desktop", 5432: "database", 5900: "VNC screen sharing", 6379: "database", 6667: "chat (IRC)", 8080: "web", 8443: "secure web", 9001: "Tor", 9050: "Tor"}


BAD = re.compile(r"Browser logins|Crypto wallets|chat accounts|Game accounts|developer keys|AI tool|Password managers|remote access logins|Passwords stored|Unlocks passwords|Mac keychain|Writes into another|Watches the keyboard|Interferes with antivirus|Removes backups|writes into another|unlocks passwords|watches the keyboard|exact address")
WARN = re.compile(r"Waits for others|Opens this port|Connects|Runs a system command|Adds itself|Installs a service|Takes screenshots|clipboard|being studied|test machine|more power|hidden code runnable|Text (?:built|locked)|only while running|Stops another|Your documents|Hides or changes|Address in the code|Server name")


def level(what):
    return "bad" if BAD.search(what) else "warn" if WARN.search(what) else "info"


def base(n):
    return n[:-1] if len(n) > 3 and n[-1] in "AW" and n[:-1] in API or n[:-1] in PORT_ARG else n


def statements(code):
    """[(line number, one full statement, the text it uses)]"""
    out, buf, first, notes = [], "", 0, []
    for i, line in enumerate(code.split("\n"), 1):
        body, _, note = line.partition("/* text: ")
        if note:
            notes += [x for x in note.rsplit("*/", 1)[0].strip().split(" | ") if x]
        if not buf:
            first = i
        buf += " " + body.strip()
        if re.search(r"[;{}:]\s*$", body) or not body.strip():
            if buf.strip():
                out.append((first, re.sub(r"\s+", " ", buf).strip(), notes))
            buf, notes = "", []
    if buf.strip():
        out.append((first, buf.strip(), notes))
    return out


def args(s, at):
    """Arguments of the call whose '(' is at position `at`."""
    d, cur, out = 0, "", []
    for c in s[at:]:
        if c in "([":
            d += 1
            if d == 1:
                continue
        elif c in ")]":
            d -= 1
            if d == 0:
                break
        if c == "," and d == 1:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
    return out + [cur.strip()]


def number(a):
    m = re.fullmatch(r"(?:\([\w *]+\))*(" + NUM + ")", a, re.I)
    return int(m.group(1), 0) if m else None


def ascii_of(v, size):
    b = v.to_bytes(size, "little", signed=v < 0) if -(1 << 63) <= v < 1 << 64 and (v >= 0 or size == 8) and v < 1 << (8 * size) else b""
    t = b.rstrip(b"\0")
    return t.decode("ascii") if t and b"\0" not in t and all(32 <= c < 127 for c in t) else None


def built_text(st):
    """Text put together piece by piece on the stack, a common way to hide it from plain text searches."""
    out, run, start, wide = [], "", 0, 0
    for ln, s, _ in st + [(0, "", [])]:
        m = re.fullmatch(r"(?:\*?\(?[\w *]*\)?)?[\w\[\].]*(?:Stack|local|acStack|auStack|axStack)\w*(?:\[[\w]+\])?(?:\._\d+_\d+_)? = (?:\([\w *]+\))?(" + NUM + r"|'(?:[^'\\]|\\.)');", s[:600])
        t = None
        if m:
            v = m.group(1)
            if v[0] == "'":
                t = v[1:-1] if len(v) == 3 else "" if v == "'\\0'" else None
            else:
                n = int(v, 0)
                t = "" if n == 0 else ascii_of(n, 8 if abs(n) > 0xFFFFFFFF else 4 if abs(n) > 0xFFFF else 2 if n > 0xFF else 1)
                if t is None and n > 0:          # two-byte letters
                    b = n.to_bytes(8, "little")
                    w = b[::2].rstrip(b"\0")
                    if not any(b[1::2]) and len(w) > 1 and all(32 <= c < 127 for c in w):
                        t = w.decode()
        if t is None:
            if len(run) >= 5 and re.search(r"[A-Za-z]{3}|\d\.\d", run) and len(set(run)) > 3:
                out.append((start, run))
            run = ""
        else:
            start = start if run else ln
            run += t
    return out


def wordy(b):
    """How much of this looks like words, paths or addresses rather than noise."""
    good = sum(len(m) for m in re.findall(rb"[A-Za-z]{2,}|[0-9]+|[ .:/\\_-]", b))
    return good / max(1, len(b)) - .1 * len(re.findall(rb"[a-z][A-Z]|[A-Za-z][0-9][A-Za-z]", b)) / max(1, len(b) / 8)


def unscramble(prog, code, refs):
    """If the code XORs with a fixed number, try that number on the data it points at."""
    keys = {int(k, 16) for k in re.findall(r"\^ (?:\([\w ]+\))?(0x[0-9a-f]{1,2})\b", code)} - {0, 0xFF, 1}
    out = []
    for r in list(refs)[:60] if keys and len(keys) < 6 else []:
        if any(a <= r < b for a, b in getattr(prog, "code", [])) or r in prog.iat:
            continue
        b = prog.read(r, 600)
        if len(b) < 6:
            continue
        for k in keys:
            t = bytes(c ^ k for c in b)
            m = re.match(rb"[\x20-\x7e]{6,}", t) or re.match(rb"(?:[\x20-\x7e]\0){6,}", t)
            raw = re.match(rb"[\x20-\x7e]*", b).group()
            if m and len(set(m.group())) > 4:
                s = m.group().replace(b"\0", b"")
                if wordy(s) > .85 and (len(raw) < 6 or wordy(raw[:len(s)]) < wordy(s) - .15):    # must read better unlocked than locked
                    out.append((k, s.decode()))
    return out


def sockaddr(st):
    """Server and port packed into one number: (line, ip or None, port)."""
    out = []
    for i, (ln, s, _) in enumerate(st):
        for m in re.finditer(r"= (?:\([\w *]+\))?(" + NUM + r");", s):
            v = int(m.group(1), 0) & 0xFFFFFFFFFFFFFFFF
            if v & 0xFFFF == 2 and 0xFFFF < v:
                port = (v >> 24 & 0xFF) | (v >> 16 & 0xFF) << 8
                ip = ".".join(str(v >> k & 0xFF) for k in (32, 40, 48, 56)) if v >> 32 else None
                if port:
                    out.append((ln, ip, port))
            elif v == 2:
                for ln2, s2, _ in st[i + 1:i + 5] + st[max(0, i - 4):i]:
                    m2 = re.search(r"= (?:\([\w *]+\))?(" + NUM + r");", s2)
                    if m2 and 0xFF < (w := int(m2.group(1), 0)) <= 0xFFFF:
                        out.append((ln2, None, (w & 0xFF) << 8 | w >> 8))
                        break
    return out


class Deep:
    """Runs one function at a time so the web page can show progress and stop early."""

    def __init__(self, data, name, groups, weights, patterns, decompile):
        import readcode as R
        kind = "elf" if data[:4] == b"\x7fELF" else "pe" if data[:2] == b"MZ" else "macho"
        self.R, self.name, self.decompile = R, name, decompile
        self.prog = R.Program(data) if kind == "pe" else R.NativeProgram(data, kind)
        self.todo = R.rank(self.prog, groups, weights, patterns)
        self.all, self.size = list(self.todo), len(data)
        import engines
        names = [s.Name.rstrip(b"\0").decode("latin-1") for s in self.prog.pe.sections] if kind == "pe" else []
        self.locked = engines.packer(names) or (kind == "elf" and b"UPX!" in data[:4096])
        self.total, self.good, self.bad = len(self.todo), 0, 0
        self.items, self.texts, self.funcs, self.code, self.lines = {}, {}, [], [], 0
        import sys
        self.bad_hosts = getattr(sys.modules.get("malpeel"), "DB", {}).get("addresses")
        self.shown = {x for x in self.prog.iat.values()}

    def add(self, section, what, detail, f, line, src):
        k = (section, what, detail)
        it = self.items.setdefault(k, {"section": section, "what": what, "detail": detail, "function": f"sub_{f['start']:x}", "line": line, "level": self.rated(section, what, detail), "times": 0})
        it["times"] += 1
        return section

    def rated(self, section, what, detail):
        """Addresses are judged one by one. Everything else is judged by what it does."""
        if section in ("Web and server addresses", "Outgoing connections") and re.search(r"\w\.\w", detail) and not detail.startswith("using"):
            import virtual
            got = virtual.rate(next(x for x in re.split(r"[\s;]+", detail) if re.search(r"\w\.\w", x)), self.bad_hosts)[0]
            return {"bad": "bad", "warn": "warn", "known": "info"}.get(got, "warn")
        return level(what)

    def step(self, n=1):
        """Handle the next n functions. Returns how many are left."""
        for f in self.todo[:n]:
            self._one(f)
        self.todo = self.todo[n:]
        return len(self.todo)

    def _one(self, f):
        R, p = self.R, self.prog
        lines, refs, calls = R.instructions(p, f)
        code = None
        if f["end"] - f["start"] <= 60_000:
            code = self.decompile(p, f, refs, calls)
        for t in f["text"]:
            self.texts.setdefault(t, f"sub_{f['start']:x}")
        if not code:
            self.bad += 1
            # The instructions still name the calls and text, so use those.
            code = "\n".join(re.sub(r'^.*?   ; (.*)$', lambda m: f"x; /* text: {m.group(1).strip(chr(34))} */" if m.group(1)[0] == '"' else f"{m.group(1)}();", l) for l in lines if "   ; " in l)
            exact = False
        else:
            self.good += 1
            code, exact = R.add_text_notes(p, code), True
            seen = [m.group(1) for l in lines if (m := re.search(r"   ; ([A-Za-z_]\w+)$", l))]
            lost = [n for n in dict.fromkeys(seen) if base(n) in API and n not in code]
            code += "".join(f"\n{n}();   /* seen in the raw instructions only */" for n in lost)
        st, did = statements(code), []
        self.lines += len([s for _, s, _ in st if s not in ("{", "}")])
        for ln, s, notes in st:
            for m in re.finditer(r"\b([A-Za-z_]\w{2,})\(", s):
                n = base(m.group(1))
                if n in API:
                    sec, what = API[n]
                    did.append((sec, self.add(sec, what, "; ".join(notes)[:200] or f"using {m.group(1)}", f, ln, s) and what))
                if n in PORT_ARG:
                    a = args(s, m.end() - 1)
                    v = number(a[PORT_ARG[n]]) if len(a) > PORT_ARG[n] else None
                    if v and 0 < v < 65536:
                        self.port(v, None, f, ln, s, code)
                if n == "GetProcAddress" or n == "dlsym":
                    for t in notes:
                        if re.fullmatch(r"[A-Za-z_]\w{3,60}", t) and t not in self.shown:
                            w = API.get(base(t))
                            self.add("System calls it hides", "Finds this call only while running" + (f": {w[1][0].lower() + w[1][1:]}" if w else ""), t, f, ln, s)
            for t in notes:
                self.look(t, f, ln, s, did)
        if any(re.search(r"; (?:GetProcAddress|dlsym)\b", l) for l in lines):      # the same, from the instructions, in case the rebuilt code lost the text
            named = {x["detail"] for x in self.items.values() if x["section"] == "System calls it hides"}
            for t in f["text"]:
                if base(t) in API and t not in self.shown and not any(t in d for d in named):
                    self.add("System calls it hides", "Finds this call only while running: " + API[base(t)][1][0].lower() + API[base(t)][1][1:], t, f, 0, "")
        if re.search(r"\b(?:connect|WSAConnect|bind|sendto|socket|WSASocket\w)\(", code):
            for ln, ip, port in sockaddr(st):
                self.port(port, ip, f, ln, next((s for l, s, _ in st if l == ln), ""), code)
        for ln, t in built_text(st):
            self.texts.setdefault(t, f"sub_{f['start']:x}")
            self.add("Hidden text it unscrambles", "Text built piece by piece", t, f, ln, "built from separate numbers in the code")
            self.look(t, f, ln, f"hidden text: {t}", did)
        for k, t in unscramble(p, code, refs):
            self.texts.setdefault(t, f"sub_{f['start']:x}")
            self.add("Hidden text it unscrambles", f"Text locked with the number {k:#x}", t[:200], f, 0, f"decoded with XOR {k:#x}")
            self.look(t, f, 0, f"hidden text: {t[:120]}", did)
        did = list(dict.fromkeys(w for _, w in did))
        self.funcs.append({"name": f"sub_{f['start']:x}", "size": f["end"] - f["start"], "does": did, "rebuilt": exact})
        self.code.append((bool(did), f"/* ==== sub_{f['start']:x}" + (": " + ", ".join(did) if did else "") + ("" if exact else ". Could not be rebuilt, calls and text only") + " */\n" + code))

    def look(self, t, f, ln, s, did):
        for u in URL.findall(t):
            self.add("Web and server addresses", "Address in the code", u, f, ln, s)
        if HOST.match(t.strip()):
            self.add("Web and server addresses", "Server name in the code", t.strip(), f, ln, s)
        for sec, what, p in TARGET:
            if p.search(t):
                did.append((sec, what))
                self.add(sec, what, t[:200], f, ln, s)

    def port(self, v, ip, f, ln, s, code):
        server = re.search(r"\b(?:bind|listen)\(", code) and not re.search(r"\b(?:WSAC|c)onnect\(", code)
        use = f" (normally {USUAL[v]})" if v in USUAL else ""
        self.add("Ports", "Opens this port and waits" if server else "Connects out to this port", f"{v}{use}", f, ln, s)
        if ip and not server:
            self.add("Outgoing connections", "Connects to this exact address", f"{ip}:{v}", f, ln, s)

    def result(self):
        order = {s: i for i, s in enumerate(SECTIONS)}
        rank = {"bad": 0, "warn": 1, "info": 2}
        items = sorted(self.items.values(), key=lambda x: (order[x["section"]], rank[x["level"]], x["detail"].startswith("using "), x["what"], x["detail"]))
        # "using X" lines only matter when nothing more exact was found for the same action.
        exact = {(x["section"], x["what"]) for x in items if not x["detail"].startswith("using ")}
        items = [x for x in items if not x["detail"].startswith("using ") or (x["section"], x["what"]) not in exact]
        n = {k: sum(x["level"] == k for x in items) for k in ("bad", "warn", "info")}
        # Packed programs show only a small unpacker. Say so, or a short clean list looks like good news.
        code = sum(b - a for a, b in ((f["start"], f["end"]) for f in self.all))
        wrapped = self.locked or self.size > 40_000 and code < self.size * .02
        return {"name": self.name, "wrapped": bool(wrapped), "lines": self.lines, **n, "functions": self.total, "read": self.good + self.bad, "rebuilt": self.good, "left": len(self.todo), "items": items,
                "texts": [[t, w] for t, w in sorted(self.texts.items(), key=lambda x: x[0].lower())], "actions": [x for x in self.funcs if x["does"]]}

    def source(self):
        """All rebuilt code, the functions that do something first."""
        return "/* Rebuilt from machine code. Names are made up and details can be wrong. For reading only, do not compile. */\n\n" + "\n\n".join(c for _, c in sorted(self.code, key=lambda x: not x[0]))


LEVEL = {"bad": "Dangerous", "warn": "Careful", "info": "Info"}


def defang(s):
    return re.sub(r"(?i)\bhttp", "hxxp", s) if "://" in s else s


def safe(it):
    d = it["detail"]
    if it["section"] in ("Outgoing connections", "Web and server addresses") or "://" in d:
        d = defang(d).replace(".", "[.]") if "using" not in d else d
    return d


def report(R):
    """The whole list as Markdown."""
    c = lambda s: "`" + str(s).replace("`", "'").replace("|", "\\|") + "`"
    L = []
    for r in R:
        L += [f"# Deep scan: {r['name']}", "", f"Checked {r['lines']:,} lines of code in {r['read']:,} of {r['functions']:,} functions: **{r['bad']} dangerous**, {r['warn']} to be careful with, {r['info']} for information." +
              (f" For {r['read'] - r['rebuilt']:,} more, only their calls and text could be read." if r["read"] > r["rebuilt"] else "") + (f" Stopped early with {r['left']:,} left." if r["left"] else ""), "",
              *([UNLOCKED if r.get("unlocked") else WRAPPED, ""] if r["wrapped"] else []), "This is what the code contains, not a recording. Some of it may never run, and parts that are encrypted or downloaded later can't be seen.", ""]
        for s in SECTIONS:
            rows = [x for x in r["items"] if x["section"] == s]
            if rows:
                L += [f"## {s}", "", "| Risk | What it does | Detail | Where |", "|---|---|---|---|"]
                L += [f"| {LEVEL[x['level']]} | {x['what']} | {c(safe(x))} | {x['function']}" + (f", line {x['line']}" if x["line"] else "") + " |" for x in rows] + [""]
        if not r["items"]:
            L += ["Nothing notable was found in the code.", ""]
        if r["actions"]:
            L += ["## Function by function", ""] + [f"- **{f['name']}** ({f['size']:,} bytes): {', '.join(f['does'])}" for f in r["actions"]] + [""]
        L += ["## All text the code uses", ""] + [f"- {c(defang(t))} in {w}" for t, w in r["texts"]] + [""]
    return "\n".join(L)
