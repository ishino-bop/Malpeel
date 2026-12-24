"""Readers for everything that is not a plain Windows program. Nothing is run.

look(data, name, kind) returns {"kind", "label", "facts", "flags", "layers", "native"}:
flags are (points, reason, check) and layers are (how it was stored, bytes).
"""
import base64, binascii, bz2, io, json, re, struct, tarfile, zipfile, zlib

try:
    import lzma
except ImportError:          # not in the browser, where 7-Zip handles these instead
    lzma = None
LIMIT = 100 * 1024 * 1024

LABEL = {"exe": "a Windows program", "elf": "a Linux program", "macho": "a Mac program", "zip": "a zip archive", "7z": "a 7z archive",
         "rar": "a RAR archive", "cab": "a Windows cabinet archive", "iso": "a disk image (ISO)", "dmg": "a Mac disk image (DMG)", "xar": "a Mac installer package",
         "tar": "a tar archive", "gzip": "a gzip file", "xz": "an xz file", "bzip2": "a bzip2 file", "deb": "a Debian or Ubuntu package", "rpm": "an RPM package",
         "pdf": "a PDF", "ole": "an old-style Office file", "msi": "a Windows installer package (MSI)", "office": "an Office document", "rtf": "an RTF document",
         "lnk": "a Windows shortcut", "html": "a web page", "apk": "an Android app", "jar": "a Java program", "extension": "a browser extension",
         "crx": "a browser extension", "asar": "an Electron app archive", "text": "a text file", "script": "a script", "unknown": "a type malpeel doesn't recognize",
         "pyc": "compiled Python", "dex": "Android app code", "png": "a PNG image", "jpeg": "a JPEG image", "javaclass": "compiled Java", "email": "a saved email"}
ARCHIVES = {"7z", "rar", "cab", "iso", "dmg", "xar", "tar", "gzip", "xz", "bzip2", "deb", "rpm", "msi"}

SCRIPT_EXT = {"ps1": "PowerShell", "psm1": "PowerShell", "js": "JavaScript", "jse": "JavaScript", "mjs": "JavaScript", "cjs": "JavaScript",
              "vbs": "VBScript", "vbe": "VBScript", "bas": "VBA", "wsf": "Windows Script", "hta": "HTA", "bat": "batch", "cmd": "batch",
              "sh": "shell", "bash": "shell", "zsh": "shell", "command": "shell", "py": "Python", "pyw": "Python", "applescript": "AppleScript",
              "scpt": "AppleScript", "rb": "Ruby", "pl": "Perl", "php": "PHP", "lua": "Lua", "reg": "registry file", "plist": "Mac settings file",
              "service": "Linux service file", "desktop": "Linux shortcut", "url": "web shortcut"}
SCRIPT_LOOK = [("PowerShell", r"(?im)^\s*(?:\$\w+\s*=|param\s*\(|function\s+\w+-\w+|Invoke-|Set-ExecutionPolicy|New-Object\s)|\bIEX\b|-ExecutionPolicy"),
               ("batch", r"(?im)^\s*@echo off|^\s*setlocal\b"), ("VBScript", r"(?i)\bCreateObject\s*\(|^\s*Sub\s+\w+\s*\(|On Error Resume Next"),
               ("JavaScript", r"(?m)^\s*(?:var|let|const)\s+\w+\s*=|\bfunction\s*\w*\s*\(|=>\s*\{|require\(['\"]"),
               ("Python", r"(?m)^(?:import \w+|from \w[\w.]* import |def \w+\()"), ("AppleScript", r"(?m)^\s*tell application |do shell script")]
SHEBANG = [("Python", b"python"), ("JavaScript", b"node"), ("Perl", b"perl"), ("Ruby", b"ruby"), ("PHP", b"php"), ("AppleScript", b"osascript"), ("PowerShell", b"pwsh"), ("shell", b"sh")]

SCRIPT_RULES = [   # (points, why, pattern)
    (60, "Downloads code and runs it straight away", r"(?:\bIEX\b|Invoke-Expression)\s*[(\"'&$-][^\n]{0,300}?(?:DownloadString\s*\(|Net\.WebClient|(?:Invoke-WebRequest|\bIWR\b|\bIRM\b|Invoke-RestMethod)\s+[^\s|,)])|(?:DownloadString\s*\(|(?:\bIWR\b|\bIRM\b|Invoke-WebRequest|Invoke-RestMethod)\s+[^\s|,)])[^\n]{0,300}\|\s*(?:IEX\b|Invoke-Expression)"),
    (40, "Uses a built-in Windows tool to fetch or run hidden code", r"certutil(?:\.exe)?[^\n]{0,80}(?:-decode|-urlcache)|bitsadmin[^\n]{0,60}/transfer|mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|regsvr32[^\n]{0,60}/i:http|rundll32[^\n]{0,40}javascript:"),
    (50, "Runs code it unpacks from scrambled text", r"exec\s*\(\s*(?:compile\s*\(\s*)?(?:__import__\(['\"](?:base64|zlib|marshal)|base64\.|zlib\.|marshal\.|bytes\()|eval\s*\(\s*(?:atob|unescape|Buffer\.from|function\s*\(p,a,c,k)|(?:\bIEX\b|Invoke-Expression)[^\n]{0,200}FromBase64String|FromBase64String[^\n]{0,400}(?:\bIEX\b|Invoke-Expression|\.Load\()|base64\s+(?:-d|-D|--decode)[^\n]{0,60}\|\s*(?:ba|z|da)?sh\b"),
    (25, "A script that controls Windows through WScript.Shell", r"WScript\.Shell|Shell\.Application"),
    (30, "Loads a program straight into memory", r"\[(?:System\.)?Reflection\.Assembly\]::Load|VirtualAlloc\b[^\n]{0,400}CreateThread|GetDelegateForFunctionPointer"),
    (30, "Reads browser databases and sends data out", r"(?s)\A(?=.*(?:Login Data\b(?!s)|(?:Default|Network|Profiles?)[\\/]+Cookies\b|key4\.db|User Data[\\/]+Local State|cookies\.sqlite))(?=.*(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|requests\.post|fetch\())"),
    (35, "Sends data to a Discord or Telegram bot", r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot"),
]
HTML_RULES = [
    (60, "Tricks people into pasting a command (known as ClickFix)", r"(?s)\A(?=.*(?:clipboard\.writeText|execCommand\(['\"]copy))(?=.*(?:powershell|mshta|cmd(?:\.exe)? /c|curl [^\n]{0,80}\|\s*(?:ba|z)?sh|Win(?:dows)?\s*\+\s*R|\bosascript\b))"),
    (40, "Builds a file inside the page and downloads it by itself (HTML smuggling)", r"(?s)\A(?=.*(?:atob\(|Uint8Array))(?=.*new Blob\()(?=.*(?:\.click\(\)|msSaveOrOpenBlob))"),
    (15, "Asks for a password on a page saved as a file", r"<input[^>]{1,500}type=[\"']?password"),
]
UNIX_CALLS = {
    "talk to the network": ["connect", "getaddrinfo", "gethostbyname", "sendto", "curl_easy_perform", "SSL_connect", "CFStreamCreatePairWithSocketToHost"],
    "inject code into other programs": ["process_vm_writev", "mach_vm_write", "task_for_pid", "thread_create_running"],
    "decrypt saved secrets": ["SecItemCopyMatching", "SecKeychainFindGenericPassword", "SecKeychainFindInternetPassword", "SecKeychainItemCopyContent", "secret_password_lookup_sync"],
    "watch keys, screen or clipboard": ["CGEventTapCreate", "CGWindowListCreateImage", "CGDisplayCreateImage", "XQueryKeymap", "XRecordCreateContext"],
    "change privileges or impersonate": ["setresuid", "AuthorizationExecuteWithPrivileges", "init_module", "finit_module"],
    "detect debuggers": ["ptrace"], "start programs": ["execve", "execvp", "execl", "system", "popen", "posix_spawn", "posix_spawnp"],
}
DOTNET_CALLS = {
    "talk to the network": r"WebClient|HttpClient|HttpWebRequest|TcpClient|Socket", "decrypt saved secrets": r"ProtectedData|CredRead|BCryptDecrypt",
    "inject code into other programs": r"WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetThreadContext",
    "watch keys, screen or clipboard": r"SetWindowsHookEx|GetAsyncKeyState|CopyFromScreen|Clipboard", "start programs": r"ProcessStartInfo",
    "list other programs": r"GetProcesses\b",
}


def clean(s):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(s))


def text_of(data):
    for bom, enc in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"), (b"\xef\xbb\xbf", "utf-8")):
        if data.startswith(bom):
            return data[len(bom):].decode(enc, "replace")
    if data[1:2] == b"\0" and data[3:4] == b"\0":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


# ---------- what is it? ----------
def identify(data, name, kind):
    """Refine the first guess using structure, then the name."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    head = data[:4]
    if head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return "macho"
    if head in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):          # shared with Java class files
        return "macho" if len(data) > 8 and struct.unpack(">I", data[4:8])[0] < 20 else "javaclass"
    if kind == "unknown":
        for off, magic, k in ((0, b"MSCF", "cab"), (0, b"xar!", "xar"), (0, b"\xfd7zXZ\0", "xz"), (0, b"BZh", "bzip2"), (257, b"ustar", "tar"),
                              (0, b"!<arch>\ndebian", "deb"), (0, b"\xed\xab\xee\xdb", "rpm"), (0x8001, b"CD001", "iso"), (0, b"Cr24", "crx"), (0, b"dex\n", "dex")):
            if data[off:off + len(magic)] == magic:
                return k
        if data[-512:-508] == b"koly":
            return "dmg"
        if data[:4] == b"\x04\0\0\0" and data[16:18] == b'{"':
            return "asar"
        if data[2:4] == b"\r\n" and ext == "pyc":
            return "pyc"
    if data[-512:-508] == b"koly":
        return "dmg"
    if kind == "text" and data.startswith(b"!<arch>\ndebian"):
        return "deb"
    if kind == "zip":
        try:
            names = set(zipfile.ZipFile(io.BytesIO(data)).namelist())
        except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
            return kind
        if "AndroidManifest.xml" in names:
            return "apk"
        if "[Content_Types].xml" in names:
            return "office" if any(n.startswith(("word/", "xl/", "ppt/", "visio/")) for n in names) else kind
        if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
            return "jar"
        if "manifest.json" in names and b"manifest_version" in read_zip(data, "manifest.json"):
            return "extension"
        return kind
    if kind == "ole":
        return "msi" if ext in ("msi", "msp") or "_Tables".encode() in data[:0] or msi_clsid(data) else kind
    if kind in ("text", "unknown", "script"):
        t = text_of(data[:20000])
        if data.startswith(b"{\\rt"):
            return "rtf"
        printable = sum(c.isprintable() or c in "\r\n\t" for c in t) > .95 * max(1, len(t))
        import links
        if links.is_email(data):
            return "email"
        if ext in PAGE_EXT and len(t) > 3:                 # browsers open these as pages whatever they start with, padding and junk included
            return "html"
        if ext in ("bat", "cmd", "hta", "vbs", "vbe", "wsf") and len(t) > 3:      # Windows runs these even with junk in front
            return "script"
        if printable and len(t) > 3:
            if ext in SCRIPT_EXT or data[:2] == b"#!":
                return "script"
            if re.search(r"(?i)<!doctype html|<html|<svg[\s>]|<script", t[:4000]):
                return "html"
            if ext not in ("txt", "md", "json", "csv", "log", "xml", "yml", "yaml", "ini", "c", "h", "cpp", "rs", "go", "java", "ts", "css", "yar", "toml") and \
                    any(re.search(p, t) for _, p in SCRIPT_LOOK[:3]):
                return "script"
            return "text"
    return kind


def msi_clsid(data):
    return b"\x84\x10\x0c\0\0\0\0\0\xc0\0\0\0\0\0\0\x46" in data[:200_000]


def language(data, name):
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if data[:2] == b"#!":
        line = data[:120].split(b"\n")[0]
        for lang, w in SHEBANG:
            if w in line:
                return lang
    if ext in SCRIPT_EXT:
        return SCRIPT_EXT[ext]
    t = text_of(data[:20000])
    return next((lang for lang, p in SCRIPT_LOOK if re.search(p, t)), "unknown language")


def read_zip(data, name, limit=20_000_000):
    try:
        with zipfile.ZipFile(io.BytesIO(data)).open(name) as f:
            return f.read(limit)
    except (KeyError, zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError, EOFError, zlib.error):
        return b""


# ---------- scripts ----------
ROOM = 3_000_000
ODD = re.compile(r"(?i)fromCharCode|\[char\]|chrw?\(|\\x[0-9a-f]{2}|\\u00|base64|atob|\bset\s|%\w+%|\w[`^]\w|['\"]\s*[+&]\s*['\"]|\beval\b|\biex\b|-e(?:nc|c)?\w*\s|execute|powershell|[A-Za-z0-9+/=]{60}")


def condense(t):
    """Padding is a way to hide: a few bad lines in megabytes of filler. Drop repeats, then keep the odd-looking lines.
    Answers (text that fits, whether anything had to be left out)."""
    if len(t) <= ROOM:
        return t, False
    lines = list(dict.fromkeys(t.split("\n")))
    if sum(map(len, lines)) + len(lines) <= ROOM:
        return "\n".join(lines), False
    odd, n = [], 0
    for l in lines:
        for m in [l] if len(l) < 20_000 else [l[max(0, x.start() - 300):x.start() + 5000] for x in list(ODD.finditer(l))[:50]]:
            if n < ROOM // 2 and ODD.search(m):
                odd.append(m)
                n += len(m)
    return "\n".join([t[:ROOM // 5], *odd, t[-ROOM // 5:]]), True


def tidy_script(t):
    """Undo common scrambling as text only: joins, character codes, escapes, carets, encoded blobs."""
    start = t = condense(t)[0]
    q = r"""(?:'([^'\n]*)'|"([^"\n]*)")"""

    def codes(m):
        try:
            nums = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1))]
            s = "".join(map(chr, nums))
            return "'" + s.replace("'", "’") + "'" if s.isprintable() or "\n" in s else m.group()
        except (ValueError, OverflowError):
            return m.group()

    def b64(m):
        try:
            raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
            for enc in ("utf-16-le", "utf-8"):
                if enc == "utf-8" or raw[1:2] == b"\0":
                    s = raw.decode(enc)
                    if sum(c.isprintable() or c in "\r\n\t" for c in s) > .97 * len(s):
                        return "'" + s + "'"
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
        return m.group()
    marks = len(re.findall(r"(?<=[A-Za-z])[`^](?=[A-Za-z])", t))
    sets = dict(re.findall(r'(?im)^\s*@?set\s+"?([A-Za-z_]\w*)=([^"\r\n&|]{1,200})"?\s*$', t))
    for _ in range(6):
        old = t
        t = re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", t)
        t = re.sub(r"(?<=[A-Za-z])\^(?=[A-Za-z])", "", t)
        t = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: c if (c := chr(int(m.group(1), 16))).isprintable() and c not in "'\"\\" else m.group(), t)
        t = re.sub(r"\\u00([2-7][0-9a-fA-F])", lambda m: c if (c := chr(int(m.group(1), 16))).isprintable() and c not in "'\"\\" else m.group(), t)
        t = re.sub(r"(?i)String\.fromCharCode\(([\d\s,xXa-fA-F]+)\)", codes, t)
        t = re.sub(r"(?i)\[char\]\s*\(?(0x[0-9a-f]+|\d{2,5})\)?", codes, t)
        t = re.sub(r"(?i)\bChrW?\$?\((\d{2,5})\)", codes, t)
        t = re.sub(r"(?i)(?:\[(?:System\.)?Text\.Encoding\]::\w+\.GetString\(\s*)?\[(?:System\.)?Convert\]::FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)\)?", b64, t)
        t = re.sub(r"(?i)(?:atob|base64\.b64decode)\(\s*b?['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)", b64, t)
        t = re.sub(r"(?i)(?<=\s)-e(?:nc|ncodedcommand)?\s+['\"]?([A-Za-z0-9+/=]{24,})['\"]?", b64, t)
        t = re.sub(q + r"\s*[+&]\s*" + q, lambda m: "'" + "".join(g or "" for g in m.groups()) + "'", t)
        if sets:
            t = re.sub(r"%(\w+)%", lambda m: sets.get(m.group(1), m.group()), t)
        t = t[:3_000_000]
        if t == old:
            break
    return t if t != start and (marks > 2 or sets or len(start) - len(t) > 40 or abs(len(t) - len(start)) > 20 or t.count("'") != start.count("'")) else None


def look_script(data, name, out):
    t, lang = text_of(data), language(data, name)
    out["source"] = t[:40_000]
    out["label"] = f"a script ({lang})"
    for pts, why, rx in SCRIPT_RULES:
        if re.search(rx, t, re.I):
            if why.startswith("A script that controls") and lang in ("Python", "shell", "unknown language"):
                continue
            out["flags"].append((pts, why, "script"))
    longest = max((len(x) for x in t.split("\n")), default=0)
    codes = len(re.findall(r"(?i)\[char\]|chr\(|\\x[0-9a-f]{2}|fromCharCode", t))
    ticks = len(re.findall(r"[A-Za-z][`^][A-Za-z]", t)) if lang in ("PowerShell", "batch") else 0
    names = len(set(re.findall(r"\b_0x[0-9a-f]{4,}\b", t)))
    if codes > 40 or ticks > 15 or names > 20 or (longest > 20_000 and lang in ("PowerShell", "batch", "VBScript", "shell")):
        out["flags"].append((20, "Deliberately scrambled so people can't read it", "script"))
    import virtual
    if virtual.RUN and len(t) < 20_000_000 and (lang == "JavaScript" or lang in ("HTA", "Windows Script")):
        scripts, page = virtual.page_info(t, clean(name)) if lang != "JavaScript" else ([t], {"name": clean(name)})
        if scripts:
            virtual.judge(virtual.RUN(scripts, page), out, not re.search(r"\brequire\(|\bmodule\.exports|^\s*import\s", t, re.M), bad_list())
    if len(t) > ROOM and condense(t)[1]:
        out["missed"].append(["long", name, 0])
    if (c := tidy_script(t)):
        out["layers"].append((f"Script with the scrambling undone.{next((e for e, l in SCRIPT_EXT.items() if l == lang), 'txt')}", c.encode("utf-8", "replace")))


# ---------- Office, RTF, PDF, shortcuts, web pages ----------
def vba_unpack(b):
    """Decompress a VBA module (MS-OVBA 2.4.1)."""
    if b[:1] != b"\x01":
        return b""
    out, i = bytearray(), 1
    while i + 2 <= len(b) and len(out) < 10_000_000:
        h = struct.unpack("<H", b[i:i + 2])[0]
        end, i, start = min(len(b), i + (h & 0xFFF) + 3), i + 2, len(out)
        if not h & 0x8000:
            out += b[i:i + 4096]
            i = end
            continue
        while i < end:
            flags, i = b[i], i + 1
            for k in range(8):
                if i >= end:
                    break
                if flags >> k & 1:
                    tok = struct.unpack("<H", b[i:i + 2].ljust(2, b"\0"))[0]
                    i += 2
                    bits = max(4, (len(out) - start - 1).bit_length())
                    n, back = (tok & (0xFFFF >> bits)) + 3, (tok >> (16 - bits)) + 1
                    if back > len(out):
                        return bytes(out)
                    for _ in range(n):
                        out.append(out[-back])
                else:
                    out.append(b[i])
                    i += 1
    return bytes(out)


def vba_modules(ole):
    """Macro source from an OLE file: every stream that holds a compressed 'Attribute VB_' block."""
    src = []
    for path in ole.listdir():
        if len(path) > 1 and path[-2].upper() == "VBA":
            b = ole.openstream(path).read(20_000_000)
            for m in re.finditer(rb"\x01.\xb0?.?.?\0?Attribut", b, re.S):
                code = vba_unpack(b[m.start():])
                if b"Attribut" in code[:12]:
                    src.append((clean(path[-1]), code.decode("latin-1")))
                    break
    return src


def macro_flags(mods, out):
    t = "\n".join(c for _, c in mods)
    out["facts"].append(("Macros", ", ".join(n for n, _ in mods)))
    code = "\n".join(l for l in t.splitlines() if not l.startswith("Attribute "))
    if not code.strip():
        return
    auto = re.search(r"(?i)\b(?:Auto_?Open|Auto_?Close|AutoExec|Document_Open|Document_Close|Workbook_Open|Workbook_Activate|\w+_Layout|\w+_Painted)\b", t)
    act = re.search(r"(?i)\bShell\b|CreateObject|URLDownloadToFile|WScript|powershell|MSXML2|ADODB\.Stream|\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)|GetObject\(|\bEnviron", t)
    out["flags"].append((10, "Contains macros (small programs inside the document)", "document"))
    if auto and act:
        out["flags"].append((55, f"Macro starts by itself ({auto.group()}) and can run or download things ({act.group()})", "document"))
    elif act:
        out["flags"].append((25, f"Macro can run or download things ({act.group()})", "document"))
    out["layers"].append(("Macro source code.bas", code.encode("utf-8")))


def look_ole(data, name, out):
    import olefile
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        mods = vba_modules(ole)
        if mods:
            macro_flags(mods, out)
        elif any(p[-1].upper() == "_VBA_PROJECT" for p in ole.listdir()):
            out["flags"].append((20, "Has a macro project whose source could not be read", "document"))
        for p in ole.listdir():
            if p[-1].lower().endswith("ole10native"):
                b = ole.openstream(p).read(LIMIT)
                m = re.search(rb"MZ|PK\x03\x04|%PDF|\x7fELF|L\0\0\0\x01\x14", b)
                out["flags"].append((15, "Has a file attached inside the document", "document"))
                out["layers"].append(("File attached inside the document", b[m.start():] if m else b))
        if ole.exists("EncryptedPackage"):
            out["missed"].append(["locked", name, 0])
            out["flags"].append((10, "Password-protected, so the contents can't be checked", "document"))


def look_office(data, name, out):
    z = zipfile.ZipFile(io.BytesIO(data))
    for n in z.namelist()[:2000]:
        low = n.lower()
        if low.endswith((".rels", ".xml")):
            t = read_zip(data, n).decode("utf-8", "replace")
            if low.endswith(".rels"):
                for m in re.finditer(r"<Relationship\b[^>]*>", t):
                    tag = m.group()
                    if 'TargetMode="External"' in tag and (u := re.search(r'Target="([^"]+)"', tag)):
                        kind = re.search(r'Type="[^"]*/(\w+)"', tag)
                        kind = kind.group(1) if kind else "?"
                        if kind in ("attachedTemplate", "oleObject", "frame", "externalLinkPath") and re.match(r"(?i)https?:|\\\\|file:|mhtml:", u.group(1)):
                            out["flags"].append((45 if kind != "externalLinkPath" else 10, f"Loads outside content when opened ({kind}: {clean(u.group(1))[:80]})".replace("http", "hxxp").replace(".", "[.]"), "document"))
            elif re.search(r"(?i)\bDDE(?:AUTO)?\b[^<]{0,200}(?:cmd|powershell|mshta|\.exe)", re.sub(r"<[^>]+>", "", t)):
                out["flags"].append((50, "Uses a DDE field to start a program", "document"))
            if "macrosheets/" in low:
                out["flags"].append((25, "Has old-style Excel 4 macros, a common way to hide malware", "document"))
        elif low.endswith("vbaproject.bin") or low.endswith(".bin") and "embeddings" in low or low.endswith((".doc", ".xls")):
            look_ole(read_zip(data, n, LIMIT), n, out)
        elif re.search(r"\.(?:exe|dll|js|vbs|ps1|bat|cmd|scr|hta|lnk|jar)$", low):
            out["layers"].append((f"Stored in the document: {clean(n)}", read_zip(data, n, LIMIT)))


def look_rtf(data, name, out):
    if re.search(rb"\\objupdate|\\objautlink", data):
        out["flags"].append((40, "Opens an embedded object by itself", "document"))
    for m in list(re.finditer(rb"\\objdata[^0-9a-fA-F{}]*((?:[0-9a-fA-F\s]|\\[a-z]+\d*\s?){40,})", data))[:10]:
        h = re.sub(rb"\\[a-z]+\d*|[^0-9a-fA-F]", b"", m.group(1))
        b = bytes.fromhex(h[:len(h) // 2 * 2].decode())
        out["flags"].append((15, "Has an embedded object", "document"))
        if b"Equation" in b[:200]:
            out["flags"].append((50, "Uses the old Equation Editor, a well-known attack method", "document"))
        k = re.search(rb"MZ|\xd0\xcf\x11\xe0\xa1\xb1|PK\x03\x04", b)
        out["layers"].append(("Object embedded in the document", b[k.start():] if k else b))


def look_pdf(data, name, out):
    parts, js = [data], []
    for m in list(re.finditer(rb"stream\r?\n", data))[:5000]:
        end = data.find(b"endstream", m.end())
        raw = data[m.end():end if end > 0 else len(data)]
        try:
            b = zlib.decompressobj().decompress(raw, 20_000_000)
        except zlib.error:
            continue
        if b[:2] == b"MZ" or b[:4] in (b"PK\x03\x04", b"\x7fELF"):
            out["layers"].append(("File stored in the PDF", b))
        elif re.search(rb"/(?:JavaScript|JS|Launch|URI|OpenAction|EmbeddedFile)\b", b):
            parts.append(b)
        elif re.search(rb"\b(?:app\.|this\.exportDataObject|util\.printf|eval\(|unescape\()", b):
            js.append(b)
    t = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m.group(1), 16)]), b"\n".join(parts))
    has = lambda k: re.search(rb"/" + k + rb"\b", t)
    if has(b"Launch"):
        out["flags"].append((45, "Can start another program", "document"))
    if has(b"JavaScript") or has(b"JS"):
        out["flags"].append((25 if has(b"OpenAction") or has(b"AA") else 15, "Contains JavaScript" + (" that runs when opened" if has(b"OpenAction") else ""), "document"))
        for m in re.finditer(rb"/JS\s*\(((?:[^()\\]|\\.){10,})\)", t):
            js.append(re.sub(rb"\\([()\\])", rb"\1", m.group(1)))
    if has(b"EmbeddedFile"):
        out["flags"].append((10, "Has a file attached", "document"))
    if js:
        out["layers"].append(("JavaScript from the PDF.js", b"\n\n".join(js)[:5_000_000]))
    links = sorted({clean(u.decode("latin-1")) for u in re.findall(rb"/URI\s*\(([^)]{4,500})\)", t)})
    out["text"] = links
    if links:
        out["facts"].append(("Links", f"{len(links)} found"))
    if re.search(rb"/Encrypt\b", data):
        out["facts"].append(("Encrypted", "Some contents can't be read"))
        out["missed"].append(["locked", name, 0])


def look_lnk(data, name, out):
    flags = struct.unpack("<I", data[20:24])[0]
    i, got = 76, {}
    if flags & 1:
        i += 2 + struct.unpack("<H", data[i:i + 2])[0]
    if flags & 2:
        size = struct.unpack("<I", data[i:i + 4])[0]
        info = data[i:i + size]
        i += size
        if len(info) > 20 and struct.unpack("<I", info[8:12])[0] & 1:
            o = struct.unpack("<I", info[16:20])[0]
            got["target"] = info[o:info.find(b"\0", o)].decode("latin-1")
    for bit, key in ((4, "description"), (8, "relative path"), (16, "folder"), (32, "arguments"), (64, "icon")):
        if flags & bit:
            n = struct.unpack("<H", data[i:i + 2])[0]
            w = 2 if flags & 128 else 1
            got[key] = data[i + 2:i + 2 + n * w].decode("utf-16-le" if w == 2 else "latin-1", "replace")
            i += 2 + n * w
    out["facts"] += [(k.capitalize(), clean(v)[:400]) for k, v in got.items() if v]
    cmd = " ".join(got.get(k, "") for k in ("target", "relative path", "arguments"))
    out["text"] = [cmd]
    if re.search(r"(?i)powershell|pwsh|\bcmd(?:\.exe)?\b|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|conhost|forfiles|bitsadmin|curl", cmd):
        out["flags"].append((40, "The shortcut runs a command tool instead of opening a normal file or program", "document"))
    if len(got.get("arguments", "")) > 260 or "  " * 20 in got.get("arguments", ""):
        out["flags"].append((25, "Hides a very long command in the shortcut", "document"))
    if got.get("arguments"):
        out["layers"].append(("Command inside the shortcut.bat", cmd.encode()))


def look_html(data, name, out):
    t = text_of(data)
    out["source"] = t[:40_000]
    for pts, why, rx in HTML_RULES:
        if re.search(rx, t, re.I):
            out["flags"].append((pts, why, "document"))
    import virtual
    if virtual.RUN and len(t) < 20_000_000:
        scripts, page = virtual.page_info(t, clean(name))
        base_url = re.search(r"(?i)<base\b[^>]{0,500}?href\s*=\s*[\"']([^\"']+)|saved from url=\(\d+\)(\S+)|<link\b[^>]{0,300}?rel=[\"']canonical[\"'][^>]{0,300}?href=[\"']([^\"']+)", t[:200_000])
        page["url"] = next((g for g in base_url.groups() if g), "") if base_url else ""
        if scripts:
            virtual.judge(virtual.RUN(scripts, page), out, False, bad_list())
    elif virtual.RUN:
        out["missed"].append(["long", name, 0])
    if re.search(r"(?i)<input\b[^>]{0,500}?type\s*=\s*[\"']?password", t):
        import links
        title = (re.search(r"(?is)<title[^>]{0,300}>([^<]{0,300})", t) or [0, ""])[1]
        for m in re.finditer(r"(?i)<form\b[^>]{0,1500}?action\s*=\s*[\"']?(https?://[^\"'\s>]+)", t):
            to = links.owner((re.match(r"https?://([^/:?#]+)", m.group(1), re.I) or [0, ""])[1].lower())
            for b, good in links.BRANDS.items():
                if re.search(rf"(?i)\b{b}\b", title) and to not in good.split():
                    out["flags"].append((60, f"Looks like a {b} sign-in page but sends your password to {to}", "document"))
                    break
    low, at, n = t.lower(), 0, 0
    while n < 400 and (a := low.find("<script", at)) >= 0 and (b := low.find("</script", a)) >= 0:
        at, n = b + 8, n + 1
        if b - a > 200 and (c := tidy_script(t[a:b].partition(">")[2])):
            out["layers"].append(("Page script with the scrambling undone.js", c.encode("utf-8", "replace")))
    if n >= 400:
        out["missed"].append(["long", name, 0])


# ---------- apps ----------
RISKY = {"READ_SMS": "read texts", "RECEIVE_SMS": "read incoming texts", "SEND_SMS": "send texts", "BIND_ACCESSIBILITY_SERVICE": "control the screen for you",
         "SYSTEM_ALERT_WINDOW": "draw over other apps", "REQUEST_INSTALL_PACKAGES": "install other apps", "BIND_DEVICE_ADMIN": "become a device admin",
         "READ_CALL_LOG": "read the call log", "RECORD_AUDIO": "record sound", "BIND_NOTIFICATION_LISTENER_SERVICE": "read notifications", "READ_CONTACTS": "read contacts",
         "QUERY_ALL_PACKAGES": "list installed apps", "RECEIVE_BOOT_COMPLETED": "start with the phone", "MANAGE_EXTERNAL_STORAGE": "read all files"}
STRONG = {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE"}


def look_apk(data, name, out):
    man = read_zip(data, "AndroidManifest.xml")
    t = man.decode("utf-16-le", "ignore") + man[1:].decode("utf-16-le", "ignore") + man.decode("latin-1")
    perms = {p for p in RISKY if p in t}
    out["facts"] += [("Can ask to", ", ".join(sorted(RISKY[p] for p in perms)) or "nothing sensitive")]
    s = perms & STRONG
    if "BIND_ACCESSIBILITY_SERVICE" in s and len(s) >= 3:
        out["flags"].append((45, "Mix of permissions typical of banking malware: " + ", ".join(sorted(RISKY[p] for p in s)), "app"))
    elif len(s) >= 2:
        out["flags"].append((20, "Asks for powerful permissions: " + ", ".join(sorted(RISKY[p] for p in s)), "app"))


def look_extension(data, name, out):
    try:
        man = json.loads(read_zip(data, "manifest.json").decode("utf-8-sig"))
        perms = {str(p) for k in ("permissions", "host_permissions", "optional_permissions") for p in man.get(k) or []}
        hosts = {str(h) for c in man.get("content_scripts") or [] for h in c.get("matches") or []}
    except (ValueError, AttributeError, TypeError):
        return
    everywhere = any(re.fullmatch(r"<all_urls>|\*://\*/\*|https?://\*/\*", p) for p in perms | hosts)
    risky = perms & {"cookies", "webRequest", "nativeMessaging", "debugger", "proxy", "management", "history", "clipboardRead", "tabCapture", "desktopCapture"}
    out["facts"] += [("Extension name", clean(man.get("name", "?"))[:80]), ("Runs on", "every website" if everywhere else "chosen websites"), ("Permissions", ", ".join(sorted(clean(p) for p in perms))[:400] or "none")]
    if everywhere and {"cookies"} & risky and len(risky) >= 2:
        out["flags"].append((30, "Can read cookies and activity on every website: " + ", ".join(sorted(risky)), "app"))
    elif risky & {"debugger", "nativeMessaging", "proxy"}:
        out["flags"].append((15, "Has powerful browser permissions: " + ", ".join(sorted(risky)), "app"))


def look_asar(data, name, out):
    size, n = struct.unpack("<I", data[4:8])[0], struct.unpack("<I", data[12:16])[0]
    tree, base, got = json.loads(data[16:16 + n]), 8 + size, []

    def walk(d, path):
        for k, v in d.get("files", {}).items():
            if "files" in v:
                if k != "node_modules":
                    walk(v, path + k + "/")
            elif "offset" in v and re.search(r"\.(?:js|cjs|mjs|exe|dll|node|ps1|bat|vbs|sh|py)$|^package\.json$", k):
                o = base + int(v["offset"])
                got.append((path + k, data[o:o + min(int(v["size"]), LIMIT)]))
    walk(tree, "")
    out["layers"] += [(clean(p), b) for p, b in sorted(got, key=lambda x: -len(x[1]))[:40]]
    out["facts"].append(("App code files", str(len(got))))


def pyinstaller(data):
    """Unpack a program made with PyInstaller: [(name, bytes)] of its own scripts and data."""
    i = data.rfind(b"MEI\014\013\012\013\016", max(0, len(data) - 20_000_000))
    if i < 0:
        return []
    size, toc, toclen, _ = struct.unpack(">IIII", data[i + 8:i + 24])
    base = i + 88 - size
    if base < 0:
        base = i + 24 - size
    out, p, end = [], base + toc, base + toc + toclen
    while 0 <= p < end and len(out) < 2000:
        n, off, comp, full, flag, typ = struct.unpack(">IIIIBc", data[p:p + 18])
        if n < 18:
            break
        nm = data[p + 18:p + n].split(b"\0")[0].decode("latin-1")
        if typ in b"sbx" and not nm.startswith(("pyi_rth", "pyiboot")):
            b = data[base + off:base + off + comp]
            try:
                b = zlib.decompressobj().decompress(b, LIMIT) if flag else b
            except zlib.error:
                b = b""
            if b and (typ == b"s" or re.search(r"(?i)\.(?:exe|py|js|ps1|bat|vbs|bin|dat|zip)$", nm)):
                out.append((clean(nm) + (".pyc" if typ == b"s" else ""), b))
        p += n
    return out[:40]


# ---------- Linux and Mac programs ----------
def entropy(b):
    import collections, math
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values()) if n else 0.0


def elf(data):
    """Parse an ELF file into the pieces the rest of malpeel needs."""
    x64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    H = struct.unpack(e + ("HHIQQQIHHHHHH" if x64 else "HHIIIIIHHHHHH"), data[16:16 + (48 if x64 else 36)])
    typ, mach, _, entry, phoff, shoff, _, _, phsz, phn, shsz, shn, strx = H
    r = {"x64": x64, "machine": mach, "cpu": {3: "x86", 62: "x64", 40: "arm", 183: "arm64", 8: "mips", 243: "riscv", 21: "ppc64", 22: "s390x"}.get(mach, f"cpu {mach}"),
         "type": typ, "entry": entry, "segs": [], "secs": {}, "libs": [], "imports": {}, "funcs": {}, "end": 0, "interp": False}
    for k in range(min(phn, 200)):
        b = data[phoff + k * phsz:][:phsz]
        if x64:
            t, fl, off, va, _, fs, ms, _ = struct.unpack(e + "IIQQQQQQ", b[:56])
        else:
            t, off, va, _, fs, ms, fl, _ = struct.unpack(e + "IIIIIIII", b[:32])
        r["interp"] |= t == 3
        if t == 1:
            r["segs"].append((va, data[off:off + fs], bool(fl & 1), bool(fl & 2)))
            r["end"] = max(r["end"], off + fs)
    S = []
    for k in range(min(shn, 5000)) if shoff else []:
        b = data[shoff + k * shsz:][:shsz]
        if len(b) < (64 if x64 else 40):
            break
        S.append(struct.unpack(e + ("IIQQQQIIQQ" if x64 else "IIIIIIIIII"), b[:64 if x64 else 40]))
        r["end"] = max(r["end"], shoff + (k + 1) * shsz, S[-1][4] + S[-1][5] if S[-1][1] != 8 else 0)
    if S and strx < len(S):
        tab = data[S[strx][4]:S[strx][4] + S[strx][5]]
        for s in S:
            r["secs"].setdefault(tab[s[0]:tab.find(b"\0", s[0])].decode("latin-1"), s)

    def body(s):
        return data[s[4]:s[4] + s[5]] if s[1] != 8 else b""
    names = {}
    for s in S:
        if s[1] in (2, 11) and s[6] < len(S) and s[9]:            # symbol tables
            tab, blob = body(S[s[6]]), body(s)
            fmt = e + ("IBBHQQ" if x64 else "IIIBBH")
            for k, x in enumerate(struct.iter_unpack(fmt, blob[:len(blob) // struct.calcsize(fmt) * struct.calcsize(fmt)])):
                nm, info, shndx, val, sz = (x[0], x[1], x[3], x[4], x[5]) if x64 else (x[0], x[3], x[5], x[1], x[2])
                nm = tab[nm:tab.find(b"\0", nm)].decode("latin-1")
                if s[1] == 11:
                    names[k] = nm
                    if shndx == 0 and nm:
                        r["imports"].setdefault(nm.split("@")[0], [])
                if info & 15 == 2 and shndx and sz:
                    r["funcs"][val] = (val + sz, nm)
    for s in S:
        if s[1] in (4, 9):                                         # relocations: which slot holds which import
            fmt = e + ({4: "QQq", 9: "QQ"}[s[1]] if x64 else {4: "IIi", 9: "II"}[s[1]])
            blob = body(s)
            for x in struct.iter_unpack(fmt, blob[:len(blob) // struct.calcsize(fmt) * struct.calcsize(fmt)]):
                nm = names.get(x[1] >> (32 if x64 else 8), "").split("@")[0]
                if nm in r["imports"]:
                    r["imports"][nm].append(x[0])
    if (d := r["secs"].get(".dynamic")) and (st := r["secs"].get(".dynstr")):
        for t, v in struct.iter_unpack(e + ("QQ" if x64 else "II"), body(d)[:len(body(d)) // (16 if x64 else 8) * (16 if x64 else 8)]):
            if t == 1:
                r["libs"].append(body(st)[v:body(st).find(b"\0", v)].decode("latin-1"))
    eh = r["secs"].get(".eh_frame_hdr")
    if eh and e == "<" and body(eh)[:4] == b"\x01\x1b\x03\x3b":    # sorted table of function starts
        b, n = body(eh), struct.unpack("<I", body(eh)[8:12])[0]
        starts = sorted({eh[3] + a for a, _ in struct.iter_unpack("<ii", b[12:12 + min(n, (len(b) - 12) // 8) * 8])})
        for a, z in zip(starts, starts[1:] + starts[-1:]):
            if z > a:
                r["funcs"].setdefault(a, (min(z, a + 60000), ""))
    return r


def macho_slice(data):
    """Pick one processor's program out of a universal file, preferring x64 since code reading supports it."""
    if data[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return data, []
    wide, n, all_ = data[3] == 0xBF, struct.unpack(">I", data[4:8])[0], []
    for k in range(min(n, 20)):
        x = struct.unpack(">IIQQII" if wide else ">IIIII", data[8 + k * (32 if wide else 20):][:32 if wide else 20])
        all_.append((x[0], data[x[2]:x[2] + x[3]]))
    pick = next((b for c, b in all_ if c == 0x01000007), all_[0][1] if all_ else b"")
    return pick, [{0x01000007: "x64", 0x0100000C: "arm64", 7: "x86", 12: "arm"}.get(c, str(c)) for c, _ in all_]


def macho(data):
    data, cpus = macho_slice(data)
    if data[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        raise ValueError("unsupported Mac program layout")
    x64 = data[0] == 0xCF
    cpu, _, typ, n, _, flags = struct.unpack("<IIIIII", data[4:28])
    r = {"x64": x64, "machine": cpu, "cpu": "+".join(cpus) or {0x01000007: "x64", 0x0100000C: "arm64", 7: "x86"}.get(cpu, f"cpu {cpu}"), "type": typ, "entry": 0,
         "segs": [], "secs": {}, "libs": [], "imports": {}, "funcs": {}, "signed": False, "adhoc": False, "encrypted": False, "entitlements": ""}
    i, sects, sym, ind, starts, base = 32 if x64 else 28, [], None, None, None, 0
    for _ in range(min(n, 2000)):
        cmd, size = struct.unpack("<II", data[i:i + 8])
        if size < 8:
            break
        c = data[i:i + size]
        if cmd in (0x19, 1):
            w = cmd == 0x19
            nm = c[8:24].rstrip(b"\0").decode("latin-1")
            va, _, off, fs, _, prot, ns, _ = struct.unpack("<QQQQiiII" if w else "<IIIIiiII", c[24:72] if w else c[24:56])
            r["segs"].append((va, data[off:off + fs], bool(prot & 4), bool(prot & 2)))
            if nm == "__TEXT":
                base = va
            for k in range(min(ns, 300)):
                b = c[(72 if w else 56) + k * (80 if w else 68):]
                sn = b[:16].rstrip(b"\0").decode("latin-1")
                x = struct.unpack("<QQIIIIIII" if w else "<IIIIIIIII", b[32:32 + (44 if w else 36)])
                sects.append((sn, x[0], x[1], x[2], x[6], x[7], x[8]))     # name, address, size, offset, flags, reserved1, reserved2
                r["secs"][nm + "," + sn] = sects[-1]
        elif cmd in (0xC, 0x80000018, 0x8000001F, 0x20):
            o = struct.unpack("<I", c[8:12])[0]
            r["libs"].append(c[o:].split(b"\0")[0].decode("latin-1"))
        elif cmd == 2:
            sym = struct.unpack("<IIII", c[8:24])
        elif cmd == 0xB:
            ind = struct.unpack("<II", c[56:64])
        elif cmd == 0x26:
            starts = struct.unpack("<II", c[8:16])
        elif cmd == 0x80000028:
            r["entry"] = struct.unpack("<Q", c[8:16])[0]
        elif cmd in (0x21, 0x2C):
            r["encrypted"] = bool(struct.unpack("<I", c[16:20])[0])
        elif cmd == 0x1D:
            o, s = struct.unpack("<II", c[8:16])
            sig = data[o:o + s]
            r["signed"], r["adhoc"] = True, len(sig) < 200 or b"Apple Root CA" not in sig and b"Developer ID" not in sig
            m = re.search(rb"<plist.*?</plist>", sig, re.S)
            r["entitlements"] = m.group().decode("utf-8", "replace") if m else ""
        i += size
    r["entry"] += base
    if sym:
        o, cnt, so, ss = sym
        strs, step, fmt = data[so:so + ss], 16 if x64 else 12, "<IBBHQ" if x64 else "<IBBHI"
        table = [struct.unpack(fmt, data[o + k * step:o + k * step + step]) for k in range(min(cnt, 500_000)) if len(data) >= o + k * step + step]
        nm = lambda x: strs[x[0]:strs.find(b"\0", x[0])].decode("latin-1").removeprefix("_")
        for x in table:
            if x[1] & 0x0E == 0 and x[1] & 1 and not x[1] & 0xE0:
                r["imports"].setdefault(nm(x), [])
        if ind:
            idx = [struct.unpack("<I", data[ind[0] + k * 4:][:4])[0] for k in range(min(ind[1], 200_000))]
            for sn, va, size, _, fl, r1, r2 in sects:
                step = {6: 8 if x64 else 4, 7: 8 if x64 else 4, 8: r2}.get(fl & 0xFF)
                for k in range(size // step) if step else []:
                    if r1 + k < len(idx) and idx[r1 + k] < len(table):
                        r["imports"].setdefault(nm(table[idx[r1 + k]]), []).append(va + k * step)
    if starts:
        b, a, sh, v, L = data[starts[0]:starts[0] + starts[1]], base, 0, 0, []
        for x in b:
            v |= (x & 127) << sh
            sh += 7
            if not x & 128:
                if not v:
                    break
                a += v
                L.append(a)
                sh = v = 0
        end = next((s[1] + s[2] for s in sects if s[0] == "__text"), 0)
        for a, z in zip(L, L[1:] + [end]):
            if z > a:
                r["funcs"][a] = (min(z, a + 60000), "")
    return r


def look_native(data, kind, out):
    p = elf(data) if kind == "elf" else macho(data)
    names = set(p["imports"])
    secs = []
    if kind == "elf":
        for n, s in list(p["secs"].items())[:60]:
            if n and s[1] != 8:
                secs.append({"name": clean(n), "size": s[5], "entropy": round(entropy(data[s[4]:s[4] + s[5]]), 2)})
    else:
        secs = [{"name": f"segment {k + 1}", "size": len(b), "entropy": round(entropy(b), 2)} for k, (_, b, _, _) in enumerate(p["segs"]) if b]
    out["native"] = {"cpu": p["cpu"], "libraries": [clean(x) for x in p["libs"]][:80], "imports": sorted(clean(x) for x in names)[:3000], "sections": secs,
                     "abilities": {g: hit for g, a in UNIX_CALLS.items() if (hit := sorted(names & set(a)))}}
    out["label"] = LABEL[kind] + f" ({p['cpu']})"
    fl = out["flags"]
    if any(x and w for _, _, x, w in p["segs"]):
        fl.append((10, "Has memory that is both writable and executable, common in packed programs", "packing"))
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        fl.append((25, "Packed with UPX, so its real contents are hidden", "packing"))
    elif any(len(b) > 50_000 and entropy(b) > 7.3 and x for _, b, x, _ in p["segs"]):
        fl.append((25, "Its code looks encrypted or compressed", "packing"))
    if kind == "elf":
        if not p["secs"]:
            fl.append((15, "Has no section table, which malware removes to make study harder", "structure"))
        if not p["interp"] and p["type"] == 2 and not p["funcs"]:
            out["facts"].append(("Build", "Self-contained with names stripped. Common for malware on servers and gadgets, also for some normal tools"))
        extra = len(data) - p["end"]
        if extra > 100_000:
            b = data[p["end"]:]
            out["facts"].append(("Extra data", f"{extra:,} bytes after the program ends"))
            if entropy(b) > 7.5:
                fl.append((10, f"{extra:,} bytes of encrypted-looking data after the program ends", "packing"))
    else:
        out["facts"].append(("Signature", "none" if not p["signed"] else "made by its builder only, not tied to an Apple developer" if p["adhoc"] else "names an Apple developer, NOT verified"))
        if not p["signed"] and "arm64" in p["cpu"]:
            fl.append((10, "Not signed at all, which is unusual for a Mac program", "structure"))
        for k, why in (("com.apple.security.cs.disable-library-validation", "load unsigned code"), ("com.apple.security.cs.allow-dyld-environment-variables", "have code slipped into it"), ("com.apple.security.get-task-allow", "be opened up by other programs")):
            if k in p["entitlements"]:
                out["facts"].append(("Allowed to", why))
    return p


# ---------- .NET ----------
def dotnet(data, listing=False):
    """Names, abilities and (optionally) readable instructions from a .NET program."""
    import dnfile
    pe = dnfile.dnPE(data=data)
    md = pe.net.mdtables
    refs = set()
    for t in (md.TypeRef, md.MemberRef, md.ImplMap):
        for row in (t.rows if t else []):
            refs.add(str(getattr(row, "TypeName", None) or getattr(row, "Name", None) or getattr(row, "ImportName", "")))
    r = {"abilities": {g: h[:6] for g, rx in DOTNET_CALLS.items() if (h := sorted(x for x in refs if re.fullmatch(rx + r"(?:[AW]|Ex\w?)?", x)))},
         "types": [clean(f"{t.TypeNamespace}.{t.TypeName}".strip(".")) for t in (md.TypeDef.rows if md.TypeDef else [])][:400],
         "methods": len(md.MethodDef.rows) if md.MethodDef else 0}
    weird = sum(not re.fullmatch(r"[\w.<>`$|+=\-/{}@ ]*", t) or bool(re.search(r"\?", t)) for t in r["types"])
    r["scrambled"] = len(r["types"]) > 8 and weird > len(r["types"]) * .4
    if listing:
        r["code"] = _il(pe, data)
    return r


def _il(pe, data, limit=60):
    from dncil.cil.body import CilMethodBody
    from dncil.cil.body.reader import CilMethodBodyReaderBase
    from dncil.clr.token import Token, StringToken, InvalidToken
    md = pe.net.mdtables

    class R(CilMethodBodyReaderBase):
        def __init__(self, off): self.o = off
        def read(self, n):
            b = data[self.o:self.o + n]
            self.o += n
            return b
        def tell(self): return self.o
        def seek(self, o): self.o = o

    def name(tok):
        try:
            if isinstance(tok, StringToken):
                s = pe.net.user_strings.get(tok.rid)
                return '"' + clean(getattr(s, "value", None) or "")[:200] + '"'
            if isinstance(tok, InvalidToken):
                return "?"
            row = md.tables[tok.table].rows[tok.rid - 1]
            n = str(getattr(row, "Name", None) or getattr(row, "TypeName", None) or tok)
            c = getattr(row, "Class", None)
            own = getattr(getattr(c, "row", None), "TypeName", None)
            return clean(f"{own}.{n}" if own else n)
        except Exception:
            return str(tok)
    owner = {}
    for t in md.TypeDef.rows:
        for m in t.MethodList or []:
            owner[m.row_index] = str(t.TypeName)
    found = []
    for i, m in enumerate(md.MethodDef.rows, 1):
        if not m.Rva:
            continue
        try:
            body = CilMethodBody(R(pe.get_offset_from_rva(m.Rva)))
        except Exception:
            continue
        lines, hot = [], 0
        for ins in body.instructions[:400]:
            a = ins.operand
            a = "" if a is None else name(a) if isinstance(a, Token) else ", ".join(f"{x:#x}" for x in a) if isinstance(a, list) else f"{a:#x}" if isinstance(a, int) else clean(a)
            hot += bool(re.search("|".join(DOTNET_CALLS.values()) + r"|Assembly\.Load|FromBase64|CreateDecryptor|Registry", a))
            lines.append(f"  {ins.offset - body.offset:04x}  {ins.opcode.name:<12} {a}".rstrip())
        found.append((-hot, i, clean(f"{owner.get(i, '?')}.{m.Name}"), lines))
    found.sort()
    return f"; {len(found)} .NET methods found, {min(len(found), limit)} shown, most interesting first. Text only.\n" + "".join(
        f"\n; ==== {n}\n" + "\n".join(L) + "\n" for _, _, n, L in found[:limit])


# ---------- archives ----------
PAGE_EXT = ("html", "htm", "xhtml", "xht", "shtml", "svg")
RUNS_EXT = re.compile(r"(?i)\.(?:exe|dll|scr|com|pif|msix?|appx|cpl|sys|ocx|drv|jar|class|dex|jse?|mjs|vb[se]|ws[fh]|hta|chm|psm?1|bat|cmd|lnk|url|reg|inf|sct|sh|command|py[cw]?|pl|rb|php|app|apk|elf|so|dylib|bin|node)$")
HOLDS_EXT = re.compile(r"(?i)(?:\.(?:zip|7z|rar|cab|gz|tgz|tar|xz|bz2|iso|img|vhdx?|dmg|pkg|deb|rpm|asar|crx|xpi|docm?|dotm?|xls[mbx]?|xlam|ppt[mx]?|ppam|docx|rtf|pdf|one|html?|svg|xml|eml|msg|dat|tmp)|(?:^|/)[^./]+)$")
HEADS = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"7z\xbc\xaf", b"Rar!", b"#!", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa", b"\xd0\xcf\x11\xe0", b"L\0\0\0", b"MSCF", b"dex\n", b"{\\rt", b"%PDF")


def first(names, room, head=None):
    """Attackers bury one bad file under thousands of harmless ones. So check programs and scripts first, whatever they are called.
    names: [name]. head(i) -> first bytes of file i. Answers (indexes to open, how many that matter were left out)."""
    rank = {}
    for i, n in enumerate(names):
        n = n.rstrip(" .")                                             # "a.exe ." still opens as a.exe
        rank[i] = 0 if RUNS_EXT.search(n) else 1 if HOLDS_EXT.search(n) else 2
    if len(names) > room and head:
        for i in [i for i in rank if rank[i]][:60_000]:
            try:
                if head(i).startswith(HEADS):
                    rank[i] = 0 if head(i)[:2] in (b"MZ", b"\x7fE", b"#!") else min(rank[i], 1)
            except Exception:
                rank[i] = min(rank[i], 1)                              # unreadable, so it counts
    order = sorted(rank, key=lambda i: (rank[i], i))
    return order[:room], sum(rank[i] < 2 for i in order[room:])


SEVEN = None       # set to a function(bytes, extra switches) -> [(name, bytes)] by unpack.py or the web page


def look_archive(data, name, kind, out):
    got, missed = [], out["missed"]
    if kind in ("gzip", "xz", "bzip2"):
        try:
            d = {"gzip": lambda: zlib.decompressobj(47).decompress(data, LIMIT), "xz": lambda: lzma.LZMADecompressor().decompress(data, LIMIT),
                 "bzip2": lambda: bz2.BZ2Decompressor().decompress(data, LIMIT)}[kind]()
            got = [(re.sub(r"\.(?:gz|xz|bz2)$|(?<=\.t)gz$", lambda m: "ar" if m.group() == "gz" else "", name, flags=re.I), d)]
        except Exception:
            pass
    elif kind == "tar":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                total, files = 0, []
                for m in t:
                    if m.isfile():
                        files.append(m)
                    if len(files) >= 200_000:
                        missed.append(["many", name, 0])
                        break
                pick, left = first([m.name for m in files], 500, lambda i: data[files[i].offset_data:files[i].offset_data + 8])
                if left:
                    missed.append(["many", name, left])
                for m in (files[i] for i in pick):
                    if m.size > LIMIT or total + m.size > 4 * LIMIT:
                        missed.append(["big", m.name, 0])
                        continue
                    total += m.size
                    got.append((m.name, t.extractfile(m).read()))
        except (tarfile.TarError, OSError, ValueError, EOFError):
            pass
    if not got and SEVEN:
        try:
            got = SEVEN(data, [])
            missed += [list(x) for x in got if len(x) == 3]
            got = [x for x in got if len(x) == 2]
        except Exception as e:
            out["facts"].append(("Unpacking", f"failed: {clean(e)[:120]}"))
    if not got:
        out["facts"].append(("Unpacking", "could not be opened (unknown password, damaged, or 7-Zip is not installed)"))
        if not missed:
            missed.append(["locked", name, 0])
    out["contents"] = got


def bad_list():
    import sys
    m = sys.modules.get("malpeel")
    return m.DB["addresses"] if m else None


def look_email(data, out):
    import links
    links.look_email(data, out, bad_list())


def look(data, name, kind):
    import hide
    kind = "unknown" if hide.GIFJS.match(data) else identify(data, name, kind)
    if kind in ("dmg", "iso", "text", "script") and hide.media(data): kind = "unknown"          # it starts as a picture, so it is one, and more
    out = {"kind": kind, "label": LABEL.get(kind, f"a {kind} file"), "facts": [], "flags": [], "layers": [], "text": [], "missed": [], "size": len(data)}
    try:
        if kind in ("png", "jpeg", "pdf", "unknown"):
            extra, flags, outer = hide.find(data, kind)
            out["layers"] += extra
            out["flags"] += flags
            if outer and kind == "unknown": out["label"] = f"a {outer}"
        out["flags"] += hide.tricks(data, name, kind)
        if kind in ("elf", "macho"):
            look_native(data, kind, out)
            for n, b in pyinstaller(data):
                out["layers"].append((f"Packed by PyInstaller: {n}", b))
        elif kind == "exe":
            for n, b in pyinstaller(data):
                out["layers"].append((f"Packed by PyInstaller: {n}", b))
            if SEVEN and b"\xef\xbe\xad\xdeNullsoftInst" in data:
                out["facts"].append(("Installer", "Made with NSIS"))
                out["layers"] += [(f"Inside the installer: {clean(n)}", b) for n, b in (x for x in SEVEN(data, ["-tNsis"]) if len(x) == 2) if re.search(r"(?i)\.(?:exe|dll|js|vbs|ps1|bat|cmd|asar|7z|zip|nsi|dat|bin)$", n)][:40]
            elif b"Inno Setup Setup Data" in data:
                out["facts"].append(("Installer", "Made with Inno Setup. Its contents can't be opened here"))
                out["missed"].append(["installer", name, 0])
        elif kind in ARCHIVES:
            look_archive(data, name, kind, out)
        elif kind == "crx":
            i = data.find(b"PK\x03\x04")
            if i > 0:
                out["layers"].append(("The extension's files.zip", data[i:]))
        elif (f := {"script": look_script, "ole": look_ole, "office": look_office, "rtf": look_rtf, "pdf": look_pdf, "lnk": look_lnk, "email": lambda d, n, o: look_email(d, o), "html": look_html,
                    "apk": look_apk, "extension": look_extension, "asar": look_asar}.get(kind)):
            f(data, name, out)
    except Exception as e:           # hostile files are often broken on purpose
        out["flags"].append((10, "Broken or unusual file structure", "structure"))
        out["facts"].append(("Could not fully read it", clean(e)[:150] or type(e).__name__))
        out["missed"].append(["broken", name, 0])
    return out
