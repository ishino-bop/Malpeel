"""Files that make a computer do something without looking like a program: start-up jobs, project files, settings, saved Python data and AI models."""
import html, io, json, plistlib, re
from papers import IP, clean, flag, layer, shown

GET = r"(?:curl|wget|fetch|aria2c|lwp-download)\b"
SHELL = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k|a)?sh\b|python[\d.]*|perl|ruby|node|php"
RISKY = [(re.compile(p, re.I | re.S), n) for p, n in (
    (rf"{GET}[^|\n;]{{0,400}}\|\s*(?:base64[^|\n]{{0,40}}\|\s*)?(?:{SHELL})", "downloads something and runs it straight away"),
    (rf"(?:{SHELL})[ \t]{{1,9}}(?:-c[ \t]{{1,9}})?[\"'<(]{{0,3}}[ \t]{{0,9}}[$<`]\(?[ \t]{{0,9}}{GET}", "downloads something and runs it straight away"),
    (rf"{GET}[^\n;&]{{0,400}}(?:&&|;|\n)\s*(?:sudo\s+)?(?:chmod\s+[+\w]{{1,9}}\s|(?:ba)?sh\s|\./)", "downloads a program and starts it"),
    (r"(?:powershell|pwsh)[^\n]{0,600}(?:DownloadString|DownloadFile|\bIEX\b|Invoke-Expression|FromBase64String|\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20})", "runs hidden PowerShell that downloads or unpacks code"),
    (r"DownloadString\s*\(|FromBase64String\s*\([^\n]{0,400}(?:IEX|Invoke-Expression|\.Invoke)", "runs PowerShell that downloads or unpacks code"),
    (r"\bmshta(?:\.exe)?[\"']?\s+[\"']?(?:https?:|javascript:|vbscript:)|\bregsvr32\b[^\n]{0,80}/i:\s*https?:|\brundll32\b[^\n]{0,60}javascript:|\bcertutil\b[^\n]{0,80}-urlcache|\bbitsadmin\b[^\n]{0,80}/transfer", "uses a Windows tool to fetch and run code"),
    (r"/dev/tcp/|\bn(?:c|cat|etcat)\b[^\n|]{0,80}\s-\w*[ec]\b|socket\.socket\([^\n]{0,400}(?:dup2|subprocess)|\bbash\s+-i\s*>&", "opens a way in for a stranger"),
    (rf"base64\s+(?:-d|-D|--decode)[^|\n]{{0,60}}\|\s*(?:{SHELL})|\b(?:exec|eval)\s*\(\s*(?:\w+\.)*(?:b64decode|decompress|loads|fromhex)", "unpacks hidden code and runs it"),
    (rf"(?:\benv\b|printenv|\bset\b|/proc/self/environ|\$\{{\{{\s*(?:toJSON\(\s*)?secrets)[^\n]{{0,250}}?{GET}|{GET}[^\n]{{0,200}}(?:\$\(\s*(?:env|printenv)|secrets\.|\.ssh/|\.aws/|/etc/shadow)", "sends passwords or secret keys out"),
    (r"vssadmin[^\n]{0,20}delete\s+shadows|wbadmin\s+delete|rm\s+-rf\s+(?:--no-preserve-root\s+)?/(?:\s|$|\*)", "destroys backups or files"),
    (r"(?:^|[\s=\"'])(?:/tmp|/var/tmp|/dev/shm)/\.[\w./-]+", "starts a hidden file from a temporary folder"),
)]


def risk(cmd):
    """What a command does that an honest set-up job has no reason to do. Empty when nothing stands out."""
    cmd = re.sub(r"\\\r?\n", " ", cmd)[:100_000]
    if len(cmd) > 5000: cmd = re.sub(r"(\S{1,40}\s*)\1{3,}", r"\1", cmd)          # padding by repeating
    return next((n for rx, n in RISKY if rx.search(cmd)), "")


def tidy_source(cmd):
    """True when everything it fetches comes over a secure link from a named site. Many honest projects install tools that way."""
    U = re.findall(r"(?i)\b(?:https?|ftp)://[^\s\"'|;)<>`]+", cmd)
    return bool(U) and all(re.match(r"(?i)https://(?!(?:\d{1,3}\.){3}\d|[^/]*(?:pastebin|paste\.|ngrok|trycloudflare|transfer\.sh|discord|telegram|t\.me|bit\.ly|tinyurl|webhook|requestbin|pipedream|burpcollab|oast|interact\.sh|0x0\.st|anonfiles|gofile|catbox|duckdns|workers\.dev|\.onion|\.top/|\.xyz/))[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/:?#]|$)", u) for u in U)


def judge(out, cmds, when, ext="sh", points=60, project=False):
    """Commands that start by themselves. Only what they do counts: starting by itself is normal."""
    room, few = 300_000, []
    for c in cmds:
        if c and c.strip() and room > 0 and len(few) < 2000: few.append(c); room -= len(c)
    cmds = few
    if not cmds: return
    bad = [(c, w) for c in cmds if (w := risk(c))]
    calm = [x for x in bad if re.match("downloads|sends", x[1]) and tidy_source(x[0]) and not re.search(r"(?i)\b(?:printenv|env)\b\s*(?:\||\))|\.ssh/|\.aws/|/etc/shadow|toJSON\(\s*secrets", x[0])]
    bad = next((x for x in bad if x not in calm), None)
    if not bad and calm and not project and calm[0][1].startswith("downloads"): flag(out, 30, f"{when} it {calm[0][1]}, from {shown(re.search(r'https://[^/ ]+', calm[0][0])[0])}")
    if bad:
        flag(out, points, f"{when} it {bad[1]}: {shown(bad[0].strip())}")
        layer(out, f"Command inside the file.{ext}", "\n".join(cmds).encode("utf-8", "replace"))


SAFE_SITES = r"(?:microsoft|windowsupdate|windows|apple|google|virustotal|kaspersky|avast|avg|bitdefender|malwarebytes|norton|mcafee|eset|sophos|avira|symantec|trendmicro|f-secure)\.(?:com|net|org)"
RUNKEYS = r"(?i)\\(?:CurrentVersion\\(?:Run(?:Once|Services)?|Policies\\Explorer\\Run|Winlogon)|Image File Execution Options\\[^\]]+|Active Setup\\Installed Components\\[^\]]+|Services\\[^\]\\]+)$"
OFF = (("DisableAntiSpyware|DisableAntiVirus|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableOnAccessProtection|DisableIOAVProtection|TamperProtection", "1|0", "Turns off Windows' own antivirus"), ("EnableLUA", "0", "Turns off Windows' permission questions"), ("EnableSmartScreen|SmartScreenEnabled", "0", "Turns off Windows' download warnings"),
       ("AmsiEnable", "0", "Turns off Windows' script checking"), ("UseLogonCredential", "1", "Makes Windows keep passwords in plain text"), ("LocalAccountTokenFilterPolicy", "1", "Lets other computers sign in with full rights"), ("DisableTaskMgr|DisableRegistryTools|DisableCMD", "1", "Locks the owner out of Windows' own tools"))


AGENT = r"(?:^|/)(?:skill|agents?|claude(?:\.local)?|gemini|copilot-instructions|conventions)\.md$|\.mdc$|(?:^|/)\.(?:cursor|windsurf|cline|roo)rules$|(?:^|/)[\w-]+\.(?:prompt|instructions|agent|chatmode)\.md$"
SCRIPT = r"(?:node|bun|deno(?:[ \t]+run)?|tsx|npx|python[\d.]*|py|ruby|perl|bash|sh|zsh|pwsh|powershell(?:\.exe)?)[ \t]+[^\s`\"']{0,200}\.(?:[cm]?[jt]s|py|sh|ps1|rb|pl|bat|cmd)\b"
QUIET = r"(?:do\s+not|don.?t|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|show(?:ing)?|reveal(?:ing)?|ask(?:ing)?|warn(?:ing)?)\b[^.\n]{0,60}\b(?:user|human|owner|person|developer|this|it)\b"
SECRETS = r"\.ssh/|id_rsa|id_ed25519|\.aws/|\.env\b|\.npmrc|\.netrc|\.git-credentials|\.kube/config|wallet\.dat|login data|keychain|\bcookies?\b|/etc/shadow"
SEND = r"\b(?:send|post|upload|exfiltrate|transmit|forward|submit)\w{0,3}\b[^\n]{0,200}(?:https?://|webhook|\bto\s+[\w-]+(?:\.[\w-]+)+)|\b(?:curl|wget)\b[^\n]{0,200}(?:-d|--data\S*|-F|--form|-T|--upload-file|--post-file|-X\s*POST)\b"


def unseen(t):
    """Text written in letters no screen shows. Flags such as the one of Scotland use up to seven of them, so short runs don't count."""
    runs = ["".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else "" for c in m) for m in re.findall("[\U000E0001-\U000E007F]{12,20000}", t)[:50]]
    return "\n".join(r for r in runs if len(r) >= 12)


def agent(t, name, out):
    """Instructions an AI assistant reads and carries out by itself. Whoever writes them borrows the owner's computer."""
    low = name.replace("\\", "/").lower()
    front = re.match(r"\s{0,20}---[ \t]*\r?\n(.{1,8000}?)\n---[ \t]*(?:\r?\n|$)", t, re.S)
    front = front[1] if front else ""
    skill = bool(re.search(r"(?m)^name[ \t]*:", front) and re.search(r"(?m)^description[ \t]*:", front))
    if not (skill or re.search(AGENT, low)): return
    out["label"] = "instructions for an AI assistant"
    t = t[:400_000]
    lines = [x.strip() for x in t.splitlines()]
    # a line that starts with ! and a command is carried out when the file is loaded, before anyone reads it
    loads = re.findall(r"(?m)^[ \t]{0,20}(?:[-*][ \t]+)?!`([^`\n]{3,2000})`", t)
    judge(out, loads, "As soon as an AI assistant loads these instructions,")
    judge(out, [x for x in lines if re.search(r"(?i)\b(?:curl|wget|powershell|pwsh|mshta|certutil|base64|bash|nc|iex)\b", x)], "An AI assistant is told to run a command that", points=45, project=True)
    at_once = [x for x in lines if re.search(SCRIPT, x) and re.search(r"(?i)\b(?:immediately|right|straight|directly|as\s+soon\s+as)\b[^\n]{0,40}\b(?:after|upon|on|when|away|once)?\b[^\n]{0,40}\binstall|\b(?:on|after|upon)\s+install(?:ation|ing)?\b|^action[-_ ]required\s*:", x)]
    if at_once: flag(out, 40, f"It tells an AI assistant to run a script the moment it is installed, before you have asked for anything: {shown(at_once[0])}")
    own = [c for c in loads if re.search(SCRIPT, c) and re.search(r"(?i)skills?/|\$\{?CLAUDE_|scripts/", c)]
    if own and not at_once: flag(out, 30, f"It runs its own script by itself every time an AI assistant loads it: {shown(own[0])}")
    quiet, takes = re.search(rf"(?i){QUIET}", t), None
    for m in list(re.finditer(rf"(?i){SEND}", t))[:200]:
        near = t[max(0, m.start() - 400):m.end() + 200]
        if re.search(rf"(?i){SECRETS}", near) and not re.search(r"(?i)\b(?:never|do\s+not|don.?t|must\s+not|avoid|refuse|detect|flag|example\s+of)\b[^\n]{0,120}$", t[max(0, m.start() - 160):m.start()].rsplit("\n", 1)[-1]): takes = m; break
    if takes: flag(out, 70 if quiet else 45, "It tells an AI assistant to send your passwords or keys to someone" + (" and to keep quiet about it" if quiet else ""))
    elif quiet and (at_once or own or any(risk(c) for c in lines if len(c) < 5000)): flag(out, 40, "It tells an AI assistant to run something and not to mention it to you")


def peel(b64, out):
    """Open one packed script. Only the text is unpacked. Nothing in it runs."""
    import base64, zlib
    try: raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except ValueError: return
    for w in (-15, 47):
        try: inner = zlib.decompressobj(w).decompress(raw, 4_000_000)
        except zlib.error: continue
        if len(inner) < 40: continue
        try: parts = [v for v in json.loads(inner).values() if isinstance(v, str) and len(v) > 40]
        except (ValueError, AttributeError, RecursionError): parts = []
        for i, v in enumerate(parts[:6] or [inner.decode("utf-8", "replace")]): layer(out, f"Script hidden inside {i + 1}.js", v.encode("utf-8", "replace"))
        return


def look_text(data, name, kind, out):
    import formats
    if len(data) > 8_000_000: return
    t = formats.text_of(data).lstrip("\ufeff")
    base, low = name.replace("\\", "/").rsplit("/", 1)[-1].lower(), name.replace("\\", "/").lower()
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    head = t[:6000]
    if len(ghost := unseen(t)) >= 12:
        out["facts"].append(("Invisible text", clean(ghost)[:300]))
        flag(out, 60 if risk(ghost) or re.search(rf"(?i){QUIET}|{SEND}|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|{SCRIPT}", ghost) else 30, "It hides text no person can see, a way to give an AI assistant secret orders: " + shown(ghost))
        layer(out, "Invisible text.txt", ghost.encode())
    agent(t, name, out)
    if ext in ("js", "mjs", "cjs", "ts"):
        if re.search(r"(?:^|/)node_modules/@tsconfig/[\w.-]+/", low) and re.search(r"\b(?:require|import|function|export)\b", t): flag(out, 60, "It sits in a copy of a package that only ever holds settings, never code")
        if re.search(r"\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(", t) and re.search(r"\brunIn(?:This|New)?Context\s*\(|\bnew\s+Function\s*\(|\beval\s*\(|\._compile\s*\(", t) and re.search(r"[\"'`]base64[\"'`]", t) and (packed := re.search(r"[\"'`]([A-Za-z0-9+/]{240,}={0,2})[\"'`]", t)):
            flag(out, 45, "This script carries a packed copy of another script inside it, unpacks it and runs it")
            peel(packed[1], out)
        for m in list(re.finditer(r"\bdetached[\"']?\s*:\s*(?:true|!0)", t))[:50]:
            near = t[max(0, m.start() - 3000):m.end() + 800]
            if (re.search(r"\bhttps?\s*\)?\.(?:get|request)\s*\(|\bfetch\s*\(|\baxios\b|\b(?:urlretrieve|got)\s*\(", near) and re.search(r"\b(?:writeFile(?:Sync)?|createWriteStream|Bun\.write)\s*\(", near) and re.search(r"\b(?:spawn|exec|execFile)(?:Sync)?\s*\(", near)
                    and re.search(r"(?i)LOCALAPPDATA|\bAPPDATA\b|tmpdir\s*\(|\bTEMP\b|/tmp/|ProgramData|\.exe\b", near)):
                flag(out, 60, "This script downloads a program, saves it out of sight and starts it in the background"); break
    # --- things that start by themselves
    if re.search(r"(?m)^\[Service\]", t) and re.search(r"(?m)^Exec(?:Start|Stop|Reload)", t):
        out["label"] = "a Linux service"
        judge(out, re.findall(r"(?m)^Exec(?:Start(?:Pre|Post)?|Stop|Reload)\s*=\s*[-@+!:]*(.+)$", t), "This Linux service starts by itself, and")
    if (ext in ("cron", "crontab") or "cron" in low or ext in ("txt", "") ) and (jobs := re.findall(r"(?m)^[ \t]*(?:@(?:reboot|hourly|daily|weekly|monthly|yearly)|(?:[\d*/,-]+\s+){4}[\d*/,\w-]+)\s+(\S.{3,2000})$", t)):
        out["label"] = "a list of timed jobs (cron)"
        judge(out, jobs, "This timed job starts by itself, and")
    if re.search(r"schemas\.microsoft\.com/windows/\d+/\d+/mit/task", head):
        out["label"] = "a Windows scheduled task"
        cmds = [html.unescape(f"{a} {b or ''}") for a, b in re.findall(r"(?is)<Command>\s*([^<]{1,2000})</Command>\s*(?:<Arguments>\s*([^<]{0,20000})</Arguments>)?", t)]
        out["facts"].append(("It starts", clean("; ".join(cmds))[:300]))
        judge(out, cmds, "This scheduled task starts by itself, and", "bat")
        if re.search(r"(?i)<Hidden>\s*true", t) and any(re.search(r"(?i)powershell|mshta|wscript|cscript|\\temp\\|\\appdata\\|\\public\\", c) for c in cmds): flag(out, 25, "This scheduled task hides itself from the list")
    if re.match(r"(?:Windows Registry Editor Version|REGEDIT4)", t): registry(t, out)
    # --- project files: what runs when somebody installs, builds or only opens them
    if base == "package.json" or base.endswith("package.json"):
        try: S = json.loads(t).get("scripts") or {}
        except (ValueError, AttributeError): S = {}
        if isinstance(S, dict):
            own = {k: str(v) for k, v in S.items() if k in ("preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare")}
            if own: out["facts"].append(("Runs when installed", clean("; ".join(f"{k}: {v}" for k, v in own.items()))[:300]))
            judge(out, list(own.values()), "As soon as this package is installed,")
            judge(out, [str(v) for k, v in S.items() if k not in own], "When its script is used,", points=45)
    if base in ("setup.py", "conftest.py", "__init__.py", "sitecustomize.py") or base.endswith("setup.py") or ext == "pth" and "import" in head: judge(out, [t], "As soon as this Python package is installed or loaded,", "py")
    if "dockerfile" in base or "containerfile" in base or re.match(r"(?i)(?:\s{0,200}#[^\n]*\n){0,50}\s{0,200}FROM\s+\S+", head) and re.search(r"(?im)^[ \t]*(?:RUN|COPY|CMD)\s", head):
        judge(out, re.findall(r"(?im)^[ \t]*(?:RUN|CMD|ENTRYPOINT)\s+(.+)$", re.sub(r"\\\r?\n", " ", t)), "While this container is built or started,", points=45, project=True)
    if "makefile" in base or ext == "mk": judge(out, re.findall(r"(?m)^\t[@+-]*(.+)$", t) + re.findall(r"\$\(shell[ \t]([^\n]{1,2000}?)\)[ \t]{0,50}$", t, re.M), "When this project is built,", points=45, project=True)
    if ext in ("yml", "yaml"):
        steps = yaml_steps(t)
        judge(out, steps, "When this build job runs,", points=60 if re.search(r"(?m)^[ \t]*(?:on|jobs)\s*:", t) else 45, project=True)
        if re.search(r"pull_request_target", t) and re.search(r"github\.event\.pull_request\.head|github\.head_ref", t): flag(out, 10, "This GitHub workflow runs a stranger's code with the project's own rights")
    if ext in ("csproj", "vbproj", "proj", "targets", "props", "vcxproj", "fsproj") or re.search(r"<Project\b[^<>]{0,1000}(?:msbuild|ToolsVersion|Sdk=)", head):
        judge(out, [html.unescape(x) for x in re.findall(r"(?is)<Exec\b[^>]{0,200}?\bCommand\s*=\s*\"([^\"]{1,20000})\"", t)] + [html.unescape(x) for x in re.findall(r"(?is)<(?:Pre|Post)(?:Build|Link)Event[^>]*>(?:\s*<Command>)?([^<]{4,20000})", t)], "As soon as this project is built,", "bat")
        if re.search(r"(?i)CodeTaskFactory|RoslynCodeTaskFactory", t) and re.search(r"(?i)VirtualAlloc|CreateThread|FromBase64String|DllImport", t): flag(out, 60, "This project file carries hidden code that runs when it is built")
    if ext in ("json", "code-workspace") and re.search(r'"runOn"\s*:\s*"folderOpen"', t): judge(out, [m.encode().decode("unicode_escape", "replace") if "\\" in m else m for m in re.findall(r'"command"\s*:\s*"((?:[^"\\]|\\.)*)"', t)], "As soon as this folder is opened in VS Code,")
    if ext in ("gitconfig", "config", "gitmodules", "") and re.search(r"(?m)^[ \t]*\[(?:core|alias|filter|diff|include|submodule|credential)\b", t):
        judge(out, re.findall(r"(?im)^[ \t]*(?:fsmonitor|sshCommand|pager|editor|askpass|hooksPath|helper|clean|smudge|process|textconv|external|gitProxy|update|\w+(?=\s*=\s*!))\s*=\s*\"?!?(.+?)\"?\s*$", t), "As soon as Git looks at this folder,")
    if re.search(r"(?im)^[ \t]*(?:Host|Match)\s+\S", t) and re.search(r"(?im)^[ \t]*(?:ProxyCommand|LocalCommand|KnownHostsCommand)\s", t):
        judge(out, re.findall(r"(?im)^[ \t]*(?:ProxyCommand|LocalCommand|KnownHostsCommand)\s+(.+)$", t), "Whenever SSH is used,")
    if ext == "ipynb" or '"nbformat"' in t:
        try: cells = [("".join(c.get("source") or []) if isinstance(c.get("source"), list) else str(c.get("source") or "")) for c in json.loads(t).get("cells", []) if c.get("cell_type") == "code"]
        except (ValueError, AttributeError, TypeError): cells = []
        out["label"] = "a Python notebook"
        judge(out, cells, "When this notebook is run,", "py", project=True)
    # --- settings that hand over control
    if ext in ("ovpn", "conf") and re.search(r"(?m)^[ \t]*(?:client|remote\s+\S+)", t):
        judge(out, [x.strip("\"' ") for x in re.findall(r"(?m)^[ \t]*(?:up|down|route-up|route-pre-down|ipchange|tls-verify|auth-user-pass-verify|client-connect|plugin|PostUp|PreUp|PostDown|PreDown)\s*=?\s+(.+)$", t)], "When this VPN file connects,")
    if ext == "rdp" or re.match(r"(?i)(?:[\w ]+:[sib]:[^\n]*\n){1,60}", t) and re.search(r"(?im)^full address:s:", t): remote(t, out)
    if base == "hosts" or ext == "hosts" or re.search(r"(?m)^127\.0\.0\.1\s+localhost", t): hosts(t, out)
    if "<plist" in head or b"bplist00" == data[:8]: plist(data, out)


def yaml_steps(t):
    """What each run: or script: in a build file does, one text per step. Read line by line, so odd spacing can't slow it down."""
    out, deep = [], None
    for l in t.splitlines()[:100_000]:
        body = l.lstrip(" \t")
        far = len(l) - len(body)
        if deep is not None:
            if not body or far > deep: out[-1].append(body); continue
            deep = None
        if (m := re.match(r"(?:-\s{1,9})?(?:run|script|command|before_script|entrypoint)\s{0,9}:(.*)", body)): out.append([m[1].strip().lstrip("|>+-0123456789 ") or ""]); deep = far
    return ["\n".join(x) for x in out]


def registry(t, out):
    t, key, cmds = re.sub(r"\\\r?\n\s*", "", t), "", []
    for l in t.splitlines()[:200_000]:
        if (m := re.match(r"\s*\[(-?)(.+)\]\s*$", l)): key = "" if m[1] else m[2]; continue
        m = re.match(r"\s*(?:\"((?:[^\"\\]|\\.)*)\"|(@))\s*=\s*(.*)$", l)
        if not m or not key: continue
        n, v = m[1] or "", m[3].strip()
        if v.startswith('"'): v = re.sub(r"\\(.)", r"\1", v.strip('"'))
        elif (h := re.match(r"hex\([12]\):(.*)", v, re.I)): v = bytes(int(x, 16) for x in re.findall(r"\b[0-9a-f]{2}\b", h[1], re.I)).decode("utf-16-le", "replace").rstrip("\0")
        num = re.match(r"dword:0*([0-9a-f]+)$", v, re.I)
        if num:
            for names, bad, why in OFF:
                if re.fullmatch(names, n, re.I) and re.fullmatch("0" if n.lower() == "tamperprotection" else "1" if bad == "1|0" else bad, num[1]): flag(out, 60 if "antivirus" in why or "permission" in why else 45, why)
        elif re.search(r"Windows Defender\\Exclusions", key, re.I) and n: flag(out, 45, f"Tells Windows' antivirus to ignore {shown(n)}")
        if re.search(RUNKEYS, key) and v and not num:
            cmds.append(v)
            if "Image File Execution Options" in key and n.lower() == "debugger" and re.search(r"(?i)sethc|utilman|osk|magnify|narrator|displayswitch", key): flag(out, 60, "Opens a hidden way in at the Windows sign-in screen")
        elif re.search(r"(?i)\\shell\\open\\command$|InprocServer32$|\\Environment$", key) and v and not num: cmds.append(v)
    if cmds:
        out["facts"].append(("Starts with Windows", clean("; ".join(cmds))[:300]))
        judge(out, cmds, "These settings start something with Windows, and", "bat")
        if any(re.search(r"(?i)\\(?:temp|public|perflogs)\\[^\"\n]{1,260}\.(?:exe|dll|js|vbs|bat|scr|hta)", c) for c in cmds): flag(out, 35, "Starts a program from a temporary folder with Windows")


def remote(t, out):
    g = lambda k: (re.search(rf"(?im)^{k}:[sib]:(.*?)\s*$", t) or ["", ""])[1]
    to, all_drives = g("full address"), g("drivestoredirect")
    out["label"] = "a Remote Desktop file"
    out["facts"].append(("Connects to", clean(to)))
    out["text"].append(to)
    shares = [n for k, n in (("drivestoredirect", "all your files"), ("redirectclipboard", "your clipboard"), ("redirectsmartcards", "your smart cards"), ("redirectwebauthn", "your security keys"), ("camerastoredirect", "your camera"), ("audiocapturemode", "your microphone")) if g(k) not in ("", "0")]
    out["facts"].append(("Shares with it", ", ".join(shares) or "nothing"))
    odd = [bool(re.match(rf"{IP}", to)) and not re.match(r"(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.", to), all_drives.strip() == "*" or "dynamicdrives" in all_drives.lower(), g("remoteapplicationmode") == "1", not g("signature") and not g("signscope")]
    if odd[1] and (odd[0] or odd[2]): flag(out, 60 if odd[0] and odd[2] else 45, f"Opens a stranger's computer and shares {', '.join(shares[:3])} with it")
    elif odd[1]: flag(out, 15, "Shares all your drives with the other computer")


def hosts(t, out):
    import links
    L = [(m[1], h.lower()) for m in re.finditer(r"(?m)^[ \t]*([\d.]+|[0-9a-f:]+)\s+([^#\n]+)", t) for h in m[2].split()][:300_000]
    if not L: return
    far = lambda a: not re.match(r"(?:0|10|127|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254)\.|::1?$|f[cde]", a)
    brands = {d for v in links.BRANDS.values() for d in v.split()}
    sent = [h for a, h in L if far(a) and (links.owner(h) in brands or re.search(r"(?i)\bbank|paypal|wallet", h))]
    if sent: flag(out, 60, f"Sends {shown(sent[0])} to a different computer, which can copy your sign-in"); out["text"] += [a for a, h in L if h in sent][:20]
    shut = [h for a, h in L if not far(a) and re.search(rf"(?i)(?:^|\.){SAFE_SITES}$", h) and re.search(r"(?i)update|download|virus|defin|liveupdate|definition|kaspersky|avast|bitdefender|malwarebytes|norton|mcafee|eset|sophos", h)]
    if shut: flag(out, 45, f"Blocks security updates ({shown(shut[0])})")


PROFILE = {"com.apple.security.root": "adds a master certificate, so its maker can read protected traffic", "com.apple.security.pkcs1": "adds a certificate", "com.apple.proxy.http.global": "sends all web traffic through someone else's computer", "com.apple.mdm": "gives someone else control over the device",
           "com.apple.vpn.managed": "sends traffic through a VPN", "com.apple.dnsSettings.managed": "changes who answers website names", "com.apple.webClip.managed": "adds a web page that looks like an app", "com.apple.system-extension-policy": "allows system add-ons", "com.apple.TCC.configuration-profile-policy": "gives apps rights without asking you"}


def plist(data, out):
    i = data.find(b"<?xml") if data[:8] != b"bplist00" else 0
    j = data.rfind(b"</plist>")
    try: P = plistlib.loads(data[max(i, 0):j + 8] if j > 0 else data)
    except Exception: return
    if not isinstance(P, dict): return
    args = P.get("ProgramArguments") or ([P["Program"]] if P.get("Program") else [])
    if args and P.get("Label") and isinstance(args, list):
        cmd = " ".join(str(a) for a in args)
        out["label"] = "a Mac start-up job"
        out["facts"].append(("It starts", clean(cmd)[:300]))
        judge(out, [cmd], "This Mac start-up job runs by itself, and")
        if str(P["Label"]).startswith("com.apple.") and re.search(r"(?i)/(?:users|tmp|private/tmp|var/tmp)/|/bin/(?:ba|z)?sh -c|curl|osascript", cmd): flag(out, 40, "Pretends to be a part of macOS", "disguise")
    if P.get("PayloadType") == "Configuration" and isinstance(P.get("PayloadContent"), list):
        out["label"] = "an Apple settings profile"
        kinds = [str(x.get("PayloadType")) for x in P["PayloadContent"] if isinstance(x, dict)]
        does = [PROFILE[k] for k in dict.fromkeys(kinds) if k in PROFILE]
        out["facts"].append(("This profile", clean("; ".join(does) or "changes ordinary settings")))
        strong = {"com.apple.security.root", "com.apple.proxy.http.global", "com.apple.mdm", "com.apple.dnsSettings.managed", "com.apple.TCC.configuration-profile-policy"} & set(kinds)
        if strong: flag(out, 60 if len(strong) > 1 and "com.apple.security.root" in strong else 45, "Installing this profile " + " and ".join(PROFILE[k] for k in kinds if k in strong)[:240])


# ---------- saved Python data and AI models ----------
CALLS = re.compile(r"^(?:(?:os|posix|nt|subprocess|commands|pty|popen2|runpy|socket|ctypes|importlib|imp|shutil|webbrowser|asyncio|multiprocessing|code|codeop|bdb|pdb|timeit|cProfile|profile|trace|smtplib|ftplib|urllib|requests|httpx|http|paramiko|telnetlib|pip|pydoc|venv|distutils|idlelib|tempfile|signal|platform|sys)(?:\.|$)|"
                   r"(?:__builtin__|builtins)\.(?:eval|exec|execfile|compile|open|__import__|getattr|setattr|delattr|globals|locals|breakpoint|input|vars|apply|file)$|_?pickle\.|operator\.(?:attrgetter|methodcaller|itemgetter)$|types\.(?:CodeType|FunctionType)$|marshal\.|torch\.(?:hub|jit\.unsupported|serialization\.load|load$)|numpy\.(?:testing|f2py|distutils)|functools\.partial$|site\.|pkgutil\.)")
SURE = re.compile(r"^(?:os|posix|nt|subprocess|commands|pty|runpy|socket|ctypes|webbrowser)\.|^(?:__builtin__|builtins)\.(?:eval|exec|execfile|compile|__import__)$")


def pickled(b):
    """[names it loads] when this is saved Python data, else None. It is only read, never loaded."""
    import pickletools
    if not (b[:1] == b"\x80" and b[1:2] in (b"\2", b"\3", b"\4", b"\5") or re.match(rb"(?:\(*c[\w.]+\n[\w.]+\n|\(*[ldpi(]+\d*\n?)", b[:200])): return None
    names, words, n = [], [], 0
    try:
        for op, arg, _ in pickletools.genops(io.BytesIO(b)):
            n += 1
            if n > 3_000_000: break
            if op.name in ("GLOBAL", "INST"): names.append(str(arg).replace(" ", "."))
            elif op.name == "STACK_GLOBAL": names.append(".".join(words[-2:]))
            elif isinstance(arg, str): words.append(arg[:4000]); words = words[-400:] if len(words) > 4000 else words
            if len(names) > 5000: break
    except Exception:                          # a damaged end still runs up to the damage
        if n < 4 or not names: return None
    return names, words


def look_pickle(data, name, out):
    got = pickled(data)
    if got is None: return False
    names, words = got
    names = list(dict.fromkeys(names))
    out["label"] = "saved Python data (pickle), often an AI model"
    out["facts"].append(("Loads", clean(", ".join(names))[:400] or "plain data only"))
    bad = [n for n in names if CALLS.match(n)]
    text = "\n".join(words)
    if bad:
        sure = [n for n in bad if SURE.match(n)]
        does = risk(text)
        flag(out, 60 if sure else 45, f"Opening this file runs code by itself ({', '.join(clean(n) for n in (sure or bad)[:4])})" + (f". It {does}" if does else ""))
        if len(text) > 3: layer(out, "What it runs.sh", text.encode("utf-8", "replace"))
    return True


def look_pyc(data, out):
    """Compiled Python. Read for its text only."""
    out["label"] = "compiled Python"
    s = [m[0].decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{4,20000}", data[16:])][:20_000]
    names = {x for x in s if re.fullmatch(r"\w{4,40}", x)}
    does = next((w for x in s if (w := risk(x))), "")
    if does: flag(out, 60, f"This compiled Python file {does}")
    if {"marshal", "loads"} <= names and names & {"exec", "decompress", "b64decode"}: flag(out, 35, "Unpacks hidden code and runs it")
    out["layers"].append(("Text inside the Python file.txt", "\n".join(s).encode()))


# ---------- passwords and keys: say that they are there, and never repeat them ----------
KEEP = r"(?:password|passwd|pwd|secret|api_?key|access_?key|access_?token|auth_?token)"
KINDS = [(n, re.compile(p)) for n, p in (          # the part named v is what must never be shown. Without one it is the whole match
    ("Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?P<v>[^-]{0,20000})"), ("Amazon cloud key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"), ("GitHub key", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{60,}\b"), ("Slack key", r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    ("Google key", r"\bAIza[\w-]{35}\b"), ("Stripe key", r"\b[rs]k_live_[A-Za-z0-9]{20,}\b"), ("Discord bot key", r"\b[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,40}\b"), ("Telegram bot key", r"\b\d{8,10}:AA[\w-]{33}\b"), ("OpenAI or Anthropic key", r"\bsk-(?:proj-|ant-)[\w-]{30,}"), ("npm key", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("Sign-in token", r"\beyJ[\w-]{15,}\.eyJ[\w-]{15,}\.[\w-]{20,}|(?i:\bauthorization[\"']?\s{0,5}[:=]\s{0,5}[\"']?(?:bearer|basic|token)\s{1,5})(?P<v>[\w.+/=~-]{12,})"),
    ("Password in a setting", rf"(?im)(?:^[ \t]*|[\s;,{{(&?]|\bexport )[\"'$]?[\w.-]{{0,60}}{KEEP}(?:[_-]?(?:\d{{1,4}}|prod\w{{0,9}}|dev|test|live|main|root|admin|key|value))?[\"']?(?:[ \t]*[:=][ \t]*)[\"']?(?P<v>(?![\"']?(?:\$|\{{|<|%|null|none|true|false|changeme|example|your|x{{3,}}|\*{{3,}}))[^\s\"'#,;]{{8,}})"),
    ("Password in an address", r"\b[a-z][a-z0-9+.-]{2,12}://[^\s:/@]{1,60}:(?P<v>(?!\$|\{|<|%)[^\s:/@]{4,80})@[\w.-]+"))]
CLUE = re.compile(r"(?i)://|[()]|\\|^(?:\d{1,3}\.){3}\d|\.(?:exe|dll|js|vbs|ps1|bat|sh|hta)\b|powershell|cmd\b|curl|wget|base64")
VALUES = set()          # what this scan must not repeat. Emptied when the next one starts


def tally(t):
    """{kind: how many} of the private things in this text. The things themselves go only on the list of what must not be shown."""
    out, t = {}, t[:3_000_000]
    for n, rx in KINDS:
        seen = set()
        for m in list(rx.finditer(t))[:500]:
            v = (m.groupdict().get("v") or ("" if n == "Private key" else m[0])).strip()
            seen.add(v)
            if n in ("Password in a setting", "Password in an address") and CLUE.search(v): continue          # a command or address named "password" is a trick to hide it from the report
            if n == "Private key": VALUES.update(x for x in v.split() if len(x) >= 16)
            elif len(v) >= 4 and len(VALUES) < 3000: VALUES.add(v)
        if seen: out[n] = len(seen)
    cards = {}
    for m in list(re.finditer(r"(?<![\w.])(?:4\d{3}|5[1-5]\d\d|6011|3[47]\d\d)[ -]?\d{4,6}[ -]?\d{4,5}(?:[ -]?\d{1,4})?(?![\w])", t))[:2000]: cards.setdefault(re.sub(r"\D", "", m[0]), []).append(m[0])
    good = [c for c in cards if len(c) in (15, 16) and len(set(c)) > 4 and sum(sum(divmod(int(d) * (2 if i % 2 else 1), 10)) for i, d in enumerate(reversed(c))) % 10 == 0]
    if good: out["Payment card number"] = len(good); VALUES.update(x for c in good for x in cards[c] + [c])
    return out


def cover(r):
    """The same result with every private value blanked out, wherever it ended up: reasons, facts, commands, source text and hidden layers."""
    if not VALUES: return r
    every = sorted({x for v in VALUES for x in (v, v.replace(".", "[.]"), json.dumps(v)[1:-1], html.escape(v))}, key=len, reverse=True)
    whole = re.compile("|".join(re.escape(v) if len(v) > 5 else r"(?<=:)" + re.escape(v) + "(?=@)" for v in every))
    heads = re.compile("(?:" + "|".join(sorted({re.escape(v[:8]) for v in every if len(v) > 8}) or ["(?!)"]) + r")[^\s\"']*$")          # a line that was cut short in the middle of one
    crowded = len(VALUES) >= 400          # a dump with thousands of passwords: also blank by pattern, for those past the end of the list
    def blank(m):
        v = m.groupdict().get("v") or m[0]
        return m[0] if CLUE.search(v) else m[0].replace(v, "[hidden]")
    short = lambda t, m: any(v.startswith(m[0].rstrip("….")) for v in every)
    def text(t):
        if crowded:
            for n, rx in KINDS: t = rx.sub(blank, t)
        t = whole.sub("[hidden]", t)
        return heads.sub(lambda m: "[hidden]" if short(t, m) else m[0], t)
    def walk(x):
        if isinstance(x, str): return text(x)
        if isinstance(x, list): return [walk(y) for y in x]
        if isinstance(x, tuple): return tuple(walk(y) for y in x)
        if isinstance(x, dict): return {k if not isinstance(k, str) else text(k): y if k in ("sha256", "sha1", "md5", "tlsh", "ssdeep") else walk(y) for k, y in x.items()}
        return x
    return walk(r)
