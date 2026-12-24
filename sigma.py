"""Behavior rules from the SigmaHQ project, the open rules that VirusTotal also runs. They look at what a file did on the VM and at the commands in scripts."""
import base64
import ipaddress
import json
import re
import time
from pathlib import Path

RULES = None            # [{"t": title, "l": level, "a": author, "i": id, "c": category, "p": product, "d": detection}]
LEVEL = {"critical": 3, "high": 2, "medium": 1}
SYS = r"C:\Windows\System32"
ORIGINAL = {"cmd": "Cmd.Exe", "powershell": "PowerShell.EXE", "pwsh": "pwsh.dll", "schtasks": "schtasks.exe", "reg": "reg.exe", "rundll32": "RUNDLL32.EXE", "regsvr32": "REGSVR32.EXE", "mshta": "MSHTA.EXE",
            "wscript": "wscript.exe", "cscript": "cscript.exe", "certutil": "CertUtil.exe", "bitsadmin": "bitsadmin.exe", "vssadmin": "VSSADMIN.EXE", "wmic": "wmic.exe", "net": "net.exe", "net1": "net1.exe", "sc": "sc.exe",
            "taskkill": "taskkill.exe", "curl": "curl.exe", "msiexec": "msiexec.exe", "bcdedit": "bcdedit.exe", "wevtutil": "wevtutil.exe", "netsh": "netsh.exe", "attrib": "ATTRIB.EXE", "whoami": "whoami.exe",
            "wbadmin": "WBADMIN.EXE", "fsutil": "fsutil.exe", "icacls": "iCACLS.EXE", "takeown": "takeown.exe", "tasklist": "tasklist.exe", "nltest": "nltestrk.exe", "systeminfo": "sysinfo.exe", "ipconfig": "ipconfig.exe",
            "forfiles": "forfiles.exe", "installutil": "InstallUtil.exe", "msbuild": "MSBuild.exe", "conhost": "CONHOST.EXE", "ftp": "ftp.exe", "ping": "ping.exe", "cipher": "CIPHER.EXE", "esentutl": "esentutl.exe"}


def load(path):
    global RULES
    L = json.loads(Path(path).read_text(encoding="utf-8"))["rules"]
    if not all({"a", "c", "d", "i", "l", "p", "t"} <= set(r) for r in L): raise ValueError("behavior list")
    for r in L:
        r["_"] = None
    RULES = L                                         # only once all of it was read, so a broken list changes nothing
    return len(RULES)


class Text(str):
    """Text that remembers its lower-case form, because thousands of rules ask for it."""
    __slots__ = ("low",)

    def __new__(cls, s):
        x = super().__new__(cls, s)
        x.low = str.lower(s)
        return x


# ---------- one value against one field ----------
def pattern(v):
    """Sigma text with * and ? as wildcards and \\ as the escape for them. Plain text stays text, because that is much faster to look for."""
    out, plain, i, wild = [], [], 0, False
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\":
            c = v[i + 1]
            i += 1
        elif c in "*?":
            out.append(".*" if c == "*" else ".")
            wild = True
            i += 1
            continue
        out.append(re.escape(c))
        plain.append(c)
        i += 1
    return "".join(out) if wild else None, "".join(plain).lower()


def matcher(mods, v):
    if v is None:
        return lambda x: x is None or x == ""
    if "exists" in mods:
        return lambda x: (x is not None) == bool(v)
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(v), strict=False)
        except ValueError:
            return lambda x: False

        def inside(x):
            try:
                return ipaddress.ip_address(x) in net
            except ValueError:
                return False
        return lambda x: bool(x) and inside(x)
    if "fieldref" in mods or "expand" in mods:
        return lambda x: False
    v = str(v)
    if "re" in mods:
        try:
            rx = re.compile(v, (re.I if "i" in mods else 0) | (re.S if "s" in mods else 0) | (re.M if "m" in mods else 0))
        except re.error:
            return lambda x: False
        return lambda x: x is not None and rx.search(x) is not None
    options = [v]
    if "windash" in mods:
        options = list(dict.fromkeys([v, *(re.sub(r"(^|\s)[-/](?=\w)", lambda m: m.group(1) + d, v) for d in "-/\u2013\u2014\u2015")]))
    if "wide" in mods or "utf16le" in mods or "base64" in mods or "base64offset" in mods:
        raw = v.encode("utf-16-le" if "wide" in mods or "utf16le" in mods else "utf-8")
        if "base64offset" in mods:
            options = []
            for k in range(3):
                b = base64.b64encode(b" " * k + raw).decode()
                options.append(b[(0, 2, 3)[k]:len(b) - (0, 3, 2)[(len(raw) + k) % 3]])
        elif "base64" in mods:
            options = [base64.b64encode(raw).decode()]
    tests = []
    for o in options:
        rx, text = pattern(o)
        if rx is None:
            tests.append((lambda x, t=text: t in x) if "contains" in mods else (lambda x, t=text: x.startswith(t)) if "startswith" in mods else
                         (lambda x, t=text: x.endswith(t)) if "endswith" in mods else (lambda x, t=text: x == t))
        else:
            head, tail = ("" if "contains" in mods or "endswith" in mods else r"\A"), ("" if "contains" in mods or "startswith" in mods else r"\Z")
            c = re.compile(head + rx + tail, re.I | re.S)
            tests.append(lambda x, c=c: c.search(x) is not None)
    if len(tests) == 1:
        only = tests[0]
        return lambda x: x is not None and only(getattr(x, "low", None) or x.lower())
    return lambda x: x is not None and any(t(getattr(x, "low", None) or x.lower()) for t in tests)


def selection(s):
    """A named block of a rule, as a function of one event."""
    if isinstance(s, list):
        if s and all(isinstance(x, (str, int)) for x in s):
            ms = [matcher(["contains"], x) for x in s]
            return lambda e: any(m(v) for m in ms for v in e.values())
        parts = [selection(x) for x in s]
        return lambda e: any(p(e) for p in parts)
    if isinstance(s, str):
        m = matcher(["contains"], s)
        return lambda e: any(m(v) for v in e.values())
    if not isinstance(s, dict):
        return lambda e: False
    tests = []
    for key, v in s.items():
        name, *mods = key.split("|")
        ms = [matcher(mods, x) for x in (v if isinstance(v, list) else [v])]
        tests.append((name, all if "all" in mods else any, ms))
    return lambda e: all(how(m(e.get(n)) for m in ms) for n, how, ms in tests)


# ---------- the condition line ----------
def condition(text, names):
    words = re.findall(r"\(|\)|[\w*]+", text)
    at = 0

    def group(w):
        if w == "them":
            return [n for n in names if not n.startswith("_")]
        rx = re.compile(re.escape(w).replace(r"\*", ".*") + r"\Z")
        return [n for n in names if rx.match(n)]

    def atom():
        nonlocal at
        w = words[at]
        at += 1
        if w == "(":
            x = either()
            at += 1
            return x
        if w == "not":
            x = atom()
            return lambda got: not x(got)
        if at + 1 < len(words) and words[at] == "of" and (w.isdigit() or w in ("all", "any")):
            g = group(words[at + 1])
            at += 2
            if w == "all":
                return lambda got: bool(g) and all(got(n) for n in g)
            k = 1 if w == "any" else int(w)
            return lambda got: sum(1 for n in g if got(n)) >= k
        return (lambda got: got(w)) if w in names else (lambda got: False)

    def both():
        nonlocal at
        L = [atom()]
        while at < len(words) and words[at] == "and":
            at += 1
            L.append(atom())
        return L[0] if len(L) == 1 else (lambda got: all(x(got) for x in L))

    def either():
        nonlocal at
        L = [both()]
        while at < len(words) and words[at] == "or":
            at += 1
            L.append(both())
        return L[0] if len(L) == 1 else (lambda got: any(x(got) for x in L))
    x = either()
    if at < len(words):
        raise ValueError("condition not understood")
    return x


def ready(rule):
    if rule["_"] is None:
        try:
            d = dict(rule["d"])
            c = d.pop("condition")
            parts = {n: selection(s) for n, s in d.items() if n != "timeframe"}
            conds = [condition(x, parts) for x in (c if isinstance(c, list) else [c])]

            def run(e):
                seen = {}

                def got(n):
                    if n not in seen:
                        seen[n] = parts[n](e)
                    return seen[n]
                return any(x(got) for x in conds)
            rule["_"] = run
        except (KeyError, IndexError, ValueError, TypeError, re.error, AttributeError):
            rule["_"] = lambda e: False
    return rule["_"]


# ---------- what happened, in the words the rules use ----------
def split_command(t):
    m = re.match(r'\s*"([^"]+)"|\s*(\S+)', t)
    exe = (m.group(1) or m.group(2)) if m else ""
    base = re.split(r"[\\/]", exe)[-1]
    stem = re.sub(r"(?i)\.(exe|com)$", "", base).lower()
    if re.search(r"(?i)\.(?:bat|cmd)$", base):
        exe, stem = SYS + r"\cmd.exe", "cmd"                       # Windows runs these through cmd
    if "\\" not in exe and "/" not in exe and stem and stem not in ORIGINAL and "%" not in exe:
        exe = "C:\\Program Files\\Tools\\" + base                  # an unknown program from the search path
    if "\\" not in exe and stem in ORIGINAL:
        exe = SYS + (r"\WindowsPowerShell\v1.0" if stem == "powershell" else r"\wbem" if stem == "wmic" else "") + f"\\{stem}.exe"
    elif base and "." not in base and "%" not in base:
        exe += ".exe"
    return exe, stem


def processes(line, parent, parent_line="", depth=0):
    """A command, and the commands inside it that would become programs of their own."""
    line = line.strip()
    if not line or depth > 3 or len(line) > 20_000:
        return
    exe, stem = split_command(line)
    if "%" in exe:
        exe = "C:\\Program Files\\Tools\\unknown.exe"             # a name that is only known when it runs
    yield {"Image": exe, "CommandLine": line, "ParentImage": parent, "ParentCommandLine": parent_line or parent, "CurrentDirectory": r"C:\Users\Alex\Downloads" + "\\", "OriginalFileName": ORIGINAL.get(stem, "")}
    inner = None
    if stem == "cmd" and (m := re.search(r"(?i)\s/[ckr]\s*(.+)", line, re.S)):
        inner = m.group(1).strip()
        inner = inner[1:-1] if len(inner) > 1 and inner[0] == inner[-1] == '"' else inner
    if inner:
        for part in re.split(r"\s*(?:&&|\|\||&|\|)\s*", inner)[:20]:
            yield from processes(part, exe, line, depth + 1)


INSIDE = "cd chdir copy del erase md mkdir move type ren rename pushd popd cls title pause setlocal endlocal rd rmdir ver vol date time prompt path assoc ftype color shift verify mklink dir"      # part of cmd itself, not programs
SKIP = re.compile(r"(?i)^\s*(?:(?:" + INSIDE.replace(" ", "|") + r")\b|rem\b|::|#|//|'|echo\b|@echo\b|set\b|if\b|for\b|goto\b|:\w|exit\b|\)|\(|\{|\}|$)")


def events(part, name):
    """[(category, product, fields, sure)] for one file or layer. "sure" means it really happened on the VM."""
    me = r"C:\Users\Alex\Downloads" + "\\" + re.sub(r"[^\w. -]", "_", name)[-60:]
    label = part.get("label", "").lower()
    out = []
    web = part.get("real_type") == "html"
    host = me if part.get("real_type") == "exe" else r"C:\Program Files\Google\Chrome\Application\chrome.exe" if web else SYS + r"\mshta.exe" if "hta" in label else SYS + r"\wscript.exe"
    if part.get("real_type") in ("office", "ole", "rtf"):
        host = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
    for v in part.get("virtual", []):
        k, d = v["kind"], v["detail"]
        if k in ("command", "node-command"):
            out += [("process_creation", "windows", e, True) for e in processes(d, host)]
        elif k == "registry":
            key, _, val = d.partition(" = ")
            out.append(("registry_set", "windows", {"TargetObject": key.replace("HKEY_CURRENT_USER", "HKU\\S-1-5-21-1").replace("HKEY_LOCAL_MACHINE", "HKLM"), "Details": val, "Image": host, "EventType": "SetValue"}, True))
        elif k == "file":
            out.append(("file_event", "windows", {"TargetFilename": d, "Image": host}, True))
        elif k == "connect" and not web and "javascript" not in label:      # going online is what web pages and web scripts are for
            m = re.search(r"([a-z]+)://\[?([^/:\]\s]+)\]?(?::(\d+))?", d, re.I)
            if m and m.group(1).lower() == "dns":
                out.append(("dns_query", "windows", {"QueryName": m.group(2), "Image": host}, True))
            elif m:
                h, num = m.group(2), re.fullmatch(r"[\d.]+", m.group(2))
                out.append(("network_connection", "windows", {"DestinationHostname": "" if num else h, "DestinationIp": h if num else "", "DestinationPort": m.group(3) or ("443" if m.group(1).lower() == "https" else "80"), "Image": host, "Initiated": "true"}, True))
    text = part.get("source") or ""
    if text and part.get("real_type") == "script":
        if "powershell" in label:
            out.append(("ps_script", "windows", {"ScriptBlockText": text}, False))
        shell, batch = "shell" in label and "powershell" not in label, "batch" in label
        if batch or shell or "powershell" in label:
            parent = "/bin/bash" if shell else SYS + (r"\cmd.exe" if batch else r"\WindowsPowerShell\v1.0\powershell.exe")
            for line in dict.fromkeys(text.replace("^\r\n", " ").replace("^\n", " ").splitlines()[:1500]):
                if SKIP.match(line):
                    continue
                line = re.sub(r"(?i)^(?:call|start(?:\s+\"[^\"]*\")?(?:\s+/\w+)*)\s+", "", line.strip().lstrip("@").strip())
                if "powershell" in label and split_command(line)[1] not in ORIGINAL:
                    continue                            # ordinary PowerShell words aren't programs
                for bit in re.split(r"\s*(?:&&|\|\|)\s*", line)[:10]:
                    for p in processes(bit, parent):
                        if shell:
                            p = {**p, "Image": "/usr/bin/" + p["Image"].split("/")[-1].removesuffix(".exe").split("\\")[-1], "OriginalFileName": ""}
                        out.append(("process_creation", "linux" if shell else "windows", p, False))
    seen, short = set(), []                              # the same thing over and over is only looked at once
    for c, p, e, sure in out:
        k = (c, e.get("CommandLine") or e.get("TargetObject") or e.get("TargetFilename") or e.get("DestinationIp") or e.get("DestinationHostname") or e.get("QueryName"), e.get("ParentImage"))
        if k not in seen:
            seen.add(k)
            short.append((c, p, {a: Text(b) if isinstance(b, str) else b for a, b in e.items()}, sure))
    return short[:3000]


KIND = {"registry_event": "registry_set", "registry_add": "registry_set"}


def find(part, name):
    """The rules that match, most serious first."""
    ev = events(part, name) if RULES else []
    if not ev:
        return []
    hits, stop = {}, time.time() + 12
    for r in RULES:
        if time.time() > stop:
            raise TimeoutError("too many commands to check them all")
        c = KIND.get(r["c"], r["c"])
        for cat, prod, e, sure in ev:
            if cat == c and r["p"] in (prod, None) and (r["i"] not in hits or sure and not hits[r["i"]]["sure"]) and ready(r)(e):
                hits[r["i"]] = {"title": r["t"], "level": r["l"], "author": r["a"], "id": r["i"], "sure": sure, "saw": (e.get("CommandLine") or e.get("TargetObject") or e.get("TargetFilename") or e.get("DestinationHostname") or e.get("DestinationIp") or e.get("QueryName") or "script text")[:200]}
                if sure:
                    break
    return sorted(hits.values(), key=lambda h: (-h["sure"], -LEVEL[h["level"]], h["title"]))[:30]
