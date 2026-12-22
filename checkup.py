"""Reads the text file made by the checkup scripts and explains it. Looks at text only."""
import ipaddress, re

SYSTEM = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe", "wininit.exe", "winlogon.exe", "explorer.exe", "runtimebroker.exe",
          "taskhostw.exe", "dwm.exe", "spoolsv.exe", "conhost.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "searchindexer.exe", "dllhost.exe"}
BADCMD = re.compile(r"(?i)-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|FromBase64String|\bIEX\b|Invoke-Expression|DownloadString|mshta(?:\.exe)?\"?\s+\"?(?:https?|javascript|vbscript):|"
                    r"regsvr32[^\t]{0,60}/i:http|(?:curl|wget)\b[^|\t]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|/dev/tcp/|base64\s+(?:-d|-D|--decode)[^|\t]{0,60}\|\s*(?:ba|z|da)?sh|stratum\+tcp|\bxmrig\b|certutil[^\t]{0,60}-(?:urlcache|decode)")
HIDDEN = re.compile(r"(?i)-w(?:indowstyle)?\s+hidden|-(?:ep|executionpolicy)\s+bypass|wscript(?:\.exe)?\"?\s|osascript\s+-e")
ODD = re.compile(r"(?i)\\(?:Temp|Public|Windows\\Tasks|\$Recycle\.Bin|PerfLogs)\\|\\ProgramData\\[^\\]+\.(?:exe|dll|scr|bat|ps1|vbs|js)$|^/(?:tmp|var/tmp|dev/shm|private/tmp)/|^/Users/Shared/|/\.[^/]+$|memfd:")
USERDIR = re.compile(r"(?i)\\(?:AppData|ProgramData|Downloads)\\")
MOPS_TASK = re.compile(r"(?i)SvcRestartTaskWindowsLogins|^\\?ProgramDataUpdate$|^\\?ScheduledDef$|MicrosoftUpdaterMachineCore(?!\{)")
WHERE = {"startup": "Starts by itself", "task": "Scheduled task", "service": "Background service", "process": "Running now", "cron": "Scheduled command", "temp program": "Program in an odd place",
         "shell startup": "Runs when a terminal opens"}


def odd_place(path, kind):
    """A program using a Windows system name outside the Windows folder, judged by the path in a folder scan."""
    p = path.replace("\\", "/")
    if kind != "exe" or p.rsplit("/", 1)[-1].lower() not in SYSTEM:
        return ""
    if re.search(r"(?i)^/?(?:[a-z]:/)?windows/|/(?:system32|syswow64|winsxs)/|^(?:system32|syswow64|winsxs)/", p) or "/" not in p:
        return ""
    if re.search(r"(?i)programdata/windows/microsoft/runtimebroker\.exe$|^microsoft/runtimebroker\.exe$", p):
        return "Mops Stealer installs itself at this exact place"
    return "It uses a Windows system name but is not in the Windows folder"


def is_report(data):
    return b"MALPEEL-CHECKUP\t1\t" in data[:64]


def clean(s):
    return "".join(c if c.isprintable() else "?" for c in s)[:600]


def read(data, db, defang):
    rows = [[clean(x) for x in l.split("\t")] for l in data.decode("utf-8-sig", "replace").splitlines() if l.strip()][:20000]
    osname = rows[0][2] if rows and len(rows[0]) > 2 else "unknown"
    out, info, counts = [], {}, {}

    def add(level, title, detail, why):
        if not any(o["title"] == title and o["detail"] == detail for o in out):
            out.append({"level": level, "title": title, "detail": detail, "why": why})
    third_av = [r[1] for r in rows if r[0] == "antivirus" and len(r) > 1 and "defender" not in r[1].lower()]
    for r in rows[1:]:
        k, a = r[0], r[1:] + [""] * 6
        counts[k] = counts.get(k, 0) + 1
        if k == "info":
            info[a[0]] = a[1]
        elif k == "driver":
            hit = db["hashes"].get(a[2][:32]) if len(a[2]) == 64 else None
            if hit:
                weak = len(hit) > 3 and hit[3] == "driver"
                add("warn" if weak else "bad", f"{'Risky' if weak else 'Malicious'} driver loaded: {a[0]}", a[1], "A real driver with a known hole attackers use to switch off security. Some hardware tools and games install these. Update or remove that program" if weak else f"On {hit[1]}'s threat list")
        elif k in WHERE:
            name, cmd, path, sha, sign = a[:5]
            what = f"{WHERE[k]}: {name}"
            shown = defang(cmd or path) if "http" in (cmd or path) else (cmd or path)
            hit = db["hashes"].get(sha[:32]) if len(sha) == 64 else None
            low, signed = path.replace("/", "\\").rsplit("\\", 1)[-1].lower(), sign.lower().startswith("valid") or sign == "package"
            if hit:
                add("bad", what, path, f"This exact file is on {hit[1]}'s threat list: {hit[0] or 'unnamed'}")
            if BADCMD.search(cmd):
                add("bad", what, shown, "The command downloads or unscrambles code and runs it")
            elif HIDDEN.search(cmd) and k != "process":
                add("warn", what, shown, "It starts a hidden or unrestricted script")
            if k == "task" and MOPS_TASK.search(name):
                add("bad" if "SvcRestart" in name else "warn", what, shown, "Same name as a task Mops Stealer creates" + ("" if "SvcRestart" in name else ". Some other software uses similar names"))
            if osname == "windows" and low in SYSTEM and path and not re.match(r"(?i)[a-z]:\\Windows\\", path):
                add("bad", what, path, "It uses a Windows system name but is not in the Windows folder")
            elif path.endswith("(deleted)") and k == "process":
                tmp = re.match(r"/(?:tmp|var/tmp|dev/shm)/", path)
                add("bad" if tmp else "warn", what, path, "It deleted its own file after starting from a temporary folder" if tmp else
                    "Its file no longer exists on disk. Updates and container tools cause this, but so does malware that hides in memory")
            elif ODD.search(path) and not (k == "temp program" and signed):
                add("warn" if signed or k == "temp program" else "bad" if k != "process" else "warn", what, path, "It sits in a folder normal programs rarely start from")
            elif osname == "windows" and k != "process" and USERDIR.search(path) and sign and not signed and sign != "missing":
                add("warn", what, path, "It starts from a user folder and has no valid signature")
            elif osname == "mac" and k == "startup" and sign in ("unsigned or changed", "self-made signature") and not path.startswith(("/bin/", "/usr/")):
                add("warn", what, path, "It starts by itself and isn't signed by a known developer")
            elif "hashmismatch" in sign.lower():
                add("bad", what, path, "The file was changed after it was signed")
        elif k == "trace":
            if a[0] == "path" and a[1].lower().endswith(".exe"):
                add("bad", "Mops Stealer trace", a[1], "Mops Stealer installs itself at this exact path")
            elif a[0] == "mutex":
                add("bad", "Mops Stealer is probably running", a[1], "Only seen while Mops Stealer runs")
            elif a[0] == "registry" and (a[1].endswith("Libs") or "System" in a[2].split(",")):
                add("bad", "Mops Stealer trace", a[1], "Mops Stealer keeps its plugins or server address here")
            elif a[0] == "path":
                add("warn", "Folder used by Mops Stealer", a[1], "The folder exists, but the malware file isn't in it")
        elif k == "exclusion":
            wide = re.match(r"(?i)^(?:[a-z]:\\?|[a-z]:\\(?:Users|ProgramData|Windows|Program Files)(?:\\[^\\]*)?\\?|\.?(?:exe|dll|ps1)|powershell\.exe|cmd\.exe)$", a[0])
            add("bad" if wide else "warn", "Defender is told to ignore something", a[0], "Malware adds this so it won't be scanned" + (". This one covers a very wide area" if wide else ". Fine if you added it yourself"))
        elif k == "defender" and a[1].lower() == "false":
            if not third_av:
                add("warn", f"Defender {a[0]} is off", "", "Malware often turns it off. You can turn it on in Windows Security")
        elif k == "detected":
            add("warn", f"Defender already found: {a[0] or 'something'}", a[1], f"Detected {a[2]}. Check Windows Security to confirm it was removed")
        elif k == "winlogon":
            v = a[1].lower().strip(" ,")
            if a[0] == "Shell" and v not in ("", "explorer.exe") or a[0] == "Userinit" and v and not re.fullmatch(r"[a-z]:\\windows\\system32\\userinit\.exe", v):
                add("bad", f"Sign-in setting changed: {a[0]}", a[1], "Something was added to what Windows runs at sign-in")
        elif k == "hijack":
            add("warn", f"Program redirected: {a[0]}", a[1], "Starting this program runs something else instead. Some tools do this on purpose")
        elif k == "wmi":
            add("warn" if not BADCMD.search(a[1]) else "bad", f"Hidden WMI startup: {a[0]}", a[1], "A rarely used way to start programs that malware likes")
        elif k == "connection":
            if a[1].strip("[]") in db["addresses"]:
                add("bad", f"Talking to a known attack server: {a[0]}", defang(f"{a[1]}:{a[2]}"), db["addresses"][a[1].strip("[]")] or "On the threat list")
            elif a[2] in ("406", "408", "1488") and public(a[1]):
                add("warn", f"Unusual connection: {a[0]}", defang(f"{a[1]}:{a[2]}"), "Mops Stealer uses this port. Other programs rarely do")
        elif k == "preload":
            add("bad", "Something is loaded into every program", a[1], "/etc/ld.so.preload is a classic hiding place for Linux malware. Some tools use it legitimately")
        elif k == "root account":
            add("bad", f"Extra all-powerful account: {a[0]}", "", "Only root should have user number 0")
        elif k == "ssh key":
            add("info", "Key that can log in to this computer", f"{a[1]} in {a[0]}", "Remove it if you don't recognize it")
        elif k == "hosts":
            p = a[0].split("#")[0].split()
            if len(p) > 1 and not loop(p[0]) and re.search(r"(?i)microsoft|google|apple|bank|paypal|steam|coinbase|binance|facebook|github", a[0]):
                add("bad", "Website redirected on this computer", defang(a[0]), "A well-known site is pointed at another address")
            elif len(p) > 1 and loop(p[0]) and re.search(r"(?i)virustotal|malwarebytes|kaspersky|avast|bitdefender|eset\.|windowsupdate|update\.microsoft|sophos|symantec", a[0]):
                add("bad", "Security website blocked on this computer", defang(a[0]), "Malware does this to stop you getting help")
        elif k == "forced extension":
            add("warn", f"Browser extension forced on: {a[0]}", a[1], "Normal on work computers. On a home computer it can be adware")
        elif k == "profile":
            add("warn", "A settings profile is installed", a[0], "Normal on work or school Macs. On a home Mac it can be adware")
        elif k == "setting":
            v = a[1].lower()
            if a[0] == "UAC" and v == "0" or "disabled" in v:
                add("warn", f"{a[0]} is turned off", a[1], "This protection should normally be on")
            elif a[0].startswith("proxy"):
                add("warn", "Web traffic goes through a proxy", defang(a[1]), "Fine if you or your work set it up")
    order = {"bad": 0, "warn": 1, "info": 2}
    out.sort(key=lambda o: order[o["level"]])
    bad, warn = (sum(o["level"] == x for o in out) for x in ("bad", "warn"))
    whole = bool(rows) and rows[-1][0] == "end"
    verdict = "SIGNS OF INFECTION" if bad else "WORTH A LOOK" if warn else "NOTHING OBVIOUS" if whole else "INCOMPLETE"
    steps = {}
    if bad:
        steps = {"Do this now": ["Disconnect this computer from the internet.", "From a different, clean device, change your passwords. Start with email, then banking.",
                                 "Sign out of all sessions everywhere. Stolen sessions can get past passwords and 2FA.",
                                 "Get a second opinion before wiping: run Microsoft Defender Offline scan on Windows, or a scanner from a well-known company." if osname == "windows" else "Get a second opinion before wiping: run a scanner from a well-known company.",
                                 "If it is confirmed, back up personal files only and reinstall the system from a USB made on a clean computer."]}
    elif warn:
        steps = {"What to do": ["Go through the items below. Do you recognize each one?", "Search the exact name of anything you don't recognize.", "For a file you are unsure about, drop the file itself on this page.",
                                "Don't delete things at random. Removing the wrong item can break your computer."]}
    else:
        steps = {"What to do": ["Nothing needs doing from this check.", "If you know you ran something bad, still change your passwords from a clean device. A stealer can take everything and then delete itself."]}
    return {"checkup": True, "os": osname, "info": info, "verdict": verdict, "score": 80 if bad else 35 if warn else 0, "findings": out, "steps": steps,
            "counts": counts, "complete": whole, "admin": info.get("admin", "").lower() == "true"}


def loop(ip):
    return ip.startswith(("127.", "0.0.0.0", "::"))


def public(ip):
    try:
        return ipaddress.ip_address(ip.strip("[]").split("%")[0]).is_global
    except ValueError:
        return False


def to_text(c):
    L = [f"CHECKUP: {c['verdict']}", f"System: {c['info'].get('system', '?')}   Taken: {c['info'].get('when', '?')}"]
    for h, s in c["steps"].items():
        L += ["", h] + [f"  {i}. {x}" for i, x in enumerate(s, 1)]
    for o in c["findings"]:
        L += ["", f"[{({'bad': 'BAD SIGN', 'warn': 'LOOK', 'info': 'INFO'})[o['level']]}] {o['title']}"] + ([f"  {o['detail']}"] if o["detail"] else []) + [f"  {o['why']}"]
    L += ["", "Looked at: " + ", ".join(f"{n} {k}" for k, n in c["counts"].items() if k not in ("info", "end", "setting", "defender", "winlogon"))]
    if not c["complete"]:
        L += ["This report is cut short, so parts may be missing. Run the checkup again."]
    if not c["admin"]:
        L += ["It ran without administrator rights, so some places could not be checked."]
    return "\n".join(L + ["", "A clean result does not prove a computer is clean. Good malware hides from checks like this."])
