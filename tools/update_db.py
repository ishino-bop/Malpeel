#!/usr/bin/env python3
"""Refresh the threat list. Downloads fingerprints and server addresses only, never malware.

Sources, all shareable with credit and without a key:
- Signature-Base by Florian Roth and contributors, Detection Rule License 1.1 (fingerprints, servers, YARA rules)
- LOLDrivers by magicsword.io, Apache 2.0 (drivers attackers abuse)
- capa rules by Mandiant, Apache 2.0 (what code can do)

Optional: MalwareBazaar's recent files, if ABUSECH_AUTH_KEY is set (free key from https://auth.abuse.ch).
Its terms don't clearly allow republishing the list, so only use it on a public website if abuse.ch agrees.

Also packs Signature-Base's YARA rules into rules.json beside the output, leaving out files whose own license is stricter.

Usage: update_db.py OUTPUT.json [PREVIOUS.json]
"""
import csv, datetime, io, json, os, re, sys, time, urllib.error, urllib.request, zipfile, tarfile

SB = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/"
SB_ZIP = "https://codeload.github.com/Neo23x0/signature-base/zip/refs/heads/master"
FREE = re.compile(r"(?i)Detection[ -]Rule[ -]License|BSD 2-Clause|BSD 3-Clause|^MIT$|open-government-licence|^CC BY 4\.0")
CAPA_ZIP = "https://codeload.github.com/mandiant/capa-rules/zip/refs/heads/master"
LOL_ZIP = "https://codeload.github.com/magicsword-io/LOLDrivers/zip/refs/heads/main"
KEEP_DAYS = 60
# Research labs that publish fresh indicators under licenses that allow sharing with credit.
# Not used, because their terms don't clearly allow it: Sophos, Avast (no license), Elastic (Elastic License), ANY.RUN and abuse.ch.
# Email services anyone can use. A criminal's mailbox there says nothing about the service.
MAIL = set("proton.me protonmail.com protonmail.ch pm.me tutanota.com tutanota.de tuta.io tuta.com keemail.me gmx.com gmx.de gmx.net web.de mail.com mail.ru yandex.ru yandex.com zoho.com fastmail.com aol.com yahoo.com hotmail.com outlook.com icloud.com qq.com 163.com 126.com cock.li airmail.cc disroot.org riseup.net onionmail.org".split())
LABS = [("ESET Research", "eset/malware-ioc", "master", "BSD-2-Clause"), ("Cisco Talos", "Cisco-Talos/IOCs", "main", "CC0-1.0"), ("Volexity", "volexity/threat-intel", "main", "BSD-2-Clause"),
        ("Zscaler ThreatLabz", "threatlabz/iocs", "main", "MIT"), ("Sekoia.io", "SEKOIA-IO/Community", "main", "Detection Rule License 1.1"), ("ReversingLabs", "reversinglabs/reversinglabs-yara-rules", "develop", "MIT")]
SUFFIXES = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"      # names many people share, such as free web address services (MPL-2.0)
POPULAR = "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt"
SHARED = re.compile(r"(?i)^(?:www\.)?(?:filebin\.net|transfer\.sh|file\.io|gofile\.io|catbox\.moe|anonfiles\.com|wetransfer\.com|ufile\.io|temp\.sh|0x0\.st|ngrok\.(?:io|com)|ngrok-free\.app|trycloudflare\.com|duckdns\.org|webhook\.site|rentry\.co|paste\.ee|hastebin\.com|glitch\.me|"
                    r"firebaseio\.com|web\.app|netlify\.app|vercel\.app|herokuapp\.com|blogspot\.com|wordpress\.com|weebly\.com|wixsite\.com|bit\.ly|tinyurl\.com|cutt\.ly|ipfs\.io|archive\.org|onedrive\.live\.com|1drv\.ms|box\.com|pcloud\.com|sendspace\.com|vultr\.com|digitalocean\.com|ddns\.net|no-ip\.\w+)$")
COMMON = re.compile(r"(?i)(?:^|\.)(?:github(?:usercontent)?\.(?:com|io)|google(?:apis|usercontent)?\.com|microsoft(?:online)?\.com|windows(?:update)?\.(?:com|net)|live\.com|office\.com|dropbox(?:usercontent)?\.com|telegram\.org|t\.me|discord(?:app)?\.com|"
                    r"amazonaws\.com|azure(?:edge|websites)?\.(?:com|net)|cloudflare\.com|workers\.dev|pages\.dev|gitlab\.com|bitbucket\.org|pastebin\.com|youtube\.com|facebook\.com|twitter\.com|x\.com|virustotal\.com|welivesecurity\.com|eset\.com|talosintelligence\.com|cisco\.com|"
                    r"zscaler\.com|volexity\.com|sekoia\.io|mitre\.org|wikipedia\.org|ipinfo\.io|ipify\.org|ip-api\.com|icanhazip\.com|mediafire\.com|mega\.nz|sourceforge\.net|apple\.com|mozilla\.org|python\.org|npmjs\.(?:com|org)|pypi\.org|bing\.com|yahoo\.com|adobe\.com|example\.\w+)$")


def opened(url, timeout):
    """A list host that is busy for a moment is asked again. An address that is gone is not."""
    for wait in (5, 20, 45, None):
        try: return urllib.request.urlopen(url, timeout=timeout)
        except OSError as e:
            code = getattr(e, "code", None)
            if wait is None or code and code not in (403, 408, 429) and code < 500: raise
            print(f"Busy ({code or type(e).__name__}), trying again in {wait} s", file=sys.stderr)
            time.sleep(wait)


def get(url):
    with opened(url, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def tidy(s):
    return " ".join(re.sub(r"[^\w .,+()/'-]", " ", re.sub(r"https?://\S+", "", s)).split()).strip(" -")[:80]


def parse_hashes(text):
    out = {}
    for line in text.splitlines():
        h, _, note = line.partition(";")
        h = h.strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", h):
            out[h[:32]] = [tidy(note), "Signature-Base", ""]
    return out


def pack_rules(blob):
    """Every rule file we may share, as {name: text}. A file is dropped if any rule in it has a stricter license."""
    out, left = {}, []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for n in z.namelist():
            if not re.search(r"/yara/[^/]+\.yara?$", n) or z.getinfo(n).file_size > 2_000_000:
                continue
            t, name = z.read(n).decode("utf-8", "replace"), n.rsplit("/", 1)[-1]
            lic = re.findall(r'(?im)^\s*license\s*=\s*"([^"]*)"', t)
            if any(not FREE.search(x) for x in lic) or re.search(r"(?i)non-?commercial|by-nc|GNU General Public", t):
                left.append(name)
            else:
                out[name] = t
        lic = next((z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.count("/") == 1 and n.endswith("/LICENSE")), "")
    return out, left, lic


def pack_capa(blob):
    """Mandiant's capa rules as compact JSON."""
    import yaml
    out = []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for n in z.namelist():
            if not n.endswith(".yml") or "/." in n:
                continue
            try:
                r = yaml.load(z.read(n), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))["rule"]
                m = r["meta"]
                scope = (m.get("scopes") or {}).get("static") or m.get("scope") or ""
                out.append({"name": m["name"], "group": m.get("namespace", ""), "scope": scope, "lib": bool(m.get("lib")), "attack": m.get("att&ck", []), "f": r["features"][0]})
            except (yaml.YAMLError, KeyError, TypeError, IndexError):
                continue
    return out


def pack_drivers(blob):
    """LOLDrivers: drivers that attackers bring along to switch off security software."""
    import yaml
    out = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for n in z.namelist():
            if not re.search(r"/yaml/[^/]+\.ya?ml$", n):
                continue
            try:
                d = yaml.load(z.read(n), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
            except yaml.YAMLError:
                continue
            bad = "malicious" in str(d.get("Category", "")).lower()
            tag = tidy(str((d.get("Tags") or ["driver"])[0]))
            for s in d.get("KnownVulnerableSamples") or []:
                for k in ("SHA256", "SHA1", "MD5"):
                    h = str(s.get(k) or "").strip().lower()
                    if re.fullmatch(r"[0-9a-f]{32,64}", h):
                        out[h[:32]] = [("Malicious driver " if bad else "Vulnerable driver ") + tag, "LOLDrivers", "", "" if bad else "driver"]
    return out


def read_lab(blob, lab):
    """Fingerprints, attack servers and YARA rules from one lab's repository. Reads text files only."""
    hashes, servers, rules, newest = {}, {}, {}, (0, 0, 0)
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for i in z.infolist():
            n = i.filename
            newest = max(newest, i.date_time[:3])
            if i.is_dir() or i.file_size > 8_000_000 or "/." in n or not re.search(r"(?i)\.(?:txt|csv|json|md|adoc|yara?|tsv|ioc|misp\w*|sha256|sha1|md5)$|/samples\.\w+$", n):
                continue
            t = z.read(n).decode("utf-8", "replace")
            if re.search(r"(?i)\.yara?$", n):
                if not any(not FREE.search(x) for x in re.findall(r'(?im)^\s*license\s*=\s*"([^"]*)"', t)) and not re.search(r"(?i)non-?commercial|by-nc|GNU General Public", t):
                    rules[(lab + "-" + "-".join(n.split("/")[1:]))[-150:]] = t
                continue
            if lab in ("Sekoia.io", "ReversingLabs") or re.search(r"(?i)/(?:readme|license|contributing)[^/]*$", n) and n.count("/") == 1 or re.search(r"(?i)legit|benign|clean|false.?positive", n):
                continue
            parts = [p for p in n.split("/")[1:] if not re.fullmatch(r"(?i)readme\.\w+|samples\.\w+|\d{4}|\d{2}|iocs?|indicators?|hashes", p)]
            title = tidy(re.sub(r"\.\w+$", "", " ".join(parts[-2:])).replace("_", " ").replace("-", " ")) or "reported malware"
            for line in t.splitlines()[:60000]:
                if re.search(r"(?i)\b(?:legitimate|benign|clean file|not malicious)\b", line):
                    continue
                for h in re.findall(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])", line[:4000]):
                    if len(set(h.lower())) > 6:
                        hashes.setdefault(h.lower()[:32], [title, lab, ""])
                for d in re.findall(r"(?i)(?:[a-z0-9-]+(?:\[\.\]|\.))*[a-z0-9-]+\[\.\](?:[a-z0-9-]+(?:\[\.\]|\.))*[a-z0-9-]+", line[:4000]):      # only addresses the lab itself disarmed with [.]
                    d = d.replace("[.]", ".").lower()
                    if not COMMON.search(d) and re.search(r"\.[a-z]{2,}$|^(?:\d{1,3}\.){3}\d{1,3}$", d) and not re.search(r"\.(?:exe|dll|zip|php|html?|js|ps1|txt|bat|png|jpg|pdf|docx?)$", d):
                        servers.setdefault(d, f"{title} ({lab})")
    return hashes, servers, rules, "%04d-%02d-%02d" % newest


def parse_addresses(text):
    out, note = {}, ""
    for line in text.splitlines():
        if line.startswith("#"):
            note = tidy(line.lstrip("# ")) or note
        elif (a := line.split(";")[0].strip().lower()) and re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]+", a):
            out[a] = tidy(line.partition(";")[2]) or note
    return out


NETWORK = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"      # Emerging Threats Open. Rules 2000000 to 2799999 are BSD, the few older ones GPLv2
SIGMA_ZIP = "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master"
SIGMA_KINDS = {"process_creation", "registry_set", "registry_event", "registry_add", "file_event", "ps_script", "dns_query", "network_connection"}


def pack_sigma(blob):
    """SigmaHQ behavior rules, cut down to the kinds of events that malpeel's VM can see."""
    import yaml
    out = []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for n in z.namelist():
            if not re.search(r"^[^/]+/rules(?:-emerging-threats)?/.+\.yml$", n):
                continue
            try:
                d = yaml.load(z.read(n), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
                src = d["logsource"]
                if d.get("level") not in ("medium", "high", "critical") or src.get("category") not in SIGMA_KINDS or src.get("product") not in ("windows", "linux", None) or d.get("status") in ("deprecated", "unsupported"):
                    continue
                det = json.loads(json.dumps(d["detection"], default=str))
                out.append({"t": str(d["title"])[:140], "l": d["level"], "a": re.sub(r"\s+", " ", str(d.get("author", "unknown")))[:100], "i": str(d["id"]), "c": src["category"], "p": src.get("product"), "d": det})
            except (yaml.YAMLError, KeyError, TypeError, AttributeError):
                continue
    return out


def parse_bazaar(text):
    """first_seen, sha256, md5, sha1, reporter, file_name, type, mime, signature, ..."""
    out = {}
    rows = csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))), skipinitialspace=True)
    for row in rows:
        if len(row) > 8 and re.fullmatch(r"[0-9a-f]{64}", row[1]) and re.match(r"\d{4}-\d\d-\d\d", row[0]):
            name = tidy(row[8])
            out[row[1][:32]] = ["" if name.lower() in ("na", "n/a", "null") else name, "MalwareBazaar", row[0][:10]]
    return out


def parse_similar(text, limit=4000):
    """Near-copy codes and import fingerprints from the same list: ([[tlsh, name]], {imphash: name}). Files without a family name are left out."""
    near, imp, clash = [], {}, set()
    for row in csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))), skipinitialspace=True):
        name = tidy(row[8]) if len(row) > 13 else ""
        if not name or name.lower() in ("na", "n/a", "null"):
            continue
        if re.fullmatch(r"(?:T1)?[0-9A-Fa-f]{70}", row[13].strip()) and len(near) < limit:
            near.append([row[13].strip().upper().removeprefix("T1"), name])
        h = row[11].strip().lower()
        if re.fullmatch(r"[0-9a-f]{32}", h):
            if imp.setdefault(h, name) != name:
                clash.add(h)                      # shared by several families, so it says little (packers and frameworks do this)
    return near, {k: v for k, v in imp.items() if k not in clash}


def build(old, sb_hashes, sb_addresses, bazaar, now):
    limit = (now.date() - datetime.timedelta(days=KEEP_DAYS)).isoformat()
    kept = {k: v for k, v in {**old, **bazaar}.items() if v[1] == "MalwareBazaar" and v[2] >= limit}
    sources = ["Signature-Base by Florian Roth and contributors, https://github.com/Neo23x0/signature-base, Detection Rule License 1.1",
               "LOLDrivers by magicsword.io and contributors, https://www.loldrivers.io, Apache License 2.0"]
    return {"updated": now.isoformat(timespec="minutes"), "sources": sources + (["MalwareBazaar by abuse.ch"] if kept else []),
            "hashes": {**kept, **sb_hashes}, "addresses": sb_addresses}


def main():
    out, prev, old = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "", {}
    if os.path.exists(prev):
        try:
            old = json.load(open(prev)).get("hashes", {})
        except ValueError:
            pass
    try:
        hashes, addresses = parse_hashes(get(SB + "hash-iocs.txt")), parse_addresses(get(SB + "c2-iocs.txt"))
    except OSError as e:
        sys.exit(f"Download failed: {type(e).__name__} {getattr(e, 'code', '')}")
    if len(hashes) < 500:
        sys.exit("Signature-Base looks empty. The format may have changed.")
    drivers, more_rules = {}, {}
    try:
        with opened(LOL_ZIP, timeout=180) as r:
            drivers = pack_drivers(r.read())
        with opened(CAPA_ZIP, timeout=120) as r:
            capa = pack_capa(r.read())
        if len(capa) > 300:
            with open(os.path.join(os.path.dirname(out) or ".", "abilities.json"), "w") as f:
                json.dump({"source": "capa rules by Mandiant and contributors, https://github.com/mandiant/capa-rules, Apache License 2.0", "rules": capa}, f, separators=(",", ":"))
        print(f"{len(capa):,} ability rules, {len(drivers):,} driver fingerprints")
    except (OSError, zipfile.BadZipFile, ImportError) as e:
        print(f"Ability rules and drivers not refreshed: {type(e).__name__}")
    lab_info, popular = [], set()
    try:                                             # used only to avoid false alarms on well-known sites
        popular = {x.strip().lower() for x in get(POPULAR).splitlines() if "." in x}
    except OSError:
        print("List of popular sites not available")
    try:                                             # an address service itself is not an attacker. Its customers' addresses stay on the list
        popular |= {x.strip().lower().lstrip("*.!") for x in get(SUFFIXES).splitlines() if x.strip() and not x.startswith("//")}
    except OSError:
        print("List of shared address services not available")
    for lab, repo, branch, lic in LABS:              # one lab being down must not stop the rest
        try:
            with opened(f"https://codeload.github.com/{repo}/zip/refs/heads/{branch}", timeout=180) as r:
                h, a, y, newest = read_lab(r.read(), lab)
        except (OSError, zipfile.BadZipFile) as e:
            print(f"{lab} not refreshed: {type(e).__name__}")
            continue
        for k, v in h.items():
            hashes.setdefault(k, v)
        for k, v in a.items():
            if k.removeprefix("www.") not in MAIL and k not in popular and k.removeprefix("www.") not in popular and not SHARED.search(k):
                addresses.setdefault(k, v)
        more_rules.update(y)
        lab_info.append({"name": lab, "url": f"https://github.com/{repo}", "license": lic, "updated": newest, "fingerprints": len(h), "servers": len(a), "rules": len(y)})
        print(f"{lab}: {len(h):,} fingerprints, {len(a):,} servers, {len(y):,} rule files, last changed {newest}")
    hashes = {**drivers, **hashes}
    bazaar, near, imp, key = {}, [], {}, os.environ.get("ABUSECH_AUTH_KEY", "")
    if key:
        try:
            table = get(f"https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv")
            bazaar, (near, imp) = parse_bazaar(table), parse_similar(table)
            if not bazaar:
                print("MalwareBazaar's list was empty or in a new format.")
        except Exception as e:                # never print the URL: it holds the key
            print(f"MalwareBazaar download failed: {type(e).__name__}")
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        import network
        with opened(NETWORK, timeout=180) as r:
            blob = r.read(80_000_000)
        lines = []
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            for m in t:
                if m.isfile() and m.name.endswith(".rules") and m.size < 60_000_000: lines.append(t.extractfile(m).read().decode("utf-8", "replace"))
        packed, hosts, seen = network.pack("\n".join(lines))
        packed, slow = network.steady(packed)
        print(f"{len(slow)} network rules left out because odd input makes them slow")
        shared = lambda h: h.removeprefix("www.") in MAIL or h in popular or h.removeprefix("www.") in popular or bool(SHARED.search(h))
        hosts = {h: v for h, v in hosts.items() if not shared(h)}
        if len(packed) + len(hosts) > 5000:
            with open(os.path.join(os.path.dirname(out) or ".", "network.json"), "w") as f:
                json.dump({"source": "Emerging Threats Open rules by Proofpoint and contributors, https://rules.emergingthreats.net, BSD License (older ones GPLv2)", "rules": packed, "hosts": hosts}, f, separators=(",", ":"))
            for h, v in hosts.items():
                if v[2] == "high": addresses.setdefault(h, tidy(v[0]) + " (Emerging Threats)")
        print(f"{len(packed):,} network rules and {len(hosts):,} addresses from Emerging Threats, out of {seen:,}")
    except (OSError, tarfile.TarError, ImportError) as e:
        print(f"Network rules not refreshed: {type(e).__name__}")
    db = build(old if key else {}, hashes, addresses, bazaar, datetime.datetime.now(datetime.timezone.utc))
    db["labs"] = lab_info
    if near:
        db["similar"], db["imphash"] = near, imp
    try:
        with opened(SIGMA_ZIP, timeout=180) as r:
            behavior = pack_sigma(r.read())
        if len(behavior) > 1000:
            with open(os.path.join(os.path.dirname(out) or ".", "sigma.json"), "w") as f:
                json.dump({"source": "Sigma rules by SigmaHQ and contributors, https://github.com/SigmaHQ/sigma, Detection Rule License 1.1", "rules": behavior}, f, separators=(",", ":"))
        print(f"{len(behavior):,} Sigma behavior rules")
    except (OSError, zipfile.BadZipFile, ImportError) as e:
        print(f"Sigma rules not refreshed: {type(e).__name__}")
    try:
        with opened(SB_ZIP, timeout=120) as r:
            rules, left, lic = pack_rules(r.read())
        rules.update(more_rules)
        if len(rules) > 100:
            with open(os.path.join(os.path.dirname(out) or ".", "rules.json"), "w") as f:
                json.dump({"source": "Signature-Base by Florian Roth and contributors, https://github.com/Neo23x0/signature-base", "license": lic, "files": rules}, f, separators=(",", ":"))
        print(f"{len(rules):,} YARA rule files packed, {len(left)} left out because of their license")
    except (OSError, zipfile.BadZipFile) as e:
        print(f"YARA rules not refreshed: {type(e).__name__}")
    json.dump(db, open(out, "w"), separators=(",", ":"))
    print(f"{len(db['hashes']):,} fingerprints ({len(bazaar):,} new from MalwareBazaar), {len(db['addresses']):,} server addresses")


if __name__ == "__main__":
    main()
