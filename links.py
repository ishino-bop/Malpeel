"""Judges a link by its text alone. It never visits the link. Also reads saved emails (.eml)."""
import email, email.policy, email.utils, html, re, unicodedata
from urllib.parse import unquote, urlsplit

BRANDS = {"paypal": "paypal.com", "microsoft": "microsoft.com live.com office.com microsoftonline.com windows.com azure.com sharepoint.com", "apple": "apple.com icloud.com", "google": "google.com gmail.com youtube.com goo.gl googleapis.com withgoogle.com",
          "amazon": "amazon.com amazonaws.com amazon.co.uk amazon.de amazon.ca", "netflix": "netflix.com", "facebook": "facebook.com fb.com", "instagram": "instagram.com", "whatsapp": "whatsapp.com whatsapp.net", "steam": "steampowered.com steamcommunity.com steamstatic.com",
          "steamcommunity": "steamcommunity.com", "discord": "discord.com discord.gg discordapp.com discordapp.net", "roblox": "roblox.com rbxcdn.com", "epicgames": "epicgames.com", "coinbase": "coinbase.com", "binance": "binance.com binance.us", "metamask": "metamask.io",
          "github": "github.com github.io githubusercontent.com", "dropbox": "dropbox.com", "docusign": "docusign.com docusign.net", "chase": "chase.com", "wellsfargo": "wellsfargo.com", "bankofamerica": "bankofamerica.com", "usps": "usps.com", "fedex": "fedex.com",
          "dhl": "dhl.com dhl.de", "linkedin": "linkedin.com lnkd.in", "telegram": "telegram.org telegram.me", "walmart": "walmart.com", "ebay": "ebay.com ebay.co.uk", "adobe": "adobe.com", "vimm": "vimm.net", "ziperto": "ziperto.com"}
SHORT = set("bit.ly tinyurl.com t.co goo.gl is.gd cutt.ly rb.gy ow.ly buff.ly shorturl.at tiny.cc rebrand.ly t.ly s.id".split())
RISKY_TLD = set("zip mov top xyz tk ml ga cf gq buzz click country kim work rest cam quest sbs icu lol cfd bond".split())
FREE_HOST = re.compile(r"(?:^|\.)(?:duckdns\.org|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|workers\.dev|pages\.dev|web\.app|firebaseapp\.com|netlify\.app|vercel\.app|weebly\.com|wixsite\.com|000webhostapp\.com|no-ip\.\w+|ddns\.net|serveo\.net|blogspot\.com|glitch\.me)$")
PROGRAM = re.compile(r"(?i)\.(?:exe|msi|scr|bat|cmd|ps1|vbs|js|jar|hta|lnk|iso|img|dmg|pkg|apk|appx|msix|xll|chm|reg|z64\.zip|\w{3}\.zip)$")
LOOK = str.maketrans("0134578$", "oieastbs")
TWO = {"co.uk", "com.au", "co.jp", "com.br", "co.nz", "co.in", "com.mx", "co.za", "com.tr", "org.uk", "gov.uk", "ac.uk"}


def owner(host):
    p = host.split(".")
    return ".".join(p[-3:] if ".".join(p[-2:]) in TWO else p[-2:])


def near(a, b):
    """True when two names differ by one letter added, dropped, changed or swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])


def host_of(url):
    """The host in a link, or "" when the link is broken. A broken link must never stop a scan."""
    try: return urlsplit(url).hostname or ""
    except ValueError: return ""


def check(url, bad_hosts=None):
    """{"verdict", "score", "host", "owner", "why": [(points, reason)]}"""
    raw, why = url.strip().strip("<>\"'"), []
    raw = re.sub(r"(?i)^hxxp", "http", raw).replace("[.]", ".").replace("[:]", ":")
    if re.match(r"(?i)(?:javascript|data|vbscript|file|ms-[\w-]+|search-ms):", raw):
        return {"verdict": "HIGHLY SUSPICIOUS", "score": 80, "host": "", "owner": "", "why": [[80, "It runs something or opens a file instead of going to a website"]]}
    bare = not re.match(r"(?i)[a-z][a-z0-9+.-]*://", raw)
    if bare:
        raw = "http://" + raw
    try:
        u = urlsplit(raw)
        host, port = (u.hostname or "").rstrip(".").lower(), u.port
    except ValueError:
        return {"verdict": "NOT A LINK", "score": 0, "host": "", "owner": "", "why": [[0, "This doesn't read as a web link"]]}
    if not host or "." not in host and ":" not in host or " " in host:
        return {"verdict": "NOT A LINK", "score": 0, "host": "", "owner": "", "why": [[0, "This doesn't read as a web link"]]}
    shown = host
    if "xn--" in host:
        try:
            shown = host.encode("ascii").decode("idna")
        except UnicodeError:
            pass
    plain = "".join({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ո": "n", "ɡ": "g", "ı": "i"}.get(c, c) for c in unicodedata.normalize("NFKD", shown) if not unicodedata.combining(c))
    if any(ord(c) > 127 for c in shown):
        why.append([45 if plain.isascii() else 15, "The name uses look-alike letters from another alphabet" if plain.isascii() else "The name uses letters from another alphabet"])
    own = owner(host)
    if (bad_hosts or {}).get(host) is not None or (bad_hosts or {}).get(own) is not None:
        why.append([90, f"On a list of attack servers: {(bad_hosts or {}).get(host) or (bad_hosts or {}).get(own) or 'no details'}"])
    if u.username is not None:
        why.append([60, f"The part before @ is a decoy. It really goes to {shown}"])
    if re.fullmatch(r"[\d.]+|0x[0-9a-f]+|.*:.*", host):
        why.append([35, "It goes to a bare number instead of a name. Real companies don't do this"])
    words = re.split(r"[.-]", plain.translate(LOOK) if not host.replace(".", "").isdigit() else "")
    ownname = owner(plain).split(".")[0]
    for b, good in BRANDS.items():
        if own in good.split():
            break
    else:
        for b, good in BRANDS.items():
            if ownname != b and ownname.translate(LOOK) == b:
                why.append([60, f"The name imitates {b} by swapping letters for numbers"])
            elif len(b) > 5 and near(ownname, b):
                why.append([50, f"The name is one letter away from {b}"])
            elif b in words or len(b) > 5 and b in plain.replace("-", ""):
                why.append([40, f"It mentions {b}, but the site belongs to {owner(shown)}"])
            else:
                continue
            break
    if own.rsplit(".", 1)[-1] in RISKY_TLD:
        why.append([10, f"The ending .{own.rsplit('.', 1)[-1]} is cheap and often abused"])
    if host in SHORT:
        why.append([20, "A short link hides where it really goes"])
    if FREE_HOST.search(host):
        why.append([15, "Hosted on a free service that anyone can use, including attackers"])
    path = unquote(u.path)
    if PROGRAM.search(path):
        why.append([35, f"It downloads a file that can run or hide a program ({path.rsplit('/', 1)[-1][:60]})"])
    if port and port not in (80, 443, 8080, 8443):
        why.append([20, f"It uses an unusual port ({port})"])
    if host.count(".") > 4:
        why.append([10, "It has an unusually long chain of names"])
    if re.search(r"(?i)(?:verify|secure|login|signin|account|update|unlock|wallet|airdrop|gift|prize|support|billing|suspend)", own) and why:
        why.append([10, "The site name uses pressure words such as login or verify"])
    if u.scheme.lower() == "http" and why and not bare:
        why.append([5, "It isn't encrypted (http)"])
    if (m := re.search(r"(?i)[?&](?:url|redirect|next|goto|target|dest|u)=(https?[^&]+)", raw)) and owner(to := host_of(unquote(m.group(1)))) != own:
        why.append([15, f"It passes you on to another site: {to or 'a broken address'}"])
    s = min(100, sum(w[0] for w in why))
    return {"verdict": "HIGHLY SUSPICIOUS" if s >= 60 else "SUSPICIOUS" if s >= 30 else "NOTHING OBVIOUS", "score": s, "host": shown, "owner": owner(shown), "why": sorted(why, key=lambda x: -x[0])}


def is_email(data):
    head = data[:6000]
    return bool(re.search(rb"(?im)^(?:From|Return-Path|Received|Delivered-To):\s", head) and re.search(rb"(?im)^(?:Subject|MIME-Version|Message-ID|Date):\s", head))


def look_email(data, out, bad_hosts=None):
    """Facts, flags and attachments from a saved email."""
    m = email.message_from_bytes(data, policy=email.policy.default)
    clean = lambda s: "".join(c if c.isprintable() else "?" for c in str(s or ""))[:300]

    def field(k):                                # a broken line in the mail must not stop the other checks
        try: return clean(m[k])
        except Exception:
            x = re.search(rb"(?im)^" + k.encode() + rb":[ \t]*([^\r\n]{0,600})", data[:200_000])
            return clean(x[1].decode("latin-1")) if x else ""
    name, addr = email.utils.parseaddr(field("From"))
    reply = email.utils.parseaddr(field("Reply-To"))[1]
    dom = addr.rsplit("@", 1)[-1].lower()
    out["facts"] += [("From", f"{name} <{addr}>"), ("Subject", field("Subject")), ("Date", field("Date"))]
    fl = out["flags"]
    for b, good in BRANDS.items():
        if re.search(rf"(?i)\b{b}\b", name) and owner(dom) not in good.split():
            fl.append((40, f"Says it is from {b}, but the address belongs to {owner(dom)}", "email"))
            break
    if reply and owner(reply.rsplit("@", 1)[-1].lower()) != owner(dom):
        fl.append((15, f"Replies go to a different place: {reply}", "email"))
    auth = " ".join(clean(x) for x in m.get_all("Authentication-Results") or []).lower()
    if auth:
        failed = [k for k in ("spf", "dkim", "dmarc") if re.search(rf"\b{k}=(?:fail|softfail|permerror)", auth)]
        if failed:
            fl.append((35 if "dmarc" in failed else 20, f"Failed the sender checks ({', '.join(failed).upper()}), so the sender may be forged", "email"))
        else:
            out["facts"].append(("Sender checks", ", ".join(re.findall(r"\b(?:spf|dkim|dmarc)=\w+", auth)[:3]) or "not recorded"))
    text, links = "", []
    for p in m.walk():
        if p.is_multipart():
            continue
        try: fn = p.get_filename()
        except Exception: fn = "attachment with a broken name"
        try: body = p.get_payload(decode=True) or b""
        except Exception: body = str(p.get_payload()).encode("utf-8", "replace")
        if fn:
            out["layers"].append((clean(fn), body))
            continue
        try: t = body.decode(p.get_content_charset() or "utf-8", "replace") if p.get_content_maintype() == "text" else ""
        except Exception:                        # an alphabet that doesn't exist: mail programs show the text anyway
            t = body.decode("utf-8", "replace")
        if p.get_content_subtype() == "html":
            for h, label in re.findall(r"(?is)<a\b[^>]{0,2000}?href\s*=\s*([\"'][^\"']{4,2000}[\"']|[^\s\"'<>]{4,2000})[^>]{0,2000}>(.{0,500}?)</a", t):
                links.append((html.unescape(h.strip("\"'")), re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^<>]*>", "", label))).strip()))
            t = html.unescape(re.sub(r"(?s)<[^>]{0,3000}>", " ", t))
        links += [(u, "") for u in re.findall(r"https?://[^\s\"'<>)]{4,500}", t)]
        text += t + "\n"
    worst, seen = None, set()
    for u, label in links[:300]:
        if u in seen or u.lower().startswith(("mailto:", "tel:", "#")):
            continue
        seen.add(u)
        c = check(u, bad_hosts)
        said = re.search(r"(?i)(?<![a-z0-9.-])(?:https?://)?((?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,24})\b", label[:2000])
        if said and owner(said.group(1).lower()) != c["owner"] and c["owner"]:
            fl.append((45, f"A link says {said.group(1)} but goes to {c['owner']}", "email"))
        if c["score"] >= 30 and (worst is None or c["score"] > worst["score"]):
            worst = c
    if worst:
        fl.append((min(60, worst["score"]), f"Has a risky link to {worst['owner'] or 'something that is not a website'}: {worst['why'][0][1]}", "email"))
    if re.search(r"(?i)\b(?:within 24 hours|account (?:will be|has been) (?:suspended|closed|locked|limited)|act now|immediate(?:ly)? (?:action|attention)|verify your (?:account|identity)|unusual (?:sign-?in|activity)|gift cards?|wire transfer|seed phrase)\b", text):
        fl.append((15, "Uses pressure: urgency, threats or requests for money or codes", "email"))
    out["facts"].append(("Links", f"{len(seen)} found"))
    out["text"] = [u for u in seen]


def lookup(text, db):
    """The search box: a file fingerprint, a bare IP address, or a link."""
    t = re.sub(r"\s", "", text).replace("[.]", ".")
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", t):
        t, hit = t.lower(), db["hashes"].get(t.lower()[:32])          # the list keeps the first 32 characters, whichever kind it is
        import malpeel
        for fam in malpeel.load_families():
            if t in fam["sha256"]:
                hit = [fam["name"], "malpeel's own list"]
        if hit and len(hit) > 3 and hit[3]:
            return {"verdict": "SUSPICIOUS", "score": 40, "host": "", "owner": "", "hash": t, "why": [[40, f"{hit[0]} (from {hit[1]}). A real driver with a known hole that attackers bring along to switch off security software"]]}
        why = [[100, f"This exact file is known malware: {hit[0] or 'no name given'} (from {hit[1] or 'a research lab'})"]] if hit else [[0, f"Not on malpeel's lists of {len(db['hashes']):,} known malware files. New malware won't be on them yet"]]
        return {"verdict": "KNOWN MALWARE" if hit else "NOT ON THE LISTS", "score": 100 if hit else 0, "host": "", "owner": "", "hash": t, "why": why}
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", t) and all(int(x) < 256 for x in t.split(".")):
        hit = db["addresses"].get(t)
        return {"verdict": "HIGHLY SUSPICIOUS" if hit is not None else "NOT ON THE LISTS", "score": 90 if hit is not None else 0, "host": "", "owner": "", "ip": t,
                "why": [[90, f"On a list of attack servers: {hit or 'no details'}"]] if hit is not None else [[0, f"Not on malpeel's lists of {len(db['addresses']):,} attack servers"]]}
    return check(text, db["addresses"])
