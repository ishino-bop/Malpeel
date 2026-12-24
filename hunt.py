"""Search every file for things you already know about: fingerprints, addresses, websites, words, or your own YARA rule."""
import re

LIST, RULE = [], []          # what to look for: [(kind, value)], and the visitor's own rule once it is ready
MOST = 5000


def read(text):
    """A pasted list, one thing per line, in the shapes people share them. Answers how many of each kind."""
    LIST.clear()
    n = {}
    for l in text.splitlines()[:50_000]:
        x = re.split(r"\s(?:#|//|;)", l[:2000], maxsplit=1)[0].strip().strip("\"',;")
        if not x or x[0] in "#;" or x.startswith("//"): continue
        x = re.sub(r"(?i)^hxxp", "http", x.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":").replace("[@]", "@"))
        kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(x)] if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", x) else "address" if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?", x) else "website" if re.fullmatch(r"(?i)(?:https?://\S+|(?:[\w-]+\.)+[a-z]{2,24})", x) else "word"
        if len(x) < 4 or (kind, x.lower()) in LIST: continue
        if len(LIST) >= MOST: break
        LIST.append((kind, x.lower()))
        n[kind] = n.get(kind, 0) + 1
    return n


def find(data, r):
    """[[kind, value]] of everything on the list that this file has. Text is found in plain and in Windows' wide form."""
    if not LIST: return []
    sums, low, hits = {r["sha256"], r["sha1"], r["md5"]}, None, []
    for kind, x in LIST:
        if kind in ("md5", "sha1", "sha256"):
            if x in sums: hits.append([kind, x])
            continue
        if low is None: low = data[:100_000_000].lower()
        b = x.encode("utf-8", "replace")
        if kind == "address": ok = re.search(rb"(?<![\d.])" + re.escape(b) + rb"(?![\d]|\.\d)", low) or x.encode("utf-16-le") in low
        elif kind == "website": ok = re.search(rb"(?<![\w-])" + re.escape(b) + rb"(?![\w-]|\.\w)", low) if not x.startswith("http") else b in low; ok = ok or x.encode("utf-16-le") in low
        else: ok = b in low or x.encode("utf-16-le") in low
        if ok: hits.append([kind, x])
        if len(hits) >= 50: break
    return hits
