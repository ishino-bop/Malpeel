"""Works out what a program can do, using Mandiant's capa rules (Apache 2.0). Nothing is run.

This is a small reader for those rules, not capa itself. Where a rule needs something this can't see
(exact numbers, single instructions), the answer is "unknown" and the rule is not reported.
So it finds fewer abilities than capa. For the full set, use capa: https://github.com/mandiant/capa
"""
import json, re
from pathlib import Path

RULES = None
KNOWN = {"api", "string", "substring", "import", "section", "os", "arch", "format", "match", "function-name", "export"}


def load(path):
    global RULES
    L = json.loads(Path(path).read_text())["rules"]
    for r in L:
        r["apis"], r["text"] = set(), False
        scan(r["f"], r)
    RULES = L
    return RULES


def scan(node, r):
    for k, v in node.items():
        if k == "api":
            r["apis"].add(api(v))
        elif k in ("string", "substring"):
            r["text"] = True
        elif isinstance(v, list):
            for x in v:
                if isinstance(x, dict):
                    scan(x, r)


def api(n):
    n = str(n).rsplit(".", 1)[-1].split("::")[-1] if "::" not in str(n) else str(n)
    return n[:-1] if len(n) > 3 and n[-1] in "AW" and n[-2].islower() else n


def rx(v):
    m = re.fullmatch(r"/(.*)/(i?)", v, re.S)
    try:
        return re.compile(m.group(1), re.I if m.group(2) else 0) if m else None
    except re.error:
        return None


def simple(node):
    """True when a rule is only "any one of these", so where exactly it happens doesn't matter."""
    ok = ("description", "api", "string", "substring", "match", "os", "arch", "format", "number", "optional")
    env = lambda x: all(k in ("os", "arch", "format", "description") or k in ("or", "and") and all(env(y) for y in v) for k, v in x.items())
    return all(k in ok or k == "or" and all(simple(x) for x in v) or
               k == "and" and all(simple(x) for x in v) and sum(not env(x) and "optional" not in x for x in v) <= 1 for k, v in node.items())


CACHE = {}


def text_hit(v, texts):
    v = str(v)
    if v.startswith("/"):
        if v not in CACHE:
            CACHE[v] = rx(v)
        return None if CACHE[v] is None else any(CACHE[v].search(t) for t in texts)
    return v in texts


def ev(node, F, got):
    """True, False, or None when we can't tell."""
    for k, v in node.items():
        if k in ("description", "com/class", "com/interface"):
            continue
        if k in ("and", "or", "not", "optional") or re.fullmatch(r"\d+ or more", k):
            L = [ev(x, F, got) for x in v if set(x) != {"description"}]
            if k == "and":
                return False if False in L else None if None in L else True
            if k == "or":
                return True if True in L else None if None in L else False
            if k == "not":
                return None if L[0] is None else not L[0]
            if k == "optional":
                return True
            n = int(k.split()[0])
            return True if L.count(True) >= n else None if L.count(True) + L.count(None) >= n else False
        if k in ("basic block", "instruction", "call"):       # a smaller area inside the function
            sub = v[0] if v else {}
            return ev(sub, F, got) if simple(sub) or ev(sub, F, got) is False else None
        if k == "api":
            return api(v) in F["apis"]
        if k == "import":
            return api(v) in F["all_apis"]
        if k == "string":
            return text_hit(v, F["texts"])
        if k == "substring":
            return any(str(v) in t for t in F["texts"])
        if k == "section":
            return str(v) in F["sections"]
        if k in ("os", "arch", "format"):
            return str(v) == F[k] or str(v) == "any"
        if k == "match":
            return True if v in got or any(g.startswith(str(v) + "/") for g in F["spaces"]) else None
        return None                 # needs something this reader can't see
    return None


def find(prog, os_name, arch, fmt, sections, strings, limit=2500):
    """Return [{name, group, attack, where}] for one program."""
    if not RULES:
        return []
    apis, texts = prog.usage()
    everything = {api(x) for x in prog.iat.values()} | {api(x) for x in prog.stubs.values()}
    base = {"all_apis": everything, "sections": set(sections), "os": os_name, "arch": arch, "format": fmt}
    funcs = sorted(set(apis) | set(texts), key=lambda i: -len(apis.get(i, ())) * 3 - len(texts.get(i, ())))[:limit]
    whole, spaces, found = set(), set(), {}
    byfunc = [r for r in RULES if r["scope"] == "function" or r["scope"] in ("basic block", "instruction") and simple(r["f"])]
    byfile = [r for r in RULES if r["scope"] == "file"]

    def hit(r, where, got):
        got.add(r["name"])
        whole.add(r["name"])
        spaces.add(r["group"] + "/")
        if not r["lib"]:
            found.setdefault(r["name"], {"name": r["name"], "group": r["group"], "attack": r["attack"], "where": []})["where"].append(where)
    for i in funcs:
        F = {**base, "apis": {api(x) for x in apis.get(i, ())}, "texts": texts.get(i, set()), "spaces": set()}
        got, local = set(), set()
        for _ in range(3):
            before = len(got)
            for r in byfunc:
                if r["name"] in got or not (r["apis"] & F["apis"] or r["text"] and F["texts"] or not r["apis"] and not r["text"] and got):
                    continue
                if ev(r["f"], F, got):
                    hit(r, hex(prog.funcs[i][0]), got)
                    F["spaces"].add(r["group"] + "/")
            if len(got) == before:
                break
    F = {**base, "apis": set(), "texts": strings, "spaces": spaces}
    for _ in range(3):
        before = len(whole)
        for r in byfile:
            if r["name"] not in whole and ev(r["f"], F, whole):
                hit(r, "file", whole)
        if len(whole) == before:
            break
    for f in found.values():
        f["count"], f["where"] = len(f["where"]), f["where"][:4]
    return sorted(found.values(), key=lambda f: (f["group"], f["name"]))
