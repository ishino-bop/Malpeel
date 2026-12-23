"""Outside detection engines and data, used alongside malpeel's own checks."""
import json, shutil, subprocess
from pathlib import Path

RULES = None        # function(bytes, file name) -> [{"rule", "about", "author", "score"}], set here or by the web page
COUNT = 0
GLOBALS = ("filename", "filepath", "extension", "filetype", "owner")
CLAM = shutil.which("clamdscan") or shutil.which("clamscan")

# Section names left by programs that compress or lock other programs.
PACKERS = {"UPX": ("upx0", "upx1", "upx2"), "VMProtect": (".vmp0", ".vmp1", ".vmp2"), "Themida": (".themida", ".winlice"), "ASPack": (".aspack", ".adata"),
           "MPRESS": (".mpress1", ".mpress2"), "Enigma": (".enigma1", ".enigma2"), "PECompact": ("pec1", "pec2", "pecompact2"), "Petite": (".petite",),
           "NsPack": (".nsp0", ".nsp1", ".nsp2"), "FSG": ("fsg!",), "Obsidium": (".obsidium",), "MEW": ("mew",)}


def packer(names):
    low = {n.lower() for n in names}
    return next((p for p, s in PACKERS.items() if low & set(s)), None)


def points(score):
    return 60 if score >= 75 else 35 if score >= 60 else 15


def load(folder):
    """Load the threat files made by tools/update_db.py. Returns what is ready."""
    global RULES, COUNT
    import abilities, malpeel
    folder, ready = Path(folder), []
    if (folder / "db.json").exists():
        malpeel.load_db(folder / "db.json")
        ready.append("threat list")
    if (folder / "abilities.json").exists():
        abilities.load(folder / "abilities.json")
        ready.append("ability rules")
    if (folder / "sigma.json").exists():
        import sigma
        ready.append(f"{sigma.load(folder / 'sigma.json'):,} Sigma rules")
    if (folder / "network.json").exists():
        import network
        ready.append(f"{network.load(folder / 'network.json'):,} network rules")
    if (folder / "rules.json").exists():
        try:
            import yara_x
        except ImportError:
            return ready
        cache = folder / "rules.compiled"
        rules = None
        if cache.exists() and cache.stat().st_mtime > (folder / "rules.json").stat().st_mtime:
            try:
                with open(cache, "rb") as f:
                    rules = yara_x.Rules.deserialize_from(f)
            except Exception:
                rules = None
        if rules is None:
            c = yara_x.Compiler(relaxed_re_syntax=True)
            for g in GLOBALS:
                c.define_global(g, "")
            for n, s in json.loads((folder / "rules.json").read_text())["files"].items():
                try:
                    c.new_namespace(n)
                    c.add_source(s)
                except yara_x.CompileError:
                    continue
            rules = c.build()
            try:
                with open(cache, "wb") as f:
                    rules.serialize_into(f)
            except OSError:
                pass

        def scan(data, name):
            s = yara_x.Scanner(rules)
            s.set_timeout(60)
            s.set_global("filename", name)
            s.set_global("extension", "." + name.rsplit(".", 1)[-1].lower() if "." in name else "")
            return tidy([(m.identifier, dict(m.metadata)) for m in s.scan(data).matching_rules])
        RULES, COUNT = scan, sum(1 for _ in rules)
        ready.append(f"{COUNT:,} detection rules")
    return ready


NOISY = {"skip20_sqllang_hook"}      # also matches ordinary software such as CMake


def tidy(matches):
    out = []
    for name, meta in matches:
        if name in NOISY:
            continue
        s = meta.get("score", 75)
        out.append({"rule": name, "about": str(meta.get("description", ""))[:200], "author": str(meta.get("author", "unknown"))[:80], "score": int(s) if str(s).isdigit() else 75,
                    "link": str(meta.get("reference", ""))[:200]})
    return sorted(out, key=lambda x: -x["score"])[:20]


def clam(data):
    """Second opinion from ClamAV when it is installed. Returns a name, "" for clean, or None if it didn't run."""
    if not CLAM or len(data) > 100 * 1024 * 1024:
        return None
    try:
        r = subprocess.run([CLAM, "--no-summary", "-"], input=data, capture_output=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode == 1:
        return r.stdout.decode("utf-8", "replace").strip().removeprefix("stream:").removesuffix("FOUND").strip()[:100] or "unnamed"
    return "" if r.returncode == 0 else None
