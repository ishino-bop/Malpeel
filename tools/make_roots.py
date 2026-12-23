"""Makes rules/roots.json: the companies whose word we accept when a program says who made it.

usage: make_roots.py cacert.pem [cacert.pem ...] -- [signed programs from official downloads]
The bundles come from the certifi package (Mozilla's list, MPL-2.0). A few issuers that only sign programs are not in Mozilla's list,
so they are taken from official Microsoft, OpenRCT2 and ruff downloads and only accepted if their thumbprint is one of PINNED."""
import base64, io, json, re, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import details, pefile
KEEP = re.compile(r"(?i)digicert|globalsign|sectigo|usertrust|comodo|aaa cert|ssl\.com|certum|entrust|go daddy|starfield|verisign|thawte|quovadis")
PINNED = {"329b78a5c9ebc2043242de90ce1b7c6b1ba6c692", "f40042e2e5f7e8ef8189fed15519aece42c3bfa2", "4efc31460c619ecae59c1bce2c008036d94c84b8", "5039c8dc9ace1ce039587e43486de073fa459222", "eb9204785126c26adadcbbd44fe2b0c642a71078", "f252e794fe438e35ace6e53762c0a234a2c52135", "8bfe3107712b3c886b1c96aaec89984914dc9b6b"}
at = sys.argv.index("--")
out = {}
for f in sys.argv[1:at]:
    for b in re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END", Path(f).read_text(), re.S):
        try:
            c = details.certificate(base64.b64decode(b))
        except (ValueError, IndexError, UnicodeDecodeError):
            continue
        if c["key"] and KEEP.search(c["subject"]): out[c["sha1"]] = c
for f in sys.argv[at + 1:]:
    d = Path(f).read_bytes()
    parts = [d]
    if d[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(d))
        parts = [z.read(i) for i in z.infolist() if i.filename.lower().endswith((".exe", ".dll", ".p7x")) and i.file_size < 40_000_000]
    for d in parts:
        try:
            if d[:4] == b"PKCX": blob = details.wrap(d[4:])
            else:
                D = pefile.PE(data=d, fast_load=True).OPTIONAL_HEADER.DATA_DIRECTORY[4]
                blob = d[D.VirtualAddress:D.VirtualAddress + D.Size]
            for c in (details.authenticode(blob) or {"chain": []})["chain"]:
                if c["sha1"] in PINNED: out[c["sha1"]] = c
        except (ValueError, IndexError, KeyError, pefile.PEFormatError):
            pass
missing = PINNED - set(out)
json.dump({"about": "Issuers from Mozilla's list (certifi, MPL-2.0), plus program-signing issuers from official downloads. Made by tools/make_roots.py",
           "roots": [{"name": c["subject"], "sha1": k, "subject": base64.b64encode(c["subject_raw"]).decode(), "n": hex(c["key"][0])[2:], "e": c["key"][1]} for k, c in sorted(out.items())]}, open("rules/roots.json", "w"), indent=0)
print(len(out), "issuers. Not found:", missing)
