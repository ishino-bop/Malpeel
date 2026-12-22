#!/usr/bin/env python3
"""Lists which Windows DLL holds each call and how many bytes of arguments it takes, from MinGW-w64's public-domain import libraries.
The fake Windows in unlock.py needs this. Run only to refresh rules/winapi.json. Needs gcc-mingw-w64-i686."""
import json, re, subprocess, sys
from pathlib import Path
L = Path("/usr/i686-w64-mingw32/lib")
DLLS = "kernel32 ntdll user32 gdi32 advapi32 ws2_32 wininet winhttp crypt32 shell32 ole32 oleaut32 shlwapi psapi bcrypt urlmon iphlpapi msvcrt ucrtbase version winmm netapi32 rpcrt4 secur32 userenv wtsapi32 ncrypt dnsapi comctl32 comdlg32 imm32 setupapi mpr".split()
out = {}
for d in DLLS:
    f = next((L / n for n in (f"lib{d}.a", f"lib{d}-os.a", "libucrt.a" if d == "ucrtbase" else "") if n and (L / n).is_file()), None)
    if not f:
        print("missing", d, file=sys.stderr)
        continue
    t = subprocess.run(["i686-w64-mingw32-nm", str(f)], capture_output=True, text=True).stdout
    out[d] = {m.group(1): int(m.group(2) or 0) for m in re.finditer(r"^[0-9a-f]+ T _([A-Za-z_]\w*)(?:@(\d+))?$", t, re.M)}
json.dump({"source": "MinGW-w64 import libraries, public domain", "dlls": out}, open("rules/winapi.json", "w"), separators=(",", ":"))
print({k: len(v) for k, v in out.items()})
