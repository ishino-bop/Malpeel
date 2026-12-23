"""A program that attacks the VM gets it killed, is reported as a threat, and the rest of the scan still finishes."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import insight  # noqa: E402
import malpeel  # noqa: E402
import unlock  # noqa: E402
from test_vm import GCC, build  # noqa: E402


@pytest.mark.parametrize("why,kind", [("ran out of time", "lag"), ("used too much memory", "overload"), ("it made too many calls", "brute"), ("it called Sleep over and over to waste time", "brute"),
                                      ("The VM would not stop, so it was shut down", "stuck"), ("it exited by itself", ""), ("it finished", ""), ("it could not start: used too much memory", "")])
def test_kinds(why, kind):
    assert unlock.kill_kind(why) == kind


@pytest.mark.skipif(not GCC, reason="needs mingw")
def test_killed_vm_is_a_threat_and_scan_finishes(monkeypatch, tmp_path):
    src = tmp_path / "a.c"
    src.write_text("#include <windows.h>\nint main(){Beep(1,1);return 0;}")
    exe = build(tmp_path, src)
    monkeypatch.setattr(unlock, "ENABLED", True)
    monkeypatch.setattr(unlock, "RUN", lambda d, n, s: {"unlocked": False, "layers": [], "events": [], "calls": 9, "top": [], "files": [], "calllog": [], "why": "it called Sleep over and over to waste time", "breach": ""})
    r = malpeel.analyze(exe, "a.exe")
    assert r["vmkill"]["kind"] == "brute" and r["score"] >= 30 and r["checks"]
    assert not insight.tldr(r)["safe"]
    text = malpeel.to_text(r)
    assert "killed successfully after the threat was detected" in text


def test_vm_works_for_an_ordinary_user(tmp_path):
    """The VM once broke for everyone except administrators. GitHub runs this as an ordinary user, and here it switches to one."""
    import json
    import os
    import subprocess
    pytest.importorskip("unicorn")
    exe = Path(pytest.importorskip("distlib").__file__).with_name("t64.exe").read_bytes()
    run = [sys.executable, "-I", str(Path(unlock.__file__)), "--child", "20", "t64.exe"]
    kw = {}
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        kw = {"user": 65534, "group": 65534, "extra_groups": []}
        if subprocess.run([sys.executable, "-c", f"open({str(Path(unlock.__file__))!r}); import unicorn"], capture_output=True, **kw).returncode:
            pytest.skip("this machine doesn't let an ordinary user read the code")
    p = subprocess.run(run, input=exe, capture_output=True, env={"UC_IGNORE_REG_BREAK": "1"}, timeout=90, **kw)
    assert p.stdout.startswith(b"MALPEEL-RESULT"), p.stderr[-300:]
    r = json.loads(p.stdout[14:])
    assert r["calls"] > 50 and r["why"] == "it exited by itself"
