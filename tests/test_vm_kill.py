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
