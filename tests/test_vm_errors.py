"""Programs that hide their work behind a deliberate error, or talk to the core of Windows directly, are still seen."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import insight  # noqa: E402
import malpeel  # noqa: E402
import unlock  # noqa: E402

pytest.importorskip("unicorn")
S = Path(__file__).parent / "samples"
CC = {64: shutil.which("x86_64-w64-mingw32-gcc"), 32: shutil.which("i686-w64-mingw32-gcc")}


def build(tmp, bits, src, *flags):
    if not CC[bits]:
        pytest.skip("needs mingw")
    subprocess.run([CC[bits], "-w", "-O1", "-s", *flags, "-o", tmp / "t.exe", src, "-lws2_32"], check=True)
    return (tmp / "t.exe").read_bytes()


@pytest.mark.parametrize("bits", [64, 32])
@pytest.mark.parametrize("via", range(3), ids=["vectored", "last-resort", "frame"])
@pytest.mark.parametrize("how", range(9), ids=["null-write", "int3", "divide", "ud2", "int2d", "hlt", "trap-flag", "raise", "unused-address"])
def test_work_hidden_in_an_error_handler(tmp_path, bits, via, how):
    r = unlock.isolated(build(tmp_path, bits, S / "error_tricks.c", f"-DHOW={how}", f"-DVIA={via}"), "a.exe", 20)
    assert any("192.0.2.77" in d for _, d in r["events"]), r["why"]


@pytest.mark.parametrize("bits", [64, 32])
def test_direct_core_calls_are_flagged(tmp_path, bits, monkeypatch):
    monkeypatch.setattr(unlock, "RUN", unlock.isolated)
    monkeypatch.setattr(unlock, "ENABLED", True)
    r = malpeel.analyze(build(tmp_path, bits, S / "direct_call.c"), "a.exe")
    assert r["score"] >= 30 and any("core of Windows" in w["reason"] for w in r["why"])


@pytest.mark.parametrize("bits", [64, 32])
def test_a_run_that_breaks_off_is_not_clean(tmp_path, bits, monkeypatch):
    monkeypatch.setattr(unlock, "RUN", unlock.isolated)
    monkeypatch.setattr(unlock, "ENABLED", True)
    (tmp_path / "c.c").write_text("#include <windows.h>\nint main(void){ ((void(*)(void))0x1234)(); return 0; }")
    r = malpeel.analyze(build(tmp_path, bits, tmp_path / "c.c"), "a.exe")
    assert r["verdict"] == "NOT FULLY CHECKED" and not insight.tldr(r)["safe"]


@pytest.mark.parametrize("name", ["t32.exe", "t64.exe", "w32.exe", "w64.exe"])
def test_ordinary_programs_run_to_the_end(name):
    exe = Path(pytest.importorskip("distlib").__file__).with_name(name).read_bytes()
    r = unlock.isolated(exe, name, 20)
    assert r["why"] == "it exited by itself" and r["calls"] > 300 and not r["early"]
