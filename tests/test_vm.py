"""The VM, its lock, the breach guard on the command line, and the plain-words summary."""
import json, platform, shutil, subprocess, sys
from pathlib import Path

import pytest

import insight, malpeel, unlock

pytest.importorskip("unicorn")
S = Path(__file__).parent / "samples"
GCC = shutil.which("x86_64-w64-mingw32-gcc")
needs_gcc = pytest.mark.skipif(not GCC, reason="needs mingw")


def build(tmp, src, *flags):
    out = tmp / "t.exe"
    subprocess.run([GCC, "-w", "-O1", "-s", *flags, "-o", out, src, "-lws2_32", "-lwininet", "-lcrypt32", "-ladvapi32"], check=True)
    return out.read_bytes()


@pytest.fixture
def vm(monkeypatch):
    monkeypatch.setattr(unlock, "RUN", unlock.isolated)
    monkeypatch.setattr(unlock, "ENABLED", True)


@needs_gcc
def test_sealed_folder_and_outgoing_data(tmp_path):
    r = unlock.isolated(build(tmp_path, S / "sealed_folder.c"), "a.exe", 20)
    ev = [" ".join(e) for e in r["events"]]
    assert any("tcp://192.0.2.77:1488" in e for e in ev)
    assert any("21 bytes" in e and "login=test" in e for e in ev)
    assert [n for n, _ in r["files"]] and any(b == b"login=test&cookie=abc" for _, b in r["layers"]) or r["files"][0][1] == 21


@needs_gcc
@pytest.mark.skipif(not shutil.which("upx"), reason="needs upx")
def test_packed_program_unlocks(tmp_path, vm):
    build(tmp_path, S / "windows_behaviors.c", "-static")
    subprocess.run(["upx", "-q", tmp_path / "t.exe"], check=True, stdout=subprocess.DEVNULL)
    r = malpeel.analyze((tmp_path / "t.exe").read_bytes(), "t.exe")
    assert r["unlock"]["unlocked"] and r["score"] >= 60
    assert ["ws2_32", "WSAConnect"] in r["unlock"]["calllog"]


@needs_gcc
@pytest.mark.parametrize("body,why", [("int main(){for(;;);}", "ran out of time"), ("int main(){for(;;)VirtualAlloc(0,1<<26,0x3000,0x40);}", "too much memory"), ("int main(){((void(*)())0xdeadbeef)();}", "crashed")])
def test_hostile_programs_are_stopped(tmp_path, body, why):
    (tmp_path / "h.c").write_text("#include <windows.h>\n" + body)
    assert why in unlock.isolated(build(tmp_path, tmp_path / "h.c"), "h.exe", 4)["why"]


def test_garbage_never_crashes_the_scanner():
    for b in (b"", b"MZ", b"MZ" + bytes(2000), b"\x7fELF"):
        assert not unlock.isolated(b, "x", 5)["unlocked"]


@pytest.mark.skipif(not sys.platform.startswith("linux") or platform.machine() not in ("x86_64", "aarch64"), reason="Linux lock")
def test_kernel_lock_blocks_everything(tmp_path):
    v = tmp_path / "victim"
    v.write_text("mine")
    code = f"""
import sys, os, socket, json; sys.path.insert(0, {str(unlock.HERE)!r}); import unlock
ok = unlock.seal(); got = []
for n, f in dict(read=lambda: open({str(v)!r}), write=lambda: open({str(tmp_path / 'new')!r}, 'w'), delete=lambda: os.unlink({str(v)!r}), rename=lambda: os.rename({str(v)!r}, 'x'),
                 net=lambda: socket.socket(), run=lambda: os.execv('/bin/true', ['true']), fork=lambda: os.fork() or os._exit(0)).items():
    try: f(); got.append(n)
    except OSError: pass
print(json.dumps([ok, got]))"""
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert json.loads(out.stdout) == [True, []] and v.read_text() == "mine"


@needs_gcc
def test_breach_locks_the_file_away_and_restores(tmp_path, monkeypatch, capsys):
    data = build(tmp_path, S / "windows_behaviors.c")
    n = iter(range(99))
    monkeypatch.setattr(unlock, "fingerprint", lambda: next(n))            # as if malpeel's own files changed during the scan
    assert malpeel.main([str(tmp_path / "t.exe"), "-o", str(tmp_path / "r"), "--no-deep"]) == 3
    assert "BREACH GUARD" in capsys.readouterr().out and not (tmp_path / "t.exe").exists()
    locked = next(tmp_path.glob("*.malpeel-locked"))
    assert data[:64] not in locked.read_bytes()
    assert unlock.restore(locked).read_bytes() == data


def test_summary_is_plain_and_reports_work():
    r = malpeel.analyze(b"hello", "note.txt")
    t = insight.tldr(r)
    assert t["safe"] and t["state_key"] == "clean" and not t["does"]
    assert "Report this malware" not in insight.report(r)          # nothing to report for a clean file
    assert all(u.startswith("https://") for _, L in insight.REPORTING for _, u in L)


@needs_gcc
def test_saved_report_has_every_call_and_where_to_report(tmp_path, vm):
    r = malpeel.analyze(build(tmp_path, S / "windows_behaviors.c"), "t.exe")
    t = insight.report(r)
    assert "wininet!HttpSendRequestA" in t and f"virustotal.com/gui/file/{r['sha256']})" in t and "What to do" in t


@needs_gcc
@pytest.mark.parametrize("flag", [(), ("-static",)])
def test_threat_sim_every_category(tmp_path, vm, flag):
    data = build(tmp_path, S / "threat_sim.c", *flag)
    r = malpeel.analyze(data, "sim.exe")
    hay = (insight.report(r) + str(r.get("virtual")) + str([w["reason"] for w in r["why"]])).lower()
    assert r["score"] >= 90
    for cat in ("login data", "gate.php", "203.0.113", "31337", "cmd.exe", "currentversion\\run",
                "add-mppreference", "vssadmin", "readme_recover", "writeprocessmemory", "getasynckeystate"):
        assert cat.lower() in hay, f"missed {cat}"
    assert "amsi" in hay or "malware and event checks" in hay, "missed AMSI/ETW evasion"
