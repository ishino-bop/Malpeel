"""The deep scan must find what the source code really does. The programs are compiled and read, never run."""
import shutil, sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parents[1]))
import subprocess
import deep, malpeel as m, readcode

HERE = Path(__file__).parent / "samples"
needs_engine = pytest.mark.skipif(not readcode.ENGINE.exists(), reason="Ghidra engine not built")


def scan(cc, src, tmp_path, *flags):
    if not shutil.which(cc):
        pytest.skip(f"{cc} is not installed")
    exe = tmp_path / "sample.bin"
    subprocess.run([cc, "-w", "-s", str(HERE / src), "-o", str(exe), *flags], check=True)
    m.analyze(exe.read_bytes(), "sample.bin")
    done, _ = m.deep_scan(tmp_path / "out", 300)
    d = done[0]
    assert d["rebuilt"] == d["functions"], "every function should be rebuilt"
    assert (tmp_path / "out.deep.md").read_text().startswith("# Deep scan")
    return {(x["section"], x["detail"]) for x in d["items"]}, d


def has(found, section, part):
    return any(s == section and part in d for s, d in found)


@needs_engine
@pytest.mark.parametrize("opt", ["-O0", "-O2"])
def test_linux_program(tmp_path, opt):
    f, _ = scan("gcc", "linux_behaviors.c", tmp_path, opt, "-ldl")
    for section, part in [("Ports", "4444"), ("Ports", "31337"), ("Web and server addresses", "192.0.2.10"), ("Data at risk", "Login Data"), ("Data at risk", "id_rsa"),
                          ("Starts by itself", "crontab"), ("Deletes or wipes", "/tmp/.x"), ("Hidden text it unscrambles", "wallet.dat"), ("Hidden text it unscrambles", "http://bad.example/x")]:
        assert has(f, section, part), (section, part, sorted(f))


@needs_engine
def test_windows_program(tmp_path):
    f, _ = scan("x86_64-w64-mingw32-gcc", "windows_behaviors.c", tmp_path, "-O2", "-lws2_32", "-lwininet", "-lcrypt32")
    for section, part in [("Ports", "1488"), ("Ports", "406"), ("Outgoing connections", "bad.example.com"), ("Data at risk", "Login Data"), ("Data at risk", "CryptUnprotectData"), ("Starts by itself", "CurrentVersion\\Run"),
                          ("Defenses it uses", "Add-MpPreference"), ("Hidden text it unscrambles", "telegram.exe"), ("System calls it hides", "WriteProcessMemory")]:
        assert has(f, section, part), (section, part, sorted(f))


def test_reading_values():
    assert deep.args("f(a,(b,c),0x1bb)", 1) == ["a", "(b,c)", "0x1bb"]
    assert deep.number("(uint2)0x1bb") == 443
    assert deep.sockaddr([(1, "uStack_18 = 0x100007f5c110002;", [])]) == [(1, "127.0.0.1", 4444)]


def test_expert_rules_and_drivers(monkeypatch):
    import engines
    t = Path(__file__).parents[1] / "threats"
    if not (t / "rules.json").exists():
        pytest.skip("run tools/update_db.py threats/db.json first")
    old = m.DB
    try:
        engines.load(t)
        for tiny in (b"<?php @eval($_POST[1]);?>", b"<?=`$_GET[1]`?>"):      # the smallest backdoors must reach the rules too
            seen = []
            real, engines.RULES = engines.RULES, lambda d, n: seen.append(d) or []
            m.analyze(tiny, "a.php")
            engines.RULES = real
            assert tiny in seen
        shell = m.analyze(b"<?php @eval($_POST['cmd']); ?>", "a.php")
        assert shell["score"] >= 60 and shell["rules"][0]["author"]
        assert m.analyze(b"<?php echo 'hello'; ?>", "b.php")["score"] < 30
        assert any(len(v) > 3 and v[3] == "driver" for v in m.DB["hashes"].values())
    finally:
        engines.RULES, m.DB = None, old


@needs_engine
def test_a_hidden_call_is_named_even_if_the_rebuilt_code_loses_its_text(tmp_path, monkeypatch):
    import readcode
    monkeypatch.setattr(readcode, "add_text_notes", lambda p, c: c)
    f, _ = scan("x86_64-w64-mingw32-gcc", "windows_behaviors.c", tmp_path, "-O2", "-lws2_32", "-lwininet", "-lcrypt32")
    assert has(f, "System calls it hides", "WriteProcessMemory")


@needs_engine
def test_two_threads_reading_one_function_lose_nothing(tmp_path):
    """The list of final jumps was once emptied while another thread was using it, and one in hundreds of deep scans lost a finding."""
    import deep, readcode
    exe = tmp_path / "a.exe"
    subprocess.run(["x86_64-w64-mingw32-gcc", "-w", "-s", "-O2", str(HERE / "windows_behaviors.c"), "-o", str(exe), "-lws2_32", "-lwininet", "-lcrypt32"], check=True)
    d = deep.Deep(exe.read_bytes(), "a", m.API_GROUP, m.WEIGHT, m.TEXT, None)
    f = next(f for f in d.all if "WriteProcessMemory" in f["text"])
    readcode.instructions(d.prog, f)

    class Watch(dict):
        def __setitem__(self, k, v):
            assert k != "tails" or v, "the list was emptied in place"
            super().__setitem__(k, v)
    readcode.instructions(d.prog, Watch(f))
