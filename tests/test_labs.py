"""Reading research lab data. The entries are made up."""
import io, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / "tools"))
sys.path.insert(0, str(Path(__file__).parents[1]))
import update_db as u


def test_lab_reader():
    b, h = io.BytesIO(), "0123456789abcdef" * 4
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("r-main/README.md", "f" * 64)
        z.writestr("r-main/2026/badthing/README.md", f"Hash {h}\nC2 evil-thing[.]example-host[.]net and github[.]com and plain.example.net\nlegitimate file {'ab12cd34' * 8}\n")
        z.writestr("r-main/yara/a.yar", 'rule a { meta: license = "BSD 2-Clause" condition: false }')
        z.writestr("r-main/yara/b.yar", 'rule b {\n meta:\n license = "CC BY-NC 4.0"\n condition: false }')
    hashes, servers, rules, newest = u.read_lab(b.getvalue(), "Lab")
    assert list(hashes) == [h[:32]] and hashes[h[:32]][:2] == ["badthing", "Lab"]
    assert list(servers) == ["evil-thing.example-host.net"]          # common sites and plain text are left out
    assert len(rules) == 1


def test_packed_program_is_called_out(tmp_path):
    import shutil, subprocess, pytest, deep, malpeel as m, readcode
    if not shutil.which("upx") or not readcode.ENGINE.exists() or not Path("/usr/bin/bash").exists():
        pytest.skip("needs upx and the engine")
    p = tmp_path / "b"
    shutil.copy("/usr/bin/bash", p)
    subprocess.run(["upx", "-q", "-1", str(p)], capture_output=True, check=True)
    d = deep.Deep(p.read_bytes(), "b", m.API_GROUP, m.WEIGHT, m.TEXT, lambda *a: None)
    d.todo = []
    assert d.result()["wrapped"]
    d = deep.Deep(Path("/usr/bin/bash").read_bytes(), "b", m.API_GROUP, m.WEIGHT, m.TEXT, lambda *a: None)
    d.todo = []
    assert not d.result()["wrapped"]


def test_a_busy_list_host_is_asked_again_and_a_missing_page_is_not(monkeypatch):
    import io, urllib.error, importlib.util
    spec = importlib.util.spec_from_file_location("update_db_again", Path(__file__).parent.parent / "tools" / "update_db.py")
    u = importlib.util.module_from_spec(spec); spec.loader.exec_module(u)
    for code, calls, fine in ((429, 3, True), (503, 3, True), (404, 1, False)):
        seen, slept = [], []
        def answer(url, timeout):
            seen.append(url)
            if len(seen) < 3: raise urllib.error.HTTPError(url, code, "no", {}, None)
            return io.BytesIO(b"list")
        monkeypatch.setattr(u.urllib.request, "urlopen", answer); monkeypatch.setattr(u.time, "sleep", slept.append)
        try: got = u.get("https://a.example.invalid/x") == "list"
        except urllib.error.HTTPError: got = False
        assert got is fine and len(seen) == calls and len(slept) == calls - 1
