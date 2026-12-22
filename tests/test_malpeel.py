"""Harmless files only: pip's own launchers plus made-up text."""
import hashlib, io, json, re, sys, zipfile
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parents[1]))
import malpeel as m

distlib = pytest.importorskip("distlib")
D = Path(distlib.__file__).parent
EXE = (D / "t64.exe").read_bytes()


@pytest.mark.parametrize("n", ["t32.exe", "t64.exe", "w32.exe", "w64.exe", "t64-arm.exe"])
def test_clean_programs_are_not_accused(n):
    r = m.analyze((D / n).read_bytes(), n)
    assert r["verdict"] == "NOTHING OBVIOUS", r["why"]
    assert not r["family_matches"] and not r.get("hidden_programs")

def test_program_named_zip():
    r = m.analyze(EXE, "Super Game (USA).z64.zip")
    assert r["real_type"] == "exe" and r["verdict"] == "HIGHLY SUSPICIOUS"

def test_real_zip_with_disguised_program_and_password_notice():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("readme.txt", "hello")
        z.writestr("game.rom.zip", EXE)
    r = m.analyze(b.getvalue(), "game.zip")
    assert len(r["contents"]) == 2 and r["score"] >= 60

def test_known_hash(monkeypatch):
    import hashlib
    fam = m.load_families()
    fam[0]["sha256"][hashlib.sha256(EXE).hexdigest()] = "test entry"
    monkeypatch.setattr(m, "load_families", lambda: fam)
    assert m.analyze(EXE, "a.exe")["verdict"] == "KNOWN MALWARE"

def test_mops_markers_ascii_and_wide():
    extra = b"\0Global\\RuntimeBrokerAds\0" + "SvcRestartTaskWindowsLogins".encode("utf-16-le") + b"\0\0lavinilavlavinilav.duckdns.org\0"
    r = m.analyze(EXE + extra, "a.exe")
    assert r["family_matches"][0]["strength"] == "strong" and r["yara"]

def test_reading_a_report_about_mops_is_not_an_alarm():
    r = m.analyze(b"Report: mutex Global\\RuntimeBrokerAds, task SvcRestartTaskWindowsLogins\n", "report.md")
    assert r["score"] < 60

def test_xor_hidden_program():
    r = m.analyze(EXE + bytes(c ^ 0x5A for c in EXE), "a.exe")
    assert any(h["xor_key"] == 0x5A and h["offset"] == len(EXE) for h in r["hidden_programs"])

def test_addresses_are_defanged_and_output_is_safe():
    r = m.analyze(EXE + b"\0http://bad.example.com/x\0 198.51.100.7:1488 \0", "e\x1b[2Jvil.exe")
    t = m.to_text(r)
    assert "198[.]51[.]100[.]7:1488" in t and "\x1b" not in t and "http://bad" not in t

def test_corrupt_inputs_do_not_crash():
    for d in (b"", b"MZ", b"MZ" + b"\xff" * 500, EXE[:700], EXE[:5000], b"PK\x03\x04junk", bytes(range(256)) * 40):
        m.analyze(d, "x.bin")

def test_no_network_or_execution_code():
    root = Path(m.__file__).parent
    for f in ("malpeel.py", "readcode.py", "insight.py", "formats.py", "checkup.py", "unpack.py"):
        src = (root / f).read_text()
        assert not re.search(r"^\s*(import|from)\s+(socket|requests|urllib|http|ctypes)\b", src, re.M)
        assert "shell=True" not in src and "os.system" not in src and "os.exec" not in src
    assert "subprocess" not in (root / "malpeel.py").read_text()
    # Only the decompilers are ever started, never the sample.
    src = (root / "readcode.py").read_text()
    assert src.count("subprocess.run(") == 1 and "subprocess.run([str(ENGINE)]" in src
    assert src.count("subprocess.Popen(") == 1 and "subprocess.Popen([sys.executable" in src


@pytest.mark.parametrize("engine", ["ghidra", "angr"])
@pytest.mark.parametrize("n", ["t64.exe", "t32.exe"])
def test_reads_code(tmp_path, engine, n):
    import readcode
    if readcode.pick_engine(engine) != engine:
        pytest.skip(engine + " not installed")
    s = tmp_path / "in" / n
    s.parent.mkdir()
    s.write_bytes((D / n).read_bytes())
    assert m.main([str(s), "-o", str(tmp_path / "out"), "--code", "--engine", engine, "--functions", "10"]) == 0
    code = next((tmp_path / "out").glob("*.code.txt")).read_text()
    assert code.count("====") == 10 and code.count("could not be rebuilt") <= 2
    assert "CreateProcessW(" in code          # the launcher's real job shows up by name
    assert "call" in next((tmp_path / "out").glob("*.asm.txt")).read_text()
    assert [p.name for p in s.parent.iterdir()] == [n]      # nothing left beside the sample


def test_works_without_a_decompiler(tmp_path, monkeypatch):
    import readcode
    monkeypatch.setattr(readcode, "pick_engine", lambda want: None)
    s = tmp_path / "a.exe"
    s.write_bytes(EXE)
    m.main([str(s), "-o", str(tmp_path / "o"), "--code"])
    assert next((tmp_path / "o").glob("*.asm.txt")).stat().st_size > 1000


def test_check_list_covers_every_reason():
    r = m.analyze(EXE + b"\0Global\\RuntimeBrokerAds\0 Add-MpPreference \0", "game.zip")
    assert {w["check"] for w in r["why"]} <= {k for k, _ in m.CHECKS}
    state = {c["check"]: c["state"] for c in r["checks"]}
    assert state["Disguised as something else"] == "bad" and state["Files inside the archive"] == "skipped"


def test_web_page_cannot_send_files_out():
    page = (Path(m.__file__).parent / "web" / "index.html").read_text()
    assert "default-src 'none'" in page and "connect-src 'self'" in page and "'unsafe-eval'" not in page.replace("'wasm-unsafe-eval'", "")


def test_layers_are_unwrapped_and_forecast():
    import base64, insight
    a, b = (D / "t64.exe").read_bytes(), (D / "w32.exe").read_bytes()
    sample = (a + bytes(c ^ 0x5A for c in b) + b"\0" + base64.b64encode(a) +
              b"\0schtasks /create /tn x\0C:\\ProgramData\\evil\\a.exe\0HKCU\\Software\\Evil\0")
    r = m.analyze(sample, "a.exe")
    found = {x["sha256"] for x in r["layers"]}
    assert {hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()} <= found
    assert len(r["layers"]) == 2
    f = {(x["where"], x["what"]) for x in r["forecast"]}
    assert ("Registry", "HKCU\\Software\\Evil") in f and ("Files and folders", "C:\\ProgramData\\evil\\a.exe") in f
    assert any(t["id"] == "T1053.005" for t in r["attack"])
    text = insight.report(r)
    assert "## Where it would go" in text and "schtasks /create" in text


def test_malware_inside_a_layer_changes_the_verdict(monkeypatch):
    b = (D / "w32.exe").read_bytes()
    db = {"updated": None, "hashes": {hashlib.sha256(b).hexdigest()[:32]: ["Test entry", "Test list", ""]}, "addresses": {}}
    monkeypatch.setattr(m, "DB", db)
    r = m.analyze((D / "t64.exe").read_bytes() + bytes(c ^ 0x21 for c in b), "a.exe")
    assert r["layers"][0]["verdict"] == r["verdict"] == "KNOWN MALWARE"


def test_threat_list(monkeypatch):
    sys.path.insert(0, str(Path(m.__file__).parent / "tools"))
    import datetime, update_db as u
    h = "ab" * 32
    now = datetime.datetime(2026, 12, 22, tzinfo=datetime.timezone.utc)
    bz = u.parse_bazaar(f'# c\n"2026-12-21 10:00:00", "{h}", "m", "s", "rep", "f.exe", "exe", "mime", "Thing"\n')
    old = {"0" * 32: ["Old", "MalwareBazaar", "2026-01-01"]}
    db = u.build(old, u.parse_hashes("# c\n" + "0c" * 16 + ";Name http://x.y/z\nbad;line\n"),
                 u.parse_addresses("# Group A\nbad.example.com\n1.2.3.4;note\n"), bz, now)
    assert db["hashes"] == {h[:32]: ["Thing", "MalwareBazaar", "2026-12-21"], "0c" * 16: ["Name", "Signature-Base", ""]}
    monkeypatch.setattr(m, "DB", db)
    r = m.analyze(b"connect to bad.example.com now please\n" * 3, "a.txt")
    assert any("Group A" in w["reason"] for w in r["why"])


def test_generated_rule_matches_only_its_file():
    yara = pytest.importorskip("yara")
    import insight
    data = (D / "t64.exe").read_bytes()
    rule = yara.compile(source=insight.yara_rule(m.analyze(data, "a.exe")))
    assert rule.match(data=data) and not rule.match(data=(D / "w32.exe").read_bytes())
