"""Behavior rules (Sigma) and near-copy matching (TLSH)."""
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import malpeel  # noqa: E402
import sigma  # noqa: E402
import similar  # noqa: E402

RULES = [{"t": "Backup deletion", "l": "high", "a": "tester", "i": "1", "c": "process_creation", "p": "windows",
          "d": {"sel": {"Image|endswith": "\\vssadmin.exe", "CommandLine|contains|all": ["delete", "shadows"]}, "skip": {"CommandLine|contains": "/for=z:"}, "condition": "sel and not 1 of ski*"}},
         {"t": "Hidden text", "l": "critical", "a": "tester", "i": "2", "c": "ps_script", "p": "windows", "d": {"a": {"ScriptBlockText|base64offset|contains": "evil word"}, "condition": "a"}},
         {"t": "Outside", "l": "medium", "a": "tester", "i": "3", "c": "network_connection", "p": "windows", "d": {"s": {"Initiated": "true"}, "f": {"DestinationIp|cidr": ["10.0.0.0/8", "::1/128"]}, "condition": "s and not f"}}]


@pytest.fixture
def rules(monkeypatch):
    monkeypatch.setattr(sigma, "RULES", [{**r, "_": None} for r in RULES])


def names(part, name="a.bat"):
    return [h["title"] for h in sigma.find(part, name)]


def bat(text):
    return {"real_type": "script", "label": "a script (batch)", "source": text}


def test_commands_in_a_script(rules):
    assert names(bat("@echo off\ncmd /c \"vssadmin delete shadows /all\"")) == ["Backup deletion"]
    assert names(bat("vssadmin delete shadows /for=Z:")) == []
    assert names(bat("rem vssadmin delete shadows\necho vssadmin delete shadows\ncd delete")) == []


def test_hidden_text_and_addresses(rules):
    import base64
    for k in range(3):
        t = base64.b64encode(b"x" * k + b"some evil word here").decode()
        assert names({"real_type": "script", "label": "a script (PowerShell)", "source": f"$a='{t}'"}) == ["Hidden text"]
    vm = lambda ip: {"real_type": "exe", "label": "a Windows program", "virtual": [{"kind": "connect", "detail": f"TCP tcp://{ip}:80"}]}
    assert names(vm("192.0.2.1")) == ["Outside"] and names(vm("10.1.2.3")) == []


def test_a_strange_rule_never_breaks_a_scan(monkeypatch):
    odd = [{"t": "x", "l": "high", "a": "", "i": str(i), "c": "process_creation", "p": "windows", "_": None, "d": d} for i, d in enumerate([{}, {"condition": "a and"}, {"a": 5, "condition": "a"}, {"a": {"CommandLine|re": "("}, "condition": "a"}, {"a": {"b": None}, "condition": "((a"}])]
    monkeypatch.setattr(sigma, "RULES", odd)
    sigma.find(bat("whoami /all"), "a.bat")


def test_web_pages_may_go_online(monkeypatch):
    rule = [{"t": "Script host online", "l": "high", "a": "", "i": "9", "c": "network_connection", "p": "windows", "_": None, "d": {"s": {"Initiated": "true"}, "condition": "s"}}]
    monkeypatch.setattr(sigma, "RULES", rule)
    seen = [{"kind": "connect", "detail": "GET https://example.com/api"}]
    assert names({"real_type": "html", "label": "a web page", "virtual": seen}, "a.html") == []
    assert names({"real_type": "script", "label": "a script (JavaScript)", "virtual": seen}, "a.js") == []
    assert names({"real_type": "exe", "label": "a Windows program", "virtual": seen}, "a.exe") == ["Script host online"]


def test_it_counts_in_the_verdict(rules):
    r = malpeel.analyze(b"@echo off\r\nvssadmin delete shadows /all /quiet\r\n", "a.bat")
    assert r["sigma"] and any(w["check"] == "sigma" for w in r["why"])
    assert next(e for e in r["engines"] if e["key"] == "sigma")["state"] in ("bad", "warn")


def test_near_copies(monkeypatch):
    random.seed(7)
    a = bytes(random.choices(range(256), k=20_000))
    b = a[:9_000] + b"a small change" + a[9_000:]
    c = bytes(random.choices(range(200), k=20_000))
    h = similar.plain(a)
    assert h.startswith("T1") and len(h) == 72 and similar.distance(h, h) == 0
    assert similar.distance(h, similar.plain(b)) < 30 < 60 < similar.distance(h, similar.plain(c))
    assert similar.plain(b"a" * 500) == "" and similar.code(b"tiny") == ""
    assert similar.nearest(similar.plain(b), [[similar.plain(c)[2:], "other"], [h[2:], "this one"]])[1] == "this one"


def test_official_values():
    tlsh = pytest.importorskip("tlsh")
    for f in ("malpeel.py", "insight.py", "README.md"):
        d = (Path(malpeel.__file__).parent / f).read_bytes()
        assert similar.plain(d) == tlsh.hash(d)
