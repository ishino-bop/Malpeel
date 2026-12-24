"""The lab report must show every question, show its proof, and never invent an answer."""
import json, re, subprocess, sys
from pathlib import Path
import pytest
HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
import insight, lab, malpeel, virtual  # noqa: E402

rows = lambda r, q: next(b for b in r["lab"]["blocks"] if b["id"] == q)["rows"]


def scan(data, name):
    r = malpeel.analyze(data, name)
    lab.attach(r)
    assert r["lab"], r["notes"]
    return r


def test_an_empty_file_claims_nothing():
    r = scan(b"Just a shopping list: milk, eggs, bread.", "list.txt")
    assert [b["id"] for b in r["lab"]["blocks"]] == lab.ORDER
    assert all(not b["rows"] for b in r["lab"]["blocks"] if b["id"] != "id")
    assert all(not g["list"] for _, g in r["lab"]["glance"])
    md = insight.report(r)
    assert md.count(lab.NONE) >= len(lab.ORDER) - 1
    for t in lab.TITLE.values():
        assert t in md


def test_text_about_malware_is_not_malware():
    r = scan(b"The worm used net use and vssadmin delete shadows, and autorun.inf on USB drives.", "article.txt")
    assert not rows(r, "spread") and not rows(r, "damage")


@pytest.mark.parametrize("body,block,words", [
    (b"@echo off\nnet use Z: \\\\10.0.0.5\\C$ /user:admin admin\n", "spread", "shared folders"),
    (b"@echo off\nvssadmin delete shadows /all /quiet\n", "damage", "backups"),
    (b"#!/bin/sh\nscp -o StrictHostKeyChecking=no a root@10.0.0.5:/tmp\n", "spread", "SSH"),
    (b"#!/bin/sh\n./x -o stratum+tcp://pool.example.com:3333\n", "damage", "mine"),
    (b"@echo off\nfodhelper.exe\n", "power", "permission box"),
    (b"#!/bin/sh\ncurl https://api.ipify.org\n", "looks", "internet address"),
])
def test_each_sign_lands_in_its_block_with_proof(body, block, words):
    r = scan(body, "a.bat" if body.startswith(b"@") else "a.sh")
    hit = [x for x in rows(r, block) if words in x["what"]]
    assert hit and hit[0]["detail"] and hit[0]["how"] in lab.HOW


def test_reserved_addresses_are_not_called_home_devices():
    assert "home" in virtual.rate("tcp://192.168.1.5:445")[1]
    assert "home" not in virtual.rate("tcp://203.0.113.5:4444")[1]
    assert lab.private("10.1.2.3") and not lab.private("203.0.113.5") and not lab.private("8.8.8.8") and not lab.private("127.0.0.1")


@pytest.mark.parametrize("a,want", [("hxxps://bad[.]example[.]com/x", ("https", "bad.example.com", 0)), ("tcp://1[.]2[.]3[.]4:4444", ("tcp", "1.2.3.4", 4444)), ("1[.]2[.]3[.]4:99999", ("", "1.2.3.4", 0)), ("hxxp://u:p@h[.]com:81/", ("http", "h.com", 81)), ("", ("", "", 0))])
def test_ports_are_read_not_guessed(a, want):
    assert lab.host_port(a) == want


def test_type_words_match_whole_words_only():
    base = {"score": 90, "why": [], "real_type": "exe", "family_matches": []}
    empty = {q: [] for q in lab.ORDER}
    for n, k in (("AsyncRAT", "rat"), ("RedLine Stealer", "stealer"), ("LockBit Ransomware", "ransomware"), ("Mirai", "botnet"), ("KeyLogger X", "spyware")):
        assert [x["kind"] for x in lab.kinds({**base, "family_matches": [{"family": n, "about": ""}]}, empty)] == [k]
    for n in ("BitLocker tool", "Generator", "Operations", "Strategy", "Unnamed malware"):
        assert lab.kinds({**base, "family_matches": [{"family": n, "about": ""}]}, empty) == []
    assert lab.kinds({**base, "score": 0, "family_matches": [{"family": "AsyncRAT", "about": ""}]}, empty) == []


def test_a_broken_report_never_loses_the_scan(monkeypatch):
    monkeypatch.setattr(lab, "build", lambda r: 1 / 0)
    r = malpeel.analyze(b"MZ" + bytes(500), "a.exe")
    assert lab.attach(r) is None and any("lab report" in n for n in r["notes"])
    assert "File analysis" in insight.report(r)


def test_every_type_has_its_page_in_every_language():
    js = 'require("vm").runInThisContext(require("fs").readFileSync(process.argv[1],"utf8"));const o={};for(const l in MALWARE)o[l]=MALWARE[l].list.map(x=>[x[0],x.length,x[4].length,x.slice(1).flat().every(t=>t&&t.length>1)]);console.log(JSON.stringify(o))'
    o = json.loads(subprocess.run(["node", "-e", js, str(HERE.parent / "web/malware.js")], capture_output=True, text=True, check=True).stdout)
    assert o["en"] == o["es"] == o["fr"] and all(x[1] == 7 and x[3] for x in o["en"])
    ids = {x[0] for x in o["en"]}
    assert set(lab.KIND_NAME) <= ids and "unknown" in ids


def test_every_type_says_whether_to_reinstall():
    js = 'require("vm").runInThisContext(require("fs").readFileSync(process.argv[1],"utf8"));const o={};for(const l in MALWARE)o[l]=[MALWARE[l].list.map(x=>x[0]),MALWARE[l].os.list,MALWARE[l].os.how[1].length,MALWARE[l].os.q];console.log(JSON.stringify(o))'
    o = json.loads(subprocess.run(["node", "-e", js, str(HERE.parent / "web/malware.js")], capture_output=True, text=True, check=True).stdout)
    for ids, need, steps, q in o.values():
        assert set(ids) == set(need) and steps == 8 and q
        assert {k: v[0] for k, v in need.items()} == {k: v[0] for k, v in o["en"][1].items()}
    assert all(o["en"][1][k][0] == "yes" for k in ("stealer", "ransomware", "rat", "spyware", "loader", "worm", "rootkit", "wiper"))


def test_the_page_names_every_block():
    t = (HERE.parent / "web/i18n.js").read_text()
    for k in ["lab_" + q for q in lab.ORDER] + ["how_" + h for h in lab.HOW] + ["g_kind", "g_data", "g_servers", "g_ports", "g_spread", "g_stays"]:
        assert len(re.findall(rf'"{k}": "', t)) == 3, k


def test_the_page_never_tells_anyone_to_paste_a_command():
    t = (HERE.parent / "web/malware.js").read_text()
    assert not re.search(r"(?i)powershell|sudo |cmd /|curl ", t)


def test_a_device_at_home_is_not_an_outside_server():
    r = {**malpeel.analyze(b"@echo off\n", "a.bat"), "connections": [{"way": "Out", "address": "hxxp://192[.]168[.]1[.]20:445/x", "level": "known", "note": "Inside a home or office network", "basis": "Seen while it ran in the VM"}]}
    lab.attach(r)
    assert not rows(r, "servers") and rows(r, "spread")[0]["how"] == "seen" and "445" in rows(r, "ports")[0]["what"]
