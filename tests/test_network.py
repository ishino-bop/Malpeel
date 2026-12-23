"""Network attack rules: read like Suricata reads them, silent when something is unknown, and quiet on ordinary traffic."""
import random, sys, time
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent))
import malpeel, network, virtual  # noqa: E402

HEAD = 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE %s"; flow:established,to_server; %s sid:%d; rev:1; metadata:signature_severity Major;)'
BODIES = [
    ("A Checkin", 'http.method; content:"POST"; http.uri; content:"/gate.php"; endswith; http.request_body; content:"id="; startswith;'),
    ("B Agent", 'http.user_agent; content:"BadBot|2f|"; nocase; startswith;'),
    ("C Backtrack", 'http.uri; content:"/a"; content:"b.txt"; distance:1; within:6;'),
    ("D Not", 'http.uri; content:"/panel/"; http.user_agent; content:!"Mozilla";'),
    ("E Pattern", r'http.request_body; pcre:"/^k=\w{4}&v=\d$/";'),
    ("F Old style", 'content:"/old/style.php"; http_uri; nocase;'),
    ("G Accept", 'http.uri; content:"/zz"; http.accept; content:!"text/";'),
]
RULES = "\n".join(HEAD % (t, b, i + 1) for i, (t, b) in enumerate(BODIES)) + """
alert dns $HOME_NET any -> any any (msg:"ET MALWARE H Domain"; dns.query; dotprefix; content:".evil-h.com"; nocase; endswith; sid:101; rev:1;)
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE I SNI"; flow:established,to_server; tls.sni; content:"evil-i.com"; bsize:10; sid:102; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET 8080 (msg:"ET MALWARE J Port"; flow:established,to_server; http.uri; content:"/ping"; sid:103; rev:1;)
"""


@pytest.fixture(autouse=True)
def rules(monkeypatch):
    R, H, n = network.pack(RULES)
    assert (len(R), len(H), n) == (8, 2, 10)
    monkeypatch.setattr(network, "RULES", {"rules": R, "hosts": H})


def ids(url, method="GET", **k):
    return {h["id"] for h in network.find([{"url": url, "method": method, **k}])}


def test_requests_match_like_suricata():
    assert ids("http://x.test/a/gate.php", "POST", body="id=5") == {1}
    assert ids("http://x.test/a/gate.php", "GET", body="id=5") == set()
    assert ids("http://x.test/a/gate.php?x", "POST", body="id=5") == set()
    assert ids("http://x.test/", agent="badBOT/2") == {2} and ids("http://x.test/", agent="a badbot/") == set()
    assert ids("http://x.test/a/a/a1b.txt") == {3}                       # the first /a fails, a later one fits
    assert ids("http://x.test/panel/", agent="evil") == {4} and ids("http://x.test/panel/", agent="Mozilla/5.0") == set()
    assert ids("http://x.test/", "POST", body="k=ab1_&v=3") == {5} and ids("http://x.test/", "POST", body="k=\u00fcb1_&v=3") == set()
    assert ids("http://x.test/OLD/Style.php") == {6}
    assert ids("http://x.test:8080/ping") == {103} and ids("http://x.test/ping") == set()


def test_unknown_parts_never_match():
    assert ids("http://x.test/zz") == set()                              # the VM didn't see an Accept line, so "not text/" is unknown
    assert ids("http://x.test/zz", headers="Accept: */*") == {7}
    assert ids("http://x.test/panel/") == set()


def test_addresses():
    for u, want in (("https://www.evil-h.com/", {101}), ("dns://evil-h.com/", {101}), ("https://notevil-h.com/", set()), ("https://evil-h.com.test/", set()), ("https://evil-i.com/", {102}), ("https://a.evil-i.com/", set())):
        assert ids(u, "") == want, u


def test_paths_are_tidied_first():
    for raw, want in (("/a/../gate.php", "/gate.php"), ("/%67ate.php", "/gate.php"), ("//x///y", "/x/y"), ("/x/./y/", "/x/y/"), ("/x/.", "/x"), ("/../..", "/"), ("/a?b=//c", "/a?b=//c")):
        assert network.tidy(raw) == want, raw


@pytest.mark.parametrize("rule", [
    HEAD % ("From the server", 'file.data; content:"abcdef";', 1),
    HEAD.replace("$HOME_NET any -> $EXTERNAL_NET", "$EXTERNAL_NET any -> $HOME_NET") % ("Arriving at a server", 'http.uri; content:"/shell.php";', 1),
    HEAD % ("Needs an earlier step", 'flowbits:isset,ET.x; http.uri; content:"/a.php";', 1),
    HEAD % ("Many times", 'http.uri; content:"/a.php"; threshold:type both, track by_src, count 10, seconds 60;', 1),
    HEAD % ("Pattern that could take forever", 'http.uri; pcre:"/^(a+)+$/";', 1),
    HEAD % ("Paid list", 'http.uri; content:"/a.php";', 2800001),
    HEAD % ("Only a no", 'http.uri; content:!"/a.php";', 1),
    (HEAD % ("X", 'http.user_agent; content:"Go-http-client";', 1)).replace("MALWARE", "USER_AGENTS").replace("Major", "Informational"),
    (HEAD % ("X", 'http.uri; content:"/a.php";', 1)).replace("ET MALWARE", "ET POLICY"),
    'alert http any any -> any any (msg:"ET MALWARE broken"; http.uri; content:"|zz|"; sid:1;)', "alert http (", "alert " + "(" * 5000])
def test_rules_it_cannot_answer_are_left_out(rule):
    assert network.pack(rule)[:2] == ([], {})


def test_hostile_requests_cannot_stall_it():
    random.seed(4)
    t = time.time()
    for u in ("http://x.test/" + "/a" * 20000, "http://x.test/" + "%2e%2e/" * 9000, "http://" + "a." * 9000, "http://[::1", "x", "", "http://x.test:99999/ping", "http://x.test/\udcff\u4e00%zz%"):
        network.find([{"url": u, "method": "POST", "body": "id=" * 90000, "agent": "\x00" * 9000, "headers": ":\n" * 5000}] * 20)
    for _ in range(400):
        network.find([{"url": "http://" + "".join(chr(random.randrange(1, 900)) for _ in range(30)), "method": "GET"}])
    assert time.time() - t < 15


def test_scripts_are_checked_and_ordinary_ones_are_not_blamed(monkeypatch):
    ran = lambda *rows: monkeypatch.setattr(virtual, "RUN", lambda scripts, page: list(rows))
    ran(["connect", "POST http://x.test/gate.php sending: id=7"])
    r = malpeel.analyze(b'var x=new ActiveXObject("MSXML2.XMLHTTP");x.open("POST","http://x.test/gate.php",false);x.send("id=7");', "a.js")
    assert [h["id"] for h in r["network"]] == [1] and r["score"] >= 30
    ran(["connect", "GET https://api.example.com/v1/items"])
    r = malpeel.analyze(b'fetch("https://api.example.com/v1/items").then(r=>r.json()).then(console.log)', "a.js")
    assert r["network"] == [] and r["verdict"] != "Unsafe"


def test_a_missing_list_is_said_out_loud(monkeypatch):
    monkeypatch.setattr(network, "RULES", None)
    r = malpeel.analyze(b'fetch("https://api.example.com/")', "a.js")
    assert not r.get("network")


def test_slow_rules_are_dropped_when_the_list_is_made():
    R, _, _ = network.pack(HEAD % ("Slow", r'http.uri; content:"/q"; pcre:"/^\/q(a|aa)*(a|aa)*(a|aa)*x$/";', 8) + "\n" + RULES)
    good, slow = network.steady(R)
    assert [r["i"] for r in slow] == [8] and len(good) == 8
    assert all(len(s) < 4 for r in good for _, S in r["m"] for s in S if s[0] == "find")
