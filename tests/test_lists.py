"""The threat lists come from outside. A bad one may make malpeel weaker, but never silently, and never break it."""
import json, sys
from pathlib import Path
import pytest
sys.path.insert(0, str(Path(__file__).parent.parent)); sys.path.insert(0, str(Path(__file__).parent.parent / "tools"))
import abilities, keep_lists, malpeel, network, sigma  # noqa: E402

GOOD = {"db.json": {"hashes": {str(i): "x" for i in range(100)}, "addresses": {str(i): "x" for i in range(100)}}, "rules.json": {"files": {str(i): "x" for i in range(100)}}, "sigma.json": {"rules": [0] * 100}, "network.json": {"rules": [0] * 100, "hosts": {str(i): 0 for i in range(100)}}, "abilities.json": {"rules": [0] * 100}}


def put(folder, lists):
    folder.mkdir()
    for n, d in lists.items(): (folder / n).write_text(d if isinstance(d, str) else json.dumps(d))
    return folder


def test_a_list_that_shrinks_is_not_published(tmp_path):
    fewer = {**GOOD, "db.json": {"hashes": GOOD["db.json"]["hashes"], "addresses": {}}, "sigma.json": {"rules": [0] * 60}, "network.json": "<html>", "abilities.json": {"rules": [0] * 80}}
    live, new = put(tmp_path / "live", GOOD), put(tmp_path / "new", fewer)
    assert keep_lists.main(live, new) == ["db.json", "sigma.json", "network.json"]
    assert json.loads((new / "db.json").read_text()) == GOOD["db.json"] and json.loads((new / "abilities.json").read_text()) == fewer["abilities.json"]
    assert keep_lists.main(put(tmp_path / "none", {}), new) == []                       # the very first time there is nothing to compare with


@pytest.mark.parametrize("text", ["", "[]", "{}", "null", '{"rules": 5, "hosts": 5, "hashes": 5}', '{"rules": [5], "hosts": {}}', '{"rules": [{}], "hosts": []}', "<html>", '{"rules": [{"m": [], "t": 1}]}'])
def test_a_broken_list_changes_nothing(tmp_path, text, monkeypatch):
    f = tmp_path / "x.json"
    f.write_text(text)
    for mod, load, name in ((sigma, sigma.load, "RULES"), (abilities, abilities.load, "RULES"), (network, network.load, "RULES"), (malpeel, malpeel.load_db, "DB")):
        before = getattr(mod, name)
        monkeypatch.setattr(mod, name, before)
        try: load(f)
        except Exception: pass
        assert getattr(mod, name) is before or getattr(mod, name) in ({}, [], {"rules": [], "hosts": {}}), (name, text)
