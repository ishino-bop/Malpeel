"""Compares the new threat lists with the ones that are live now. A list that suddenly lost much of its content is not published: the old one stays.
A lab can empty its list by mistake, or someone can break in there. Either way, everyone who opens malpeel would be less safe without knowing.
usage: keep_lists.py folder-with-live-lists folder-with-new-lists"""
import json, shutil, sys
from pathlib import Path

LEAST = 0.7      # a new list must hold at least this share of the old one
COUNT = {"db.json": lambda d: [len(d["hashes"]), len(d["addresses"])], "rules.json": lambda d: [len(d["files"])], "sigma.json": lambda d: [len(d["rules"])],
         "network.json": lambda d: [len(d["rules"]), len(d["hosts"])], "abilities.json": lambda d: [len(d["rules"])]}


def size(path, name):
    try: return COUNT[name](json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError): return None


def main(live, new):
    kept = []
    for name in COUNT:
        old, now = size(Path(live) / name, name), size(Path(new) / name, name)
        if old and (not now or any(b < a * LEAST for a, b in zip(old, now))):
            shutil.copy(Path(live) / name, Path(new) / name)
            kept.append(name)
            print(f"::warning::{name} shrank from {old} to {now}, so the list that is live now was kept. Find out why.")
        else: print(f"{name}: {old} -> {now}")
    return kept


if __name__ == "__main__":
    main(*sys.argv[1:3])
