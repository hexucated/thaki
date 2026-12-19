#!/usr/bin/env python3
"""Checks that the KAPE targets are well formed, have unique IDs, and that compound targets point at files that exist."""
import pathlib, sys, uuid
import yaml

root = pathlib.Path(__file__).resolve().parent.parent / "collectors" / "kape"
ids, bad = {}, []
for f in sorted(root.rglob("*.tkape")):
    d = yaml.safe_load(f.read_text(encoding="utf-8"))
    uuid.UUID(d["Id"])
    if d["Id"] in ids:
        bad.append("%s: same Id as %s" % (f.name, ids[d["Id"]]))
    ids[d["Id"]] = f.name
    for t in d["Targets"]:
        for k in ("Name", "Category", "Path"):
            if not t.get(k):
                bad.append("%s: entry without %s: %s" % (f.name, k, t))
        if t["Path"].endswith(".tkape"):
            if not (f.parent / t["Path"]).exists():
                bad.append("%s: missing %s" % (f.name, t["Path"]))
        elif not t["Path"].endswith("\\"):
            bad.append("%s: folder path must end with a backslash: %s" % (f.name, t["Path"]))
    print("%-34s %d entries" % (f.name, len(d["Targets"])))
print("\n".join(bad) or "KAPE targets OK")
sys.exit(bool(bad))
