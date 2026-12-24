#!/usr/bin/env python3
"""Summarises Portable Creator test reports (*.pcreport): python3 tools/analyze_reports.py reports/"""
import collections, pathlib, sys

def load(path):
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if not text.startswith("portable-creator-report\t"):
        return None
    r = {"note": [], "log": [], "file": path.name}
    for line in text.splitlines():
        k, _, v = line.partition("\t")
        if k in ("note", "log"): r[k].append(v)
        else: r[k] = v
    return r

def main(args):
    files = [f for a in args or ["reports"] for f in ([pathlib.Path(a)] if pathlib.Path(a).is_file() else sorted(pathlib.Path(a).rglob("*.pcreport")))]
    reps = [r for r in map(load, files) if r]
    if not reps: sys.exit("No reports found.")
    count = lambda k: collections.Counter(r.get(k, "?") for r in reps)
    print(f"{len(reps)} reports   launch test: {dict(count('status'))}   confirmed by a person: {dict(count('functions'))}\n")
    print("By installer type"); by = collections.defaultdict(collections.Counter)
    for r in reps: by[r.get("kind") or "?"][r["status"]] += 1
    for k, c in sorted(by.items()): print(f"  {k:<26} {dict(c)}")
    print("\nFindings"); notes = collections.defaultdict(set)
    for r in reps:
        for n in r["note"]: notes[n.split("|")[0]].add(r.get("name", "?"))
    for k, v in sorted(notes.items(), key=lambda x: -len(x[1])): print(f"  {k:<18} {len(v):>3}  {', '.join(sorted(v)[:8])}")
    print("\nNeeds attention")
    for r in reps:
        if r["status"] == "failed" or r.get("functions") == "broken" or r.get("level") != "3":
            print(f"\n  {r.get('name')} {r.get('version','')} [{r.get('kind')}] status={r['status']} functions={r.get('functions')} level={r.get('level')}  ({r['file']}, {r.get('os')})")
            for n in r["note"]: print("     note", n)
            for l in [l for l in r["log"] if l.startswith(("level", "clean", "file"))][:14]: print("     ", l)

main(sys.argv[1:])
