#!/usr/bin/env python3
"""Count what the guard's rules map to, for the site and the release notes.

Reads the rules in `rules/` (the ATLAS techniques each ATR rule names), the
guard's own rules mapped by hand (`BUILTIN` in
`crates/agent-guard/src/frameworks/mod.rs`) and the generated table
(`crates/agent-guard/src/frameworks/data.json`), and prints:

* how many rules map to each NIST AI RMF function (GOVERN, MAP, MEASURE,
  MANAGE) and subcategory;
* how many rules name each ATLAS technique (an id ATLAS moved counts where
  it is now);
* how many rules name a technique and resolve to no NIST subcategory.

Writes `crates/agent-guard/src/frameworks/pending-nist.txt`: the ATR rules
that name an ATLAS technique and resolve to no NIST subcategory. A test
holds that list to the table. `--check` fails instead of writing when the
list differs.
"""

import collections
import glob
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FW = os.path.join(ROOT, "crates", "agent-guard", "src", "frameworks")
TECH = re.compile(r"AML\.T\d{4}(?:\.\d{3})?")


def code_of(ref):
    return str(ref).split(" - ", 1)[0].strip()


def main():
    check = "--check" in sys.argv[1:]
    table = json.load(open(os.path.join(FW, "data.json"), encoding="utf-8"))
    techniques, moved = table["techniques"], table["moved"]

    def resolve(tid):
        tid = code_of(tid)
        if tid not in techniques and tid in moved:
            tid = moved[tid]
        return tid if tid in techniques else None

    rules = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "rules", "**", "*.yaml"), recursive=True)):
        doc = yaml.safe_load(open(path, encoding="utf-8"))
        if not isinstance(doc, dict) or "id" not in doc:
            continue
        refs = (doc.get("references") or {}).get("mitre_atlas") or []
        rules[doc["id"]] = [t for t in (resolve(r) for r in refs) if t]
    src = open(os.path.join(FW, "mod.rs"), encoding="utf-8").read()
    builtin = src.split("pub const BUILTIN", 1)[1].split("pub const UNMAPPED_BUILTIN", 1)[0]
    for rule, ids in re.findall(r'\(\s*"(AG-[A-Z0-9-]+)",\s*&\[([^\]]*)\]', builtin):
        rules[rule] = [t for t in (resolve(x) for x in TECH.findall(ids)) if t]

    by_function = collections.Counter()
    by_subcategory = collections.Counter()
    by_technique = collections.Counter()
    pending = []
    mapped = 0
    for rule, tids in sorted(rules.items()):
        if not tids:
            continue
        mapped += 1
        for t in sorted(set(tids)):
            by_technique[t] += 1
        nist = sorted({n for t in tids for n in techniques[t].get("nist_ai_rmf", [])})
        if not nist:
            if not rule.startswith("AG-"):
                pending.append(rule)
            continue
        for n in nist:
            by_subcategory[n] += 1
        for f in sorted({n.split(" ", 1)[0] for n in nist}):
            by_function[f] += 1

    print(f"rules naming an ATLAS technique: {mapped} (ATR and the guard's own)")
    print(f"rules resolving to no NIST AI RMF subcategory: {mapped - sum(1 for r, t in rules.items() if t and any(techniques[x].get('nist_ai_rmf') for x in t))}")
    print("rules per NIST AI RMF function:")
    for f in ("GOVERN", "MAP", "MEASURE", "MANAGE"):
        print(f"  {f}: {by_function.get(f, 0)}")
    print("rules per NIST AI RMF subcategory:")
    for n, c in sorted(by_subcategory.items()):
        print(f"  {n}: {c}")
    print("rules per ATLAS technique:")
    for t, c in sorted(by_technique.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {t} {techniques[t]['name']}: {c}")

    text = (
        "# ATR rules that name an ATLAS technique and resolve to no NIST AI RMF\n"
        "# subcategory: the pinned CoSAI Risk Map gives none for their techniques.\n"
        "# Written by scripts/frameworks-counts.py; a test holds it to the table.\n"
        + "".join(f"{r}\n" for r in pending)
    )
    out = os.path.join(FW, "pending-nist.txt")
    if check:
        if open(out, encoding="utf-8").read() != text:
            sys.exit(f"{out} differs; run scripts/frameworks-counts.py")
        return
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)


if __name__ == "__main__":
    main()
