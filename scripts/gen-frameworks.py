#!/usr/bin/env python3
"""Generate the frameworks table the guard labels its verdicts with.

Reads two pinned sources, both Apache-2.0:

* MITRE ATLAS data, release v2026.10 (`dist/v6/ATLAS-2026.10.yaml`):
  techniques, their tactics, their ATT&CK reference, sub-techniques;
* the CoSAI Risk Map at a fixed commit (`risk-map/yaml`): risks and the
  ATLAS techniques and OWASP LLM entries each names, controls and the
  risks each mitigates, the personas that own a control, and the NIST AI
  RMF subcategories a control maps to.

The join: an ATLAS technique -> the CoSAI risks that name it (a
sub-technique no risk names takes its parent's, and says so) -> the CoSAI
controls that mitigate those risks -> the NIST AI RMF subcategories those
controls map to. Nothing is added that the sources do not say: a technique
with no risk, or whose controls map to no NIST subcategory, has none.

Writes `crates/agent-guard/src/frameworks/data.json` with the sha256 of
this script and of each source, so a test can tell the table was made by
this script from these sources.

Usage:
  scripts/gen-frameworks.py --fetch DIR   download the pinned sources into
                                          DIR (checked by sha256), then
                                          generate
  scripts/gen-frameworks.py --from DIR    generate from sources already in
                                          DIR
  scripts/gen-frameworks.py --check ...   as either, but fail when the
                                          table in the tree differs instead
                                          of writing it

Changing a pinned source is a pull request of its own.
"""

import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "crates", "agent-guard", "src", "frameworks", "data.json")

SOURCES = {
    "atlas": {
        "name": "MITRE ATLAS data",
        "release": "v2026.10",
        "url": "https://github.com/mitre-atlas/atlas-data/archive/refs/tags/v2026.10.tar.gz",
        "sha256": "06fcda49ecda61a9d3ee8eb8ec92e3c5dd5df88703b24eebbd715c1e2695039f",
        "licence": "Apache-2.0",
        "file": "dist/v6/ATLAS-2026.10.yaml",
        "file_sha256": "ac41ee9f99a47084ba5fdfc77ae83a28687e12390240fffeb37df7914ffe142d",
    },
    "cosai": {
        "name": "CoSAI Risk Map",
        "commit": "622605a13fafaa2784acbdbe3f8d23ee22da4be7",
        "url": "https://github.com/cosai-oasis/secure-ai-tooling/archive/622605a13fafaa2784acbdbe3f8d23ee22da4be7.tar.gz",
        "sha256": "9dd5f7ec005471b0729b3c89eb5be8b2c5c32d373504625c5f6ecb79f4c333eb",
        "licence": "Apache-2.0",
        "dir": "risk-map/yaml",
    },
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fetch(dest):
    """Download each pinned tarball into `dest`, check it, unpack it."""
    os.makedirs(dest, exist_ok=True)
    for key, src in SOURCES.items():
        with urllib.request.urlopen(src["url"], timeout=120) as resp:
            data = resp.read()
        got = sha256(data)
        if got != src["sha256"]:
            sys.exit(f"{key}: sha256 {got}, pinned {src['sha256']}")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            tar.extractall(os.path.join(dest, key), filter="data")


def source_root(base, key):
    """The one top folder a GitHub tarball unpacks to."""
    folder = os.path.join(base, key)
    (top,) = [d for d in os.listdir(folder) if os.path.isdir(os.path.join(folder, d))]
    return os.path.join(folder, top)


def bare(ref):
    """`AML.T0051@5.0.1` -> `AML.T0051`; `MAP-3.4@1.0` -> `MAP-3.4`."""
    return str(ref).split("@", 1)[0]


def nist_label(ref):
    """`MAP-3.4` -> `MAP 3.4`, as NIST writes a subcategory."""
    return ref.replace("-", " ", 1)


def load(base):
    atlas_root = source_root(base, "atlas")
    atlas_path = os.path.join(atlas_root, SOURCES["atlas"]["file"])
    raw = open(atlas_path, "rb").read()
    if sha256(raw) != SOURCES["atlas"]["file_sha256"]:
        sys.exit(f"ATLAS file sha256 {sha256(raw)}, pinned {SOURCES['atlas']['file_sha256']}")
    atlas = yaml.safe_load(raw)
    cosai_dir = os.path.join(source_root(base, "cosai"), SOURCES["cosai"]["dir"])
    changelog = open(os.path.join(atlas_root, "CHANGELOG.md"), encoding="utf-8").read()
    risks = yaml.safe_load(open(os.path.join(cosai_dir, "risks.yaml")))["risks"]
    controls = yaml.safe_load(open(os.path.join(cosai_dir, "controls.yaml")))["controls"]
    personas = yaml.safe_load(open(os.path.join(cosai_dir, "personas.yaml")))["personas"]
    return atlas, moves(changelog), risks, controls, personas


def moves(changelog):
    """The techniques ATLAS says it moved, old id -> new id, read from its
    own CHANGELOG: a line `[Name](/techniques/NEW)` followed by
    `moved from "Old name" (OLD)`. A rule written against the old id still
    resolves, to the technique that holds it now."""
    import re

    moved = {}
    current = None
    for line in changelog.splitlines():
        link = re.search(r"\(/techniques/(AML\.T\d{4}(?:\.\d{3})?)\)", line)
        if link:
            current = link.group(1)
            continue
        old = re.search(r'moved from ".*" \((AML\.T\d{4}(?:\.\d{3})?)\)', line)
        if old and current:
            moved.setdefault(old.group(1), current)
    return dict(sorted(moved.items()))


def build(atlas, moved, risks, controls, personas):
    tactics = {tid: t["name"] for tid, t in atlas["tactics"].items()}
    techniques = atlas["techniques"]
    parent = {}
    achieves = {}
    for edges in atlas["relationships"].values():
        for kind, items in edges.items():
            for rel in items:
                if kind == "specializes":
                    parent[rel["source"]] = rel["target"]
                elif kind == "achieves" and rel["source"] in techniques:
                    achieves.setdefault(rel["source"], set()).add(rel["target"])

    risk_title = {r["id"]: r["title"] for r in risks}
    risks_of = {}
    owasp_of_risk = {}
    for r in risks:
        maps = r.get("mappings") or {}
        for ref in maps.get("mitre-atlas") or []:
            # Written against ATLAS 5.0.1: a technique ATLAS moved since is
            # the one that holds it now.
            tid = bare(ref)
            risks_of.setdefault(moved.get(tid, tid), set()).add(r["id"])
        owasp_of_risk[r["id"]] = sorted(bare(x) for x in maps.get("owasp-top10-llm") or [])
    persona_title = {p["id"]: p["title"] for p in personas}
    controls_of_risk = {}
    control_out = {}
    for c in controls:
        for rid in c.get("risks") or []:
            controls_of_risk.setdefault(rid, set()).add(c["id"])
        control_out[c["id"]] = {
            "name": c["title"],
            "owners": [persona_title[p] for p in c.get("personas") or [] if p in persona_title],
            "nist_ai_rmf": sorted(
                nist_label(bare(x)) for x in (c.get("mappings") or {}).get("nist-ai-rmf") or []
            ),
        }

    out_techniques = {}
    attack_to_atlas = {}
    for tid in sorted(techniques):
        t = techniques[tid]
        own_tactics = achieves.get(tid) or achieves.get(parent.get(tid), set())
        attack = []
        ref = t.get("attack-reference")
        if isinstance(ref, dict) and ref.get("id"):
            attack.append(ref["id"])
        rids = risks_of.get(tid, set())
        via_parent = False
        if not rids and tid in parent:
            rids = risks_of.get(parent[tid], set())
            via_parent = bool(rids)
        cids = sorted(set().union(*[controls_of_risk.get(r, set()) for r in rids]) if rids else [])
        nist = sorted({n for c in cids for n in control_out[c]["nist_ai_rmf"]})
        owasp = sorted({o for r in rids for o in owasp_of_risk.get(r, [])})
        entry = {"name": t["name"], "tactics": sorted(own_tactics)}
        if tid in parent:
            entry["parent"] = parent[tid]
        if attack:
            entry["attack"] = attack
        if rids:
            entry["cosai_risks"] = sorted(rids)
            if via_parent:
                entry["cosai_via_parent"] = True
        if cids:
            entry["cosai_controls"] = cids
        if nist:
            entry["nist_ai_rmf"] = nist
        if owasp:
            entry["owasp_llm"] = owasp
        out_techniques[tid] = entry
        for a in attack:
            attack_to_atlas.setdefault(a, []).append(tid)

    used_controls = sorted({c for t in out_techniques.values() for c in t.get("cosai_controls", [])})
    used_risks = sorted({r for t in out_techniques.values() for r in t.get("cosai_risks", [])})
    return {
        "tactics": dict(sorted(tactics.items())),
        "techniques": out_techniques,
        "cosai_risks": {r: risk_title[r] for r in used_risks},
        "cosai_controls": {c: control_out[c] for c in used_controls},
        "attack_to_atlas": dict(sorted(attack_to_atlas.items())),
        "moved": {old: new for old, new in moved.items() if old not in out_techniques and new in out_techniques},
    }


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--fetch", metavar="DIR")
    g.add_argument("--from", dest="src", metavar="DIR")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    base = args.fetch or args.src
    if args.fetch:
        fetch(base)
    table = build(*load(base))
    me = open(os.path.abspath(__file__), "rb").read()
    doc = {
        "generated_by": "scripts/gen-frameworks.py",
        "generator_sha256": sha256(me),
        "sources": SOURCES,
        **table,
    }
    text = json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=False) + "\n"
    if args.check:
        current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if current != text:
            sys.exit(f"{OUT} differs from what the script generates; run it without --check")
        print("frameworks table matches the script and its sources")
        return
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {OUT}: {len(table['techniques'])} techniques, "
          f"{len(table['cosai_controls'])} controls")


if __name__ == "__main__":
    main()
