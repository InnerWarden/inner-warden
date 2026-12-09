#!/usr/bin/env python3
"""Build the deploy kits that carry setup.sh inside them.

Every kit in deploy/ runs the same first-boot script, setup.sh, and every kit
asks which agent to install. A kit cannot read setup.sh from beside it at
deploy time, and a link cannot always say which agent, so the published files
are built:

  azure/azuredeploy.json -> azure/<agent>.json per agent      (Deploy to Azure)
  setup.sh               -> user-data/<agent>.sh              (to paste)

The per-agent copies differ from the base only in the agent the form starts
on (and the VM name that follows from it). Azure's azuredeploy.json itself is
built by `az bicep build` (see azure/README.md); this script checks that it
carries the current setup.sh.

    python3 deploy/build.py           # rebuild
    python3 deploy/build.py --check   # exit 1 if a built file is stale
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETUP = (HERE / "setup.sh").read_text()
AGENTS = ["openclaw", "claude-code", "codex", "gemini", "hermes"]
DEFAULT_AGENT = "openclaw"

def _swap_default(text: str, old: str, new: str, path: str) -> str:
    if text.count(old) != 1:
        sys.exit(f"{path}: expected exactly one {old!r}")
    return text.replace(old, new)


def azure() -> dict:
    base = json.loads((HERE / "azure/azuredeploy.json").read_text())
    out = {}
    for agent in AGENTS:
        variant = json.loads(json.dumps(base))
        variant["parameters"]["agent"]["defaultValue"] = agent
        out[f"azure/{agent}.json"] = (json.dumps(variant, indent=2) + "\n").encode()
    return out


def user_data() -> dict:
    out = {}
    for agent in AGENTS:
        script = _swap_default(SETUP, '"__AGENT__"', f'"{agent}"', "setup.sh")
        out[f"user-data/{agent}.sh"] = script.encode()
    return out


def azure_is_current() -> bool:
    built = json.loads((HERE / "azure/azuredeploy.json").read_text())
    return built["variables"].get("$fxv#0") == SETUP


def main() -> int:
    check = "--check" in sys.argv[1:]
    outputs = {**azure(), **user_data()}
    stale = [p for p, data in outputs.items()
             if not (HERE / p).exists() or (HERE / p).read_bytes() != data]
    if not azure_is_current():
        stale.append("azure/azuredeploy.json (run: az bicep build --file deploy/azure/main.bicep "
                     "--outfile deploy/azure/azuredeploy.json, then this script again)")
    if check:
        for p in stale:
            print(f"stale: deploy/{p}")
        return 1 if stale else 0
    for p, data in outputs.items():
        (HERE / p).parent.mkdir(exist_ok=True)
        (HERE / p).write_bytes(data)
        print(f"built: deploy/{p}")
    for p in stale:
        if p.startswith("azure/azuredeploy.json"):
            print(f"stale: deploy/{p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
