# Scripts to paste as user data

One file per agent: [`../setup.sh`](../setup.sh) with the agent already
chosen. Paste the whole file into your provider's user-data or cloud-init
field when you create an Ubuntu 24.04 VM. The other defaults are guard mode
`enforce`, the host stack on and the install ping on; edit those lines near
the top before pasting to change them.

| Agent | File |
|---|---|
| OpenClaw | [`openclaw.sh`](openclaw.sh) |
| Claude Code | [`claude-code.sh`](claude-code.sh) |
| Codex | [`codex.sh`](codex.sh) |
| Gemini CLI | [`gemini.sh`](gemini.sh) |
| Hermes Agent | [`hermes.sh`](hermes.sh) |

They are built by `python3 deploy/build.py`; edit `../setup.sh`, not these.
What happens next is in [`../README.md`](../README.md).
