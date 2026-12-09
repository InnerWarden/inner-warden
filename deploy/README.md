# An AI agent guarded by InnerWarden, in your own cloud

Each kit here creates one Ubuntu 24.04 VM **in your own cloud account** and,
at first boot, installs the latest release of the AI agent you pick and the
latest InnerWarden, already wired together. You pay your provider for the VM
at your account's rates. InnerWarden sees nothing of your account.

## The agents

InnerWarden Community wires its guard into the hook each agent offers, so the
agent's own tools are screened before they run. On a fresh VM:

| Agent | `AGENT` | What is screened, before it runs |
|---|---|---|
| OpenClaw | `openclaw` (default) | Its own tools (`exec`, `process`, `write`, `edit`, `apply_patch`), through the `innerwarden-guard` plugin. |
| Claude Code | `claude-code` | Its shell commands, its changes to privileged files (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`) and its reads of secrets (`Read`, `Grep`, `Glob`), through its `PreToolUse` hook. |
| Codex | `codex` | Its shell commands and its `apply_patch` changes to privileged files, through its `PreToolUse` hook. |
| Gemini CLI | `gemini` | Its shell commands, its changes to privileged files and its reads of secrets, through its `BeforeTool` hook. |
| Hermes Agent | `hermes` | Its `terminal` commands, its `execute_code` runs, its changes to privileged files and its reads of secrets, through its `pre_tool_call` hook. |

`innerwarden status` on the VM says what is judged before it runs, and
`~/WELCOME.txt` carries what is wired.

For every agent, the host stack (on by default) records what runs on the VM,
and InnerWarden Pro adds the kernel guards on Linux around the agent: which
programs start, which secrets it reads, which files it changes and where it
connects. Pro is paid and source-available, not open source:
<https://www.innerwarden.com/pricing>.

## Where it runs

| Where | How | Kit |
|---|---|---|
| Microsoft Azure | Deploy to Azure button: a form in the portal, in your own subscription | [`azure/`](azure/) |
| Any cloud with cloud-init | Paste the script as the VM's user data, on Ubuntu 24.04 | [`user-data/`](user-data/) |

The script to paste is [`user-data/<agent>.sh`](user-data/): the same
[`setup.sh`](setup.sh) with the agent already chosen.

Both were run end to end with Community 1.6.19: the Azure kit for each of
the five agents, and the pasted script on a plain Ubuntu 24.04 VM.

## What every VM gets

- The agent's latest release, installed as a normal user, never as root.
- **InnerWarden Community** (free, Apache-2.0), the rolling release, connected
  to the agent as the table above says, in `enforce` (the default): the
  high-certainty classes are refused (a hard secret read, destroying the
  system or a home, taking the guard down, a reverse shell, download-and-run)
  and every other call runs with a warning, recorded, so the agent never
  waits for a person. In `monitor` every call is recorded and nothing is
  refused.
- **InnerWarden host stack** (optional, on by default): the sensor, the agent
  and the dashboard, in the free tier.
- Only port 22 opened. OpenClaw's gateway and the dashboard listen on
  loopback.

Versions are not baked into any kit: the VM fetches each project's current
release when it first boots, so a deployment today gets today's releases.

## After the deployment

Setup runs for a few minutes after the VM starts (two to five on a 2 vCPU
Azure VM, by agent). SSH in, then:

```bash
cat ~/WELCOME.txt
```

It lists the versions installed, what InnerWarden covers for this agent, and
the next steps. The first is giving the agent a model or signing in. No kit
asks for a model key, because what is typed into a provider's form or user
data is kept in the VM's metadata, readable by anyone who can read the VM.

The full setup log is `/var/log/innerwarden-agent-setup.log`; its last line
is `setup: done`, or names the steps that failed.

The SSH user is the image's own login user (`azureuser` or the name you chose
on Azure, `ubuntu` on most Ubuntu cloud images). On an image that logs in as
root, setup makes a user named `agent` with passwordless sudo and root's SSH
keys, so the agent never runs as root and `ssh agent@<ip>` works with the key
you gave the provider.

## What stays yours

- The model and its key: you pick the provider and sign in over SSH.
- Access: the agent's gateway and the dashboard listen on loopback, and you
  reach them over SSH.
- The VM: one agent on one VM in your account, with patching, backups and
  access rules under your control.

## For maintainers

[`setup.sh`](setup.sh) is the one first-boot script; every kit runs it. The
files that carry it, or a copy per agent, are built from it:

```bash
az bicep build --file deploy/azure/main.bicep --outfile deploy/azure/azuredeploy.json
python3 deploy/build.py          # azure/<agent>.json, user-data/
python3 deploy/build.py --check  # exit 1 if one is stale
```

The buttons read from `main`, so a change reaches them only once merged.
