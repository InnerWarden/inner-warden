# An AI agent guarded by InnerWarden, on Azure

One click creates an Ubuntu 24.04 VM **in your own Azure subscription** with
the latest release of the agent you pick and the latest InnerWarden already
wired together. You sign in to Azure, fill in the form (an SSH public key is
the only required field), and pay Azure for the VM, its disk and its public IP
at your subscription's rates. InnerWarden sees nothing of your account.

| Agent | Button |
|---|---|
| OpenClaw | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FInnerWarden%2Finner-warden%2Fmain%2Fdeploy%2Fazure%2Fopenclaw.json) |
| Claude Code | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FInnerWarden%2Finner-warden%2Fmain%2Fdeploy%2Fazure%2Fclaude-code.json) |
| Codex | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FInnerWarden%2Finner-warden%2Fmain%2Fdeploy%2Fazure%2Fcodex.json) |
| Gemini CLI | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FInnerWarden%2Finner-warden%2Fmain%2Fdeploy%2Fazure%2Fgemini.json) |
| Hermes Agent | [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FInnerWarden%2Finner-warden%2Fmain%2Fdeploy%2Fazure%2Fhermes.json) |

Each button opens the same template with its agent already chosen; the form
still lets you change it. What InnerWarden screens for each agent is in
[`../README.md`](../README.md).

## After the deployment

Setup runs for two to five minutes after the VM starts, by agent. Then:

```bash
ssh <adminUsername>@<publicIp>
```

```bash
cat ~/WELCOME.txt
```

`~/WELCOME.txt` lists the versions installed, what InnerWarden covers for
this agent, and the next steps. The full setup log is
`/var/log/innerwarden-agent-setup.log`; its last line is `setup: done`, or
names the steps that failed.

## The form

| Field | Default | What it does |
|---|---|---|
| `agent` | the button's | `openclaw`, `claude-code`, `codex`, `gemini` or `hermes`. |
| `sshPublicKey` | (required) | Your public key. Password login is disabled. |
| `sshSourceAddress` | `*` | Who may reach port 22. Your own IP (`203.0.113.7/32`) is safer. Nothing else is opened. |
| `adminUsername` | `azureuser` | The user the agent and the InnerWarden CLI are installed for. |
| `vmName` | `<agent>-guarded` | Also names the network resources. |
| `vmSize` | `Standard_D2as_v5` | 2 vCPU, 8 GB. If Azure says it is not available, pick another 2 vCPU size, such as `Standard_B2s`, `Standard_D2s_v5` or `Standard_E2as_v7`. |
| `guardMode` | `enforce` | `enforce` or `monitor`. Change it later in your own terminal, with `innerwarden enforce` or `innerwarden dry-run`. |
| `installHostStack` | `true` | Also install the host stack. |
| `sendInstallPing` | `true` | Let the InnerWarden installers send one anonymous install ping (version, OS, CPU arch). |

## Adding InnerWarden Pro

With the licence file from your purchase email on the VM:

```bash
curl -fsSL https://innerwarden.com/install | sudo bash -s -- --license=license.txt
```

Pro is paid and source-available, not open source:
<https://www.innerwarden.com/pricing>.

## For maintainers

`azuredeploy.json` is built from `main.bicep`, which embeds `../setup.sh`,
the first-boot script every kit in `deploy/` shares. The copy per agent
(`<agent>.json`) is built from it:

```bash
az bicep build --file main.bicep --outfile azuredeploy.json
python3 ../build.py
```

`python3 deploy/build.py --check` says when one is stale. The buttons read
from `main`, so a change reaches them only once merged.
