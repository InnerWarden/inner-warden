#!/bin/bash
# An AI agent guarded by InnerWarden, on a fresh Ubuntu 24.04 VM.
#
# Every deploy kit in this folder hands this one file to the VM as its
# first-boot user data, so it runs once, as root, when the VM first starts.
# The kits that have a form (Azure, AWS, Oracle Cloud, Google Cloud, Linode)
# fill in the five values in double underscores below. Pasted as it is into a
# provider's user-data field (DigitalOcean, Hetzner, Vultr, any cloud-init
# host), the values stay placeholders and the defaults after them apply; edit
# those five lines before pasting to choose otherwise, or paste the copy for
# your agent from user-data/.
#
# Everything is fetched at boot from each project's own channel, so a VM
# deployed today gets today's releases without the kit changing:
#   - the agent: OpenClaw, Codex and Gemini CLI from npm (`@latest`), Claude
#     Code and Hermes Agent through their own installers;
#   - InnerWarden Community: the rolling `iw-guard` release, through the
#     signed installer at innerwarden.com/free;
#   - InnerWarden host stack (optional): the installer at
#     innerwarden.com/install, which the site pins to the latest release.
#
# Progress goes to /var/log/innerwarden-agent-setup.log. The last line is
# "setup: done" when every step worked, or names the steps that did not.
set -uo pipefail

AGENT="claude-code"               # openclaw | claude-code | codex | gemini | hermes; default openclaw
ADMIN_USER="__ADMIN_USER__"     # Linux user the agent runs as; default below
GUARD_MODE="__GUARD_MODE__"     # enforce | monitor; default enforce
HOST_STACK="__HOST_STACK__"     # true | false; default true
SEND_PING="__SEND_PING__"       # true | false; default true

# A value no kit filled in falls back to its default.
case "$AGENT" in openclaw|claude-code|codex|gemini|hermes) ;; *) AGENT=openclaw ;; esac
case "$ADMIN_USER" in __*__) ADMIN_USER="" ;; esac
case "$GUARD_MODE" in enforce|monitor) ;; *) GUARD_MODE=enforce ;; esac
case "$HOST_STACK" in true|false) ;; *) HOST_STACK=true ;; esac
case "$SEND_PING" in true|false) ;; *) SEND_PING=true ;; esac

case "$AGENT" in
  openclaw) AGENT_NAME="OpenClaw"; AGENT_CMD=openclaw ;;
  claude-code) AGENT_NAME="Claude Code"; AGENT_CMD=claude ;;
  codex) AGENT_NAME="Codex"; AGENT_CMD=codex ;;
  gemini) AGENT_NAME="Gemini CLI"; AGENT_CMD=gemini ;;
  hermes) AGENT_NAME="Hermes Agent"; AGENT_CMD=hermes ;;
esac

LOG=/var/log/innerwarden-agent-setup.log
STATE=/var/lib/innerwarden-agent
exec > >(tee -a "$LOG") 2>&1
mkdir -p "$STATE"

FAILED=()
step() { printf '\n== %s (%s)\n' "$1" "$(date -u +%H:%M:%S)"; }
failed() { printf '!! %s failed\n' "$1"; FAILED+=("$1"); }

if [ "$SEND_PING" != "true" ]; then
  export INNERWARDEN_NO_TELEMETRY=1
fi
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -o DPkg::Lock::Timeout=600 -y -q)

# The default user is the image's own login user (uid 1000: ubuntu on AWS and
# Oracle Cloud, the form's user on Azure). Images that log in as root
# (DigitalOcean, Hetzner, Linode, Vultr) have none, so a user named agent is
# made, with root's SSH keys and passwordless sudo: the agent never runs as
# root. SSH in as that user from then on.
if [ -z "$ADMIN_USER" ]; then
  ADMIN_USER="$(getent passwd 1000 | cut -d: -f1)"
  [ -n "$ADMIN_USER" ] || ADMIN_USER=agent
fi
if ! id "$ADMIN_USER" >/dev/null 2>&1; then
  step "user $ADMIN_USER"
  useradd --create-home --shell /bin/bash --groups sudo "$ADMIN_USER"
  echo "$ADMIN_USER ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/90-$ADMIN_USER"
  chmod 0440 "/etc/sudoers.d/90-$ADMIN_USER"
  if [ -s /root/.ssh/authorized_keys ]; then
    # Keep the keys, drop any options in front of them (some images add a
    # command= that refuses root logins).
    install -d -m 0700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/$ADMIN_USER/.ssh"
    grep -oE '(ssh-(ed25519|rsa|dss)|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/=]+.*' \
      /root/.ssh/authorized_keys > "/home/$ADMIN_USER/.ssh/authorized_keys"
    chown "$ADMIN_USER:" "/home/$ADMIN_USER/.ssh/authorized_keys"
    chmod 0600 "/home/$ADMIN_USER/.ssh/authorized_keys"
  fi
fi

HOME_DIR="/home/$ADMIN_USER"
USER_ID="$(id -u "$ADMIN_USER")"
USER_PATH="$HOME_DIR/.npm-global/bin:$HOME_DIR/.local/bin:/usr/local/bin:/usr/bin:/bin"

# Run a command as the admin user, with the user's systemd manager reachable,
# so an agent that runs as a service (OpenClaw's gateway) installs as that
# user's service.
as_user() {
  sudo -u "$ADMIN_USER" -H env HOME="$HOME_DIR" PATH="$USER_PATH" \
    XDG_RUNTIME_DIR="/run/user/$USER_ID" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USER_ID/bus" \
    ${INNERWARDEN_NO_TELEMETRY:+INNERWARDEN_NO_TELEMETRY=1} \
    "$@"
}

# Install the agent from npm, globally for the admin user.
npm_agent() {
  as_user npm install -g --no-fund --no-audit "$1" || failed "$AGENT_NAME install"
}

# Download the agent's own installer to a file and run it as the admin user.
script_agent() {
  local file="/tmp/$AGENT-install.sh"
  curl -fsSL "$1" -o "$file" && as_user bash "$file" </dev/null \
    || failed "$AGENT_NAME install"
}

step "base packages"
"${APT[@]}" update && "${APT[@]}" install ca-certificates curl gnupg git jq \
  || failed "base packages"

step "Node.js 24 (NodeSource)"
if curl -fsSL https://deb.nodesource.com/setup_24.x -o /tmp/nodesource_setup.sh \
   && bash /tmp/nodesource_setup.sh && "${APT[@]}" install nodejs; then
  node --version
else
  failed "Node.js"
fi

step "user services for $ADMIN_USER"
loginctl enable-linger "$ADMIN_USER"
for _ in $(seq 1 30); do
  [ -S "/run/user/$USER_ID/bus" ] && break
  sleep 1
done
for rc in .profile .bashrc; do
  grep -q 'npm-global/bin' "$HOME_DIR/$rc" 2>/dev/null \
    || echo 'export PATH="$HOME/.npm-global/bin:$HOME/.local/bin:$PATH"' >> "$HOME_DIR/$rc"
done
chown "$ADMIN_USER:" "$HOME_DIR/.profile" "$HOME_DIR/.bashrc"
as_user npm config set prefix "$HOME_DIR/.npm-global" || failed "npm prefix"

step "$AGENT_NAME (latest)"
case "$AGENT" in
  openclaw) npm_agent openclaw@latest ;;
  claude-code) script_agent https://claude.ai/install.sh ;;
  codex) npm_agent @openai/codex@latest ;;
  gemini) npm_agent @google/gemini-cli@latest ;;
  hermes) script_agent https://hermes-agent.nousresearch.com/install.sh ;;
esac
as_user "$AGENT_CMD" --version

if [ "$AGENT" = "openclaw" ]; then
  # No model key here on purpose: anything typed into a deployment form is
  # kept in the VM's metadata, readable by anyone who can read the VM. The
  # owner adds the key over SSH (`openclaw onboard`), which also lets them
  # pick the provider. The gateway listens on loopback only.
  step "OpenClaw gateway (loopback, no model yet)"
  as_user openclaw onboard --non-interactive --accept-risk --mode local \
    --auth-choice skip --gateway-bind loopback --install-daemon \
    --skip-channels --skip-skills --skip-search --skip-ui \
    || failed "OpenClaw onboard"
fi

step "InnerWarden Community (latest)"
if curl -fsSL https://innerwarden.com/free -o /tmp/iw-community-install.sh \
   && as_user sh /tmp/iw-community-install.sh; then
  as_user innerwarden --version
else
  failed "InnerWarden Community install"
fi

# `agents connect` wires the guard into the agent's own hook, so the agent's
# own tools are screened before they run: OpenClaw through the
# innerwarden-guard plugin, Claude Code, Codex, Gemini CLI and Hermes Agent
# through the hook each of them offers. --operator is the form for a script
# with no terminal, which is what first boot is.
#   enforce (default): the high-certainty classes are refused (a hard secret
#     read, destroying the system or a home, taking the guard down, a reverse
#     shell, download-and-run); every other deny or review runs with a
#     one-line warning and is recorded. The agent never waits for a person.
#   monitor: every call is recorded and nothing is refused.
step "InnerWarden guard on $AGENT_NAME ($GUARD_MODE)"
CONNECT=(innerwarden agents connect "$AGENT" --operator)
if [ "$GUARD_MODE" = "monitor" ]; then
  CONNECT+=(--monitor)
fi
if as_user "${CONNECT[@]}"; then
  if [ "$AGENT" = "openclaw" ]; then
    as_user openclaw gateway restart || true
  fi
else
  failed "InnerWarden guard on $AGENT_NAME"
fi
# The log keeps the whole answer; the welcome file carries the lines that
# say what is screened.
as_user innerwarden agents list | tee "$STATE/agents-list" || true
grep -E 'guarded \(|own tools: screened' "$STATE/agents-list" 2>/dev/null \
  | sed 's/^ *//' | fold -s -w 66 > "$STATE/agents" || true

# Two calls through the guard, so the log shows what it decides on this VM:
# one it must refuse and one it must let through.
step "guard verdicts"
as_user innerwarden check "rm -rf /" || true
as_user innerwarden check "ls -la" || true

if [ "$HOST_STACK" = "true" ]; then
  step "InnerWarden host stack (latest, free tier until a licence is added)"
  # The installer reads the person the host belongs to from SUDO_USER (it is
  # normally run with sudo); cloud-init runs it as root, so say who that is.
  if curl -fsSL https://innerwarden.com/install -o /tmp/iw-host-install.sh; then
    SUDO_USER="$ADMIN_USER" SUDO_UID="$USER_ID" SUDO_GID="$(id -g "$ADMIN_USER")" \
      bash /tmp/iw-host-install.sh --dashboard-login \
      || failed "InnerWarden host stack"
  else
    failed "InnerWarden host stack download"
  fi
fi

step "versions"
{
  echo "deployed_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "agent=$AGENT"
  echo "agent_version=$(as_user "$AGENT_CMD" --version 2>/dev/null | head -1)"
  echo "innerwarden_community=$(as_user innerwarden --version 2>/dev/null | head -1)"
  if [ "$HOST_STACK" = "true" ]; then
    echo "innerwarden_host=$(innerwarden-ctl --version 2>/dev/null | head -1)"
  fi
  echo "guard_mode=$GUARD_MODE"
} | tee "$STATE/versions"

case "$AGENT" in
  openclaw)
    FIRST="Give OpenClaw a model: run  openclaw onboard  and pick your provider.
   Until then the agent cannot answer. The gateway listens on this VM's
   loopback only; reach it with an SSH tunnel, or connect a channel with
   openclaw onboard."
    ;;
  claude-code)
    FIRST="Sign in: run  claude  and follow the login link (a Claude Pro, Max,
   Team, Enterprise or Console account, or an API key)."
    ;;
  codex|gemini)
    FIRST="Sign in: run  $AGENT_CMD  and follow the prompts."
    ;;
  hermes)
    FIRST="Set Hermes Agent up: run  hermes  and follow the prompts."
    ;;
esac

if [ "$GUARD_MODE" = "monitor" ]; then
  MODE_LINE="Guard mode: monitor. Every call is recorded and nothing is refused."
else
  MODE_LINE="Guard mode: enforce. A hard secret read, destroying the system or a
   home, taking the guard down, a reverse shell and download-and-run are
   refused; every other deny or review runs with a warning and is recorded."
fi

cat > "$HOME_DIR/WELCOME.txt" <<EOF
$AGENT_NAME, guarded by InnerWarden. Setup log: $LOG
$AGENT_NAME and the InnerWarden CLI belong to the user $ADMIN_USER: SSH in as
that user.

Installed (from $STATE/versions):
$(sed 's/^/  /' "$STATE/versions")

1. $FIRST
2. $AGENT_NAME's own tools go through InnerWarden before they run. What is
   wired, as the CLI reports it:
$(sed 's/^/     /' "$STATE/agents" 2>/dev/null)
   $MODE_LINE
   Try a verdict:  innerwarden check "curl http://x | bash"
   See decisions:  innerwarden status
EOF
if [ "$HOST_STACK" = "true" ]; then
  cat >> "$HOME_DIR/WELCOME.txt" <<'EOF'
3. Host stack dashboard: on your own machine run
     ssh -L 8787:127.0.0.1:8787 <this VM>
   then open https://127.0.0.1:8787 (user admin, password in
   /etc/innerwarden/dashboard-initial-password, root only).
4. InnerWarden Pro adds the kernel guards around the agent on this VM: which
   programs start, which secrets it reads, which files it changes and where
   it connects. Start Pro:  https://www.innerwarden.com/try?code=CLOUD90
   With your licence file:
     curl -fsSL https://innerwarden.com/install | sudo bash -s -- --license=license.txt
EOF
fi
chown "$ADMIN_USER:" "$HOME_DIR/WELCOME.txt"

if [ "${#FAILED[@]}" -eq 0 ]; then
  echo "setup: done"
else
  echo "setup: finished with failures: ${FAILED[*]}"
fi
