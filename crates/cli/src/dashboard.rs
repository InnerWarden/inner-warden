//! `innerwarden dashboard` - a tiny local web UI over Community visibility.
//!
//! The UI is the canonical React app from `crates/dashboard-kit/web`, built to
//! static files and EMBEDDED by `innerwarden-dashboard-kit`, so there is no external file to ship and
//! nothing to install: `innerwarden dashboard` serves it on loopback and the browser
//! holds the UI (the process itself stays tiny). All the data logic lives in the
//! shared `innerwarden-graph` crate (`overview`, the graph model) which is fully
//! tested; this file is the thin HTTP adapter (routing + static serving) plus pure
//! helpers. HTTP handlers are read-only. When the operator explicitly enables
//! monitor-only agent discovery, an independent dashboard-owned worker may update
//! reviewed agent configs; it never runs as a side effect of a request.

use serde::Serialize;

/// Where the local dashboard binds. `status` probes THIS, not the serve port:
/// they were both named DEFAULT_BIND and disagreed.
pub(crate) const DEFAULT_BIND: &str = "127.0.0.1:8788";
const AGENT_REFRESH_SECS: u64 = 30;
const TOKEN_REFRESH_SECS: u64 = 300;
/// How often the background worker runs the checks a jail needs again.
const JAIL_CHECK_SECS: u64 = 600;

/// Map a request URL to the embedded asset path: `/` (and any unknown route) →
/// `index.html` (single-page app), otherwise the leading slash is stripped. Pure.
pub fn asset_path(url: &str) -> String {
    let path = url.split('?').next().unwrap_or("/").trim_start_matches('/');
    if path.is_empty() {
        "index.html".to_string()
    } else {
        path.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardrailStatus {
    /// `not_configured` | `monitor` | `enforce` | `mixed` | `partial` | `unknown`.
    pub mode: String,
    /// Count of detected agent configurations that are currently wired through
    /// InnerWarden. We intentionally do not claim a live connection.
    pub guarded_agents: usize,
}

#[derive(Serialize)]
struct DashboardMeta<'a> {
    /// The version this process is EXECUTING, which after an in-place upgrade
    /// is not necessarily the one installed on disk. See `update_pending`.
    version: &'a str,
    exposed: bool,
    edition: &'a str,
    guardrail: &'a GuardrailStatus,
    /// True when the binary at this process's own path has been replaced since
    /// it started, so `version` above is the truth about this process and not
    /// about the installation.
    ///
    /// Omitted entirely when nothing is pending, so an ordinary payload is
    /// unchanged and no reader has to learn a new field to keep working.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    update_pending: bool,
    /// The sentence to show a reader when `update_pending` is set. Carried in
    /// the payload rather than written into the frontend so the wording stays
    /// with the condition that produces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    update_note: Option<&'a str>,
    /// True when the paid Active Defence host stack is installed on this
    /// machine, so the Overview can stop offering the operator something they
    /// already have. See `upsell_io::active_defence_installed`.
    ///
    /// INSTALLED, not ARMED, and the frontend must keep that distinction: this
    /// dashboard runs unprivileged and cannot read `LSM_POLICY`, so it has no
    /// standing to say anything is being enforced.
    ///
    /// Omitted when false, so a host without Active Defence sends the payload
    /// it always sent and no existing reader has to learn a field.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    active_defence_installed: bool,
    /// The host install named by its licence, from the same read the CLI
    /// names it by (`upsell_io::HostInstall`): `pro` where a licence file is,
    /// `free_tier` where none is, `unknown` where that could not be read. The
    /// page says InnerWarden Pro only for `pro`.
    ///
    /// Omitted with `active_defence_installed`, so a host without the host
    /// install sends the payload it always sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    host_install: Option<&'static str>,
}

/// `/api/agents` contract version. Version 2 distinguishes executable presence
/// from non-authorizing discovery evidence and exposes the precise evidence
/// names instead of the former aggregate installation marker.
const AGENTS_SCHEMA_VERSION: u8 = 2;

#[derive(Serialize)]
struct AgentsPayload {
    schema_version: u8,
    generated_at_ms: u64,
    availability: &'static str,
    discovery_limited: bool,
    auto_connect: AutoConnectView,
    agents: Vec<AgentView>,
    /// A profiles file is there and cannot be used. Absent otherwise, so a
    /// host without one sends the payload it always sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    profiles_file: Option<crate::dashboard_identity::ProfilesFileView>,
}

#[derive(Serialize)]
struct AutoConnectView {
    status: &'static str,
    enabled: Option<bool>,
    mode: Option<&'static str>,
    refresh_interval_secs: u64,
    watcher: crate::agent_policy::DashboardReconcilerStatus,
}

#[derive(Serialize)]
struct AgentView {
    id: String,
    display_name: String,
    installed: bool,
    running: Option<bool>,
    detected_by: Vec<&'static str>,
    guardrail: AgentGuardrailView,
    auto_connect_eligible: Option<bool>,
    /// The one command that changes this agent's state, when there is one,
    /// built from the name `agents connect` itself accepts. Absent when the
    /// agent is already refusing, or cannot be connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_step: Option<AgentNextStep>,
    /// For wiring whose decisions do not name this agent (a hook written
    /// before hooks named their agent, or MCP servers wrapped before wrappers
    /// did): the reconnect, in the wiring's own mode, that adds the name. Its
    /// cases do not say it asked until then, and the page says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_step: Option<AgentNextStep>,
    /// What the person decided about this type: `discovered`, `approved` or
    /// `revoked`. These three fields exist only where a profiles file or a
    /// launcher's record does (`agent_decisions_io::dashboard_facts`); with
    /// neither the row is what it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<crate::agent_decisions::ProfileView>,
    /// The `innerwarden agents approve|profile|revoke` commands that apply
    /// to this row now, built by the CLI (the page never builds one).
    #[serde(skip_serializing_if = "Option::is_none")]
    decision_steps: Option<Vec<crate::agent_decisions::DecisionStep>>,
    /// Who made the last lifecycle change and when, and the owner chosen at
    /// approval, as the profiles file has them.
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifecycle_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    /// How far its own word is backed: its worst live instance in a jail
    /// (`host_verified`, `observed`, `declared`), and why. These fields, the
    /// step and the instances exist only where a profiles file or a
    /// launcher's record does (`dashboard_identity`).
    #[serde(skip_serializing_if = "Option::is_none")]
    trust: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_reason: Option<String>,
    /// The command that would back its word further, built by the CLI.
    #[serde(skip_serializing_if = "Option::is_none")]
    confine_step: Option<crate::agent_decisions::DecisionStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instances: Option<Vec<crate::dashboard_identity::LocalInstanceView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    more_instances: Option<usize>,
    /// What its wiring judges before a call runs (`shell_and_privileged_files`,
    /// `shell_only`, `shell_mcp_and_reads` or `mcp_server_calls`) and the sentence `status` prints
    /// for it. Only for an agent connected in one mode; absent when its
    /// settings cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    judges: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    judges_line: Option<String>,
    /// A connected hook agent whose shell commands are screened while a
    /// file-tool, read-tool or result hook runs a program that is gone: the
    /// sentence `status` prints for it and the command that fixes it. While
    /// present, `judges` is absent: it reads the hooks' text alone and would
    /// say the file changes are judged.
    #[serde(skip_serializing_if = "Option::is_none")]
    unscreened: Option<AgentUnscreened>,
    /// How to restart this agent after a step that changes its config, and
    /// why. The person restarts it; the page never says it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    restart: Option<crate::agents_io::RestartWords>,
    /// The steps that switch THIS agent's mode alone, served only for a
    /// mechanism whose switch a test reads back through `agent_mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    mode_steps: Option<AgentModeSteps>,
    /// Its MCP servers by how the proxy reaches them, for an agent screened
    /// through the proxy whose config could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    mcp: Option<innerwarden_agent_guard::mcp_wire::ServerCounts>,
}

/// The tools a connected agent's hooks leave unscreened, as `status` says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AgentUnscreened {
    line: String,
    command: String,
}

/// What `status` says of an agent whose Bash hook runs while another hook
/// of ours runs a program that is gone, from the same shared judgement.
/// `None` when every hook it has can start, or for an MCP agent.
fn agent_unscreened(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> Option<AgentUnscreened> {
    use innerwarden_agent_guard::{agents_ops, hook};
    let sentence = hook::unscreened_hooks_sentence(&agents_ops::unscreened_hooks(home, agent))?;
    Some(AgentUnscreened {
        line: crate::status::partly_unscreened_words(&agent.name, &sentence),
        command: agents_ops::hook_repair_command(home, agent),
    })
}

/// The steps that switch one agent's mode and leave the others as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AgentModeSteps {
    #[serde(skip_serializing_if = "Option::is_none")]
    enforce: Option<AgentNextStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    monitor: Option<AgentNextStep>,
}

/// The step that names an agent whose hook does not, from the hook's own
/// settings (`unnamed_hook_reconnect_flag`), or `None`.
fn identity_step(name: &str, settings: &serde_json::Value) -> Option<AgentNextStep> {
    let flag = innerwarden_agent_guard::hook::unnamed_hook_reconnect_flag(settings)?;
    Some(AgentNextStep {
        label: "To name it in its cases:",
        command: format!("innerwarden agents connect {name}{flag}"),
        line: "Its hook was set up before hooks named their agent, so its cases say \"An agent\". Reconnecting in the same mode adds the name; nothing else changes.",
    })
}

/// The step that names an MCP agent whose proxies do not all record it, from
/// the reconnect flag `mcp_wire::unnamed_reconnect_flag` (or its TOML twin)
/// returned for its configuration.
fn mcp_identity_step(name: &str, flag: &str) -> AgentNextStep {
    AgentNextStep {
        label: "To name it in its cases:",
        command: format!("innerwarden agents connect {name}{flag}"),
        line: "Not every one of its MCP servers carries its name, so the cases those record do not say it asked. Reconnecting in the same mode adds the name; nothing else changes.",
    }
}

/// The identity step for one connected agent, from its own wiring: the
/// hook's settings, or its MCP configuration and `guard_bin`, the CLI its
/// wrappers must already run for a reconnect to change nothing but the name.
/// `None` when that wiring names it, or cannot be read.
fn agent_identity_step(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    guard_bin: &str,
) -> Option<AgentNextStep> {
    let read = |rel: &str| {
        innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &home.join(rel))
            .ok()
            .flatten()
    };
    if agent.hookable {
        return read(".claude/settings.json")
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .and_then(|settings| identity_step(&agent.name, &settings));
    }
    let flag = if let Some(rel) = &agent.mcp_json {
        read(rel)
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .and_then(|config| {
                innerwarden_agent_guard::mcp_wire::unnamed_reconnect_flag(
                    &config,
                    guard_bin,
                    &agent.name,
                )
            })
    } else if let Some(rel) = &agent.mcp_toml {
        read(rel)
            .and_then(|body| std::str::from_utf8(&body).ok()?.parse().ok())
            .and_then(|config| {
                innerwarden_agent_guard::mcp_wire_toml::unnamed_reconnect_flag_toml(
                    &config,
                    guard_bin,
                    &agent.name,
                )
            })
    } else if let Some(rel) = &agent.mcp_yaml {
        read(rel)
            .and_then(|body| innerwarden_agent_guard::mcp_wire_yaml::view_of_bytes(&body))
            .and_then(|config| {
                innerwarden_agent_guard::mcp_wire::unnamed_reconnect_flag(
                    &config,
                    guard_bin,
                    &agent.name,
                )
            })
    } else {
        None
    };
    flag.map(|flag| mcp_identity_step(&agent.name, flag))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AgentNextStep {
    label: &'static str,
    command: String,
    line: &'static str,
}

/// What to run for one agent, from its state and the host's mode.
///
/// Never an enforce for a host the operator keeps in monitor mode without
/// saying so: a new agent joins the others in the mode they already run in.
/// The name is the row's own (`agents connect` matches it exactly), never a
/// product name rebuilt from the display name.
fn agent_next_step(
    name: &str,
    mode: &str,
    setup_support: &str,
    host_mode: &str,
    wired_monitor: bool,
) -> Option<AgentNextStep> {
    if setup_support == "unsupported" {
        return None;
    }
    match mode {
        "not_configured" => {
            // A host with no agent connected yet (or one that cannot be read)
            // starts in monitor mode, as the Overview's Getting started and
            // the agent card both say: `agents connect` alone would enforce.
            let monitor = matches!(host_mode, "monitor" | "not_configured" | "unknown");
            Some(AgentNextStep {
                label: "To put the guard in front of it:",
                command: format!(
                    "innerwarden agents connect {name}{}",
                    if monitor { " --monitor" } else { "" }
                ),
                line: if host_mode == "monitor" {
                    "It joins your other agents in monitor mode: recorded, nothing refused."
                } else if monitor {
                    "It starts in monitor mode: every command is recorded and nothing is refused."
                } else {
                    "Every command it tries is then screened, and a deny is refused."
                },
            })
        }
        "partial" => Some(AgentNextStep {
            label: "To finish connecting it:",
            command: format!(
                "innerwarden agents connect {name}{}",
                if wired_monitor { " --monitor" } else { "" }
            ),
            line: "Wires the MCP servers that are still open, in the mode the others run in.",
        }),
        "monitor" | "mixed" => Some(AgentNextStep {
            label: "To refuse a deny as well:",
            command: "innerwarden enforce".into(),
            line: "Switches every connected agent from Monitor to Enforce: a deny is refused before it runs.",
        }),
        _ => None,
    }
}

/// The config a connected agent's mode is read from, the file `agent_mode`
/// reads: the hook's settings, or the MCP config the proxy wraps.
fn agent_config_rel(agent: &innerwarden_agent_guard::agents::AgentStatus) -> Option<&str> {
    if agent.hookable {
        return Some(".claude/settings.json");
    }
    agent
        .mcp_json
        .as_deref()
        .or(agent.mcp_toml.as_deref())
        .or(agent.mcp_yaml.as_deref())
}

/// When the config `agent_mode` reads last changed, under the same rule:
/// no link anywhere on the path, the file itself included. `None` when it
/// cannot be read that way.
fn agent_config_changed_ms(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> Option<u64> {
    let path = home.join(agent_config_rel(agent)?);
    // The read is the check: it refuses a link in any component and opens
    // the file without following one.
    innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
        .ok()
        .flatten()?;
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = metadata.modified().ok()?;
    let ms = modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis();
    u64::try_from(ms).ok()
}

/// What a connected agent's wiring judges, from the same read `status`
/// makes. Only for an agent connected in one mode: a partly connected one
/// leaves some servers unscreened, and its row says so instead.
fn agent_judges(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    mode: &str,
) -> Option<(&'static str, String)> {
    if !matches!(mode, "monitor" | "enforce" | "mixed") {
        return None;
    }
    crate::status::tool_classes_for(home, [agent])
        .first()
        .map(crate::status::judges)
}

/// The MCP servers of an agent screened through the proxy, from the same
/// config `agent_mode` reads, read without following a link. `None` for a
/// hook agent or a config that cannot be read.
fn agent_server_counts(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> Option<innerwarden_agent_guard::mcp_wire::ServerCounts> {
    if agent.hookable {
        return None;
    }
    let read = |rel: &str| {
        innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &home.join(rel))
            .ok()
            .flatten()
    };
    if let Some(rel) = &agent.mcp_json {
        return read(rel)
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .map(|config| {
                innerwarden_agent_guard::mcp_wire::server_counts(
                    &innerwarden_agent_guard::mcp_wire::as_agent_signs_in(&config, &agent.name),
                )
            });
    }
    if let Some(rel) = &agent.mcp_toml {
        return read(rel)
            .and_then(|body| std::str::from_utf8(&body).ok()?.parse().ok())
            .map(|config| {
                innerwarden_agent_guard::mcp_wire_toml::server_counts_toml(
                    &innerwarden_agent_guard::mcp_wire_toml::as_codex_signs_in(&config),
                )
            });
    }
    if let Some(rel) = &agent.mcp_yaml {
        return read(rel)
            .and_then(|body| innerwarden_agent_guard::mcp_wire_yaml::view_of_bytes(&body))
            .map(|config| innerwarden_agent_guard::mcp_wire::server_counts(&config));
    }
    None
}

/// The steps that switch one agent between Monitor and Enforce, built from
/// the name `agents connect` accepts: it rewires that agent alone, in the
/// mode asked for. Offered for an agent connected in one mode or in both;
/// a partly connected one is finished first (`agent_next_step`).
///
/// Served only for the mechanisms `per_agent_switch_reads_back_through_agent_mode`
/// proves: the shell hook, and the MCP proxy over a JSON or a TOML config.
/// Any other agent gets none, and the page offers the switch for every
/// agent at once.
fn agent_mode_steps(
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    mode: &str,
    setup_support: &str,
) -> Option<AgentModeSteps> {
    let proven = agent.hookable
        || agent.mcp_json.is_some()
        || agent.mcp_toml.is_some()
        || agent.mcp_yaml.is_some();
    if !proven || setup_support == "unsupported" {
        return None;
    }
    let name = &agent.name;
    let enforce = || {
        AgentNextStep {
        label: "To refuse a deny for this agent only:",
        command: format!("innerwarden agents connect {name} --enforce"),
        line: "Switches this agent to Enforce: a deny is refused before it runs. Your other agents keep their mode.",
    }
    };
    let monitor = || {
        AgentNextStep {
        label: "To put this agent back in monitor:",
        command: format!("innerwarden agents connect {name} --monitor"),
        line: "Switches this agent to Monitor: every command is checked and recorded, and none is stopped. Your other agents keep their mode.",
    }
    };
    match mode {
        "monitor" => Some(AgentModeSteps {
            enforce: Some(enforce()),
            monitor: None,
        }),
        "enforce" => Some(AgentModeSteps {
            enforce: None,
            monitor: Some(monitor()),
        }),
        "mixed" => Some(AgentModeSteps {
            enforce: Some(enforce()),
            monitor: Some(monitor()),
        }),
        _ => None,
    }
}

/// Whether an agent's WIRED servers run in monitor mode, for a partly
/// connected agent: finishing the wiring must not flip the ones already there.
fn agent_wired_monitor(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> bool {
    if let Some(rel) = &agent.mcp_json {
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(
            home,
            &home.join(rel),
        )
        .ok()
        .flatten()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
        .and_then(|config| innerwarden_agent_guard::mcp_wire::guarded_mode(&config))
            == Some(innerwarden_agent_guard::mcp_wire::WiringMode::Monitor);
    }
    if let Some(rel) = &agent.mcp_toml {
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(
            home,
            &home.join(rel),
        )
        .ok()
        .flatten()
        .and_then(|body| std::str::from_utf8(&body).ok()?.parse().ok())
        .and_then(|config| innerwarden_agent_guard::mcp_wire_toml::guarded_mode_toml(&config))
            == Some(innerwarden_agent_guard::mcp_wire_toml::WiringMode::Monitor);
    }
    if let Some(rel) = &agent.mcp_yaml {
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(
            home,
            &home.join(rel),
        )
        .ok()
        .flatten()
        .and_then(|body| innerwarden_agent_guard::mcp_wire_yaml::view_of_bytes(&body))
        .and_then(|config| innerwarden_agent_guard::mcp_wire::guarded_mode(&config))
            == Some(innerwarden_agent_guard::mcp_wire::WiringMode::Monitor);
    }
    false
}

#[derive(Serialize)]
struct AgentGuardrailView {
    mode: String,
    mechanism: Option<&'static str>,
    setup_support: &'static str,
    /// When the config its mode is read from last changed (RFC 3339), for a
    /// connected agent. Absent when that file cannot be read without
    /// following a link.
    #[serde(skip_serializing_if = "Option::is_none")]
    config_changed_at: Option<String>,
}

#[derive(Clone)]
struct AgentSnapshot {
    json: String,
    guardrail: GuardrailStatus,
    observed_at_ms: u64,
}

type SharedAgentSnapshot = std::sync::Arc<std::sync::RwLock<AgentSnapshot>>;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn display_agent_name(name: &str) -> String {
    match name {
        "claude-code" => "Claude Code".into(),
        "cursor" => "Cursor".into(),
        "codex" => "Codex".into(),
        "gemini" => "Gemini CLI".into(),
        "goose" => "Goose".into(),
        "aider" => "Aider".into(),
        "openclaw" => "OpenClaw".into(),
        "hermes" => "Hermes Agent".into(),
        other => other
            .split(['-', '_'])
            .filter(|part| !part.is_empty())
            .map(|part| {
                let mut chars = part.chars();
                chars
                    .next()
                    .map(|first| first.to_uppercase().collect::<String>() + chars.as_str())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// The mode of the agent's own hook when the agent runs it: Codex's and
/// Gemini's, read back from their files by the same `hook_state` `status`
/// reads. `None` for every other agent, and for a hook that is absent, cannot
/// be read or is in the file without being on.
fn own_hook_mode(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> Option<&'static str> {
    use innerwarden_agent_guard::agent_hooks::HookState;
    match innerwarden_agent_guard::agents_ops::hook_state(home, agent)?.1 {
        HookState::On { monitor: true, .. } => Some("monitor"),
        HookState::On { .. } => Some("enforce"),
        _ => None,
    }
}

/// Whether the dashboard counts this agent as screened: the wiring `status`
/// counts, which for Codex and Gemini is their own hook as well as the MCP
/// proxy.
fn dashboard_guarded(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> bool {
    innerwarden_agent_guard::agents_ops::status_is_effectively_guarded(home, agent)
        || own_hook_mode(home, agent).is_some()
}

/// The mode the dashboard shows for a screened agent. With its own hook on,
/// Codex and Gemini read the hook's mode, put together with the proxy's
/// when the proxy wraps servers too; MCP servers left unwrapped beside the
/// hook keep the row partial.
fn dashboard_mode(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> &'static str {
    let proxy = agent_mode(home, agent);
    let Some(hook) = own_hook_mode(home, agent) else {
        return proxy;
    };
    let unwrapped =
        agent_server_counts(home, agent).is_some_and(|counts| counts.wrapped < counts.stdio);
    if unwrapped {
        return "partial";
    }
    match proxy {
        "monitor" | "enforce" | "mixed" if proxy != hook => "mixed",
        "partial" => "partial",
        _ => hook,
    }
}

fn agent_mechanism(agent: &innerwarden_agent_guard::agents::AgentStatus) -> Option<&'static str> {
    if agent.hookable {
        Some("pretooluse_hook")
    } else if agent.mcp_json.is_some() || agent.mcp_toml.is_some() || agent.mcp_yaml.is_some() {
        Some("mcp_proxy")
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn agents_json(
    home: &std::path::Path,
    rows: &[innerwarden_agent_guard::agents::AgentStatus],
) -> String {
    agents_json_with_status(home, rows, false, None, TEST_GUARD_BIN, None)
}

/// The CLI the agent wrappers in the test homes run.
#[cfg(test)]
const TEST_GUARD_BIN: &str = "/abs/innerwarden";

/// `guard_bin` is the CLI this dashboard runs as, the one an MCP wrapper must
/// already run for a reconnect to change nothing but its name.
fn agents_json_with_status(
    home: &std::path::Path,
    rows: &[innerwarden_agent_guard::agents::AgentStatus],
    discovery_limited: bool,
    watcher: Option<&crate::agent_policy::SharedDashboardReconcilerStatus>,
    guard_bin: &str,
    identity: Option<&crate::agent_decisions::DashboardFacts>,
) -> String {
    let (policy, policy_available) = match crate::agent_policy::load(home) {
        Ok(policy) => (policy, true),
        Err(_) => (crate::agent_policy::AgentPolicy::default(), false),
    };
    let host_mode = guardrail_status_from_rows(home, rows).mode;
    let agents = rows
        .iter()
        .map(|agent| {
            let effectively_guarded = dashboard_guarded(home, agent);
            let known = crate::agent_policy::is_reviewed_integration(agent);
            let detected_by = agent
                .evidence
                .iter()
                .map(|evidence| evidence.api_name())
                .collect();
            let mode = if effectively_guarded {
                dashboard_mode(home, agent).to_string()
            } else {
                "not_configured".into()
            };
            let setup_support = if known && agent.guardable() {
                "automatic"
            } else if agent.guardable() {
                "manual"
            } else {
                "unsupported"
            };
            let next_step = agent_next_step(
                &agent.name,
                &mode,
                setup_support,
                &host_mode,
                mode == "partial" && agent_wired_monitor(home, agent),
            );
            let unscreened = if effectively_guarded {
                agent_unscreened(home, agent)
            } else {
                None
            };
            let judges = if unscreened.is_none() {
                agent_judges(home, agent, &mode)
            } else {
                None
            };
            let config_changed_at = if effectively_guarded {
                agent_config_changed_ms(home, agent).map(crate::dashboard_community::rfc3339)
            } else {
                None
            };
            let display_name = display_agent_name(&agent.name);
            let restart = (setup_support != "unsupported")
                .then(|| crate::agents_io::restart_words(&agent.name, &display_name));
            let mut view = AgentView {
                id: agent.name.clone(),
                display_name,
                installed: agent.installed,
                running: if cfg!(target_os = "linux") {
                    Some(!agent.pids.is_empty())
                } else {
                    None
                },
                detected_by,
                mode_steps: agent_mode_steps(agent, &mode, setup_support),
                mcp: agent_server_counts(home, agent),
                guardrail: AgentGuardrailView {
                    mode,
                    // Codex and Gemini with their own hook on are screened
                    // by that hook, as `status` says, beside the proxy.
                    mechanism: own_hook_mode(home, agent)
                        .map(|_| "pretooluse_hook")
                        .or_else(|| agent_mechanism(agent)),
                    setup_support,
                    config_changed_at,
                },
                judges: judges.as_ref().map(|(key, _)| *key),
                judges_line: judges.map(|(_, line)| line),
                unscreened,
                restart,
                auto_connect_eligible: policy_available
                    .then(|| crate::agent_policy::is_auto_connect_candidate(home, agent, &policy)),
                next_step,
                identity_step: if effectively_guarded {
                    agent_identity_step(home, agent, guard_bin)
                } else {
                    None
                },
                lifecycle: None,
                profile: None,
                decision_steps: None,
                lifecycle_by: None,
                lifecycle_at: None,
                owner: None,
                trust: None,
                trust_reason: None,
                confine_step: None,
                instances: None,
                more_instances: None,
            };
            if let Some(facts) = identity {
                with_identity(&mut view, facts, cfg!(target_os = "linux"));
            }
            view
        })
        .collect();
    serde_json::to_string(&AgentsPayload {
        schema_version: AGENTS_SCHEMA_VERSION,
        generated_at_ms: now_ms(),
        availability: "available",
        discovery_limited,
        auto_connect: AutoConnectView {
            status: if policy_available {
                "available"
            } else {
                "unavailable"
            },
            enabled: policy_available.then_some(policy.auto_connect),
            mode: policy_available.then_some(if policy.auto_connect {
                "monitor"
            } else {
                "disabled"
            }),
            refresh_interval_secs: crate::agent_policy::RECONCILE_INTERVAL_SECS,
            watcher: watcher
                .map(crate::agent_policy::read_dashboard_reconciler_status)
                .unwrap_or_else(crate::agent_policy::DashboardReconcilerStatus::unavailable),
        },
        agents,
        profiles_file: identity
            .and_then(|facts| facts.profiles_problem.as_deref())
            .map(crate::dashboard_identity::profiles_file_view),
    })
    .unwrap_or_else(|_| "{}".into())
}

/// The identity fields of one row, from what the dashboard read. With an
/// unusable profiles file nothing decided is said (it cannot be read); the
/// instances and how far they are backed still are.
fn with_identity(
    view: &mut AgentView,
    facts: &crate::agent_decisions::DashboardFacts,
    linux: bool,
) {
    if facts.profiles_problem.is_none() {
        let decided = crate::agent_decisions::row_identity(facts, &view.id);
        view.lifecycle = Some(decided.lifecycle);
        view.lifecycle_by = decided.lifecycle_by;
        view.lifecycle_at = decided.lifecycle_at;
        view.owner = decided.owner;
        view.profile = Some(decided.profile);
        view.decision_steps = Some(decided.decision_steps);
    }
    let row =
        crate::dashboard_identity::row_trust(&view.id, &facts.records, &facts.activity, linux);
    view.trust = Some(row.trust);
    view.trust_reason = Some(row.trust_reason);
    view.confine_step = row.confine_step;
    view.instances = Some(row.instances);
    view.more_instances = (row.more_instances > 0).then_some(row.more_instances);
}

fn agents_loading_json(
    watcher: Option<&crate::agent_policy::SharedDashboardReconcilerStatus>,
) -> String {
    serde_json::to_string(&AgentsPayload {
        schema_version: AGENTS_SCHEMA_VERSION,
        generated_at_ms: now_ms(),
        availability: "loading",
        discovery_limited: false,
        auto_connect: AutoConnectView {
            status: "unavailable",
            enabled: None,
            mode: None,
            refresh_interval_secs: crate::agent_policy::RECONCILE_INTERVAL_SECS,
            watcher: watcher
                .map(crate::agent_policy::read_dashboard_reconciler_status)
                .unwrap_or_else(crate::agent_policy::DashboardReconcilerStatus::unavailable),
        },
        agents: Vec::new(),
        profiles_file: None,
    })
    .unwrap_or_else(|_| "{}".into())
}

fn build_agent_snapshot(
    home: &std::path::Path,
    watcher: Option<&crate::agent_policy::SharedDashboardReconcilerStatus>,
    guard_bin: &str,
) -> AgentSnapshot {
    let (rows, discovery_limited) =
        innerwarden_agent_guard::agents_ops::rows_with_discovery_status(home);
    // The record is read for the hook's labels only where the identity
    // features are on: with them off, nothing more is read than before.
    // A contained run's hook writes to its project's graph, not the user's:
    // that graph is read too, for the instances the user's graph says
    // nothing about, and only for a record whose launcher named its project.
    let identity = crate::agent_decisions_io::dashboard_facts(home).map(|mut facts| {
        if let Ok(graph) = graph_io::load_graph_checked() {
            facts.activity = graph.instance_activity(crate::dashboard_identity::MAX_SESSIONS);
        }
        crate::agent_decisions_io::add_project_activity(&mut facts);
        facts
    });
    AgentSnapshot {
        json: agents_json_with_status(
            home,
            &rows,
            discovery_limited,
            watcher,
            guard_bin,
            identity.as_ref(),
        ),
        guardrail: guardrail_status_from_rows(home, &rows),
        observed_at_ms: now_ms(),
    }
}

fn spawn_agent_refresher(
    home: std::path::PathBuf,
    watcher: Option<crate::agent_policy::SharedDashboardReconcilerStatus>,
) -> Result<SharedAgentSnapshot, String> {
    let loading_json = agents_loading_json(watcher.as_ref());
    let shared = std::sync::Arc::new(std::sync::RwLock::new(AgentSnapshot {
        json: loading_json,
        guardrail: GuardrailStatus {
            mode: "unknown".into(),
            guarded_agents: 0,
        },
        observed_at_ms: now_ms(),
    }));
    let writer = std::sync::Arc::clone(&shared);
    let guard_bin = innerwarden_agent_guard::agents_ops::guard_bin();
    std::thread::Builder::new()
        .name("iw-agent-visibility".into())
        .spawn(move || loop {
            let next = build_agent_snapshot(&home, watcher.as_ref(), &guard_bin);
            match writer.write() {
                Ok(mut snapshot) => *snapshot = next,
                Err(poisoned) => *poisoned.into_inner() = next,
            }
            std::thread::sleep(std::time::Duration::from_secs(AGENT_REFRESH_SECS));
        })
        .map_err(|error| format!("starting agent visibility refresh: {error}"))?;
    Ok(shared)
}

type SharedJailCheck =
    std::sync::Arc<std::sync::RwLock<Option<crate::dashboard_community::JailCheck>>>;

/// The jail check before the worker's first answer: none, which the page
/// reads as "not checked here yet".
fn jail_check_initial() -> SharedJailCheck {
    std::sync::Arc::new(std::sync::RwLock::new(None))
}

/// Run the checks `contain` makes before it builds a jail on a worker of
/// its own: once at start, then every [`JAIL_CHECK_SECS`]. On Linux a check
/// can run a helper for a few seconds, so it never runs on a request.
fn spawn_jail_checker() -> Result<SharedJailCheck, String> {
    let shared = jail_check_initial();
    let writer = std::sync::Arc::clone(&shared);
    std::thread::Builder::new()
        .name("iw-jail-check".into())
        .spawn(move || loop {
            let check = crate::dashboard_community::jail_check(
                crate::contain_io::jail_start_here(),
                now_ms(),
            );
            match writer.write() {
                Ok(mut state) => *state = Some(check),
                Err(poisoned) => *poisoned.into_inner() = Some(check),
            }
            std::thread::sleep(std::time::Duration::from_secs(JAIL_CHECK_SECS));
        })
        .map_err(|error| format!("starting the jail check: {error}"))?;
    Ok(shared)
}

fn read_jail_check(
    shared: Option<&SharedJailCheck>,
) -> Option<crate::dashboard_community::JailCheck> {
    let shared = shared?;
    match shared.read() {
        Ok(state) => state.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn read_agent_snapshot(shared: &SharedAgentSnapshot) -> AgentSnapshot {
    match shared.read() {
        Ok(snapshot) => snapshot.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn agent_payload_with_live_watcher(
    snapshot_json: String,
    watcher: Option<&crate::agent_policy::SharedDashboardReconcilerStatus>,
) -> String {
    let Some(watcher) = watcher else {
        return snapshot_json;
    };
    let Ok(mut payload) = serde_json::from_str::<serde_json::Value>(&snapshot_json) else {
        return snapshot_json;
    };
    let Some(auto_connect) = payload
        .get_mut("auto_connect")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return snapshot_json;
    };
    let live = crate::agent_policy::read_dashboard_reconciler_status(watcher);
    let Ok(status) = serde_json::to_value(&live) else {
        return snapshot_json;
    };
    if live.policy_available {
        auto_connect.insert("status".into(), serde_json::json!("available"));
        auto_connect.insert("enabled".into(), serde_json::json!(live.policy_enabled));
        auto_connect.insert("mode".into(), serde_json::json!(live.effective_policy_mode));
    } else {
        auto_connect.insert("status".into(), serde_json::json!("unavailable"));
        auto_connect.insert("enabled".into(), serde_json::Value::Null);
        auto_connect.insert("mode".into(), serde_json::Value::Null);
    }
    auto_connect.insert("watcher".into(), status);
    serde_json::to_string(&payload).unwrap_or(snapshot_json)
}

fn token_intelligence_json(
    shared: &innerwarden_dashboard_kit::token_usage::SharedTokenIntelligence,
) -> String {
    let report = match shared.read() {
        Ok(report) => report,
        Err(poisoned) => poisoned.into_inner(),
    };
    serde_json::to_string(&*report).unwrap_or_else(|_| "{}".into())
}

fn dashboard_contract_mode(
    status: &GuardrailStatus,
) -> innerwarden_dashboard_kit::contract::EffectiveMode {
    use innerwarden_dashboard_kit::contract::EffectiveMode;
    match status.mode.as_str() {
        "monitor" => EffectiveMode::Observe,
        "enforce" => EffectiveMode::Enforce,
        "mixed" | "partial" => EffectiveMode::Mixed,
        "not_configured" => EffectiveMode::Disabled,
        _ => EffectiveMode::Unknown,
    }
}

fn agent_contract_observation(
    snapshot: Option<&AgentSnapshot>,
) -> (
    innerwarden_dashboard_kit::contract::Availability,
    Option<u64>,
) {
    use innerwarden_dashboard_kit::contract::Availability;
    let Some(snapshot) = snapshot else {
        return (Availability::Unavailable, None);
    };
    let availability = match serde_json::from_str::<serde_json::Value>(&snapshot.json)
        .ok()
        .and_then(|payload| payload.get("availability")?.as_str().map(str::to_owned))
        .as_deref()
    {
        Some("available") => Availability::Available,
        Some("loading") => Availability::Loading,
        Some("error") => Availability::Degraded,
        _ => Availability::Unknown,
    };
    (availability, Some(snapshot.observed_at_ms))
}

fn token_contract_observation(
    shared: Option<&innerwarden_dashboard_kit::token_usage::SharedTokenIntelligence>,
) -> (
    innerwarden_dashboard_kit::contract::Availability,
    Option<u64>,
) {
    use innerwarden_dashboard_kit::contract::Availability;
    use innerwarden_dashboard_kit::token_usage::ReportAvailability;
    let Some(shared) = shared else {
        return (Availability::Unavailable, None);
    };
    let report = match shared.read() {
        Ok(report) => report,
        Err(poisoned) => poisoned.into_inner(),
    };
    let availability = match report.availability {
        ReportAvailability::Loading => Availability::Loading,
        ReportAvailability::Partial | ReportAvailability::NoData => Availability::Available,
        ReportAvailability::Error => Availability::Degraded,
    };
    (availability, Some(report.generated_at_ms))
}

fn community_projection_input(
    exposed: bool,
    agent: Option<&AgentSnapshot>,
    tokens: Option<&innerwarden_dashboard_kit::token_usage::SharedTokenIntelligence>,
) -> innerwarden_dashboard_kit::community::CommunityProjectionInput {
    use innerwarden_dashboard_kit::contract::Availability;
    let guardrail = agent
        .map(|snapshot| snapshot.guardrail.clone())
        .unwrap_or(GuardrailStatus {
            mode: "unknown".into(),
            guarded_agents: 0,
        });
    let (discovery_availability, discovery_observed_at_ms) = agent_contract_observation(agent);
    let (token_availability, token_observed_at_ms) = token_contract_observation(tokens);
    let generated_at_ms = now_ms();
    innerwarden_dashboard_kit::community::CommunityProjectionInput {
        generated_at: innerwarden_dashboard_kit::community::now_rfc3339(),
        generated_at_ms,
        product_version: env!("CARGO_PKG_VERSION").into(),
        platform_os: std::env::consts::OS.into(),
        platform_architecture: std::env::consts::ARCH.into(),
        exposed,
        configured_guardrail_mode: dashboard_contract_mode(&guardrail),
        guarded_agents: guardrail.guarded_agents,
        discovery_availability,
        discovery_observed_at_ms,
        discovery_freshness_budget_seconds: AGENT_REFRESH_SECS * 2 + 5,
        token_availability,
        token_observed_at_ms,
        token_freshness_budget_seconds: TOKEN_REFRESH_SECS * 2 + 60,
        // Graph validity is evaluated by each bounded graph route. Bootstrap
        // does not re-read the full graph on every five-second poll.
        local_record_availability: Availability::Unknown,
        local_record_observed_at_ms: None,
        local_record_freshness_budget_seconds: 30,
    }
}

fn agent_mode(
    home: &std::path::Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> &'static str {
    if agent.hookable {
        let path = home.join(".claude/settings.json");
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .map(|settings| hook_mode(&settings))
            .unwrap_or("unknown");
    }
    if let Some(rel) = &agent.mcp_json {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .map(|config| {
                let config =
                    innerwarden_agent_guard::mcp_wire::as_agent_signs_in(&config, &agent.name);
                let mode = innerwarden_agent_guard::mcp_wire::guarded_mode(&config);
                if !innerwarden_agent_guard::mcp_wire::is_guarded(&config) {
                    return if mode.is_some() { "partial" } else { "unknown" };
                }
                match mode {
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Monitor) => "monitor",
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Enforce) => "enforce",
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Mixed) => "mixed",
                    None => "unknown",
                }
            })
            .unwrap_or("unknown");
    }
    if let Some(rel) = &agent.mcp_toml {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| {
                let body = std::str::from_utf8(&body).ok()?;
                body.parse().ok()
            })
            .map(|config| {
                let config = innerwarden_agent_guard::mcp_wire_toml::as_codex_signs_in(&config);
                let mode = innerwarden_agent_guard::mcp_wire_toml::guarded_mode_toml(&config);
                if !innerwarden_agent_guard::mcp_wire_toml::is_guarded_toml(&config) {
                    return if mode.is_some() { "partial" } else { "unknown" };
                }
                match mode {
                    Some(innerwarden_agent_guard::mcp_wire_toml::WiringMode::Monitor) => "monitor",
                    Some(innerwarden_agent_guard::mcp_wire_toml::WiringMode::Enforce) => "enforce",
                    Some(innerwarden_agent_guard::mcp_wire_toml::WiringMode::Mixed) => "mixed",
                    None => "unknown",
                }
            })
            .unwrap_or("unknown");
    }
    if let Some(rel) = &agent.mcp_yaml {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| innerwarden_agent_guard::mcp_wire_yaml::view_of_bytes(&body))
            .map(|config| {
                let mode = innerwarden_agent_guard::mcp_wire::guarded_mode(&config);
                if !innerwarden_agent_guard::mcp_wire::is_guarded(&config) {
                    return if mode.is_some() { "partial" } else { "unknown" };
                }
                match mode {
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Monitor) => "monitor",
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Enforce) => "enforce",
                    Some(innerwarden_agent_guard::mcp_wire::WiringMode::Mixed) => "mixed",
                    None => "unknown",
                }
            })
            .unwrap_or("unknown");
    }
    "unknown"
}

fn guardrail_status_from_rows(
    home: &std::path::Path,
    rows: &[innerwarden_agent_guard::agents::AgentStatus],
) -> GuardrailStatus {
    let guarded: Vec<_> = rows
        .iter()
        .filter(|agent| agent.guardable() && dashboard_guarded(home, agent))
        .collect();
    if guarded.is_empty() {
        return GuardrailStatus {
            mode: "not_configured".into(),
            guarded_agents: 0,
        };
    }

    let modes: Vec<&str> = guarded
        .iter()
        .map(|agent| dashboard_mode(home, agent))
        .collect();
    GuardrailStatus {
        mode: aggregate_modes(&modes).into(),
        guarded_agents: guarded.len(),
    }
}

/// Report only exact InnerWarden hooks effective under `PreToolUse:Bash`.
fn hook_mode(settings: &serde_json::Value) -> &'static str {
    match innerwarden_agent_guard::hook::effective_iwguard_hook_mode(settings) {
        Some(innerwarden_agent_guard::hook::EffectiveHookMode::Monitor) => "monitor",
        Some(innerwarden_agent_guard::hook::EffectiveHookMode::Enforce) => "enforce",
        Some(innerwarden_agent_guard::hook::EffectiveHookMode::Mixed) => "mixed",
        None => "unknown",
    }
}

fn aggregate_modes(modes: &[&str]) -> &'static str {
    if modes.is_empty() {
        return "not_configured";
    }
    if modes.contains(&"unknown") {
        return "unknown";
    }
    if modes.contains(&"partial") {
        return "partial";
    }
    let monitor = modes.iter().any(|m| *m == "monitor" || *m == "mixed");
    let enforce = modes.iter().any(|m| *m == "enforce" || *m == "mixed");
    match (monitor, enforce) {
        (true, true) => "mixed",
        (true, false) => "monitor",
        (false, true) => "enforce",
        (false, false) => "unknown",
    }
}

/// The meta payload, with the answer to "is this process still the installed
/// binary?" supplied rather than probed, so the shape is testable without
/// renaming files under a running test.
///
/// Only `Superseded` sets the flag. `Unknown` is a stat that could not be read,
/// and putting an upgrade notice on the page for a permissions error would be a
/// false claim with a call to action attached — the exact failure this whole
/// field exists to prevent, pointed the other way.
///
/// The host install (`None` where there is none) is a PARAMETER rather than a
/// filesystem read made in here, so every answer is reachable from a test.
/// Reading the real disk at this point would leave the field asserted only
/// against whatever the machine running the test happens to have installed.
fn meta_json_with_freshness(
    exposed: bool,
    status: &GuardrailStatus,
    freshness: crate::binary_freshness::Freshness,
    host: Option<crate::upsell_io::HostInstall>,
) -> String {
    let superseded = freshness == crate::binary_freshness::Freshness::Superseded;
    serde_json::to_string(&DashboardMeta {
        version: env!("CARGO_PKG_VERSION"),
        exposed,
        edition: "community",
        guardrail: status,
        update_pending: superseded,
        update_note: superseded.then_some(crate::binary_freshness::SUPERSEDED_NOTE),
        active_defence_installed: host.is_some(),
        host_install: host.map(crate::upsell_io::HostInstall::token),
    })
    .unwrap_or_else(|_| "{}".into())
}

/// What says whether the person can open the dashboard on this machine.
#[derive(Debug, Default)]
pub(crate) struct ScreenFacts {
    /// `SSH_CONNECTION` (or `SSH_CLIENT`): the session came in over SSH.
    pub ssh_connection: Option<String>,
    /// A graphical display is named (`DISPLAY` or `WAYLAND_DISPLAY`).
    pub display: bool,
    /// The host has no other screen than one named that way (Linux and the
    /// other Unix systems; macOS and Windows always have their own).
    pub display_needs_name: bool,
    /// The login name, for the tunnel command.
    pub user: Option<String>,
}

impl ScreenFacts {
    fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        Self {
            ssh_connection: var("SSH_CONNECTION").or_else(|| var("SSH_CLIENT")),
            display: var("DISPLAY").is_some() || var("WAYLAND_DISPLAY").is_some(),
            display_needs_name: cfg!(unix) && !cfg!(target_os = "macos"),
            user: var("USER").or_else(|| var("LOGNAME")),
        }
    }
}

/// PURE. On a host the person reached over SSH, or one with no screen, the
/// line that says how to open a loopback dashboard from their own machine:
/// an SSH tunnel to the port. It names the login and the address the SSH
/// session came in on (`SSH_CONNECTION`'s third field), never a secret;
/// with no SSH session it names the host as a placeholder. `None` where
/// a browser here can open it, and for a non-loopback bind (`--expose`),
/// whose URL is reached directly.
pub(crate) fn tunnel_line(bind: &str, facts: &ScreenFacts) -> Option<String> {
    let headless = facts.ssh_connection.is_some() || (facts.display_needs_name && !facts.display);
    if !headless || !is_loopback_bind(bind) {
        return None;
    }
    let (bound, port) = bind.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host = facts
        .ssh_connection
        .as_deref()
        .and_then(|c| c.split_whitespace().nth(2))
        .unwrap_or("<this-host>");
    let user = facts.user.as_deref().unwrap_or("<you>");
    Some(format!(
        "innerwarden dashboard: no screen here. From your own machine, run this and open \
         http://127.0.0.1:{port} there:\n  ssh -N -L {port}:{bound}:{port} {user}@{host}"
    ))
}

/// True when `bind` targets loopback (safe: not reachable off-host). Anything else
/// publishes the read-only UI (command history + graph) to the network, and the
/// dashboard has NO auth/TLS, so a non-loopback bind must be an explicit, informed
/// opt-in (`--expose`). Pure/tested.
pub fn is_loopback_bind(bind: &str) -> bool {
    endpoint_is_loopback(bind)
}

fn endpoint_is_loopback(endpoint: &str) -> bool {
    let endpoint = endpoint.trim();
    if endpoint.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some((host, port)) = endpoint.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok() {
            return true;
        }
    }
    endpoint
        .parse::<std::net::SocketAddr>()
        .map(|address| address.ip().is_loopback())
        .or_else(|_| {
            endpoint
                .parse::<std::net::IpAddr>()
                .map(|address| address.is_loopback())
        })
        .unwrap_or(false)
}

fn request_host_is_allowed(request: &tiny_http::Request, exposed: bool) -> bool {
    let host = request
        .headers()
        .iter()
        .find(|header| header.field.equiv("Host"))
        .map(|header| header.value.as_str());
    host_header_is_allowed(host, exposed)
}

fn host_header_is_allowed(host: Option<&str>, exposed: bool) -> bool {
    exposed || host.is_some_and(endpoint_is_loopback)
}

/// Guess a Content-Type from a file extension (enough for a Vite bundle). Pure.
pub fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// Usage for `innerwarden dashboard`. Printed by `help::for_invocation` before
/// dispatch, so the command itself never has to recognise a help flag.
pub(crate) fn help_text() -> String {
    let p = crate::prog();
    format!(
        "{p} dashboard [--bind IP:PORT] [--expose]\n  \
         Local UI plus read-only APIs over the record this guard keeps (default\n  \
         {DEFAULT_BIND}). An opt-in monitor-only worker may connect reviewed agents in\n  \
         the background.\n\
         \n  \
         --bind     address to listen on\n  \
         --expose   allow a NON-loopback bind. The dashboard has NO auth and NO TLS,\n  \
         \x20          so this publishes decisions, detected agents, modes and token\n  \
         \x20          counters to anyone who can reach this host."
    )
}

/// Reads the arguments of `dashboard`. Anything it does not know is an error:
/// a word such as `tunnel` or `open` used to be skipped, which started a
/// server on the default address and printed nothing about the word.
fn parse_args(rest: &[String]) -> Result<(String, bool), String> {
    let mut bind = DEFAULT_BIND.to_string();
    let mut expose = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--bind" => match it.next() {
                Some(v) if !v.starts_with("--") => bind = v.clone(),
                _ => return Err("--bind needs an address, for example --bind 127.0.0.1:8788".into()),
            },
            "--expose" => expose = true,
            other => {
                return Err(format!(
                    "unknown argument '{other}'. This command starts the local dashboard and takes no subcommand"
                ))
            }
        }
    }
    Ok((bind, expose))
}

/// `innerwarden dashboard [--bind IP:PORT]` - serve local visibility + read-only APIs.
pub fn cmd(rest: &[String]) -> std::process::ExitCode {
    let (bind, expose) = match parse_args(rest) {
        Ok(parsed) => parsed,
        Err(why) => {
            eprintln!(
                "{}: {why}\n  Usage: {} dashboard [--bind IP:PORT] [--expose]   (see `{} dashboard --help`)",
                crate::prog(),
                crate::prog(),
                crate::prog()
            );
            return std::process::ExitCode::from(2);
        }
    };

    // Refuse a non-loopback bind unless the user explicitly opted in: the UI is
    // unauthenticated + unencrypted, so binding it to the network by accident would
    // publish the command history + raw graph to anyone who can reach the host.
    let exposed = !is_loopback_bind(&bind);
    // Recorded BEFORE the server starts, because it is the identity of the file
    // this process is executing. Captured later it would stat whatever the
    // upgrade has since put there and compare it against itself, which never
    // reports a swap and quietly makes the whole check useless.
    let started_as = crate::binary_freshness::StartupIdentity::capture();
    if exposed && !expose {
        eprintln!(
            "innerwarden dashboard: refusing to bind {bind} - it is NOT loopback, and the dashboard has NO authentication or TLS.\n  This would publish decisions, detected agents, guard modes and token counters. If you really mean to, add --expose."
        );
        return std::process::ExitCode::from(2);
    }
    if exposed {
        eprintln!(
            "⚠  innerwarden dashboard: EXPOSED on {bind} with NO auth/TLS - anyone who can reach this host can read decisions, detected agents, guard modes and token counters."
        );
    }

    let server = match tiny_http::Server::http(bind.as_str()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("innerwarden dashboard: failed to bind {bind}: {e}");
            return std::process::ExitCode::from(1);
        }
    };

    // Configuration reconciliation is deliberately dashboard-owned and happens
    // outside HTTP handlers. GET requests remain read-only even while the
    // opt-in watcher discovers newly-installed agents in the background.
    let home = innerwarden_agent_guard::hook::home_dir().ok();
    let token_intelligence = home.as_ref().map(|home| {
        innerwarden_dashboard_kit::token_usage::spawn_refresher(
            home.clone(),
            std::time::Duration::from_secs(TOKEN_REFRESH_SECS),
        )
    });
    // Keep the handle alive for exactly the server lifetime. Dropping it stops
    // and joins the watcher; merely spawning then discarding the handle would
    // make automatic setup appear present while the worker is already stopped.
    let dashboard_reconciler = home.as_ref().and_then(|home| {
        let guard_bin = innerwarden_agent_guard::agents_ops::guard_bin();
        match crate::agent_policy::spawn_dashboard_reconciler(home.clone(), guard_bin) {
            Ok(reconciler) => Some(reconciler),
            Err(error) => {
                eprintln!("innerwarden dashboard: {error}");
                None
            }
        }
    });
    let watcher_status = dashboard_reconciler
        .as_ref()
        .map(crate::agent_policy::DashboardReconciler::status);
    // Agent discovery and config inspection are bounded background work. API
    // polling reads this snapshot, so one large home cannot block the
    // single-threaded HTTP loop or multiply scans across browser tabs.
    let agent_snapshot =
        home.clone().and_then(
            |home| match spawn_agent_refresher(home, watcher_status.clone()) {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    eprintln!("innerwarden dashboard: {error}");
                    None
                }
            },
        );
    let jail_check = match spawn_jail_checker() {
        Ok(shared) => Some(shared),
        Err(error) => {
            eprintln!("innerwarden dashboard: {error}");
            None
        }
    };
    let url = format!("http://{bind}");
    eprintln!("innerwarden dashboard: serving on {url}  (read-only API; Ctrl-C to stop)");
    if let Some(line) = tunnel_line(&bind, &ScreenFacts::from_env()) {
        eprintln!("{line}");
    }
    // The graph and the event log, parsed once per version of each file. The
    // loop is single-threaded, so the caches need no lock.
    let mut community = CommunityRecord::default();

    for request in server.incoming_requests() {
        // A loopback socket alone is not a DNS-rebinding boundary. Browsers send
        // the attacker's hostname after rebinding it to 127.0.0.1, so reject any
        // non-literal-loopback Host unless the operator explicitly used --expose.
        if !request_host_is_allowed(&request, exposed) {
            let _ = request.respond(
                json_response(
                    serde_json::json!({"error": "dashboard Host is not allowed"}).to_string(),
                )
                .with_status_code(403),
            );
            continue;
        }
        let full = request.url().to_string();
        let path = full.split('?').next().unwrap_or("/").to_string();
        let query = full
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default();
        if !api_method_is_allowed(&path, request.method()) {
            let _ = request.respond(method_not_allowed_response());
            continue;
        }
        let _ = match path.as_str() {
            "/api/dashboard/v1/bootstrap" => {
                let snapshot = agent_snapshot.as_ref().map(read_agent_snapshot);
                let input = community_projection_input(
                    exposed,
                    snapshot.as_ref(),
                    token_intelligence.as_ref(),
                );
                let body = serde_json::to_string(
                    &innerwarden_dashboard_kit::community::build_bootstrap(&input),
                )
                .unwrap_or_else(|_| "{}".into());
                request.respond(json_response(body))
            }
            "/api/dashboard/v1/posture" => {
                let snapshot = agent_snapshot.as_ref().map(read_agent_snapshot);
                let input = community_projection_input(
                    exposed,
                    snapshot.as_ref(),
                    token_intelligence.as_ref(),
                );
                let body = serde_json::to_string(
                    &innerwarden_dashboard_kit::community::build_posture(&input),
                )
                .unwrap_or_else(|_| "{}".into());
                request.respond(json_response(body))
            }
            // Additive, and deliberately its own route rather than a field on a
            // versioned projection: a dashboard that renders a stale record must
            // be able to say WHY it is stale without a schema bump. Absent an
            // outage the payload is `{"recording":true}` and nothing renders.
            "/api/guard/record-health" => {
                let body = match graph_io::current_outage() {
                    None => serde_json::json!({ "recording": true }),
                    Some(outage) => serde_json::json!({
                        "recording": false,
                        "code": outage.code,
                        "since_unix": outage.since_unix,
                        "seconds": outage.seconds(),
                        "lost_actions": outage.lost,
                        "summary": outage.summary(),
                    }),
                };
                request.respond(json_response(body.to_string()))
            }
            "/api/overview" | "/api/guard/overview" => match community.graph() {
                Ok(graph) => {
                    let guard_mode = agent_snapshot
                        .as_ref()
                        .map(|shared| read_agent_snapshot(shared).guardrail.mode)
                        .unwrap_or_else(|| "unknown".into());
                    let log = community.log();
                    let now = now_ms();
                    let tally = graph.agent_actions_tally(
                        now.saturating_sub(crate::dashboard_community::LANE_WINDOW_MS),
                    );
                    let record = graph.record_span();
                    let facts = crate::dashboard_community::LaneFacts {
                        now_ms: now,
                        tally: &tally,
                        record: &record,
                        guard_mode: &guard_mode,
                        observe_installed: crate::observe_io::installed(),
                        observation: crate::observe_io::observation(),
                        openclaw_present: crate::observe_io::openclaw_present(),
                        log: &log,
                    };
                    let overview =
                        serde_json::to_value(graph.overview(20)).unwrap_or(serde_json::Value::Null);
                    let body = crate::dashboard_community::overview_json(overview, &facts);
                    request.respond(json_response(body.to_string()))
                }
                Err(error) => {
                    log_graph_unreadable(&error);
                    request.respond(graph_unreadable_response())
                }
            },
            "/api/guard/decisions" => {
                let graph = match community.graph() {
                    Ok(graph) => graph,
                    Err(error) => {
                        log_graph_unreadable(&error);
                        let _ = request.respond(graph_unreadable_response());
                        continue;
                    }
                };
                let (status, body) =
                    decisions_body(&graph, &query, &crate::suppress_io::current(), now_ms());
                request.respond(json_response(body).with_status_code(status))
            }
            "/api/guard/decision" => {
                let graph = match community.graph() {
                    Ok(graph) => graph,
                    Err(error) => {
                        log_graph_unreadable(&error);
                        let _ = request.respond(graph_unreadable_response());
                        continue;
                    }
                };
                let (status, body) = decision_body(&graph, &query, &crate::suppress_io::current());
                request.respond(json_response(body).with_status_code(status))
            }
            "/api/guard/history" => {
                let log = community.log();
                let (status, body) = history_body(&log, &query, now_ms());
                request.respond(json_response(body).with_status_code(status))
            }
            "/api/guard/protection" => {
                let outage = graph_io::current_outage();
                // What the record's flagged decisions reached for, so the paid
                // rows can say what happened HERE. An unreadable record says
                // no count at all.
                let flagged = community.graph().ok().map(|graph| {
                    crate::dashboard_community::flagged_concerns(
                        &graph.flagged_summaries(),
                        graph.record_span().oldest_at_ms,
                    )
                });
                let facts = crate::dashboard_community::ProtectionFacts {
                    now_ms: now_ms(),
                    os: std::env::consts::OS,
                    recording: outage.is_none(),
                    outage_since_unix: outage.as_ref().map(|outage| outage.since_unix),
                    lost_actions: outage.as_ref().map(|outage| outage.lost),
                    jail_backend: crate::contain_io::jail_backend(),
                    observe_installed: crate::observe_io::installed(),
                    openclaw_present: crate::observe_io::openclaw_present(),
                    alert_channels: crate::notify_io::channel_count(),
                    second_opinion_provider: crate::second_opinion_io::provider(),
                    suppress: crate::suppress_io::current(),
                    flagged,
                    // Filled from the worker's result by `protection_body`.
                    jail_check: None,
                };
                request.respond(json_response(protection_body(facts, jail_check.as_ref())))
            }
            "/api/guard/suppress" => {
                let log = community.log();
                let (config, dropped) = crate::suppress_io::current_with_ignored();
                request.respond(json_response(suppress_body(
                    exposed,
                    &config,
                    &dropped,
                    &log,
                    now_ms(),
                )))
            }
            "/api/guard/sessions" => {
                request.respond(sessions_response(|| community.graph(), &query, now_ms()))
            }
            // Deprecated: no page of the bundled dashboard calls this since
            // Community's Cases lists `guard/decisions`. Served for one release
            // so an older page left open keeps working.
            "/api/cases" => {
                let g = match graph_io::load_graph_checked() {
                    Ok(graph) => graph,
                    Err(error) => {
                        log_graph_unreadable(&error);
                        let _ = request.respond(graph_unreadable_response());
                        continue;
                    }
                };
                let session = query_param(&query, "session");
                let verdict = query_param(&query, "verdict");
                let q = query_param(&query, "q");
                let offset = query_param(&query, "offset")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let limit = query_param(&query, "limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(20)
                    .clamp(1, 100);
                let page = g.cases_page(
                    session.as_deref(),
                    verdict.as_deref(),
                    q.as_deref(),
                    offset,
                    limit,
                );
                let body = serde_json::to_string(&page).unwrap_or_else(|_| "{}".into());
                request.respond(json_response(body))
            }
            "/api/graph" => match graph_io::load_graph_checked() {
                Ok(graph) => request.respond(json_response(graph.to_json())),
                Err(error) => {
                    log_graph_unreadable(&error);
                    request.respond(graph_unreadable_response())
                }
            },
            "/api/meta" | "/api/guard/meta" => {
                // Re-stat per request rather than once at boot: the upgrade can
                // land at any moment, and a dashboard people leave running for
                // days is exactly where a boot-time answer goes stale.
                let freshness = started_as.freshness();
                // Re-stat this too, and for the same reason: Active Defence can
                // be installed (or licensed) while this dashboard is open, and a
                // boot-time answer would keep offering it for the rest of the
                // session. One read for both fields, so they cannot disagree.
                let ad_installed = crate::upsell_io::host_install();
                match agent_snapshot.as_ref() {
                    Some(shared) => {
                        let snapshot = read_agent_snapshot(shared);
                        request.respond(json_response(meta_json_with_freshness(
                            exposed,
                            &snapshot.guardrail,
                            freshness,
                            ad_installed,
                        )))
                    }
                    None => request.respond(json_response(meta_json_with_freshness(
                        exposed,
                        &GuardrailStatus {
                            mode: "unknown".into(),
                            guarded_agents: 0,
                        },
                        freshness,
                        ad_installed,
                    ))),
                }
            }
            "/api/agents" | "/api/guard/agents" => match agent_snapshot.as_ref() {
                Some(shared) => {
                    let snapshot = read_agent_snapshot(shared);
                    let body =
                        agent_payload_with_live_watcher(snapshot.json, watcher_status.as_ref());
                    // Last screened, from the decisions that name each agent,
                    // or from its channel when it is the only agent on it. An
                    // unreadable record adds nothing and hides nothing.
                    let (seen, channels, unnamed) = community
                        .graph()
                        .map(|graph| {
                            (
                                graph.agents_last_seen(),
                                graph.channels_last_seen(),
                                graph.unnamed_channels_last_seen(),
                            )
                        })
                        .unwrap_or_default();
                    let body = crate::dashboard_community::agents_with_last_screened(
                        &body, &seen, &channels, &unnamed,
                    );
                    request.respond(json_response(crate::openclaw_guard_io::with_own_tools(
                        body,
                    )))
                }
                None => request.respond(json_error_response(503, "user home is unavailable")),
            },
            "/api/token-intelligence" | "/api/guard/token-intelligence" => {
                match token_intelligence.as_ref() {
                    Some(shared) => request.respond(json_response(
                        crate::dashboard_community::token_intelligence_with_parts(
                            &token_intelligence_json(shared),
                        ),
                    )),
                    None => request.respond(json_error_response(503, "user home is unavailable")),
                }
            }
            other => serve_asset(request, other),
        };
    }
    std::process::ExitCode::SUCCESS
}

/// The longest value a Cases filter or id may carry. Longer is refused, never
/// cut: a cut id names a different decision.
const QUERY_VALUE_MAX: usize = 256;

/// The event log is read from its end, at most this much of it.
const EVENT_LOG_READ_MAX: u64 = 48 * 1024 * 1024;

/// The decision record and the guard's event log, each parsed once per
/// version of its file.
#[derive(Default)]
struct CommunityRecord {
    graph: crate::dashboard_community::CachedFile<innerwarden_graph::Graph>,
    log: crate::dashboard_community::CachedFile<crate::dashboard_community::EventLog>,
}

fn file_identity(path: &std::path::Path) -> Option<crate::dashboard_community::FileIdentity> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.len(), metadata.modified().ok()?))
}

impl CommunityRecord {
    fn graph(
        &mut self,
    ) -> Result<std::sync::Arc<innerwarden_graph::Graph>, graph_io::GraphLoadError> {
        let identity = graph_io::graph_path().as_deref().and_then(file_identity);
        self.graph
            .get_or_load(identity, graph_io::load_graph_checked)
    }

    fn log(&mut self) -> std::sync::Arc<crate::dashboard_community::EventLog> {
        let path = graph_io::sink_dir().map(|dir| dir.join("guard-events.jsonl"));
        let identity = path.as_deref().and_then(file_identity);
        match self
            .log
            .get_or_load::<()>(identity, || Ok(read_event_log(path.as_deref())))
        {
            Ok(log) => log,
            Err(()) => std::sync::Arc::new(crate::dashboard_community::EventLog::unreadable()),
        }
    }
}

/// Read the guard's event log: absent is an empty log, not an unreadable
/// one; a file too large to read whole is read from its end, dropping the
/// line the cut lands in.
fn read_event_log(path: Option<&std::path::Path>) -> crate::dashboard_community::EventLog {
    use std::io::{Read, Seek, SeekFrom};
    let empty = || crate::dashboard_community::parse_event_log("");
    let Some(path) = path else {
        return empty();
    };
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return empty(),
        Err(_) => return crate::dashboard_community::EventLog::unreadable(),
    };
    let length = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = length.saturating_sub(EVENT_LOG_READ_MAX);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return crate::dashboard_community::EventLog::unreadable();
    }
    let mut bytes = Vec::new();
    if file
        .take(EVENT_LOG_READ_MAX)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return crate::dashboard_community::EventLog::unreadable();
    }
    let text = String::from_utf8_lossy(&bytes);
    let text = if start > 0 {
        text.split_once('\n').map_or("", |(_, rest)| rest)
    } else {
        &text
    };
    crate::dashboard_community::parse_event_log(text)
}

/// The Cases list's query, validated. A value this route does not know is a
/// 400 with a code, never a filter silently dropped: a dropped filter would
/// list decisions the reader asked to leave out.
fn decision_query(query: &str) -> Result<innerwarden_graph::DecisionQuery, &'static str> {
    let bounded = |name: &str| -> Result<Option<String>, &'static str> {
        match query_param(query, name) {
            Some(value) if value.len() > QUERY_VALUE_MAX => Err("filter_too_long"),
            other => Ok(other),
        }
    };
    let outcome = bounded("outcome")?;
    if outcome
        .as_deref()
        .is_some_and(|outcome| !innerwarden_graph::OUTCOME_KEYS.contains(&outcome))
    {
        return Err("outcome_invalid");
    }
    let verdict = bounded("verdict")?;
    if verdict
        .as_deref()
        .is_some_and(|verdict| !matches!(verdict, "deny" | "review" | "allow" | "unknown"))
    {
        return Err("verdict_invalid");
    }
    let flagged_only = match query_param(query, "flagged").as_deref() {
        None | Some("1") => true,
        Some("0") => false,
        Some(_) => return Err("flagged_invalid"),
    };
    let limit = match query_param(query, "limit") {
        None => 25,
        Some(limit) => limit
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=innerwarden_graph::MAX_DECISIONS_PAGE).contains(limit))
            .ok_or("limit_invalid")?,
    };
    let cursor = crate::dashboard_community::parse_cursor(bounded("cursor")?.as_deref())
        .map_err(|()| "cursor_invalid")?;
    Ok(innerwarden_graph::DecisionQuery {
        flagged_only,
        outcome,
        verdict,
        reason: bounded("reason")?,
        reason_not: bounded("reason_not")?,
        session: bounded("session")?,
        text: bounded("q")?,
        cursor,
        limit,
    })
}

/// `GET /api/guard/decisions`, as a status and a body. Pure, so the route's
/// answers are testable without a socket.
fn decisions_body(
    graph: &innerwarden_graph::Graph,
    query: &str,
    suppress: &crate::suppress::SuppressConfig,
    now_ms: u64,
) -> (u16, String) {
    match decision_query(query) {
        Ok(decision_query) => {
            let page = graph.decisions_page(&decision_query);
            (
                200,
                crate::dashboard_community::decisions_json(&page, suppress, now_ms).to_string(),
            )
        }
        Err(code) => (400, serde_json::json!({ "error": code }).to_string()),
    }
}

/// The most sessions one answer lists, and how many when the request does
/// not say.
const MAX_SESSIONS_PAGE: usize = 50;
const DEFAULT_SESSIONS_PAGE: usize = 20;

/// The `limit` of a sessions request: 1 to 50, 20 when absent. Anything else
/// is refused with a code, never clamped: a clamp would answer a question
/// the reader did not ask.
fn sessions_limit(query: &str) -> Result<usize, &'static str> {
    match query_param(query, "limit") {
        None => Ok(DEFAULT_SESSIONS_PAGE),
        Some(limit) => limit
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=MAX_SESSIONS_PAGE).contains(limit))
            .ok_or("limit_invalid"),
    }
}

/// `GET /api/guard/protection`, as a body: the host's facts with the jail
/// check the background worker last made, read here, so the route cannot
/// answer "not checked here yet" for a check that ran. Pure but for the read
/// of `jail`.
fn protection_body(
    mut facts: crate::dashboard_community::ProtectionFacts,
    jail: Option<&SharedJailCheck>,
) -> String {
    facts.jail_check = read_jail_check(jail);
    crate::dashboard_community::protection_json(&facts).to_string()
}

/// `GET /api/guard/suppress`, as a body. `exposed` is whether this dashboard
/// answers on the network: then every list is withheld and only the counts
/// are served. Pure.
fn suppress_body(
    exposed: bool,
    config: &crate::suppress::SuppressConfig,
    dropped: &[String],
    log: &crate::dashboard_community::EventLog,
    now_ms: u64,
) -> String {
    crate::dashboard_community::suppress_json(&crate::dashboard_community::SuppressFacts {
        now_ms,
        exposed,
        config,
        dropped,
        log,
    })
    .to_string()
}

/// `GET /api/guard/sessions`, as a status and a body. Pure.
fn sessions_body(graph: &innerwarden_graph::Graph, query: &str, now_ms: u64) -> (u16, String) {
    match sessions_limit(query) {
        Ok(limit) => (
            200,
            crate::dashboard_community::sessions_json(
                &graph.recent_sessions(limit),
                &graph.record_span(),
                now_ms,
            )
            .to_string(),
        ),
        Err(code) => (400, serde_json::json!({ "error": code }).to_string()),
    }
}

/// The sessions route's answer: a bad `limit` is a 400 before the record is
/// read, and a record that cannot be read is the 503 every record route
/// answers.
fn sessions_response(
    graph: impl FnOnce() -> Result<std::sync::Arc<innerwarden_graph::Graph>, graph_io::GraphLoadError>,
    query: &str,
    now_ms: u64,
) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    if let Err(code) = sessions_limit(query) {
        return json_error_response(400, code);
    }
    match graph() {
        Ok(graph) => {
            let (status, body) = sessions_body(&graph, query, now_ms);
            json_response(body).with_status_code(status)
        }
        Err(error) => {
            log_graph_unreadable(&error);
            graph_unreadable_response()
        }
    }
}

/// `GET /api/guard/history`, as a status and a body: the log counted, or with
/// `kind=attempt` one page of messages. A messages cursor this log does not
/// hold is a 400 with the same code the decisions route answers, never page
/// one served again as "older".
fn history_body(
    log: &crate::dashboard_community::EventLog,
    query: &str,
    now_ms: u64,
) -> (u16, String) {
    if query_param(query, "kind").as_deref() != Some("attempt") {
        return (
            200,
            crate::dashboard_community::history_json(log, now_ms).to_string(),
        );
    }
    let limit = query_param(query, "limit")
        .and_then(|limit| limit.parse::<usize>().ok())
        .unwrap_or(25);
    let cursor = query_param(query, "cursor");
    if cursor
        .as_deref()
        .is_some_and(|cursor| cursor.len() > QUERY_VALUE_MAX)
    {
        return (
            400,
            serde_json::json!({ "error": "cursor_invalid" }).to_string(),
        );
    }
    match crate::dashboard_community::attempts_json(log, cursor.as_deref(), limit) {
        Ok(body) => (200, body.to_string()),
        Err(()) => (
            400,
            serde_json::json!({ "error": "cursor_invalid" }).to_string(),
        ),
    }
}

/// `GET /api/guard/decision?id=`, as a status and a body. A decision the
/// record no longer holds (a prune dropped it) is a 404 with a code the page
/// words, never an empty case.
fn decision_body(
    graph: &innerwarden_graph::Graph,
    query: &str,
    suppress: &crate::suppress::SuppressConfig,
) -> (u16, String) {
    match query_param(query, "id")
        .filter(|id| id.len() <= QUERY_VALUE_MAX)
        .and_then(|id| graph.decision(&id))
    {
        Some(detail) => (
            200,
            crate::dashboard_community::decision_json(&detail, suppress).to_string(),
        ),
        None => (
            404,
            serde_json::json!({ "error": "decision_not_in_record" }).to_string(),
        ),
    }
}

/// Extract a query-string parameter (`k=v&k2=v2`), with minimal `+`/`%XX`
/// decoding, or `None` when absent/empty. Pure/tested.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| decode(v))
        .filter(|s| !s.is_empty())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // Decode `%XX` from the RAW BYTES (never a str slice: a `%` followed by
        // the start of a multi-byte UTF-8 char would make `&s[i+1..i+3]` land on a
        // non-char-boundary and PANIC - a single crafted `?q=%€` would crash the
        // whole single-threaded dashboard).
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

use crate::graph_io;

fn json_response(body: String) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let content_type =
        tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
            .expect("static header");
    let cache_control = tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..])
        .expect("static header");
    let nosniff = tiny_http::Header::from_bytes(&b"X-Content-Type-Options"[..], &b"nosniff"[..])
        .expect("static header");
    tiny_http::Response::from_string(body)
        .with_header(content_type)
        .with_header(cache_control)
        .with_header(nosniff)
}

fn json_error_response(status: u16, error: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::json!({"error": error}).to_string();
    json_response(body).with_status_code(status)
}

fn log_graph_unreadable(error: &graph_io::GraphLoadError) {
    eprintln!("innerwarden dashboard: local decision record unavailable ({error})");
}

fn graph_unreadable_response() -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    json_response(
        serde_json::json!({
            "error": "graph_unreadable",
            "message": "Local decision record is temporarily unavailable."
        })
        .to_string(),
    )
    .with_status_code(503)
}

fn api_method_is_allowed(path: &str, method: &tiny_http::Method) -> bool {
    !path.starts_with("/api/") || method == &tiny_http::Method::Get
}

fn method_not_allowed_response() -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    let allow = tiny_http::Header::from_bytes(&b"Allow"[..], &b"GET"[..]).expect("static header");
    json_response(serde_json::json!({"error": "method not allowed"}).to_string())
        .with_status_code(405)
        .with_header(allow)
}

/// True when the last path segment has a file extension (e.g. `.js`, `.css`) - so
/// it names an ASSET, not a client-side SPA route. Pure/tested.
pub fn has_extension(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .map(|seg| seg.contains('.'))
        .unwrap_or(false)
}

fn respond_404_json(request: tiny_http::Request) -> std::io::Result<()> {
    let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
        .expect("static header");
    request.respond(
        tiny_http::Response::from_string("{\"error\":\"not found\"}")
            .with_status_code(404)
            .with_header(header),
    )
}

fn serve_asset(request: tiny_http::Request, url: &str) -> std::io::Result<()> {
    // An unknown /api/* route is a real 404 - never fall back to the SPA HTML (that
    // returned index.html with a 200 + wrong MIME for missing API routes).
    if url.starts_with("/api/") {
        return respond_404_json(request);
    }
    let path = asset_path(url);
    if let Some(file) = innerwarden_dashboard_kit::assets::get(&path) {
        // An exact asset: serve it with the MIME derived from ITS extension.
        let header =
            tiny_http::Header::from_bytes(&b"Content-Type"[..], content_type(&path).as_bytes())
                .expect("static header");
        return request
            .respond(tiny_http::Response::from_data(file.into_owned()).with_header(header));
    }
    if has_extension(&path) {
        // A missing asset (has an extension) is a 404 - do NOT return HTML with a
        // JavaScript/CSS MIME (a broken script tag was silently served as index.html).
        return request
            .respond(tiny_http::Response::from_string("not found").with_status_code(404));
    }
    // An extension-less path is a client-side SPA route → serve index.html as HTML.
    match innerwarden_dashboard_kit::assets::get("index.html") {
        Some(file) => {
            let header = tiny_http::Header::from_bytes(
                &b"Content-Type"[..],
                &b"text/html; charset=utf-8"[..],
            )
            .expect("static header");
            request.respond(tiny_http::Response::from_data(file.into_owned()).with_header(header))
        }
        None => {
            request.respond(tiny_http::Response::from_string("not found").with_status_code(404))
        }
    }
}

#[cfg(test)]
mod fixtures;

#[cfg(test)]
mod tests {
    use super::*;

    /// The suppress route's body, as the route builds it: open to the network,
    /// every list is withheld and only the counts are served. FAILS ON REVERT
    /// of `exposed` in the body (the patterns reach the network).
    #[test]
    fn suppress_route_body_withholds_every_list_when_exposed() {
        let config = crate::suppress::SuppressConfig {
            allow: vec!["npm run * --silent".into()],
            mute_rules: vec!["ATR-2026-030".into()],
            mute_categories: vec!["data-poisoning".into()],
        };
        let dropped = vec!["*".to_string()];
        let log = crate::dashboard_community::parse_event_log("");
        let exposed: serde_json::Value =
            serde_json::from_str(&suppress_body(true, &config, &dropped, &log, 1)).unwrap();
        assert_eq!(exposed["withheld"], "exposed");
        for list in ["allow", "dropped", "mute_rules", "mute_categories"] {
            assert_eq!(exposed[list], serde_json::json!([]), "{list}");
        }
        assert_eq!(exposed["counts"]["allow"], 1);
        let text = exposed.to_string();
        assert!(
            !text.contains("npm run") && !text.contains("ATR-2026-030"),
            "{text}"
        );
        let local: serde_json::Value =
            serde_json::from_str(&suppress_body(false, &config, &dropped, &log, 1)).unwrap();
        assert_eq!(local["withheld"], serde_json::Value::Null);
        assert_eq!(local["allow"].as_array().unwrap().len(), 1);
    }

    fn host_facts() -> crate::dashboard_community::ProtectionFacts {
        crate::dashboard_community::ProtectionFacts {
            now_ms: 1_790_000_000_000,
            os: "linux",
            recording: true,
            outage_since_unix: None,
            lost_actions: None,
            jail_backend: Some("bwrap"),
            observe_installed: false,
            openclaw_present: false,
            alert_channels: 0,
            second_opinion_provider: None,
            suppress: crate::suppress::SuppressConfig::default(),
            flagged: None,
            jail_check: None,
        }
    }

    /// The protection route's body reads the jail check the worker made:
    /// "not checked here yet" only until it answers. FAILS ON REVERT of the
    /// read (AI Jail read "Not checked here yet" forever).
    #[test]
    fn protection_route_body_reads_the_workers_jail_check() {
        let shared = jail_check_initial();
        let before: serde_json::Value =
            serde_json::from_str(&protection_body(host_facts(), Some(&shared))).unwrap();
        assert_eq!(before["jail"]["checks_pass"], serde_json::Value::Null);
        *shared.write().unwrap() = Some(crate::dashboard_community::jail_check(
            Some(Ok(())),
            1_790_000_000_000,
        ));
        let after: serde_json::Value =
            serde_json::from_str(&protection_body(host_facts(), Some(&shared))).unwrap();
        assert_eq!(after["jail"]["checks_pass"], true);
        let failed =
            crate::dashboard_community::jail_check(Some(Err(vec!["a check stopped it".into()])), 1);
        *shared.write().unwrap() = Some(failed);
        let stopped: serde_json::Value =
            serde_json::from_str(&protection_body(host_facts(), Some(&shared))).unwrap();
        assert_eq!(stopped["jail"]["checks_pass"], false);
        assert_eq!(
            stopped["jail"]["advice"],
            serde_json::json!(["a check stopped it"])
        );
        let none: serde_json::Value =
            serde_json::from_str(&protection_body(host_facts(), None)).unwrap();
        assert_eq!(none["jail"]["checks_pass"], serde_json::Value::Null);
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_subcommand_word_is_refused_not_skipped() {
        for word in ["tunnel", "open", "status"] {
            let err = parse_args(&args(&[word])).unwrap_err();
            assert!(err.contains(word), "{err}");
        }
        assert!(parse_args(&args(&["--bind", "127.0.0.1:9", "tunnel"])).is_err());
    }

    #[test]
    fn a_bind_without_an_address_is_refused() {
        assert!(parse_args(&args(&["--bind"])).is_err());
        assert!(parse_args(&args(&["--bind", "--expose"])).is_err());
    }

    #[test]
    fn the_documented_flags_still_parse() {
        assert_eq!(parse_args(&[]).unwrap(), (DEFAULT_BIND.to_string(), false));
        assert_eq!(
            parse_args(&args(&["--bind", "0.0.0.0:1", "--expose"])).unwrap(),
            ("0.0.0.0:1".to_string(), true)
        );
    }

    #[test]
    fn asset_path_maps_root_and_strips_slash() {
        assert_eq!(asset_path("/"), "index.html");
        assert_eq!(asset_path(""), "index.html");
        assert_eq!(asset_path("/assets/index-abc.js"), "assets/index-abc.js");
        assert_eq!(asset_path("/assets/x.css?v=1"), "assets/x.css");
    }

    #[test]
    fn query_param_parses_decodes_and_ignores_empty() {
        let q = "verdict=deny&q=rm+%2Frf&offset=20&session=agent-1";
        assert_eq!(query_param(q, "verdict").as_deref(), Some("deny"));
        assert_eq!(query_param(q, "q").as_deref(), Some("rm /rf"));
        assert_eq!(query_param(q, "offset").as_deref(), Some("20"));
        assert_eq!(query_param(q, "session").as_deref(), Some("agent-1"));
        assert_eq!(query_param(q, "missing"), None);
        assert_eq!(query_param("q=", "q"), None, "empty value is None");
        assert_eq!(query_param("", "q"), None);
    }

    #[test]
    fn decode_never_panics_on_percent_before_multibyte_utf8() {
        // A `%` immediately followed by the start of a multi-byte UTF-8 char used
        // to panic (str-slice on a non-char-boundary) - a single `?q=%€` request
        // could crash the whole dashboard. Now it is decoded byte-wise: the `%` is
        // kept verbatim (no valid hex pair follows) and nothing panics.
        assert_eq!(decode("%\u{20AC}"), "%\u{20AC}"); // %€ (3-byte)
        assert_eq!(decode("%\u{1F600}"), "%\u{1F600}"); // %😀 (4-byte)
        assert_eq!(
            query_param("q=%\u{20AC}", "q").as_deref(),
            Some("%\u{20AC}")
        );
        // a genuine escape still decodes
        assert_eq!(decode("rm%20%2Frf"), "rm /rf");
    }

    #[test]
    fn content_type_by_extension() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(
            content_type("assets/a.js"),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(content_type("assets/a.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("x.unknown"), "application/octet-stream");
    }

    #[test]
    fn every_new_community_route_is_get_only() {
        for path in [
            "/api/guard/decisions",
            "/api/guard/decision",
            "/api/guard/history",
            "/api/guard/protection",
            "/api/guard/suppress",
            "/api/guard/sessions",
        ] {
            assert!(api_method_is_allowed(path, &tiny_http::Method::Get));
            for method in [
                tiny_http::Method::Post,
                tiny_http::Method::Put,
                tiny_http::Method::Delete,
                tiny_http::Method::Patch,
            ] {
                assert!(!api_method_is_allowed(path, &method), "{path} {method:?}");
            }
        }
        // And every JSON answer carries the same headers the old routes did.
        let response = json_response("{}".into());
        let headers: Vec<String> = response
            .headers()
            .iter()
            .map(|header| format!("{}: {}", header.field, header.value))
            .collect();
        assert!(headers.contains(&"Cache-Control: no-store".to_string()));
        assert!(headers.contains(&"X-Content-Type-Options: nosniff".to_string()));
    }

    fn decisions_fixture() -> innerwarden_graph::Graph {
        let mut graph = innerwarden_graph::Graph::new();
        for seq in 0..3usize {
            graph.ingest_verdict_with_context(
                "s1",
                seq,
                &format!("bash /tmp/{seq}.sh"),
                &serde_json::json!({"recommendation": "review", "explanation": "references world-writable directory: /tmp/"}),
                innerwarden_graph::DecisionContext {
                    mode: innerwarden_graph::DecisionMode::Monitor,
                    outcome: innerwarden_graph::DecisionOutcome::Allowed,
                    recorded_at_ms: Some(1_000 + seq as u64),
                },
            );
        }
        graph
    }

    /// A `limit` outside 1 to 50, or not a number, is a 400 with a code;
    /// none is the default 20.
    #[test]
    fn sessions_route_rejects_a_bad_limit_with_a_code() {
        let graph = decisions_fixture();
        for query in ["limit=0", "limit=51", "limit=x", "limit=-1", "limit=2.5"] {
            let (status, body) = sessions_body(&graph, query, 0);
            assert_eq!(status, 400, "{query}");
            assert_eq!(body, r#"{"error":"limit_invalid"}"#, "{query}");
        }
        for (query, status) in [("", 200), ("limit=1", 200), ("limit=50", 200)] {
            assert_eq!(sessions_body(&graph, query, 0).0, status, "{query}");
        }
        let (_, body) = sessions_body(&graph, "", 0);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(body["items"].as_array().unwrap().len() <= DEFAULT_SESSIONS_PAGE);
        assert_eq!(body["schema_version"], 1);
        // The 400 comes before the record is read.
        let response = sessions_response(
            || panic!("the record is not read for a bad limit"),
            "limit=0",
            0,
        );
        assert_eq!(response.status_code().0, 400);
    }

    /// A record that cannot be read is the same 503 every record route
    /// answers, never an empty list.
    #[test]
    fn sessions_route_answers_503_on_an_unreadable_record() {
        let response = sessions_response(|| Err(graph_io::GraphLoadError::Unreadable), "", 0);
        assert_eq!(response.status_code().0, 503);
        let response = sessions_response(
            || Ok(std::sync::Arc::new(decisions_fixture())),
            "limit=20",
            0,
        );
        assert_eq!(response.status_code().0, 200);
    }

    /// The jail check starts with no answer: the page says "not checked here
    /// yet" until the worker's first result. FAILS ON REVERT of the `None`
    /// initial state.
    #[test]
    fn the_jail_check_has_no_answer_before_the_worker_runs() {
        let shared = jail_check_initial();
        assert_eq!(read_jail_check(Some(&shared)), None);
        assert_eq!(read_jail_check(None), None);
    }

    #[test]
    fn decision_route_answers_404_for_a_pruned_id() {
        let mut graph = decisions_fixture();
        let suppress = crate::suppress::SuppressConfig::default();
        let (status, body) = decision_body(&graph, "id=cmd%3As1%3A0", &suppress);
        assert_eq!(status, 200, "{body}");
        graph.nodes.retain(|node| node.id != "cmd:s1:0");
        let (status, body) = decision_body(&graph, "id=cmd%3As1%3A0", &suppress);
        assert_eq!(status, 404);
        assert!(body.contains("decision_not_in_record"));
        let (status, _) = decision_body(&graph, "", &suppress);
        assert_eq!(status, 404);
    }

    #[test]
    fn decisions_route_refuses_what_it_does_not_know() {
        let graph = decisions_fixture();
        let suppress = crate::suppress::SuppressConfig::default();
        let (status, body) = decisions_body(&graph, "limit=2", &suppress, 5);
        assert_eq!(status, 200);
        let page: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(page["items"].as_array().unwrap().len(), 2);
        assert_eq!(page["total"], 3);
        let cursor = page["next_cursor"].as_str().unwrap().to_string();
        let (status, body) =
            decisions_body(&graph, &format!("limit=2&cursor={cursor}"), &suppress, 5);
        assert_eq!(status, 200);
        let next: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(next["items"].as_array().unwrap().len(), 1);
        for (query, code) in [
            ("outcome=everything", "outcome_invalid"),
            ("verdict=maybe", "verdict_invalid"),
            ("flagged=yes", "flagged_invalid"),
            ("limit=51", "limit_invalid"),
            ("limit=0", "limit_invalid"),
            ("cursor=not-a-cursor", "cursor_invalid"),
        ] {
            let (status, body) = decisions_body(&graph, query, &suppress, 5);
            assert_eq!(status, 400, "{query}");
            assert!(body.contains(code), "{query}: {body}");
        }
        let long = format!("q={}", "a".repeat(300));
        assert_eq!(decisions_body(&graph, &long, &suppress, 5).0, 400);
    }

    #[test]
    fn a_missing_event_log_is_empty_and_a_large_one_is_read_from_its_end() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = read_event_log(Some(&dir.path().join("guard-events.jsonl")));
        assert!(missing.readable);
        assert_eq!(missing.blocked.len(), 0);
        let path = dir.path().join("guard-events.jsonl");
        std::fs::write(
            &path,
            "{\"kind\":\"guard.blocked\",\"ts\":1,\"outcome\":\"blocked\"}\n",
        )
        .unwrap();
        let log = read_event_log(Some(&path));
        assert_eq!(log.blocked.len(), 1);
        assert_eq!(read_event_log(None).blocked.len(), 0);
    }

    #[test]
    fn agent_next_steps_keep_the_mode_the_host_runs_in() {
        let new_in_monitor =
            agent_next_step("cursor", "not_configured", "automatic", "monitor", false).unwrap();
        assert_eq!(
            new_in_monitor.command,
            "innerwarden agents connect cursor --monitor"
        );
        let new_in_enforce =
            agent_next_step("cursor", "not_configured", "automatic", "enforce", false).unwrap();
        assert_eq!(new_in_enforce.command, "innerwarden agents connect cursor");
        let partial = agent_next_step("codex", "partial", "automatic", "partial", true).unwrap();
        assert_eq!(
            partial.command,
            "innerwarden agents connect codex --monitor"
        );
        let watching =
            agent_next_step("claude-code", "monitor", "automatic", "monitor", false).unwrap();
        assert_eq!(watching.command, "innerwarden enforce");
        assert_eq!(
            watching.line,
            "Switches every connected agent from Monitor to Enforce: a deny is refused before it runs."
        );
        assert!(agent_next_step("cursor", "enforce", "automatic", "enforce", false).is_none());
        assert!(agent_next_step("x", "not_configured", "unsupported", "monitor", false).is_none());
        assert!(agent_next_step("x", "unknown", "automatic", "monitor", false).is_none());
    }

    /// A home with an executable stand-in for the CLI, the path the wrappers
    /// and the hook run: a wrapper whose program is gone is not guarded.
    fn home_with_cli() -> (tempfile::TempDir, String) {
        let home = tempfile::TempDir::new().unwrap();
        if !cfg!(unix) {
            return (home, "/abs/innerwarden".into());
        }
        let path = home.path().join("abs/innerwarden");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bin = path.display().to_string();
        (home, bin)
    }

    fn write_in(home: &std::path::Path, rel: &str, body: &str) {
        let path = home.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn row_of(payload: &serde_json::Value, id: &str) -> serde_json::Value {
        payload["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == id)
            .unwrap_or_else(|| panic!("{id} row: {payload}"))
            .clone()
    }

    fn payload_for(home: &std::path::Path, bin: &str) -> serde_json::Value {
        let rows = innerwarden_agent_guard::agents_ops::rows(home);
        serde_json::from_str(&agents_json_with_status(
            home, &rows, false, None, bin, None,
        ))
        .unwrap()
    }

    fn connect(home: &std::path::Path, bin: &str, args: &[&str]) {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let outcome =
            innerwarden_agent_guard::agents_ops::run_with_guard_bin_outcome(home, &args, bin);
        assert!(
            !outcome.lines.iter().any(|line| line.contains("failed:")),
            "{:?}",
            outcome.lines
        );
    }

    /// The row says what `status` says the agent's wiring judges, in its
    /// words: the hook with its file tools, and the proxy.
    #[test]
    fn agents_row_judges_matches_status_tool_classes() {
        let (home, bin) = home_with_cli();
        write_in(home.path(), ".claude/settings.json", "{}");
        write_in(
            home.path(),
            ".cursor/mcp.json",
            r#"{"mcpServers":{"fs":{"command":"npx"}}}"#,
        );
        connect(home.path(), &bin, &["connect", "--all", "--monitor"]);
        let payload = payload_for(home.path(), &bin);
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        for id in ["claude-code", "cursor"] {
            let row = row_of(&payload, id);
            assert_eq!(row["guardrail"]["mode"], "monitor", "{row}");
            let status_row = rows.iter().find(|r| r.name == id).unwrap();
            let classes = crate::status::tool_classes_for(home.path(), [status_row]);
            let (key, line) = crate::status::judges(&classes[0]);
            assert_eq!(row["judges"], key, "{row}");
            assert_eq!(row["judges_line"], line.as_str(), "{row}");
            let printed = match crate::status::tool_classes_finding(&classes[0]) {
                crate::status::Finding::Working(text) => text,
                other => panic!("{other:?}"),
            };
            // The first line: a hook beside the proxy (Cursor's) prints its
            // gaps on the lines after it.
            let first = printed.lines().next().unwrap_or_default();
            assert!(
                first
                    .to_lowercase()
                    .ends_with(&row["judges_line"].as_str().unwrap().to_lowercase()),
                "{printed}"
            );
        }
        assert_eq!(
            row_of(&payload, "claude-code")["judges"],
            "shell_and_privileged_files"
        );
        // Cursor's hooks are on beside the proxy since `agents connect` wires
        // them; they do not judge its file edits.
        assert_eq!(row_of(&payload, "cursor")["judges"], "shell_mcp_and_reads");
    }

    /// FAILS ON REVERT: a Bash hook that runs beside file-tool and result
    /// hooks pointing at a program that is gone. The row says what `status`
    /// says, word for word, with the fix, and does not claim the file changes
    /// are judged.
    #[cfg(unix)]
    #[test]
    fn agents_row_names_the_tools_a_gone_hook_leaves_unscreened() {
        let (home, bin) = home_with_cli();
        let gone = home.path().join("gone/innerwarden").display().to_string();
        let hook = |program: &str| {
            serde_json::json!([{"type": "command",
                "command": format!("{} hook --agent claude-code",
                    serde_json::to_string(program).unwrap())}])
        };
        let settings = serde_json::json!({"hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": hook(&bin)},
                {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": hook(&gone)}
            ],
            "PostToolUse": [{"matcher": "*", "hooks": hook(&gone)}]
        }});
        write_in(home.path(), ".claude/settings.json", &settings.to_string());
        let row = row_of(&payload_for(home.path(), &bin), "claude-code");

        let sentence = format!(
            "Write/Edit/MultiEdit/NotebookEdit not screened, PostToolUse (every tool) not \
             screened: its hook runs {gone}, which does not exist"
        );
        assert_eq!(
            row["unscreened"]["line"],
            crate::status::partly_unscreened_words("claude-code", &sentence).as_str(),
            "{row}"
        );
        let status_row = innerwarden_agent_guard::agents_ops::rows(home.path())
            .into_iter()
            .find(|r| r.name == "claude-code")
            .unwrap();
        assert_eq!(
            row["unscreened"]["command"],
            innerwarden_agent_guard::agents_ops::hook_repair_command(home.path(), &status_row)
                .as_str(),
            "{row}"
        );
        assert!(row.get("judges").is_none(), "{row}");
        assert!(row.get("judges_line").is_none(), "{row}");

        // Every hook running again: no line, and the judges come back.
        let healthy = settings.to_string().replace(&gone, &bin);
        std::fs::write(home.path().join(".claude/settings.json"), healthy).unwrap();
        let row = row_of(&payload_for(home.path(), &bin), "claude-code");
        assert!(row.get("unscreened").is_none(), "{row}");
        assert!(row.get("judges").is_some(), "{row}");
    }

    /// Settings that cannot be parsed say nothing about what is judged:
    /// the field is absent, never a guess.
    #[test]
    fn agents_row_judges_is_absent_when_settings_are_unreadable() {
        let (home, _) = home_with_cli();
        write_in(home.path(), ".claude/settings.json", "not json");
        let agent = innerwarden_agent_guard::agents::AgentStatus {
            name: "claude-code".into(),
            pids: Vec::new(),
            installed: true,
            evidence: Vec::new(),
            hookable: true,
            mcp_json: None,
            mcp_toml: None,
            mcp_yaml: None,
            guarded: true,
            mode: None,
        };
        for mode in ["monitor", "enforce", "mixed"] {
            assert_eq!(agent_judges(home.path(), &agent, mode), None, "{mode}");
        }
        std::fs::write(home.path().join(".claude/settings.json"), "{}").unwrap();
        assert!(agent_judges(home.path(), &agent, "monitor").is_some());
        assert_eq!(agent_judges(home.path(), &agent, "partial"), None);
        assert_eq!(agent_judges(home.path(), &agent, "not_configured"), None);
    }

    /// `config_changed_at` is the time the file `agent_mode` reads was last
    /// written: the hook's settings for Claude Code, the MCP config for a
    /// proxy agent.
    #[test]
    fn config_changed_at_is_the_mtime_of_the_file_agent_mode_read() {
        let (home, bin) = home_with_cli();
        write_in(home.path(), ".claude/settings.json", "{}");
        write_in(
            home.path(),
            ".codex/config.toml",
            "[mcp_servers.icm]\ncommand = \"icm\"\n",
        );
        connect(home.path(), &bin, &["connect", "--all", "--monitor"]);
        let set = |rel: &str, secs: u64| {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(home.path().join(rel))
                .unwrap();
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
                .unwrap();
        };
        set(".claude/settings.json", 1_790_680_000);
        set(".codex/config.toml", 1_790_600_000);
        let payload = payload_for(home.path(), &bin);
        assert_eq!(
            row_of(&payload, "claude-code")["guardrail"]["config_changed_at"],
            crate::dashboard_community::rfc3339(1_790_680_000_000)
        );
        assert_eq!(
            row_of(&payload, "codex")["guardrail"]["config_changed_at"],
            crate::dashboard_community::rfc3339(1_790_600_000_000)
        );
    }

    /// A config reached through a link is not read for its time: the same
    /// rule `agent_mode` keeps.
    #[cfg(unix)]
    #[test]
    fn config_changed_at_is_absent_for_a_symlinked_config() {
        let (home, _) = home_with_cli();
        write_in(home.path(), "dotfiles/mcp.json", r#"{"mcpServers":{}}"#);
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::os::unix::fs::symlink(
            home.path().join("dotfiles/mcp.json"),
            home.path().join(".cursor/mcp.json"),
        )
        .unwrap();
        let agent = innerwarden_agent_guard::agents::AgentStatus {
            name: "cursor".into(),
            pids: Vec::new(),
            installed: true,
            evidence: Vec::new(),
            hookable: false,
            mcp_json: Some(".cursor/mcp.json".into()),
            mcp_toml: None,
            mcp_yaml: None,
            guarded: true,
            mode: None,
        };
        assert_eq!(agent_config_changed_ms(home.path(), &agent), None);
        // A link in a folder on the way is refused the same way.
        write_in(home.path(), "real-claude/settings.json", "{}");
        std::os::unix::fs::symlink(home.path().join("real-claude"), home.path().join(".claude"))
            .unwrap();
        let hook = innerwarden_agent_guard::agents::AgentStatus {
            name: "claude-code".into(),
            hookable: true,
            mcp_json: None,
            ..agent.clone()
        };
        assert_eq!(agent_config_changed_ms(home.path(), &hook), None);
        // And a plain file is read.
        std::fs::remove_file(home.path().join(".cursor/mcp.json")).unwrap();
        write_in(home.path(), ".cursor/mcp.json", r#"{"mcpServers":{}}"#);
        assert!(agent_config_changed_ms(home.path(), &agent).is_some());
    }

    /// For one mechanism: switch one agent to Enforce and back with the
    /// commands `mode_steps` serves, read the mode back through
    /// `agent_mode`, and check the other agent kept its own.
    fn switch_reads_back(rel: &str, body: &str, id: &str) {
        let (home, bin) = home_with_cli();
        write_in(home.path(), rel, body);
        // A second agent, in monitor, that must keep its mode.
        let (other_rel, other_id) = if id == "cursor" {
            (".gemini/settings.json", "gemini")
        } else {
            (".cursor/mcp.json", "cursor")
        };
        write_in(
            home.path(),
            other_rel,
            r#"{"mcpServers":{"other":{"command":"node","args":["s.js"]}}}"#,
        );
        connect(home.path(), &bin, &["connect", "--all", "--monitor"]);
        let mode_of = |id: &str| {
            let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
            let row = rows.iter().find(|r| r.name == id).unwrap();
            agent_mode(home.path(), row)
        };
        assert_eq!(mode_of(id), "monitor");
        assert_eq!(mode_of(other_id), "monitor");

        let payload = payload_for(home.path(), &bin);
        let steps = &row_of(&payload, id)["mode_steps"];
        let enforce = steps["enforce"]["command"].as_str().expect("enforce step");
        assert!(steps.get("monitor").is_none(), "{steps}");
        let args: Vec<&str> = enforce
            .strip_prefix("innerwarden agents ")
            .unwrap()
            .split(' ')
            .collect();
        connect(home.path(), &bin, &args);
        assert_eq!(mode_of(id), "enforce", "{enforce}");
        assert_eq!(
            mode_of(other_id),
            "monitor",
            "the other agent kept its mode"
        );

        let payload = payload_for(home.path(), &bin);
        let steps = &row_of(&payload, id)["mode_steps"];
        let monitor = steps["monitor"]["command"].as_str().expect("monitor step");
        assert!(steps.get("enforce").is_none(), "{steps}");
        let args: Vec<&str> = monitor
            .strip_prefix("innerwarden agents ")
            .unwrap()
            .split(' ')
            .collect();
        connect(home.path(), &bin, &args);
        assert_eq!(mode_of(id), "monitor", "{monitor}");
        assert_eq!(mode_of(other_id), "monitor");
    }

    /// FAILS ON REVERT of the per-agent switch: a step that does not reach
    /// the agent's own wiring leaves it in monitor.
    #[test]
    fn per_agent_switch_reads_back_through_agent_mode_hook() {
        switch_reads_back(".claude/settings.json", "{}", "claude-code");
    }

    #[test]
    fn per_agent_switch_reads_back_through_agent_mode_mcp_json() {
        switch_reads_back(
            ".cursor/mcp.json",
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","server"]}}}"#,
            "cursor",
        );
    }

    #[test]
    fn per_agent_switch_reads_back_through_agent_mode_mcp_toml() {
        switch_reads_back(
            ".codex/config.toml",
            "[mcp_servers.icm]\ncommand = \"icm\"\n",
            "codex",
        );
    }

    /// An agent with no wiring this file reads its mode from gets no step
    /// of its own, and neither does one in a state the switch does not
    /// apply to.
    #[test]
    fn mode_steps_are_absent_for_an_unproven_mechanism() {
        let agent = innerwarden_agent_guard::agents::AgentStatus {
            name: "goose".into(),
            pids: Vec::new(),
            installed: true,
            evidence: Vec::new(),
            hookable: false,
            mcp_json: None,
            mcp_toml: None,
            mcp_yaml: None,
            guarded: true,
            mode: None,
        };
        for mode in ["monitor", "enforce", "mixed"] {
            assert_eq!(agent_mode_steps(&agent, mode, "manual"), None, "{mode}");
        }
        let cursor = innerwarden_agent_guard::agents::AgentStatus {
            name: "cursor".into(),
            mcp_json: Some(".cursor/mcp.json".into()),
            ..agent.clone()
        };
        assert!(agent_mode_steps(&cursor, "monitor", "automatic").is_some());
        for mode in ["partial", "not_configured", "unknown"] {
            assert_eq!(agent_mode_steps(&cursor, mode, "automatic"), None, "{mode}");
        }
        assert_eq!(agent_mode_steps(&cursor, "monitor", "unsupported"), None);
        let mixed = agent_mode_steps(&cursor, "mixed", "automatic").unwrap();
        assert!(mixed.enforce.is_some() && mixed.monitor.is_some());
    }

    /// The server counts belong to an agent screened through the proxy: a
    /// hook agent has none.
    #[test]
    fn agents_row_mcp_is_absent_for_a_hook_agent() {
        let (home, bin) = home_with_cli();
        write_in(home.path(), ".claude/settings.json", "{}");
        write_in(
            home.path(),
            ".cursor/mcp.json",
            r#"{"mcpServers":{"fs":{"command":"npx"},"git":{"command":"uvx"},"docs":{"url":"https://example.com/mcp"}}}"#,
        );
        connect(home.path(), &bin, &["connect", "cursor", "--monitor"]);
        let payload = payload_for(home.path(), &bin);
        assert!(
            row_of(&payload, "claude-code").get("mcp").is_none(),
            "{payload}"
        );
        // `docs`, reached by URL alone, is one Cursor signs in to by itself:
        // the connect leaves it as it is, and it counts as remote.
        assert_eq!(
            row_of(&payload, "cursor")["mcp"],
            serde_json::json!({"stdio": 2, "wrapped": 2, "remote": 1})
        );
    }

    /// Every row that can be connected carries its restart words; the
    /// restart words are the agent's own.
    #[test]
    fn agents_rows_carry_their_restart_words() {
        let (home, bin) = home_with_cli();
        write_in(home.path(), ".claude/settings.json", "{}");
        write_in(
            home.path(),
            ".codex/config.toml",
            "[mcp_servers.icm]\ncommand = \"icm\"\n",
        );
        let payload = payload_for(home.path(), &bin);
        assert_eq!(
            row_of(&payload, "claude-code")["restart"],
            serde_json::json!({
                "how": "In Claude Code, type /exit, then run claude.",
                "why": "An agent reads its hook or MCP config only when it starts.",
            })
        );
        assert_eq!(
            row_of(&payload, "codex")["restart"]["how"],
            "Quit Codex and start it again."
        );
    }

    /// An agent with its own hook on (Gemini here; Codex reads through the
    /// same `hook_state`, behind its trust record) reads as screened by that
    /// hook, as `status` says: the mechanism, the mode and the count of
    /// screened agents. Gemini here has no MCP server, so the hook is all
    /// there is.
    ///
    /// FAILS ON REVERT: count only `status_is_effectively_guarded` in
    /// `dashboard_guarded` and the Gemini whose hook screens it reads
    /// `not_configured`, with no mechanism and no agent counted.
    #[cfg(unix)]
    #[test]
    fn an_agent_with_its_own_hook_on_reads_as_screened_by_hook() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join("guard-bin/innerwarden");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = bin.display().to_string();
        std::fs::create_dir_all(home.path().join(".gemini")).unwrap();
        std::fs::write(home.path().join(".gemini/settings.json"), "{}").unwrap();
        let connect = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
            let outcome = innerwarden_agent_guard::agents_ops::run_with_guard_bin_outcome(
                home.path(),
                &args,
                &bin,
            );
            assert_eq!(outcome.configured, 1, "{:?}", outcome.lines);
        };
        let gemini = || {
            let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
            let payload: serde_json::Value = serde_json::from_str(&agents_json_with_status(
                home.path(),
                &rows,
                false,
                None,
                &bin,
                None,
            ))
            .unwrap();
            (
                row_of(&payload, "gemini").clone(),
                guardrail_status_from_rows(home.path(), &rows),
            )
        };

        let (before, host) = gemini();
        assert_eq!(before["guardrail"]["mode"], "not_configured", "{before}");
        assert_eq!(host.guarded_agents, 0);

        connect(&["connect", "gemini"]);
        let (row, host) = gemini();
        assert_eq!(row["guardrail"]["mechanism"], "pretooluse_hook", "{row}");
        assert_eq!(row["guardrail"]["mode"], "enforce", "{row}");
        assert_eq!(host.guarded_agents, 1);
        assert_eq!(host.mode, "enforce");

        connect(&["connect", "gemini", "--monitor"]);
        let (row, host) = gemini();
        assert_eq!(row["guardrail"]["mechanism"], "pretooluse_hook", "{row}");
        assert_eq!(row["guardrail"]["mode"], "monitor", "{row}");
        assert_eq!(host.mode, "monitor");
    }

    #[test]
    fn the_first_agent_on_a_new_host_is_connected_in_monitor_mode() {
        // Nothing connected yet, or a host mode that could not be read: start
        // watching, as Getting started and the agent card say. `agents
        // connect` alone would enforce.
        for host in ["not_configured", "unknown"] {
            let step =
                agent_next_step("claude-code", "not_configured", "automatic", host, false).unwrap();
            assert_eq!(
                step.command, "innerwarden agents connect claude-code --monitor",
                "{host}"
            );
            assert!(step.line.contains("monitor mode"), "{host}");
        }
    }

    #[test]
    fn an_unnamed_hook_is_offered_the_reconnect_that_names_it_in_its_own_mode() {
        let hook = |command: &str| serde_json::json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": command}]}]}});
        let step =
            identity_step("claude-code", &hook("\"/opt/innerwarden\" hook --monitor")).unwrap();
        assert_eq!(
            step.command,
            "innerwarden agents connect claude-code --monitor"
        );
        let step = identity_step("claude-code", &hook("\"/opt/innerwarden\" hook")).unwrap();
        assert_eq!(step.command, "innerwarden agents connect claude-code");
        assert!(identity_step(
            "claude-code",
            &hook("\"/opt/innerwarden\" hook --monitor --agent claude-code")
        )
        .is_none());
    }

    /// MCP agents connected before wrappers named their agent, as the Agents
    /// page reads them: each is offered the reconnect in its own mode, JSON
    /// and TOML alike. One whose proxies already record it is not, and
    /// neither is one whose wrapper runs another copy of the CLI, since that
    /// reconnect would move it as well as name it.
    ///
    /// FAILS ON REVERT: offer the identity step to hook agents only (the old
    /// `agent.hookable && effectively_guarded`), and OpenClaw and Codex have
    /// none, so their cases keep saying "An agent" with nothing saying why.
    #[test]
    fn an_unnamed_mcp_agent_is_offered_the_reconnect_that_names_it_in_its_own_mode() {
        let home = tempfile::TempDir::new().unwrap();
        let write = |rel: &str, body: String| {
            let path = home.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        };
        // The CLI the wrappers run must be there to start: a wrapper whose
        // binary is gone is not guarded at all. Off Unix the fixed path is not
        // absolute and is judged unknown, which still counts as wired.
        let installed = |rel: &str| -> String {
            if !cfg!(unix) {
                return format!("/{rel}");
            }
            let path = home.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            path.display().to_string()
        };
        let bin = installed("abs/innerwarden");
        write(
            ".openclaw/openclaw.json",
            format!(
                r#"{{"mcp":{{"servers":{{"fs":{{"command":"{bin}","args":["proxy","--mode","advisory","--","npx"]}}}}}}}}"#
            ),
        );
        write(
            ".codex/config.toml",
            format!(
                "[mcp_servers.icm]\ncommand = \"{bin}\"\nargs = [\"proxy\", \"--mode\", \"guard\", \"--\", \"icm\"]\n"
            ),
        );
        write(
            ".cursor/mcp.json",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"{bin}","args":["proxy","--label","cursor","--agent","cursor","--mode","advisory","--","npx"]}}}}}}"#
            ),
        );
        // Another copy of the CLI, also there to start.
        let other_copy = installed("opt/pinned/innerwarden");
        write(
            ".gemini/settings.json",
            format!(
                r#"{{"mcpServers":{{"s":{{"command":"{other_copy}","args":["proxy","--mode","advisory","--","npx"]}}}}}}"#
            ),
        );

        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let payload: serde_json::Value = serde_json::from_str(&agents_json_with_status(
            home.path(),
            &rows,
            false,
            None,
            &bin,
            None,
        ))
        .unwrap();
        let agent = |id: &str| {
            payload["agents"]
                .as_array()
                .unwrap()
                .iter()
                .find(|agent| agent["id"] == id)
                .unwrap_or_else(|| panic!("{id} row: {payload}"))
                .clone()
        };
        let line = "Not every one of its MCP servers carries its name, so the cases those record do not say it asked. Reconnecting in the same mode adds the name; nothing else changes.";
        for (id, command) in [
            ("openclaw", "innerwarden agents connect openclaw --monitor"),
            ("codex", "innerwarden agents connect codex"),
        ] {
            let row = agent(id);
            assert_eq!(row["guardrail"]["mechanism"], "mcp_proxy", "{row}");
            assert_eq!(
                row["identity_step"],
                serde_json::json!({
                    "label": "To name it in its cases:",
                    "command": command,
                    "line": line,
                }),
                "{row}"
            );
        }
        for id in ["cursor", "gemini"] {
            let row = agent(id);
            assert_ne!(row["guardrail"]["mode"], "not_configured", "{row}");
            assert!(row.get("identity_step").is_none(), "{row}");
        }
    }

    #[test]
    fn an_unknown_messages_cursor_is_a_400() {
        let log = crate::dashboard_community::parse_event_log("");
        let (status, body) = history_body(&log, "kind=attempt&cursor=nope", 0);
        assert_eq!(status, 400);
        assert!(body.contains("cursor_invalid"));
        assert_eq!(history_body(&log, "kind=attempt", 0).0, 200);
        assert_eq!(history_body(&log, "", 0).0, 200);
    }

    /// The decisions about an agent are terminal verbs: the local dashboard
    /// has no route that takes one, with the identity features on or off.
    #[test]
    fn no_agent_decision_route_exists_on_the_local_dashboard() {
        for path in [
            "/api/action/agent-approve",
            "/api/action/agent-profile",
            "/api/action/agent-allow",
            "/api/action/agent-revoke",
            "/api/agents",
        ] {
            for method in [
                tiny_http::Method::Post,
                tiny_http::Method::Put,
                tiny_http::Method::Delete,
                tiny_http::Method::Patch,
            ] {
                assert!(!api_method_is_allowed(path, &method), "{path} {method:?}");
            }
        }
    }

    /// No profiles file and no launcher's record: every agent row has the
    /// fields it always had and no other. With them, the three decision
    /// fields appear, built from the files.
    ///
    /// FAILS ON REVERT: set the decision fields whatever `identity` is and
    /// the first loop sees `lifecycle`.
    #[test]
    fn agent_rows_gain_decision_fields_only_with_the_identity_features() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(home.path().join(".claude/settings.json"), "{}").unwrap();
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        assert!(!rows.is_empty());
        let today = [
            "id",
            "display_name",
            "installed",
            "running",
            "detected_by",
            "guardrail",
            "auto_connect_eligible",
            "next_step",
            "identity_step",
            // What the wiring judges, how to restart, the per-agent switch and
            // the MCP server counts: read from the agent's own config, with or
            // without the identity features.
            "judges",
            "judges_line",
            // A hook of ours whose program is gone beside a Bash hook that
            // runs: read from the agent's own settings, like `judges`.
            "unscreened",
            "restart",
            "mode_steps",
            "mcp",
        ];
        let off: serde_json::Value =
            serde_json::from_str(&agents_json(home.path(), &rows)).unwrap();
        for agent in off["agents"].as_array().unwrap() {
            for key in agent.as_object().unwrap().keys() {
                assert!(
                    today.contains(&key.as_str()),
                    "new field {key} with the features off"
                );
            }
        }
        let facts = crate::agent_decisions::DashboardFacts::default();
        let on: serde_json::Value = serde_json::from_str(&agents_json_with_status(
            home.path(),
            &rows,
            false,
            None,
            TEST_GUARD_BIN,
            Some(&facts),
        ))
        .unwrap();
        let claude = on["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "claude-code")
            .expect("claude-code row");
        assert_eq!(claude["lifecycle"], "discovered");
        assert_eq!(claude["profile"]["label"], "General rules");
        assert_eq!(claude["profile"]["applies_from"], "now");
        assert_eq!(
            claude["decision_steps"][0]["command"],
            "innerwarden agents approve claude-code"
        );
        assert_eq!(claude["trust"], "declared");
        assert_eq!(claude["trust_reason"], "no_instance");
        assert_eq!(claude["instances"], serde_json::json!([]));
        assert!(claude.get("more_instances").is_none());
        let top: Vec<&String> = off.as_object().unwrap().keys().collect();
        assert_eq!(
            top,
            [
                "agents",
                "auto_connect",
                "availability",
                "discovery_limited",
                "generated_at_ms",
                "schema_version"
            ],
            "no new top-level field with the features off"
        );
    }

    /// With the features off the payload is byte for byte what it was: the
    /// same bytes whether the identity code ran or not, for rows that carry
    /// every field today's rows can carry.
    ///
    /// FAILS ON REVERT: drop `skip_serializing_if` from any new field (for
    /// example `trust`) and the bytes differ by `"trust":null`.
    #[test]
    fn with_the_features_off_the_agents_payload_is_byte_for_byte_today() {
        let fixture = super::fixtures::fixtures()
            .into_iter()
            .find(|(name, _)| *name == "agents.json")
            .map(|(_, value)| value)
            .unwrap();
        let on_disk = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../dashboard-kit/web/tests/fixtures/community/agents.json"),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&fixture).unwrap() + "\n",
            on_disk,
            "the plain agents fixture, written before the identity fields, is unchanged"
        );
        let today = serde_json::to_string(&AgentView {
            id: "claude-code".into(),
            display_name: "Claude Code".into(),
            installed: true,
            running: Some(true),
            detected_by: vec!["executable_on_path"],
            guardrail: AgentGuardrailView {
                mode: "monitor".into(),
                mechanism: Some("pretooluse_hook"),
                setup_support: "automatic",
                config_changed_at: None,
            },
            auto_connect_eligible: Some(true),
            next_step: None,
            identity_step: None,
            lifecycle: None,
            profile: None,
            decision_steps: None,
            lifecycle_by: None,
            lifecycle_at: None,
            owner: None,
            trust: None,
            trust_reason: None,
            confine_step: None,
            instances: None,
            more_instances: None,
            judges: None,
            judges_line: None,
            unscreened: None,
            restart: None,
            mode_steps: None,
            mcp: None,
        })
        .unwrap();
        assert_eq!(
            today,
            r#"{"id":"claude-code","display_name":"Claude Code","installed":true,"running":true,"detected_by":["executable_on_path"],"guardrail":{"mode":"monitor","mechanism":"pretooluse_hook","setup_support":"automatic"},"auto_connect_eligible":true}"#
        );
    }

    /// An unusable profiles file is said at the top of the payload, and no
    /// row says what was decided (it cannot be read); the instances and how
    /// far they are backed still are.
    ///
    /// FAILS ON REVERT: make `with_identity` serve `row_identity` with a
    /// problem and the row carries a lifecycle.
    #[test]
    fn an_unusable_profiles_file_is_said_and_no_decision_is_guessed() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(home.path().join(".claude/settings.json"), "{}").unwrap();
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let facts = crate::agent_decisions::DashboardFacts {
            profiles_problem: Some("/etc/innerwarden/agent-profiles.toml: not valid".into()),
            ..crate::agent_decisions::DashboardFacts::default()
        };
        let on: serde_json::Value = serde_json::from_str(&agents_json_with_status(
            home.path(),
            &rows,
            false,
            None,
            TEST_GUARD_BIN,
            Some(&facts),
        ))
        .unwrap();
        assert_eq!(on["profiles_file"]["state"], "invalid");
        assert!(on["profiles_file"]["sentence"]
            .as_str()
            .unwrap()
            .contains("agent-profiles.toml: not valid"));
        for agent in on["agents"].as_array().unwrap() {
            for key in ["lifecycle", "profile", "decision_steps", "owner"] {
                assert!(agent.get(key).is_none(), "{key} in {agent}");
            }
            assert_eq!(agent["trust"], "declared");
        }
    }

    #[test]
    fn dashboard_api_is_get_only() {
        assert!(api_method_is_allowed(
            "/api/dashboard/v1/bootstrap",
            &tiny_http::Method::Get
        ));
        assert!(!api_method_is_allowed(
            "/api/dashboard/v1/bootstrap",
            &tiny_http::Method::Post
        ));
        assert!(!api_method_is_allowed(
            "/api/agents",
            &tiny_http::Method::Put
        ));
        assert!(api_method_is_allowed("/posture", &tiny_http::Method::Post));
    }

    #[test]
    fn meta_json_carries_the_version_and_exposed_flag() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 2,
        };
        let m = meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Current,
            None,
        );
        assert!(m.contains("\"version\""));
        assert!(m.contains(env!("CARGO_PKG_VERSION")));
        let v: serde_json::Value = serde_json::from_str(&m).unwrap();
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["exposed"], false);
        assert_eq!(v["edition"], "community");
        assert_eq!(v["guardrail"]["mode"], "monitor");
        assert_eq!(v["guardrail"]["guarded_agents"], 2);
        let e: serde_json::Value = serde_json::from_str(&meta_json_with_freshness(
            true,
            &status,
            crate::binary_freshness::Freshness::Current,
            None,
        ))
        .unwrap();
        assert_eq!(e["exposed"], true);
        // Nothing pending: the field is absent entirely, so an ordinary payload
        // is byte-for-byte what it always was and no reader has to learn a new
        // key to keep working.
        assert!(v.get("update_pending").is_none());
        assert!(v.get("update_note").is_none());
    }

    /// The production case this field exists for: `innerwarden upgrade` renamed
    /// a new binary over the old one, and a dashboard left running for nine
    /// days went on serving 1.3.0 while `--version` reported 1.3.3. The page
    /// was not wrong about itself; it was silent about the difference.
    #[test]
    fn a_superseded_binary_is_declared_rather_than_served_silently() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 2,
        };
        let json = meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Superseded,
            None,
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        // `version` still reports what this process runs. That is the honest
        // answer to "what am I looking at" and must not be swapped for the
        // installed one, which this process is not serving.
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["update_pending"], true);
        assert!(
            v["update_note"]
                .as_str()
                .unwrap_or_default()
                .contains("restart"),
            "the note has to say what to do, not merely that something is stale"
        );
    }

    /// A stat that could not be read is not evidence of an upgrade. Showing the
    /// notice on `Unknown` would put a call to action on the page for a
    /// permissions error, which is the same class of false claim pointed the
    /// other way.
    #[test]
    fn an_unknown_freshness_makes_no_claim() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 0,
        };
        let v: serde_json::Value = serde_json::from_str(&meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Unknown,
            None,
        ))
        .unwrap();
        assert!(v.get("update_pending").is_none());
        assert!(v.get("update_note").is_none());
    }

    /// THE DEFECT THIS PINS
    ///
    /// The Overview closed with a card headed "Extend protection from agent
    /// intent to the host.", rendered for every Community dashboard. On
    /// `iw-challenge` -- sensor, watchdog and DNS guard all active, Execution
    /// Gate `Armed` with 1387 entries, Secret Read Guard in `ENFORCE` and a
    /// canary proving the denial -- that card told the operator to go and
    /// acquire what was already running underneath the page. It sat below a
    /// header reading "Setup needed", so the whole screen read as "you are not
    /// protected" on a host that was.
    ///
    /// The payload now carries the answer so the frontend stops guessing.
    #[test]
    fn an_installed_host_stack_is_declared_so_the_page_can_stop_offering_it() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 0,
        };
        let v: serde_json::Value = serde_json::from_str(&meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Current,
            Some(crate::upsell_io::HostInstall::Pro),
        ))
        .unwrap();
        assert_eq!(
            v["active_defence_installed"], true,
            "a host running InnerWarden Pro has to be able to say so"
        );
    }

    /// The other half, and the one that stops the fix becoming the next defect:
    /// a host WITHOUT Active Defence must still get the offer. Deleting the
    /// card outright would satisfy the test above on its own.
    ///
    /// Absent rather than `false` is deliberate: the ordinary payload stays
    /// byte-for-byte what it always was, so an older frontend reads a newer
    /// server exactly as it always did.
    #[test]
    fn a_host_without_it_sends_the_payload_it_always_sent() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 0,
        };
        let json = meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Current,
            None,
        );
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            v.get("active_defence_installed").is_none(),
            "false must be omitted, not serialised: {json}"
        );
    }

    /// The claim is INSTALLED, and it must not quietly widen into a claim about
    /// enforcement. This dashboard runs unprivileged, cannot read `LSM_POLICY`,
    /// and so has no standing to say a kernel guard is armed. A field named for
    /// protection would be a claim we cannot support, which on a security
    /// product is worse than saying too little.
    #[test]
    fn the_payload_claims_installation_and_never_enforcement() {
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 0,
        };
        let json = meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Current,
            Some(crate::upsell_io::HostInstall::Pro),
        );
        for forbidden in ["armed", "enforcing", "enforced", "protected"] {
            assert!(
                !json.contains(forbidden),
                "meta must not claim `{forbidden}`; it can only see a binary on disk: {json}"
            );
        }
        // Anti-vacuous: a serializer that returned "{}" would pass every
        // absence check above without objection.
        assert!(
            json.contains("active_defence_installed"),
            "the field has to be present for the absences to mean anything"
        );
    }

    /// The host install is named by its licence on the page too: the meta
    /// carries the same `HostInstall` the CLI names it by, one token per
    /// state, beside `active_defence_installed`. FAILS ON REVERT: the page
    /// had only "installed" and called a host installed with no licence
    /// "InnerWarden Pro".
    #[test]
    fn the_meta_names_the_host_install_by_its_licence() {
        use crate::upsell_io::HostInstall;
        let status = GuardrailStatus {
            mode: "monitor".into(),
            guarded_agents: 0,
        };
        for (host, token) in [
            (HostInstall::Pro, "pro"),
            (HostInstall::FreeTier, "free_tier"),
            (HostInstall::Unknown, "unknown"),
        ] {
            let v: serde_json::Value = serde_json::from_str(&meta_json_with_freshness(
                false,
                &status,
                crate::binary_freshness::Freshness::Current,
                Some(host),
            ))
            .unwrap();
            assert_eq!(v["active_defence_installed"], true, "{host:?}");
            assert_eq!(v["host_install"], token, "{host:?}");
        }
        let none: serde_json::Value = serde_json::from_str(&meta_json_with_freshness(
            false,
            &status,
            crate::binary_freshness::Freshness::Current,
            None,
        ))
        .unwrap();
        assert!(none.get("host_install").is_none(), "{none}");
    }

    #[test]
    fn hook_mode_is_conservative_and_detects_duplicate_modes() {
        let settings = serde_json::json!({
            "hooks": {"PreToolUse": [
                {"matcher": "Bash", "hooks": [
                    {"command": "\"/opt/innerwarden\" hook --monitor"}
                ]}
            ]}
        });
        assert_eq!(hook_mode(&settings), "monitor");

        let mixed = serde_json::json!({
            "hooks": {"PreToolUse": [
                {"matcher": "Bash", "hooks": [
                    {"command": "\"/opt/innerwarden\" hook --monitor"}
                ]},
                {"matcher": "Bash", "hooks": [
                    {"command": "\"/opt/innerwarden\" hook"}
                ]}
            ]}
        });
        assert_eq!(hook_mode(&mixed), "mixed");

        let misplaced = serde_json::json!({
            "hooks": {"PreToolUse": [
                {"matcher": "Write", "hooks": [
                    {"command": "\"/opt/innerwarden\" hook --block-review"}
                ]}
            ]}
        });
        assert_eq!(hook_mode(&misplaced), "unknown");
        for matcher in [None, Some(""), Some("*"), Some("Bash|Write")] {
            let mut entry = serde_json::json!({
                "hooks": [{"command": "\"/opt/innerwarden\" hook --block-review"}]
            });
            if let Some(matcher) = matcher {
                entry["matcher"] = serde_json::json!(matcher);
            }
            let effective = serde_json::json!({"hooks": {"PreToolUse": [entry]}});
            assert_eq!(
                hook_mode(&effective),
                "enforce",
                "matcher {matcher:?} must cover Bash"
            );
        }
        let ambiguous_regex = serde_json::json!({
            "hooks": {"PreToolUse": [{
                "matcher": "^Bash$",
                "hooks": [{"command": "\"/opt/innerwarden\" hook --block-review"}]
            }]}
        });
        assert_eq!(hook_mode(&ambiguous_regex), "unknown");
        let version_dependent_list = serde_json::json!({
            "hooks": {"PreToolUse": [{
                "matcher": "Write, Bash",
                "hooks": [{"command": "\"/opt/innerwarden\" hook --block-review"}]
            }]}
        });
        assert_eq!(hook_mode(&version_dependent_list), "unknown");
        assert_eq!(hook_mode(&serde_json::json!({})), "unknown");
    }

    #[test]
    fn aggregate_mode_never_turns_ambiguity_into_enforcement() {
        assert_eq!(aggregate_modes(&[]), "not_configured");
        assert_eq!(aggregate_modes(&["monitor"]), "monitor");
        assert_eq!(aggregate_modes(&["enforce", "enforce"]), "enforce");
        assert_eq!(aggregate_modes(&["monitor", "enforce"]), "mixed");
        assert_eq!(aggregate_modes(&["monitor", "partial"]), "partial");
        assert_eq!(aggregate_modes(&["enforce", "unknown"]), "unknown");
    }

    #[test]
    fn dashboard_contract_mode_treats_configuration_as_desired_not_verified() {
        use innerwarden_dashboard_kit::contract::EffectiveMode;
        let status = |mode: &str| GuardrailStatus {
            mode: mode.into(),
            guarded_agents: 1,
        };
        assert_eq!(
            dashboard_contract_mode(&status("monitor")),
            EffectiveMode::Observe
        );
        assert_eq!(
            dashboard_contract_mode(&status("enforce")),
            EffectiveMode::Enforce
        );
        assert_eq!(
            dashboard_contract_mode(&status("mixed")),
            EffectiveMode::Mixed
        );
        assert_eq!(
            dashboard_contract_mode(&status("partial")),
            EffectiveMode::Mixed
        );
        assert_eq!(
            dashboard_contract_mode(&status("not_configured")),
            EffectiveMode::Disabled
        );
        assert_eq!(
            dashboard_contract_mode(&status("surprise")),
            EffectiveMode::Unknown
        );
    }

    #[test]
    fn v1_projection_uses_snapshot_time_and_never_promotes_configured_enforce() {
        use innerwarden_dashboard_kit::contract::{
            Availability, EffectiveMode, FreshnessState, StageAnswer,
        };
        let snapshot = AgentSnapshot {
            json: serde_json::json!({"availability": "available"}).to_string(),
            guardrail: GuardrailStatus {
                mode: "enforce".into(),
                guarded_agents: 1,
            },
            observed_at_ms: 1,
        };
        let input = community_projection_input(false, Some(&snapshot), None);
        let bootstrap = innerwarden_dashboard_kit::community::build_bootstrap(&input);
        let guardrail = bootstrap
            .capabilities
            .iter()
            .find(|capability| capability.id == "community.agent_guardrails")
            .unwrap();
        assert_eq!(guardrail.desired_mode, EffectiveMode::Enforce);
        assert_eq!(guardrail.effective_mode, EffectiveMode::Unknown);
        assert_eq!(
            guardrail.convergence.verified_effective.state,
            StageAnswer::Unknown
        );
        assert_eq!(guardrail.freshness.state, FreshnessState::Stale);
        assert_ne!(
            guardrail.freshness.observed_at.as_deref(),
            Some(bootstrap.generated_at.as_str())
        );

        let discovery = bootstrap
            .capabilities
            .iter()
            .find(|capability| capability.id == "community.agent_discovery")
            .unwrap();
        assert_eq!(discovery.availability, Availability::Stale);
        assert_eq!(discovery.freshness.state, FreshnessState::Stale);
        assert_eq!(bootstrap.community_contract.id, "CJC-090");
        assert!(bootstrap.community_contract.digest.starts_with("sha256:"));
    }

    /// A host reached over SSH, or one with no screen, says how to open the
    /// dashboard from the person's own machine: an SSH tunnel to the port,
    /// with the login and the address the session came in on, nothing else.
    /// A desktop, and an exposed bind, get no such line.
    ///
    /// FAILS ON REVERT of `tunnel_line` (no line on a headless host).
    #[test]
    fn a_host_without_a_screen_gets_the_tunnel_line() {
        let over_ssh = ScreenFacts {
            ssh_connection: Some("203.0.113.7 51022 198.51.100.4 22".into()),
            display: false,
            display_needs_name: true,
            user: Some("dev".into()),
        };
        let line = tunnel_line(DEFAULT_BIND, &over_ssh).expect("a line over SSH");
        assert!(
            line.contains("ssh -N -L 8788:127.0.0.1:8788 dev@198.51.100.4"),
            "{line}"
        );
        assert!(line.contains("http://127.0.0.1:8788"), "{line}");
        // Over SSH from a desktop that forwards X: still not this screen.
        let forwarded = ScreenFacts {
            display: true,
            ..over_ssh
        };
        assert!(tunnel_line("127.0.0.1:9000", &forwarded)
            .expect("over SSH")
            .contains("ssh -N -L 9000:127.0.0.1:9000 dev@198.51.100.4"));
        // A server console with no display and no SSH: a placeholder host.
        let console = ScreenFacts {
            display_needs_name: true,
            ..ScreenFacts::default()
        };
        let line = tunnel_line(DEFAULT_BIND, &console).expect("a line with no screen");
        assert!(line.contains("<you>@<this-host>"), "{line}");
        // A desktop opens it here; an exposed bind is reached directly.
        let desktop = ScreenFacts {
            display: true,
            display_needs_name: true,
            ..ScreenFacts::default()
        };
        assert_eq!(tunnel_line(DEFAULT_BIND, &desktop), None);
        let v6 = tunnel_line("[::1]:8788", &console).expect("loopback v6");
        assert!(v6.contains("ssh -N -L 8788:[::1]:8788"), "{v6}");
        let mac = ScreenFacts::default();
        assert_eq!(tunnel_line(DEFAULT_BIND, &mac), None);
        assert_eq!(tunnel_line("0.0.0.0:8788", &console), None);
    }

    #[test]
    fn loopback_bind_detection() {
        for lo in [
            "127.0.0.1:8788",
            "127.0.0.1",
            "127.1.2.3:80",
            "localhost:8788",
            "[::1]:8788",
            "::1",
        ] {
            assert!(is_loopback_bind(lo), "{lo} is loopback");
        }
        for pub_ in [
            "0.0.0.0:8788",
            "192.168.0.62:8788",
            "10.0.0.5:80",
            "0.0.0.0",
            "127.attacker.example:8788",
            "localhost.attacker.example:8788",
        ] {
            assert!(!is_loopback_bind(pub_), "{pub_} is NOT loopback");
        }
    }

    #[test]
    fn local_dashboard_rejects_dns_rebinding_host_headers() {
        assert!(host_header_is_allowed(Some("127.0.0.1:8788"), false));
        assert!(host_header_is_allowed(Some("[::1]:8788"), false));
        assert!(host_header_is_allowed(Some("localhost:8788"), false));
        assert!(!host_header_is_allowed(
            Some("127.attacker.example:8788"),
            false
        ));
        assert!(!host_header_is_allowed(
            Some("attacker.example:8788"),
            false
        ));
        assert!(!host_header_is_allowed(None, false));
        assert!(host_header_is_allowed(Some("attacker.example:8788"), true));
    }

    #[test]
    fn has_extension_distinguishes_assets_from_spa_routes() {
        assert!(has_extension("assets/index-abc.js"));
        assert!(has_extension("favicon.ico"));
        assert!(!has_extension("cases")); // SPA client route
        assert!(!has_extension("deep/link"));
    }

    #[test]
    fn dist_is_embedded() {
        // The built React bundle must be embedded, or the dashboard serves nothing.
        assert!(
            innerwarden_dashboard_kit::assets::get("index.html").is_some(),
            "index.html embedded"
        );
    }

    #[test]
    fn agents_payload_is_private_and_read_only() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::fs::create_dir_all(home.path().join(".openclaw")).unwrap();
        std::fs::write(
            home.path().join(".openclaw/openclaw.json"),
            "{ gateway: { port: 18789 } }",
        )
        .unwrap();
        let config = r#"{"mcpServers":{"local":{"command":"npx"}}}"#;
        let config_path = home.path().join(".cursor/mcp.json");
        std::fs::write(&config_path, config).unwrap();

        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let body = agents_json(home.path(), &rows);
        let payload: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(payload["schema_version"], AGENTS_SCHEMA_VERSION);
        assert_eq!(payload["discovery_limited"], false);
        assert_eq!(payload["auto_connect"]["status"], "available");
        assert_eq!(payload["auto_connect"]["enabled"], false);
        assert_eq!(payload["auto_connect"]["mode"], "disabled");
        let cursor = payload["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == "cursor")
            .unwrap();
        assert_eq!(cursor["guardrail"]["setup_support"], "automatic");
        assert_eq!(cursor["auto_connect_eligible"], true);
        let openclaw = payload["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == "openclaw")
            .unwrap();
        // OpenClaw became automatically guardable on 2026-08-05, once `mcp_wire`
        // could locate a nested `mcp.servers` table, so the MECHANISM is now
        // automatic.
        assert_eq!(openclaw["guardrail"]["setup_support"], "automatic");
        // Eligibility is a separate question about THIS file, and this fixture
        // is genuinely JSON5 (`{ gateway: ... }`, an unquoted key). The strict
        // reader refuses it, so nothing would be rewritten. That refusal IS the
        // safety property: a file we cannot round-trip losslessly is left alone
        // rather than mangled.
        assert_eq!(
            openclaw["auto_connect_eligible"], false,
            "a JSON5 config must not be reported as ready to rewrite"
        );
        assert!(openclaw["detected_by"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("configuration_file")));
        assert!(!body.contains("\"pids\""));
        assert!(!body.contains("\"config_path\""));
        assert_eq!(std::fs::read_to_string(config_path).unwrap(), config);
        assert!(!crate::agent_policy::config_path(home.path()).exists());
    }

    #[test]
    fn agents_loading_payload_uses_the_same_v2_contract() {
        let payload: serde_json::Value =
            serde_json::from_str(&agents_loading_json(None)).expect("loading payload JSON");
        assert_eq!(payload["schema_version"], AGENTS_SCHEMA_VERSION);
        assert_eq!(payload["availability"], "loading");
        assert_eq!(payload["agents"], serde_json::json!([]));
    }

    #[test]
    fn agents_payload_exposes_precise_non_authorizing_evidence() {
        use innerwarden_agent_guard::agents::{AgentStatus, DiscoveryEvidence};

        let home = tempfile::TempDir::new().unwrap();
        let rows = vec![AgentStatus {
            name: "openclaw".into(),
            pids: Vec::new(),
            installed: false,
            evidence: vec![DiscoveryEvidence::PossibleLeftover],
            hookable: false,
            mcp_json: None,
            mcp_toml: None,
            mcp_yaml: None,
            guarded: false,
            mode: None,
        }];

        let payload: serde_json::Value =
            serde_json::from_str(&agents_json(home.path(), &rows)).unwrap();
        let agent = &payload["agents"][0];
        assert_eq!(agent["installed"], false);
        assert_eq!(
            agent["detected_by"],
            serde_json::json!(["possible_leftover"])
        );
        assert_eq!(agent["guardrail"]["setup_support"], "unsupported");
        assert_eq!(agent["auto_connect_eligible"], false);
    }

    #[test]
    fn agents_payload_does_not_claim_a_wrong_matcher_hook_is_guarding_bash() {
        let home = tempfile::TempDir::new().unwrap();
        let settings_path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        std::fs::write(
            &settings_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "hooks": {"PreToolUse": [{
                    "matcher": "Write",
                    "hooks": [{
                        "type": "command",
                        "command": "\"/opt/innerwarden\" hook --block-review"
                    }]
                }]}
            }))
            .unwrap(),
        )
        .unwrap();

        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let claude = rows
            .iter()
            .find(|agent| agent.name == "claude-code")
            .unwrap();
        assert!(!claude.guarded);
        assert!(innerwarden_agent_guard::agents_ops::status_has_guard_wiring(home.path(), claude));
        assert!(
            !innerwarden_agent_guard::agents_ops::status_is_effectively_guarded(
                home.path(),
                claude
            )
        );

        let payload: serde_json::Value =
            serde_json::from_str(&agents_json(home.path(), &rows)).unwrap();
        let claude = payload["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == "claude-code")
            .unwrap();
        assert_eq!(claude["guardrail"]["mode"], "not_configured");
        let status = guardrail_status_from_rows(home.path(), &rows);
        assert_eq!(status.guarded_agents, 0);
        assert_eq!(status.mode, "not_configured");
    }

    #[test]
    fn agents_payload_does_not_mask_a_corrupt_policy_as_disabled() {
        let home = tempfile::TempDir::new().unwrap();
        let path = crate::agent_policy::config_path(home.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "auto_connect = maybe").unwrap();
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let payload: serde_json::Value =
            serde_json::from_str(&agents_json(home.path(), &rows)).unwrap();
        assert_eq!(payload["auto_connect"]["status"], "unavailable");
        assert_eq!(payload["auto_connect"]["enabled"], serde_json::Value::Null);
        assert_eq!(payload["auto_connect"]["mode"], serde_json::Value::Null);
        assert_eq!(
            payload["auto_connect"]["watcher"]["lifecycle"],
            "unavailable"
        );
        assert_eq!(
            payload["auto_connect"]["watcher"]["policy_enabled"],
            serde_json::Value::Null
        );
        assert_eq!(
            payload["auto_connect"]["watcher"]["effective_policy_mode"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn agents_payload_projects_live_watcher_policy_separately_from_agent_detection() {
        let home = tempfile::TempDir::new().unwrap();
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let watcher = std::sync::Arc::new(std::sync::RwLock::new(
            crate::agent_policy::DashboardReconcilerStatus {
                lifecycle: crate::agent_policy::WatcherLifecycle::Running,
                policy_available: true,
                policy_enabled: Some(true),
                effective_policy_mode: Some("monitor".into()),
                last_reconcile_at_ms: Some(123),
                reason_code: None,
            },
        ));
        let payload: serde_json::Value = serde_json::from_str(&agents_json_with_status(
            home.path(),
            &rows,
            false,
            Some(&watcher),
            TEST_GUARD_BIN,
            None,
        ))
        .unwrap();

        let status = &payload["auto_connect"]["watcher"];
        assert_eq!(status["lifecycle"], "running");
        assert_eq!(status["policy_available"], true);
        assert_eq!(status["policy_enabled"], true);
        assert_eq!(status["effective_policy_mode"], "monitor");
        assert_eq!(status["last_reconcile_at_ms"], 123);
    }

    #[test]
    fn api_overlay_reads_current_watcher_state_without_waiting_for_agent_rescan() {
        let stale = serde_json::json!({
            "auto_connect": {
                "status": "available",
                "enabled": true,
                "mode": "monitor",
                "watcher": {
                    "lifecycle": "starting",
                    "policy_available": false,
                    "policy_enabled": null,
                    "effective_policy_mode": null,
                    "last_reconcile_at_ms": null,
                    "reason_code": "watcher_starting"
                }
            },
            "agents": []
        })
        .to_string();
        let watcher = std::sync::Arc::new(std::sync::RwLock::new(
            crate::agent_policy::DashboardReconcilerStatus {
                lifecycle: crate::agent_policy::WatcherLifecycle::Running,
                policy_available: true,
                policy_enabled: Some(false),
                effective_policy_mode: Some("disabled".into()),
                last_reconcile_at_ms: Some(456),
                reason_code: None,
            },
        ));

        let payload: serde_json::Value =
            serde_json::from_str(&agent_payload_with_live_watcher(stale, Some(&watcher))).unwrap();
        let status = &payload["auto_connect"]["watcher"];
        assert_eq!(payload["auto_connect"]["status"], "available");
        assert_eq!(payload["auto_connect"]["enabled"], false);
        assert_eq!(payload["auto_connect"]["mode"], "disabled");
        assert_eq!(status["lifecycle"], "running");
        assert_eq!(status["policy_enabled"], false);
        assert_eq!(status["effective_policy_mode"], "disabled");
        assert_eq!(status["last_reconcile_at_ms"], 456);
    }

    #[test]
    fn api_overlay_never_turns_unreadable_live_policy_into_disabled() {
        let stale = serde_json::json!({
            "auto_connect": {
                "status": "available",
                "enabled": false,
                "mode": "disabled",
                "watcher": {}
            },
            "agents": []
        })
        .to_string();
        let watcher = std::sync::Arc::new(std::sync::RwLock::new(
            crate::agent_policy::DashboardReconcilerStatus {
                lifecycle: crate::agent_policy::WatcherLifecycle::Running,
                policy_available: false,
                policy_enabled: None,
                effective_policy_mode: None,
                last_reconcile_at_ms: Some(789),
                reason_code: Some("policy_unavailable".into()),
            },
        ));

        let payload: serde_json::Value =
            serde_json::from_str(&agent_payload_with_live_watcher(stale, Some(&watcher))).unwrap();
        assert_eq!(payload["auto_connect"]["status"], "unavailable");
        assert_eq!(payload["auto_connect"]["enabled"], serde_json::Value::Null);
        assert_eq!(payload["auto_connect"]["mode"], serde_json::Value::Null);
    }

    #[test]
    fn api_overlay_projects_cli_off_without_waiting_for_agent_rescan() {
        let home = tempfile::TempDir::new().unwrap();
        crate::agent_policy::set_auto_connect(
            home.path(),
            true,
            crate::agent_policy::DesiredMode::Monitor,
        )
        .unwrap();
        let watcher = crate::agent_policy::spawn_dashboard_reconciler_with_interval(
            home.path().to_path_buf(),
            "/abs/innerwarden".into(),
            std::time::Duration::from_millis(10),
            |_| innerwarden_agent_guard::hook::ProgramFact::Executable,
        )
        .unwrap();
        let shared = watcher.status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while crate::agent_policy::read_dashboard_reconciler_status(&shared).policy_enabled
            != Some(true)
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());
        let stale = agents_json_with_status(
            home.path(),
            &rows,
            false,
            Some(&shared),
            TEST_GUARD_BIN,
            None,
        );

        crate::agent_policy::disable_auto_connect(home.path()).unwrap();
        while crate::agent_policy::read_dashboard_reconciler_status(&shared).policy_enabled
            != Some(false)
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let payload: serde_json::Value =
            serde_json::from_str(&agent_payload_with_live_watcher(stale, Some(&shared))).unwrap();
        assert_eq!(payload["auto_connect"]["status"], "available");
        assert_eq!(payload["auto_connect"]["enabled"], false);
        assert_eq!(payload["auto_connect"]["mode"], "disabled");
    }

    #[test]
    fn aggregate_status_surfaces_partial_wiring_instead_of_hiding_it() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        // The wrapper's binary must be there to start: a bare `innerwarden`
        // passed only where the machine running the suite had one on PATH
        // (a developer Mac did, the Linux build box did not). Off Unix the
        // fixed path is not absolute and is judged unknown, never "off".
        let guard = if cfg!(unix) {
            let bin = home.path().join("bin/innerwarden");
            std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
            std::fs::write(&bin, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            bin.display().to_string()
        } else {
            "/abs/innerwarden".to_string()
        };
        std::fs::write(
            home.path().join(".cursor/mcp.json"),
            format!(
                r#"{{"mcpServers":{{"guarded":{{"command":"{guard}","args":["proxy","--mode","advisory","--","npx","one"]}},"late":{{"command":"npx","args":["two"]}}}}}}"#
            ),
        )
        .unwrap();
        let rows = innerwarden_agent_guard::agents_ops::rows(home.path());

        let status = guardrail_status_from_rows(home.path(), &rows);

        assert_eq!(status.mode, "partial");
        assert_eq!(status.guarded_agents, 1);
    }
}
