//! Whether a refusal of InnerWarden Pro's guardian reaches each agent.
//!
//! Pro's guardian (its second check: `second_floor_io`) refuses a call only
//! while its own mode is enforce, and the hook refuses that call in every
//! mode of its own line, monitor included (`second_floor_refuses`). Whether
//! a refusal reaches an agent is then a fact of the host and of the agent's
//! wiring, and `status`, `agents list` and `agents guardian` say it for each
//! agent, with the reason when it does not:
//!
//! * the second check is off (Pro writes no marker);
//! * the hook never asks it for this agent (only the agents Pro has a
//!   reader for are asked: `second_floor_io::AGENTS` and OpenClaw);
//! * this Pro does not read the agent's sessions (the marker's `agents`;
//!   a marker without them is a Pro that read Claude Code alone);
//! * the agent's hook is not connected, or Claude Code's names no agent;
//! * a wiring of ours is there and its hook does not run for the agent's
//!   calls (an entry the agent skips, one not on the shell tool, the MCP
//!   proxy alone);
//! * OpenClaw's plugin is an earlier one, whose monitor lets the refusal run;
//! * the second check is in shadow (the marker's `mode`), or its Pro does
//!   not say the mode (before 0.17.27): unknown.
//!
//! `agents guardian --connect` connects, in monitor, each detected agent the
//! hook asks that has no wiring of ours at all, and changes nothing of an
//! agent with any (a connect in monitor rewrites a line that refuses, even
//! one the agent does not run yet): InnerWarden Pro's installer runs it as
//! the account it installed for when its guardian comes up in enforce.

use serde_json::Value;

/// The agent words the hook asks the second check for, OpenClaw (through
/// its plugin) included.
pub fn asked_agents() -> Vec<&'static str> {
    crate::second_floor_io::AGENTS
        .iter()
        .map(|(name, _)| *name)
        .chain(std::iter::once(crate::second_floor_io::OPENCLAW))
        .collect()
}

/// The agents a Pro that writes no `agents` in its marker reads: Claude
/// Code alone (every Pro before 0.17.27).
pub const READ_BEFORE_THE_LIST: &[&str] = &["claude-code"];

/// The second check on this host, as its marker says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Floor {
    /// No marker: off, not set up, or Pro not serving.
    Off,
    /// The marker is there and the hook does not ask it (its route is not
    /// held to Pro's key, or the marker is not root's): why, as `status`
    /// says it (`second_floor_io::Unasked::words`).
    Unasked(String),
    On {
        /// `enforce` or `shadow`; `None` when the marker does not say.
        mode: Option<String>,
        /// The agents whose sessions it reads.
        agents: Vec<String>,
    },
}

/// PURE. The floor a marker's text says (`None`: no marker).
pub fn floor_of(marker: Option<&str>) -> Floor {
    let Some(text) = marker else {
        return Floor::Off;
    };
    let v = serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
    let mode = v
        .get("mode")
        .and_then(Value::as_str)
        .filter(|m| matches!(*m, "enforce" | "shadow" | "off"))
        .map(str::to_string);
    let agents = match v.get("agents").and_then(Value::as_array) {
        Some(list) => list
            .iter()
            .filter_map(Value::as_str)
            .filter(|a| a.len() <= 64)
            .map(str::to_string)
            .collect(),
        None => READ_BEFORE_THE_LIST.iter().map(|a| a.to_string()).collect(),
    };
    Floor::On { mode, agents }
}

/// One agent's wiring, as far as the guardian's refusal is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wiring {
    pub agent: String,
    /// A hook of ours that asks the second check runs for its calls
    /// (OpenClaw: the plugin screens its tools).
    pub hook_on: bool,
    /// Some wiring of ours is there, run or not: a hook in the agent's file
    /// that it skips or that is not on its shell tool, or the MCP proxy
    /// (`agents_ops::has_guard_wiring`). `--connect` leaves it as it is.
    pub wired: bool,
    /// Claude Code's hook names no agent: it never asks.
    pub unnamed: bool,
    /// OpenClaw's plugin is in monitor and is an earlier one, which lets the
    /// refusal run there.
    pub old_plugin_in_monitor: bool,
}

/// Whether a refusal of the guardian reaches one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    Reaches,
    FloorOff,
    NotAsked,
    NotRead {
        read: Vec<String>,
    },
    NotConnected,
    WiredOff,
    Unnamed,
    OldPlugin,
    Shadow,
    ModeUnsaid,
    /// The second check is on and the hook does not ask it: why.
    RouteUnasked(String),
}

/// PURE. Whether a refusal of the guardian on `floor` reaches the agent
/// `w` describes. The first reason that holds is the one said.
pub fn reach(floor: &Floor, w: &Wiring) -> Reach {
    let (mode, agents) = match floor {
        Floor::Off => return Reach::FloorOff,
        Floor::Unasked(why) => {
            return if asked_agents().contains(&w.agent.as_str()) {
                Reach::RouteUnasked(why.clone())
            } else {
                Reach::NotAsked
            };
        }
        Floor::On { mode, agents } => (mode, agents),
    };
    if !asked_agents().contains(&w.agent.as_str()) {
        return Reach::NotAsked;
    }
    if !agents.contains(&w.agent) {
        return Reach::NotRead {
            read: agents.clone(),
        };
    }
    if !w.hook_on {
        return if w.wired {
            Reach::WiredOff
        } else {
            Reach::NotConnected
        };
    }
    if w.unnamed {
        return Reach::Unnamed;
    }
    if w.old_plugin_in_monitor {
        return Reach::OldPlugin;
    }
    match mode.as_deref() {
        Some("enforce") => Reach::Reaches,
        Some(_) => Reach::Shadow,
        None => Reach::ModeUnsaid,
    }
}

/// The words after "not connected" that `agents guardian --connect` and
/// InnerWarden Pro's installer look for.
pub const NOT_CONNECTED: &str = "its hook is not connected";

/// PURE. The line for one agent: what holds, and why not.
pub fn line(agent: &str, reach: &Reach) -> String {
    let no = |why: String| format!("{agent}: guardian refusals do not reach it: {why}");
    match reach {
        Reach::Reaches => format!(
            "{agent}: guardian refusals reach it: InnerWarden Pro's second check is in \
             enforce and its hook asks it, so a call it refuses is refused, in every mode \
             of the hook line (monitor included)."
        ),
        Reach::FloorOff => no("InnerWarden Pro's second check is off on this host.".into()),
        Reach::NotAsked => no(format!(
            "its hook never asks the second check (it asks for {} only).",
            asked_agents().join(", ")
        )),
        Reach::NotRead { read } => no(format!(
            "this InnerWarden Pro does not read its sessions (it reads {}).",
            if read.is_empty() {
                "none".to_string()
            } else {
                read.join(", ")
            }
        )),
        Reach::NotConnected => no(format!("{NOT_CONNECTED}.")),
        Reach::WiredOff => no(
            "a wiring of ours is there and its hook does not run for its calls (`innerwarden \
             status` says why); `agents guardian --connect` leaves it as it is."
                .into(),
        ),
        Reach::Unnamed => no(
            "its hook was set up before hooks named their agent, so it never asks the \
             second check."
                .into(),
        ),
        Reach::OldPlugin => no(
            "its innerwarden-guard plugin is an earlier one, which in monitor lets the \
             refusal run."
                .into(),
        ),
        Reach::Shadow => no(
            "InnerWarden Pro's second check is in shadow: it keeps what it would refuse in \
             its own record and refuses nothing."
                .into(),
        ),
        Reach::ModeUnsaid => format!(
            "{agent}: guardian refusals reach it only while InnerWarden Pro's second check \
             is in enforce, and this Pro does not say its mode (0.17.27 and later do)."
        ),
        Reach::RouteUnasked(why) => no(format!(
            "InnerWarden Pro's second check is on and the hook does not ask it: {why}"
        )),
    }
}

/// PURE. What to run so it reaches, when a command does it.
pub fn next(agent: &str, reach: &Reach) -> Option<String> {
    match reach {
        Reach::FloorOff | Reach::Shadow => {
            Some("sudo innerwarden-ctl config second-floor enforce".into())
        }
        Reach::NotConnected => Some(format!("innerwarden agents connect {agent} --monitor")),
        Reach::Unnamed | Reach::OldPlugin => Some(format!("innerwarden agents connect {agent}")),
        Reach::ModeUnsaid => Some("sudo innerwarden-ctl upgrade".into()),
        Reach::WiredOff | Reach::RouteUnasked(_) => Some("innerwarden status".into()),
        Reach::Reaches | Reach::NotAsked | Reach::NotRead { .. } => None,
    }
}

/// PURE. What `status` says of one agent: on when it reaches; a choice of
/// Pro's operator (off, shadow, an agent Pro does not read, one not
/// connected) is optional; a Pro that does not say its mode is unknown; a
/// hook or plugin of ours that does not pass the refusal on is a fault.
/// `None` for an agent whose hook never asks (said by `agents guardian`).
pub fn finding(agent: &str, reach: &Reach) -> Option<crate::status::Finding> {
    use crate::status::Finding;
    let what = line(agent, reach);
    let next = next(agent, reach).unwrap_or_default();
    Some(match reach {
        Reach::Reaches => Finding::Working(what),
        Reach::NotAsked => return None,
        Reach::FloorOff | Reach::Shadow | Reach::NotConnected => Finding::Optional { what, next },
        Reach::NotRead { .. } => Finding::Optional {
            what,
            next: "a later InnerWarden Pro".into(),
        },
        Reach::ModeUnsaid => Finding::Unknown {
            what,
            why: format!("try: {next}"),
        },
        Reach::Unnamed | Reach::OldPlugin | Reach::WiredOff | Reach::RouteUnasked(_) => {
            Finding::NotWorking { what, next }
        }
    })
}

/// PURE. The lines `agents list` and `agents guardian` print, under a head.
pub fn lines(rows: &[(Wiring, Reach)]) -> Vec<String> {
    let mut out = vec!["Guardian (InnerWarden Pro's second check):".to_string()];
    if rows.is_empty() {
        out.push("  no agent detected.".into());
    }
    for (w, reach) in rows {
        out.push(format!("  {}", line(&w.agent, reach)));
        if let Some(next) = next(&w.agent, reach) {
            out.push(format!("    try: {next}"));
        }
    }
    out
}

// ── io ──────────────────────────────────────────────────────────────────

/// The second check on this host, as the hook reads it
/// (`second_floor_io::floor`): its marker only when the hook asks, with
/// Pro's key or as a Pro before 0.17.27; a marker the hook does not ask is
/// said with why, never read for a mode.
pub fn host_floor() -> Floor {
    match crate::second_floor_io::floor() {
        crate::second_floor_io::Floor::Off => Floor::Off,
        crate::second_floor_io::Floor::Unasked(why) => Floor::Unasked(why.words()),
        crate::second_floor_io::Floor::Asks { marker, .. } => floor_of(Some(&marker)),
    }
}

/// Whether `status` and `agents list` say anything of the guardian: Pro
/// installed, or its marker there.
pub fn worth_saying() -> bool {
    crate::second_floor_io::is_on() || crate::upsell_io::active_defence_installed()
}

/// The wiring of each detected agent the hook asks, and of each agent wired
/// that it does not ask.
pub fn host_wiring(
    home: &std::path::Path,
    rows: &[innerwarden_agent_guard::agents::AgentStatus],
) -> Vec<Wiring> {
    use innerwarden_agent_guard::{agents_ops, hermes_hook, hook};
    let asked = asked_agents();
    let claude = std::fs::read(home.join(".claude/settings.json"))
        .ok()
        .and_then(|body| serde_json::from_slice::<Value>(&body).ok());
    let path_env = std::env::var_os("PATH");
    let mut out: Vec<Wiring> = Vec::new();
    for row in rows.iter().filter(|r| r.guardable()) {
        if out.iter().any(|w| w.agent == row.name) {
            continue;
        }
        let name = row.name.as_str();
        let (hook_on, unnamed, old_plugin_in_monitor) = match name {
            "claude-code" => (
                row.guarded,
                claude.as_ref().is_some_and(hook::hook_names_no_agent),
                false,
            ),
            "codex" | "gemini" => (
                agents_ops::hook_state(home, row).is_some_and(|(_, state)| state.is_on()),
                false,
                false,
            ),
            "hermes" => (
                hermes_hook::state(home, path_env.as_deref()).is_on(),
                false,
                false,
            ),
            "openclaw" => {
                let mode = crate::status::openclaw_plugin_own_mode(home);
                (
                    mode.is_some(),
                    false,
                    mode == Some(crate::openclaw_guard::Mode::Monitor)
                        && !crate::openclaw_guard_io::entry_current(home),
                )
            }
            _ => (row.guarded, false, false),
        };
        // An agent the hook never asks is said only once it is wired.
        if !asked.contains(&name) && !hook_on {
            continue;
        }
        let wired = hook_on || agents_ops::has_guard_wiring(home, name);
        out.push(Wiring {
            agent: row.name.clone(),
            hook_on,
            wired,
            unnamed,
            old_plugin_in_monitor,
        });
    }
    out
}

/// Each agent with whether a refusal reaches it, on this host.
pub fn host_reach(
    home: &std::path::Path,
    rows: &[innerwarden_agent_guard::agents::AgentStatus],
) -> Vec<(Wiring, Reach)> {
    let floor = host_floor();
    host_wiring(home, rows)
        .into_iter()
        .map(|w| {
            let r = reach(&floor, &w);
            (w, r)
        })
        .collect()
}

/// `innerwarden agents guardian [--connect]`: each agent with whether a
/// refusal of the guardian reaches it. `--connect` first connects, in
/// monitor, each detected agent the hook asks that has no hook of ours yet
/// (never one that is connected, whatever its mode). 0, or 1 when a connect
/// failed.
pub fn cmd(home: &std::path::Path, rest: &[String]) -> std::process::ExitCode {
    let connect = match rest {
        [] => false,
        [flag] if flag == "--connect" => true,
        _ => {
            eprintln!("innerwarden agents guardian: expected no argument or --connect");
            return std::process::ExitCode::from(2);
        }
    };
    let mut failed = false;
    if connect {
        let rows = innerwarden_agent_guard::agents_ops::rows(home);
        for w in host_wiring(home, &rows) {
            if w.wired || !asked_agents().contains(&w.agent.as_str()) {
                continue;
            }
            // Never lowers a guard: the agent has no wiring of ours, so
            // monitor is the first it gets (the operator flag stands for
            // that, never for a line that already refuses, even one the
            // agent does not run yet: a connect in monitor rewrites it).
            let args = [
                "connect".to_string(),
                w.agent.clone(),
                "--monitor".to_string(),
                innerwarden_agent_guard::threats::GUARD_OPERATOR_FLAG.to_string(),
            ];
            if crate::agents_io::cmd(&args) != std::process::ExitCode::SUCCESS {
                failed = true;
            }
        }
    }
    let rows = innerwarden_agent_guard::agents_ops::rows(home);
    for line in lines(&host_reach(home, &rows)) {
        println!("{line}");
    }
    if failed {
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wired(agent: &str) -> Wiring {
        Wiring {
            agent: agent.into(),
            hook_on: true,
            wired: true,
            unnamed: false,
            old_plugin_in_monitor: false,
        }
    }

    fn on(mode: Option<&str>, agents: &[&str]) -> Floor {
        Floor::On {
            mode: mode.map(str::to_string),
            agents: agents.iter().map(|a| a.to_string()).collect(),
        }
    }

    /// A second check the hook does not ask (its route not held to Pro's
    /// key) is said with why, for an agent whose hook asks; never a mode.
    #[test]
    fn a_route_the_hook_does_not_ask_is_said_as_not_reaching() {
        let floor = Floor::Unasked("no key".into());
        let r = reach(&floor, &wired("claude-code"));
        assert_eq!(r, Reach::RouteUnasked("no key".into()));
        assert!(line("claude-code", &r).contains("does not ask it: no key"));
        assert!(matches!(
            finding("claude-code", &r),
            Some(crate::status::Finding::NotWorking { .. })
        ));
        assert_eq!(reach(&floor, &wired("some-other-agent")), Reach::NotAsked);
    }

    /// The marker's `mode` and `agents` are read; a marker without them is
    /// a Pro before 0.17.27, which read Claude Code alone and said no mode.
    #[test]
    fn the_marker_says_the_mode_and_the_agents() {
        assert_eq!(floor_of(None), Floor::Off);
        assert_eq!(
            floor_of(Some(r#"{"version":1,"timeout_ms":3000}"#)),
            on(None, &["claude-code"])
        );
        assert_eq!(
            floor_of(Some(
                r#"{"version":1,"mode":"enforce","agents":["claude-code","codex"]}"#
            )),
            on(Some("enforce"), &["claude-code", "codex"])
        );
        assert_eq!(
            floor_of(Some(r#"{"mode":"loud","agents":[]}"#)),
            on(None, &[])
        );
        assert_eq!(floor_of(Some("not json")), on(None, &["claude-code"]));
    }

    /// Each reason, in its order: off, never asked, not read, not
    /// connected, unnamed, an earlier plugin, shadow, unsaid; enforce with
    /// every one of them out of the way reaches.
    ///
    /// FAILS ON REVERT of any branch of `reach`.
    #[test]
    fn each_reason_is_said_in_its_order() {
        let enforce = on(Some("enforce"), &["claude-code", "codex", "openclaw"]);
        assert_eq!(reach(&Floor::Off, &wired("claude-code")), Reach::FloorOff);
        assert_eq!(reach(&enforce, &wired("cursor")), Reach::NotAsked);
        assert_eq!(
            reach(&enforce, &wired("hermes")),
            Reach::NotRead {
                read: vec!["claude-code".into(), "codex".into(), "openclaw".into()]
            }
        );
        let mut w = wired("codex");
        w.hook_on = false;
        w.wired = false;
        assert_eq!(reach(&enforce, &w), Reach::NotConnected);
        // A wiring of ours that does not run is not "not connected": a
        // connect in monitor would rewrite a line that refuses.
        let mut w = wired("codex");
        w.hook_on = false;
        assert_eq!(reach(&enforce, &w), Reach::WiredOff);
        let mut w = wired("claude-code");
        w.unnamed = true;
        assert_eq!(reach(&enforce, &w), Reach::Unnamed);
        let mut w = wired("openclaw");
        w.old_plugin_in_monitor = true;
        assert_eq!(reach(&enforce, &w), Reach::OldPlugin);
        assert_eq!(
            reach(&on(Some("shadow"), &["claude-code"]), &wired("claude-code")),
            Reach::Shadow
        );
        assert_eq!(
            reach(&on(None, &["claude-code"]), &wired("claude-code")),
            Reach::ModeUnsaid
        );
        for agent in ["claude-code", "codex", "openclaw"] {
            assert_eq!(reach(&enforce, &wired(agent)), Reach::Reaches, "{agent}");
        }
    }

    /// The words name the agent and the reason, and the command when one
    /// does it; the not-connected line carries the words the installer and
    /// `--connect` read.
    #[test]
    fn the_lines_name_the_agent_the_reason_and_the_way() {
        let l = line("claude-code", &Reach::Reaches);
        assert!(
            l.starts_with("claude-code: guardian refusals reach it"),
            "{l}"
        );
        assert!(l.contains("monitor included"), "{l}");
        let l = line("codex", &Reach::NotConnected);
        assert!(l.contains(NOT_CONNECTED), "{l}");
        assert_eq!(
            next("codex", &Reach::NotConnected).as_deref(),
            Some("innerwarden agents connect codex --monitor")
        );
        // A wiring of ours that does not run: never told to connect in
        // monitor.
        let l = line("codex", &Reach::WiredOff);
        assert!(!l.contains(NOT_CONNECTED), "{l}");
        assert!(l.contains("innerwarden"), "{l}");
        let fix = next("codex", &Reach::WiredOff).unwrap();
        assert!(
            !fix.contains("--monitor") && !fix.contains("connect"),
            "{fix}"
        );
        let l = line(
            "hermes",
            &Reach::NotRead {
                read: vec!["claude-code".into()],
            },
        );
        assert!(
            l.contains("does not read its sessions (it reads claude-code)"),
            "{l}"
        );
        assert!(line("x", &Reach::Shadow).contains("in shadow"));
        assert!(next("x", &Reach::Shadow)
            .unwrap()
            .contains("second-floor enforce"));
        let all = lines(&[(wired("claude-code"), Reach::FloorOff)]);
        assert_eq!(all[0], "Guardian (InnerWarden Pro's second check):");
        assert!(all[1].starts_with("  claude-code: guardian refusals do not reach it"));
        assert!(all[2].starts_with("    try: sudo innerwarden-ctl"));
        for l in all {
            assert!(!l.contains('\u{2014}'), "{l}");
        }
    }

    /// `status`: on when it reaches; a fault only for wiring of ours that
    /// does not pass it on; nothing for an agent the hook never asks.
    #[test]
    fn status_says_a_fault_only_for_our_own_wiring() {
        use crate::status::Finding;
        assert!(matches!(
            finding("claude-code", &Reach::Reaches),
            Some(Finding::Working(_))
        ));
        assert!(matches!(
            finding("claude-code", &Reach::Unnamed),
            Some(Finding::NotWorking { .. })
        ));
        assert!(matches!(
            finding("openclaw", &Reach::OldPlugin),
            Some(Finding::NotWorking { .. })
        ));
        assert!(matches!(
            finding("codex", &Reach::WiredOff),
            Some(Finding::NotWorking { .. })
        ));
        for r in [Reach::FloorOff, Reach::Shadow, Reach::NotConnected] {
            assert!(
                matches!(finding("codex", &r), Some(Finding::Optional { .. })),
                "{r:?}"
            );
        }
        assert!(matches!(
            finding("codex", &Reach::ModeUnsaid),
            Some(Finding::Unknown { .. })
        ));
        assert!(finding("cursor", &Reach::NotAsked).is_none());
    }
}
