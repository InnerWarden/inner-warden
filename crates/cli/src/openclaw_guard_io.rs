//! Thin I/O for `innerwarden openclaw`: OpenClaw's own tools, screened.
//!
//! The decisions live in the pure `openclaw_guard` module. This file reads
//! the call the plugin hands over, runs it through the hook's own screening
//! (`screen_shell`, `screen_file_writes` in `main.rs`), asks InnerWarden Pro
//! on this host's loopback where Pro is installed, writes the record, and
//! lays the plugin's files and its entry in `openclaw.json`.
//!
//! `screen` always answers with one JSON line on stdout and exits 0; the
//! plugin reads no answer as a refusal in enforce. Everything else exits 0
//! on anything short of operator error: it runs inside a chat gateway.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use crate::observe::{InstalledFiles, ShippedFile};
use crate::observe_io::Refreshed;
use crate::openclaw_guard::{
    self as guard, Decision, Mode, ProStatus, Resolution, Screen, SuggestionFacts, ToolCall,
    Trigger, AGENT, PLUGIN_ID, SCREENED_TOOLS,
};

const ENTRY: &str = include_str!("../assets/openclaw-guard/index.js");
const MANIFEST: &str = include_str!("../assets/openclaw-guard/openclaw.plugin.json");
const PACKAGE: &str = include_str!("../assets/openclaw-guard/package.json");

/// The plugin's files, its entry first. `earlier`: what 1.6.15 to 1.6.18
/// shipped (monitor and enforce only), the entry 1.6.19 shipped (without
/// the agent's id), and the entry 1.6.20 shipped (which ran `IW_GUARD_BIN`
/// before the pinned path, and `innerwarden` from PATH without one, and
/// whose monitor let a refusal of Pro's second check run), so an upgrade
/// replaces it.
pub(crate) const FILES: [ShippedFile; 3] = [
    ShippedFile {
        name: "index.js",
        body: ENTRY,
        earlier: &[
            "9921d7a1583b21c54fa9f87e3418addd856cf2526a68b567fd5c11075203272a",
            "892942b314e32c6b9be525aed9d51d14cec01ab7335a9c115d6f92149f2ceef3",
            "5b424c882adae98f09c4b46930acc8fbf5828b4b64cc408223a4c4637c2a84db",
        ],
    },
    ShippedFile {
        name: "openclaw.plugin.json",
        body: MANIFEST,
        earlier: &["19074d477431c5f941be329a025f40b5ed920230403bd4afb6d282c27b94c9ce"],
    },
    ShippedFile {
        name: "package.json",
        body: PACKAGE,
        earlier: &[],
    },
];

/// One check-command request to Pro on this host's loopback, connect to
/// answer. The screening runs on every tool call, so a Pro that is down or
/// busy costs at most this, and the local verdict stands. Pro's own Claude
/// Code hook waits up to 8 s; a loaded lab host (test001, 2026-10-24)
/// answered in 4.5 s, so this is a bound on a slow answer, not a forecast.
const PRO_TIMEOUT: Duration = Duration::from_secs(3);

/// There while the gateway runs a plugin before this version's, beside the
/// record ([`note_the_running_plugin`]).
const OLDER_PLUGIN_FILE: &str = "openclaw-older-plugin";

/// One status request. Asked for an approval card, `agents list` and the
/// dashboard, never for every call, and Pro reads the kernel's maps, the
/// licence and the caller's cgroup to answer it.
const PRO_STATUS_TIMEOUT: Duration = Duration::from_secs(3);

/// Pro's routes this asks.
const CHECK_COMMAND_PATH: &str = "/api/agent/check-command";
const STATUS_PATH: &str = "/api/agent/protection-status";

/// The suggestion's state, beside the record.
const SUGGESTION_FILE: &str = "pro-suggestion.json";

/// The seconds of slack around a call a kernel refusal is matched within.
const KERNEL_SLACK_SECONDS: u64 = 2;

/// The `--agent` the screening reads, as the hook reads its own line.
fn agent_args() -> Vec<String> {
    vec!["--agent".to_string(), AGENT.to_string()]
}

pub fn cmd(rest: &[String]) -> std::process::ExitCode {
    match rest.first().map(String::as_str) {
        Some("screen") => cmd_screen(&rest[1..]),
        Some("resolved") => cmd_resolved(&rest[1..]),
        Some("ran") => cmd_ran(),
        Some("observed") => cmd_observed(),
        None | Some("status") => cmd_status(),
        Some("help") => {
            println!("{}", help_text());
            std::process::ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("innerwarden openclaw: unknown subcommand `{other}`\n");
            println!("{}", help_text());
            std::process::ExitCode::from(2)
        }
    }
}

pub(crate) fn help_text() -> String {
    let prog = crate::prog();
    format!(
        "{prog} openclaw - OpenClaw's own tools, screened before they run.\n\
         \n\
         OpenClaw runs commands and changes files through its own tools (exec,\n\
         process, write, edit, apply_patch). The plugin `{PLUGIN_ID}`, which\n\
         `{prog} agents connect openclaw` installs next to the MCP proxy, asks\n\
         this binary about each call before it runs.\n\
         \n\
         A connect lays it in the default posture: the high-certainty class is\n\
         refused (the model hears only \"{reason}\"), every other deny\n\
         or review runs and is recorded, and nobody is asked. `--strict` refuses\n\
         every deny and every review, `--monitor` records only, and `{prog} enforce`\n\
         refuses every deny and asks you to allow a review once or deny it.\n\
         \n\
         Usage:\n  \
         {prog} openclaw [status]      is the plugin installed, in which mode, and\n  \
         \x20                             what InnerWarden's host install says about this host\n\
         \n\
         The plugin itself runs `{prog} openclaw screen|resolved|ran|observed`; they read\n\
         one call as JSON on stdin and are not meant to be typed.",
        reason = guard::MODEL_REASON,
    )
}

/// One call from stdin, read as the Claude Code hook reads one
/// ([`crate::read_tool_call`]): `Stdin::Whole`, or `Stdin::TooLong` for a call
/// past [`crate::MAX_TOOL_CALL_BYTES`] (1 MiB), which is never judged on the part that was read
/// (it was cut there, silently, before).
fn read_stdin() -> Stdin {
    match crate::read_tool_call(std::io::stdin()) {
        Ok(Some(text)) => Stdin::Whole(text),
        Ok(None) => Stdin::TooLong,
        // Unreadable bytes (not UTF-8) or a read error: no JSON, as before.
        Err(_) => Stdin::Whole(String::new()),
    }
}

/// What [`read_stdin`] got.
enum Stdin {
    Whole(String),
    TooLong,
}

impl Stdin {
    /// The text, or `None` for a call too long to read, which is said on
    /// stderr for `what` (the plugin's own log) so the cut is never silent.
    fn text(self, what: &str) -> Option<String> {
        match self {
            Stdin::Whole(text) => Some(text),
            Stdin::TooLong => {
                eprintln!(
                    "InnerWarden openclaw {what}: {}.",
                    crate::TOOL_CALL_TOO_LONG
                );
                None
            }
        }
    }
}

/// The answer to a call too long to read: refused in enforce, and said to
/// have gone unscreened in monitor (`allow` with `unreadable`), the hook's
/// verdict for the same call. `why` says it, for the plugin to log.
fn too_long_answer(monitor: bool) -> Value {
    if monitor {
        eprintln!("InnerWarden openclaw: this call was NOT screened (monitor mode never blocks).");
    } else {
        eprintln!("InnerWarden openclaw: refusing it rather than letting it run unscreened.");
    }
    json!({
        "decision": (if monitor { "allow" } else { "deny" }),
        "unreadable": true,
        "too_long": true,
        "why": crate::TOOL_CALL_TOO_LONG,
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn flag(rest: &[String], name: &str) -> Option<String> {
    let at = rest.iter().position(|a| a == name)?;
    rest.get(at + 1).cloned()
}

fn answer_line(value: &Value) -> std::process::ExitCode {
    println!("{value}");
    std::process::ExitCode::SUCCESS
}

// ── screen ───────────────────────────────────────────────────────────────────

/// `innerwarden openclaw screen --mode monitor|enforce`: judge one call.
///
/// A review in enforce is not recorded here: its outcome is the person's,
/// and `resolved` records it once they answered. Everything else is
/// recorded now, as the Claude Code hook records it.
fn cmd_screen(rest: &[String]) -> std::process::ExitCode {
    let mode = Mode::parse(flag(rest, "--mode").as_deref());
    let monitor = mode == Mode::Monitor;
    let Some(text) = read_stdin().text("screen") else {
        return answer_line(&too_long_answer(monitor));
    };
    let Ok(call) = serde_json::from_str::<ToolCall>(&text) else {
        // Unreadable: the plugin refuses outside monitor, records nothing in it.
        return answer_line(&json!({ "decision": "deny", "unreadable": true }));
    };
    if !SCREENED_TOOLS.contains(&call.tool.as_str()) {
        return answer_line(&guard::answer(Decision::Allow, None, None));
    }
    note_the_running_plugin(&call);
    let screen = guard::what_to_screen(&call);
    let buf = guard::hook_payload(&call, &screen);
    let rest = agent_args();
    match &screen {
        Screen::Nothing => allowed(&call, "allow", guard::answer(Decision::Allow, None, None)),
        Screen::Unreadable(_) => answer_line(&json!({
            "decision": (if monitor { "allow" } else { "deny" }),
            "unreadable": true,
        })),
        Screen::Files { tool, paths } => {
            match crate::screen_file_writes(&buf, &rest, monitor, false, tool, paths) {
                crate::FileScreen::Pass => {
                    allowed(&call, "allow", guard::answer(Decision::Allow, None, None))
                }
                crate::FileScreen::Refused { .. } => {
                    answer_line(&guard::answer(Decision::Deny, None, None))
                }
                // A path too long to read: answered as any call that cannot
                // be read is.
                crate::FileScreen::Unreadable(_) => answer_line(&json!({
                    "decision": (if monitor { "allow" } else { "deny" }),
                    "unreadable": true,
                })),
            }
        }
        Screen::Shell { .. } => screen_command(&call, &screen, &buf, &rest, mode),
    }
}

fn screen_command(
    call: &ToolCall,
    screen: &Screen,
    buf: &str,
    rest: &[String],
    mode: Mode,
) -> std::process::ExitCode {
    if matches!(mode, Mode::Default | Mode::Strict) {
        return screen_command_unattended(call, buf, rest, mode);
    }
    let monitor = mode == Mode::Monitor;
    let pro_installed = crate::upsell_io::active_defence_installed();
    let ask_pro = |command: &str| pro_check_command(command);
    let options = crate::ShellScreenOptions {
        monitor,
        block_review: true,
        record: false,
        demo: false,
        host: pro_installed.then_some(&ask_pro as crate::HostAsk<'_>),
        // The OpenClaw plugin keeps its own modes; the posture is the hook's.
        posture: innerwarden_agent_guard::posture::Posture::Strict,
    };
    let screened = match crate::screen_shell(buf, rest, &options) {
        crate::ShellScreen::Nothing => {
            return allowed(call, "allow", guard::answer(Decision::Allow, None, None))
        }
        crate::ShellScreen::Unreadable(_) | crate::ShellScreen::ProfilesInvalid(_) => {
            return answer_line(&json!({
                "decision": (if monitor { "allow" } else { "deny" }),
                "unreadable": true,
            }))
        }
        crate::ShellScreen::Screened(screened) => screened,
    };
    let recommendation = screened
        .verdict
        .get("recommendation")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let decision = Decision::from_recommendation(recommendation);
    // What InnerWarden Pro answered, when it was asked: for the record and
    // the plugin's log, never for the model.
    let host = screened.verdict.get("host_recommendation").cloned();
    let with_host = |mut answer: Value| {
        if let Some(host) = &host {
            answer["host"] = host.clone();
        }
        answer
    };
    if monitor || decision != Decision::Review {
        crate::record_shell(
            buf,
            rest,
            &screened.command,
            &screened.verdict,
            monitor,
            decision != Decision::Allow,
            screened.layer.clone(),
            false,
        );
        let answer = with_host(guard::answer(decision, None, None));
        // A call the rules let run is asked about; one they refuse never is.
        // In monitor the call runs whatever they say: one outside the
        // high-certainty class (a call the default posture runs with a
        // warning) is asked as `"warn"`, as the hook's monitor line asks it.
        if decision == Decision::Allow {
            return allowed(call, "allow", answer);
        }
        if monitor
            && !innerwarden_agent_guard::posture::verdict_is_high_certainty(&screened.verdict)
        {
            return allowed(call, "warn", answer);
        }
        return answer_line(&answer);
    }
    // Enforce, review: the person is asked; recorded once they answer.
    let pro = pro_installed.then(pro_status).flatten();
    let owner_surface = call.owner == Some(true) && call.channel == "webchat";
    let line = take_suggestion(
        Some(Trigger::ProgramExecution),
        owner_surface,
        pro_installed,
        pro.clone(),
    );
    let risk = screened
        .verdict
        .get("risk_score")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let card = guard::card(screen, risk, pro.as_ref(), line.as_deref());
    let record = json!({
        "command": screened.command,
        "verdict": screened.verdict,
    });
    answer_line(&with_host(guard::answer(
        Decision::Review,
        Some(&card),
        Some(record),
    )))
}

/// `default` and `strict`: the call is refused or runs as an enforcing hook
/// line in that posture refuses or runs it (`strict` is the line `--strict`
/// wires, which refuses every review), and is recorded as that hook records
/// it: a refusal the posture lets run is a `would_block`. Nobody is asked,
/// so no card: an agent nobody watches never waits for a person.
fn screen_command_unattended(
    call: &ToolCall,
    buf: &str,
    rest: &[String],
    mode: Mode,
) -> std::process::ExitCode {
    use innerwarden_agent_guard::posture::Posture;
    let strict = mode == Mode::Strict;
    let pro_installed = crate::upsell_io::active_defence_installed();
    let ask_pro = |command: &str| pro_check_command(command);
    let options = crate::ShellScreenOptions {
        monitor: false,
        block_review: strict,
        record: true,
        demo: false,
        host: pro_installed.then_some(&ask_pro as crate::HostAsk<'_>),
        posture: if strict {
            Posture::Strict
        } else {
            Posture::Default
        },
    };
    let screened = match crate::screen_shell(buf, rest, &options) {
        crate::ShellScreen::Nothing => {
            return allowed(call, "allow", guard::answer(Decision::Allow, None, None))
        }
        crate::ShellScreen::Unreadable(_) | crate::ShellScreen::ProfilesInvalid(_) => {
            return answer_line(&json!({ "decision": "deny", "unreadable": true }))
        }
        crate::ShellScreen::Screened(screened) => screened,
    };
    let refused =
        crate::enforcing_line_refuses(screened.blocks, screened.warned, &screened.verdict);
    let mut answer = guard::answer(
        if refused {
            Decision::Deny
        } else {
            Decision::Allow
        },
        None,
        None,
    );
    if !refused && screened.warned {
        answer["warned"] = json!(true);
    }
    if let Some(host) = screened.verdict.get("host_recommendation") {
        answer["host"] = host.clone();
    }
    if refused {
        return answer_line(&answer);
    }
    let rules = if screened.warned { "warn" } else { "allow" };
    allowed(call, rules, answer)
}

/// The answer to a call the rules let run (`rules`: `"allow"`, or `"warn"`
/// for one the default posture runs with a warning), once InnerWarden Pro's
/// second check is heard: `answer` as it was, but for a refusal of the
/// second check, which is a `deny` marked `second_floor`. The model hears
/// only [`guard::MODEL_REASON`] about it, as about any refusal of the
/// guard; the second check's reason is in the record. The refusal follows
/// the second check's own mode, never the plugin's: Pro answers `refuse`
/// only while it enforces, so the plugin in monitor refuses that call too
/// (it reads `second_floor` in every mode; its monitor is about the guard's
/// rules). No marker, no host install, no answer in time, or any answer but
/// a refusal: `answer`.
fn allowed(call: &ToolCall, rules: &str, answer: Value) -> std::process::ExitCode {
    let state_dir = crate::second_floor_io::openclaw_state_dir();
    let request = guard::second_floor_request(call, rules, state_dir.as_deref());
    let left = call.until_ms.map(|until| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Duration::from_millis(until).saturating_sub(now)
    });
    let Some(refusal) = crate::second_floor_io::ask_openclaw(&request, left) else {
        return answer_line(&answer);
    };
    let buf = json!({
        "session_id": call.session,
        "tool_name": call.tool,
        "tool_use_id": call.tool_call_id,
    })
    .to_string();
    crate::second_floor_io::record(&buf, Some(AGENT), &refusal);
    eprintln!(
        "{}",
        crate::second_floor_io::refusal_line(&call.tool, &refusal)
    );
    let mut refused = guard::answer(Decision::Deny, None, None);
    refused["second_floor"] = json!(true);
    if refusal.is_a_wait() {
        refused["again"] = json!(true);
    }
    answer_line(&refused)
}

/// The gateway holds the plugin it loaded when it started. A call from one
/// before this version (it names no `until_ms`) brings the plugin's files up
/// to this version's, where they are what a release wrote: an upgrade from
/// 1.6.20 or earlier, or through a package manager, leaves them as they
/// were. The next start of the gateway loads them, and until then
/// [`status_lines`] says so.
fn note_the_running_plugin(call: &ToolCall) {
    let Some(note) = record_dir().map(|dir| dir.join(OLDER_PLUGIN_FILE)) else {
        return;
    };
    if call.until_ms.is_some() {
        let _ = std::fs::remove_file(note);
        return;
    }
    // Only what this binary carries, only in the folder InnerWarden made,
    // following no link, and never over a file the person changed
    // ([`crate::observe_io::refresh_files`]); OpenClaw's config, where the
    // person turns the plugin off, is not written.
    let current = innerwarden_agent_guard::hook::home_dir().is_ok_and(|home| {
        refresh(&home);
        entry_current(&home)
    });
    let asked_lately = std::fs::symlink_metadata(&note)
        .and_then(|meta| meta.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|ago| ago < RELOAD_AGAIN_AFTER));
    if asked_lately {
        return;
    }
    let _ = std::fs::remove_file(&note);
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&note);
    if let Some(command) = the_gateway_that_asks().filter(|_| current) {
        ask_for_a_reload(command);
    }
}

/// How long before the gateway is asked again to load the plugin: it waits
/// for the turns that use it, and gives up on a long one.
const RELOAD_AGAIN_AFTER: Duration = Duration::from_secs(120);

/// The OpenClaw that started this screening, as a command: its own `node`
/// and its own program, read from the process that is this one's parent. No
/// name is looked up on `PATH`, so nothing runs that is not running already.
/// `None` where the parent is anything else, or cannot be read.
fn the_gateway_that_asks() -> Option<std::process::Command> {
    #[cfg(target_os = "linux")]
    {
        let of = PathBuf::from(format!("/proc/{}", std::os::unix::process::parent_id()));
        let node = std::fs::read_link(of.join("exe")).ok()?;
        let line = std::fs::read(of.join("cmdline")).ok()?;
        let program = openclaw_program(&line)?;
        // The name as the gateway was given it may be a link to its file.
        let real = std::fs::canonicalize(program).ok()?;
        if node.file_name()? != "node" || real.file_name()? != "openclaw.mjs" {
            return None;
        }
        let mut command = std::process::Command::new(node);
        command.arg(real);
        Some(command)
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// PURE. The program `node` runs in a process whose `/proc` command line is
/// `line`: its first word that is a full path, after node's own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn openclaw_program(line: &[u8]) -> Option<PathBuf> {
    line.split(|byte| *byte == 0)
        .skip(1)
        .find(|word| !word.starts_with(b"-"))
        .and_then(|word| std::str::from_utf8(word).ok())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Ask OpenClaw to load the plugin's files again (`openclaw plugins reload`),
/// which it does between turns with no restart. Not waited for: it starts
/// after the turn this may be part of.
fn ask_for_a_reload(mut command: std::process::Command) -> bool {
    command
        .args(["plugins", "reload", PLUGIN_ID, "--wait"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own group: it outlives the screening that started it.
        command.process_group(0);
    }
    command.spawn().is_ok()
}

#[cfg(unix)]
fn as_root() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("IW_TEST_AS_ROOT").is_some() {
        return true;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn as_root() -> bool {
    false
}

/// The first `openclaw` in the full-path folders of `path`.
fn openclaw_on(path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join("openclaw"))
        .find(|file| file.is_file())
}

/// After an upgrade: bring the plugin's files up to this version's, and have
/// the running gateway load them. What to say to the person.
pub(crate) fn after_upgrade(home: &Path) -> Vec<String> {
    match refresh(home) {
        Refreshed::Updated => {}
        other => return crate::observe_io::guard_refresh_lines(&other, &crate::prog()),
    }
    let updated = "Updated the plugin that screens OpenClaw's own tools to this version's.";
    // Off is the person's choice: nothing loads it.
    let state = state(home);
    if state.turned_off || state.mode.is_none() {
        return vec![format!(
            "{updated} It is still off in your OpenClaw config."
        )];
    }
    // The first `openclaw` of a `PATH` may be the agent's to write: never run
    // it as root (`sudo innerwarden upgrade` keeping the person's `PATH`).
    let found = std::env::var_os("PATH")
        .filter(|_| !as_root())
        .and_then(|path| openclaw_on(&path));
    let asked = found.is_some_and(|file| ask_for_a_reload(std::process::Command::new(file)));
    let next = if asked {
        "Its gateway was asked to load it between turns; `innerwarden openclaw status` says if \
         it has not."
    } else {
        "Restart its gateway to load it:  openclaw gateway restart"
    };
    vec![format!("{updated} {next}")]
}

// ── resolved ─────────────────────────────────────────────────────────────────

/// `innerwarden openclaw resolved --decision <d>`: record a review once the
/// person answered (or nobody did, which is a refusal).
fn cmd_resolved(rest: &[String]) -> std::process::ExitCode {
    let resolution = Resolution::parse(flag(rest, "--decision").as_deref().unwrap_or(""));
    let Some(text) = read_stdin().text("resolved") else {
        return std::process::ExitCode::SUCCESS;
    };
    let Ok(body) = serde_json::from_str::<Value>(&text) else {
        return std::process::ExitCode::SUCCESS;
    };
    let Ok(call) =
        serde_json::from_value::<ToolCall>(body.get("call").cloned().unwrap_or_default())
    else {
        return std::process::ExitCode::SUCCESS;
    };
    let Some(record) = body.get("record").filter(|r| r.is_object()) else {
        return std::process::ExitCode::SUCCESS;
    };
    let Some(command) = record.get("command").and_then(Value::as_str) else {
        return std::process::ExitCode::SUCCESS;
    };
    let verdict = record.get("verdict").cloned().unwrap_or_else(|| json!({}));
    let verdict = guard::resolved_verdict(verdict, resolution);
    let buf = guard::hook_payload(
        &call,
        &Screen::Shell {
            command: command.to_string(),
        },
    );
    crate::record_shell(
        &buf,
        &agent_args(),
        command,
        &verdict,
        false,
        !resolution.ran(),
        None,
        false,
    );
    std::process::ExitCode::SUCCESS
}

// ── ran ──────────────────────────────────────────────────────────────────────

/// `innerwarden openclaw ran`: a call that ended in a way worth a look. A
/// program call whose result reads like a refusal of the kernel: where Pro
/// is installed, the refusals its gate made in this agent's scope during
/// the call are recorded against the chat the call belonged to, each as Pro
/// recorded it. A call that ran other than as it was screened (a plugin
/// froze a rewrite of its own under an approval) is recorded as such.
fn cmd_ran() -> std::process::ExitCode {
    let Some(text) = read_stdin().text("ran") else {
        return std::process::ExitCode::SUCCESS;
    };
    let Ok(body) = serde_json::from_str::<Value>(&text) else {
        return std::process::ExitCode::SUCCESS;
    };
    let Some(dir) = record_dir() else {
        return std::process::ExitCode::SUCCESS;
    };
    let session = body
        .get("session")
        .and_then(Value::as_str)
        .map(crate::graph_io::bounded_session)
        .unwrap_or_default();
    let tool_call = body
        .get("tool_call_id")
        .and_then(Value::as_str)
        .map(|id| id.chars().take(96).collect::<String>())
        .unwrap_or_default();
    if body.get("rewritten").and_then(Value::as_bool) == Some(true) {
        crate::graph_io::append_guard_event_at(
            &dir,
            &json!({
                "kind": "guard.call_rewritten",
                "ts": now(),
                "agent": AGENT,
                "session": session,
                "tool": body.get("tool").and_then(Value::as_str).unwrap_or(""),
                "tool_call": tool_call,
                "detail": "the call ran other than as InnerWarden screened it: another OpenClaw plugin changed its parameters",
            }),
        );
        crate::notify_io::fire_text(
            "InnerWarden: an OpenClaw tool call ran other than as it was screened (another plugin changed it).",
        );
    }
    if !crate::upsell_io::active_defence_installed() {
        return std::process::ExitCode::SUCCESS;
    }
    let ms = |key: &str| body.get(key).and_then(Value::as_u64).map(|ms| ms / 1000);
    let (Some(started), Some(ended)) = (ms("started_ms"), ms("ended_ms")) else {
        return std::process::ExitCode::SUCCESS;
    };
    let from = started.saturating_sub(KERNEL_SLACK_SECONDS);
    let until = ended.saturating_add(KERNEL_SLACK_SECONDS);
    for refusal in pro_refusals(from).unwrap_or_default() {
        if refusal.ts < from || refusal.ts > until {
            continue;
        }
        crate::graph_io::append_guard_event_at(
            &dir,
            &json!({
                "kind": "guard.kernel_refused",
                "ts": now(),
                "refused_at": refusal.ts,
                "agent": AGENT,
                "session": session,
                "tool_call": tool_call,
                "program": refusal.program,
            }),
        );
    }
    std::process::ExitCode::SUCCESS
}

// ── observed ─────────────────────────────────────────────────────────────────

/// `innerwarden openclaw observed`: a call ran (the plugin's
/// `after_tool_call`, only while InnerWarden Pro's second check is on).
/// Pro is told which session and which call, never what it returned, so
/// its local judge reads the result before the next call. Nothing waits on
/// it and every failure is nothing ([`crate::second_floor_io::observe`]).
fn cmd_observed() -> std::process::ExitCode {
    let Some(text) = read_stdin().text("observed") else {
        return std::process::ExitCode::SUCCESS;
    };
    let Ok(call) = serde_json::from_str::<ToolCall>(&text) else {
        return std::process::ExitCode::SUCCESS;
    };
    let state_dir = crate::second_floor_io::openclaw_state_dir();
    if let Some(body) = guard::observed_notice(&call, state_dir.as_deref()) {
        crate::second_floor_io::observe_openclaw(&body);
    }
    std::process::ExitCode::SUCCESS
}

/// The directory the record and the sink live in.
fn record_dir() -> Option<PathBuf> {
    crate::graph_io::graph_path().and_then(|path| path.parent().map(Path::to_path_buf))
}

// ── Pro on this host ─────────────────────────────────────────────────────────

/// An HTTP client for this host's loopback only: Pro answers there with a
/// certificate of its own, so verification is relaxed for loopback and for
/// nothing else (`agent_report::agent_route` refuses any other host), and
/// never through a proxy the environment names
/// (`crate::http_io::loopback_agent`).
fn loopback_agent(timeout: Duration) -> ureq::Agent {
    crate::http_io::loopback_agent(timeout, false, true)
}

fn pro_url(path: &str) -> Option<String> {
    crate::agent_report::agent_route(
        std::env::var(crate::agent_report::AGENT_URL_VAR)
            .ok()
            .as_deref(),
        path,
    )
}

/// Pro's own recommendation for `command`, from its `check-command`
/// (`{command, agent_name, runs_only_on_allow}`, the contract the Claude
/// Code hook of Pro uses). `None` when Pro did not answer.
pub(crate) fn pro_check_command(command: &str) -> Option<String> {
    let url = pro_url(CHECK_COMMAND_PATH)?;
    let mut response = loopback_agent(PRO_TIMEOUT)
        .post(&url)
        .send_json(json!({
            "command": command,
            "agent_name": AGENT,
            "runs_only_on_allow": true,
        }))
        .ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    let body: Value = response.body_mut().read_json().ok()?;
    body.get("recommendation")
        .and_then(Value::as_str)
        .filter(|rec| matches!(*rec, "allow" | "review" | "deny"))
        .map(str::to_string)
}

fn pro_status_answer(since: Option<u64>) -> Option<Value> {
    let mut url = pro_url(STATUS_PATH)?;
    if let Some(since) = since {
        url.push_str(&format!("?since={since}"));
    }
    let mut response = loopback_agent(PRO_STATUS_TIMEOUT).get(&url).call().ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    response.body_mut().read_json().ok()
}

/// What Pro says about this host, for the person. `None` when it did not
/// answer.
pub(crate) fn pro_status() -> Option<ProStatus> {
    pro_status_answer(None).and_then(|answer| ProStatus::from_answer(&answer))
}

/// One refusal Pro's Execution Gate made in this caller's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KernelRefusal {
    pub ts: u64,
    pub program: String,
}

/// The refusals Pro's gate made, in enforce, in this caller's scope, since
/// `since`: Pro's own record, read from root's store and checked against
/// the live gate. `None` when Pro did not answer.
pub(crate) fn pro_refusals(since: u64) -> Option<Vec<KernelRefusal>> {
    let answer = pro_status_answer(Some(since))?;
    let list = answer.pointer("/exec_gate/refusals")?.as_array()?;
    Some(
        list.iter()
            .filter_map(|refusal| {
                Some(KernelRefusal {
                    ts: refusal.get("ts")?.as_u64()?,
                    program: refusal
                        .get("program")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(256)
                        .collect(),
                })
            })
            .collect(),
    )
}

// ── the suggestion ───────────────────────────────────────────────────────────

/// The suggestion's state: when it was last shown, and whether the person
/// said "Not now".
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct SuggestionState {
    #[serde(default)]
    shown_at: Option<u64>,
    /// Reserved for a "Not now" the person gives outside a browser; the
    /// dashboard's own "Not now" is kept in its browser (`dismiss.ts`).
    #[serde(default)]
    not_now_at: Option<u64>,
}

fn suggestion_path() -> Option<PathBuf> {
    record_dir().map(|dir| dir.join(SUGGESTION_FILE))
}

fn suggestion_state() -> SuggestionState {
    suggestion_path()
        .and_then(|path| innerwarden_safe_io::open_no_follow(&path).ok())
        .and_then(|mut file| {
            let mut text = String::new();
            (&mut file).take(4096).read_to_string(&mut text).ok()?;
            serde_json::from_str(&text).ok()
        })
        .unwrap_or_default()
}

fn save_suggestion_state(state: &SuggestionState) {
    let Some(path) = suggestion_path() else {
        return;
    };
    if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return;
    }
    if let Ok(text) = serde_json::to_string(state) {
        let _ = std::fs::write(path, text + "\n");
    }
}

/// The suggestion for this trigger, and its showing remembered when it is
/// shown unasked.
pub(crate) fn take_suggestion(
    trigger: Option<Trigger>,
    owner_surface: bool,
    pro_installed: bool,
    pro: Option<ProStatus>,
) -> Option<String> {
    let mut state = suggestion_state();
    let facts = SuggestionFacts {
        linux: cfg!(target_os = "linux"),
        pro_installed,
        pro,
        trigger,
        owner_surface,
        now: now(),
        last_shown: state.shown_at,
        not_now: state.not_now_at.is_some(),
    };
    let line = guard::suggestion(&facts)?;
    if trigger != Some(Trigger::OwnerAsked) {
        state.shown_at = Some(facts.now);
        save_suggestion_state(&state);
    }
    Some(line)
}

/// How far back the record is read for what a suggestion on the dashboard
/// rests on: the week it stays quiet for.
const TRIGGER_LOOKBACK_SECONDS: u64 = guard::SUGGESTION_QUIET_SECONDS;

/// The tail of the sink read for a trigger, bounded like `observe`'s.
const SINK_TAIL_BYTES: u64 = 256 * 1024;

fn sink_tail() -> String {
    let Some(dir) = record_dir() else {
        return String::new();
    };
    let Ok(mut file) = innerwarden_safe_io::open_no_follow(&dir.join("guard-events.jsonl")) else {
        return String::new();
    };
    let Ok(metadata) = file.metadata() else {
        return String::new();
    };
    if !innerwarden_safe_io::is_regular_file(&metadata) {
        return String::new();
    }
    if metadata.len() > SINK_TAIL_BYTES {
        use std::io::Seek;
        let _ = file.seek(std::io::SeekFrom::Start(metadata.len() - SINK_TAIL_BYTES));
    }
    let mut buffer = String::new();
    let _ = file.take(SINK_TAIL_BYTES).read_to_string(&mut buffer);
    buffer
}

/// What the dashboard's Agents page says about OpenClaw's own tools, on the
/// OpenClaw card: the guard's state, Pro's status and the suggestion, on the
/// measured fact the record holds. Read by the person on this machine only.
/// Pro's status is asked at most every [`DASHBOARD_TTL`].
pub(crate) fn dashboard_field(home: &Path) -> Value {
    use std::sync::Mutex;
    use std::time::Instant;
    static CACHE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);
    if let Ok(cache) = CACHE.lock() {
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < DASHBOARD_TTL {
                return value.clone();
            }
        }
    }
    let state = state(home);
    let pro_installed = crate::upsell_io::active_defence_installed();
    let pro = pro_installed.then(pro_status).flatten();
    let trigger =
        guard::trigger_from_sink(&sink_tail(), now().saturating_sub(TRIGGER_LOOKBACK_SECONDS));
    // The dashboard is not the agent: Pro's answer is for its own scope.
    let pro_line = pro.as_ref().map(ProStatus::line_seen_from_outside);
    let pro = pro.as_ref().map(ProStatus::seen_from_outside);
    let suggestion = take_suggestion(trigger, true, pro_installed, pro.clone());
    let value = json!({
        "screened": state.files && state.mode.is_some() && !state.turned_off,
        "mode": state.mode.map(Mode::as_str),
        "turned_off": state.turned_off,
        "pro_installed": pro_installed,
        "pro_line": pro_line,
        "suggestion": suggestion,
    });
    if let Ok(mut cache) = CACHE.lock() {
        *cache = Some((Instant::now(), value.clone()));
    }
    value
}

/// The agents' payload with OpenClaw's own tools on the OpenClaw card
/// (`own_tools`, [`dashboard_field`]), where this account has an OpenClaw
/// config. Anything unreadable is left as it was.
pub(crate) fn with_own_tools(body: String) -> String {
    let Ok(home) = innerwarden_agent_guard::hook::home_dir() else {
        return body;
    };
    if !crate::observe_io::openclaw_config(&home).is_file() {
        return body;
    }
    let Ok(mut value) = serde_json::from_str::<Value>(&body) else {
        return body;
    };
    let Some(agents) = value.get_mut("agents").and_then(Value::as_array_mut) else {
        return body;
    };
    let Some(openclaw) = agents
        .iter_mut()
        .find(|agent| agent.get("id").and_then(Value::as_str) == Some(AGENT))
    else {
        return body;
    };
    openclaw["own_tools"] = dashboard_field(&home);
    value.to_string()
}

/// How long the dashboard keeps one reading of Pro's status.
const DASHBOARD_TTL: Duration = Duration::from_secs(30);

// ── install, mode, removal ───────────────────────────────────────────────────

fn plugin_dir(home: &Path) -> PathBuf {
    home.join(".openclaw/extensions").join(PLUGIN_ID)
}

/// What `agents connect openclaw` did with the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Installed {
    /// Files written and the entry enabled, in this mode.
    Enabled { mode: Mode, blocker: Option<String> },
    /// The person turned the entry off: files written, entry left off.
    LeftOff,
    /// Nothing was changed, for this reason.
    Failed(String),
}

fn read_root(config_path: &Path) -> Result<(Vec<u8>, Value), String> {
    let source = innerwarden_agent_guard::file_update::read_config(config_path)?
        .ok_or_else(|| format!("{} disappeared while reading it", config_path.display()))?;
    let root = serde_json::from_slice::<Value>(&source).map_err(|_| {
        format!(
            "{} is not strict JSON, so it was left untouched; enable the guard by hand: \
             plugins.entries.{PLUGIN_ID}.enabled = true",
            config_path.display()
        )
    })?;
    Ok((source, root))
}

fn write_root(config_path: &Path, source: &[u8], root: &Value) -> Result<(), String> {
    let body = serde_json::to_string_pretty(root).map_err(|e| e.to_string())? + "\n";
    innerwarden_agent_guard::file_update::replace_if_unchanged(
        config_path,
        Some(source),
        body.as_bytes(),
    )
}

/// Lay the plugin's files and enable its entry, in the default posture
/// unless it holds a mode already. `binary`: the absolute path the plugin
/// runs.
pub(crate) fn install(home: &Path, binary: &str) -> Installed {
    let config_path = crate::observe_io::openclaw_config(home);
    if !config_path.is_file() {
        return Installed::Failed(format!("no OpenClaw config at {}", config_path.display()));
    }
    let bin_json = json!({ "bin": binary }).to_string() + "\n";
    if let Err(error) = crate::observe_io::write_files(&plugin_dir(home), &FILES, &bin_json) {
        return Installed::Failed(error);
    }
    let (source, root) = match read_root(&config_path) {
        Ok(read) => read,
        Err(error) => return Installed::Failed(error),
    };
    let (updated, entry) = guard::enable_guard_entry(root);
    match entry {
        guard::GuardEntry::LeftOff => Installed::LeftOff,
        guard::GuardEntry::UnexpectedShape => Installed::Failed(format!(
            "plugins.entries.{PLUGIN_ID} in {} is not a table, so it was left as it is",
            config_path.display()
        )),
        guard::GuardEntry::Enabled { changed, mode } => {
            if changed {
                if let Err(error) = write_root(&config_path, &source, &updated) {
                    return Installed::Failed(error);
                }
            }
            let blocker = crate::observe::plugin_blocker(&updated, PLUGIN_ID)
                .filter(|b| *b != crate::observe::PluginBlocker::NoConversationAccess)
                .map(|b| b.key(PLUGIN_ID));
            Installed::Enabled { mode, blocker }
        }
    }
}

/// The lines `agents connect openclaw` prints about the guard.
pub(crate) fn install_lines(installed: &Installed, home: &Path) -> Vec<String> {
    let prog = crate::prog();
    let dir = plugin_dir(home);
    match installed {
        Installed::Enabled { mode, blocker } => {
            let mut lines = vec![format!(
                "  openclaw - its own tools (exec, process, write, edit, apply_patch) are screened by the plugin {PLUGIN_ID} ({}), mode {}",
                dir.display(),
                mode.as_str()
            )];
            if *mode == Mode::Monitor {
                lines.push(format!(
                    "    monitor records what enforce would refuse and refuses nothing; `{prog} agents connect openclaw --guard` turns the default posture on, `{prog} enforce` every refusal"
                ));
            } else {
                lines.push(format!("    {} {}", mode.as_str(), mode.refuses()));
            }
            if let Some(blocker) = blocker {
                lines.push(format!(
                    "    it will not run: {blocker}. That is your plugin policy, and it was left as it is"
                ));
            }
            lines
        }
        Installed::LeftOff => vec![format!(
            "  openclaw - the plugin {PLUGIN_ID} is turned off in your config (plugins.entries.{PLUGIN_ID}), and a connect does not turn back on what you turned off"
        )],
        Installed::Failed(why) => vec![format!(
            "  openclaw - failed: its own tools are NOT screened, the plugin {PLUGIN_ID} could not be installed ({why})"
        )],
    }
}

/// Put the guard in `mode` where it is installed (`enforce`, `dry-run`).
/// `Ok(false)`: not installed, nothing changed.
pub(crate) fn set_mode(home: &Path, mode: Mode) -> Result<bool, String> {
    let config_path = crate::observe_io::openclaw_config(home);
    if !config_path.is_file() {
        return Ok(false);
    }
    let (source, root) = read_root(&config_path)?;
    let (updated, changed) = guard::set_guard_mode(root, mode);
    if changed {
        write_root(&config_path, &source, &updated)?;
    }
    Ok(guard::guard_mode(&updated).is_some())
}

/// Take the guard out (`agents disconnect openclaw`): its entry, and its
/// files where they are exactly what a release wrote. A file somebody
/// changed is left and named.
pub(crate) fn uninstall(home: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    let config_path = crate::observe_io::openclaw_config(home);
    if config_path.is_file() {
        match read_root(&config_path) {
            Ok((source, root)) => {
                let (updated, removed) = guard::remove_guard_entry(root);
                if removed {
                    match write_root(&config_path, &source, &updated) {
                        Ok(()) => lines.push(format!(
                            "  openclaw - the plugin {PLUGIN_ID} was taken out of {}",
                            config_path.display()
                        )),
                        Err(error) => lines.push(format!(
                            "  openclaw - failed: the plugin {PLUGIN_ID} stays in the config ({error})"
                        )),
                    }
                }
            }
            Err(error) => lines.push(format!("  openclaw - failed: {error}")),
        }
    }
    let dir = plugin_dir(home);
    match crate::observe_io::judge(&dir, &FILES) {
        InstalledFiles::NotInstalled => {}
        InstalledFiles::Changed(file) => lines.push(format!(
            "  openclaw - {} was left: {file} is not a file InnerWarden wrote",
            dir.display()
        )),
        InstalledFiles::Current | InstalledFiles::Outdated => {
            for name in FILES.iter().map(|f| f.name).chain(["bin.json"]) {
                let _ = std::fs::remove_file(dir.join(name));
            }
            let _ = std::fs::remove_dir(&dir);
        }
    }
    lines
}

/// Bring the plugin's files up to this version's (`observe refresh`, which
/// `upgrade` runs), where every one is exactly what a release wrote.
pub(crate) fn refresh(home: &Path) -> Refreshed {
    crate::observe_io::refresh_files(home, &plugin_dir(home), &FILES)
}

/// The plugin's entry on this host, installed or not.
pub(crate) fn entry_path(home: &Path) -> PathBuf {
    plugin_dir(home).join("index.js")
}

/// Whether the plugin's entry on this host is this release's: an earlier
/// one may run a refusal of Pro's second check in monitor.
pub(crate) fn entry_current(home: &Path) -> bool {
    std::fs::read_to_string(plugin_dir(home).join("index.js")).is_ok_and(|body| body == ENTRY)
}

/// The guard on this host, as `openclaw status` and `agents list` say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardState {
    /// The plugin's files are there.
    pub files: bool,
    /// Its entry's mode, `None` with no entry.
    pub mode: Option<Mode>,
    pub turned_off: bool,
}

pub(crate) fn state(home: &Path) -> GuardState {
    let files = plugin_dir(home).join("index.js").is_file();
    let root = std::fs::read(crate::observe_io::openclaw_config(home))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .unwrap_or_default();
    GuardState {
        files,
        mode: guard::guard_mode(&root),
        turned_off: guard::guard_turned_off(&root),
    }
}

/// The lines about OpenClaw's own tools: the guard's state, what Pro says
/// about this host, and the suggestion, which the person asked for here.
pub(crate) fn status_lines(home: &Path) -> Vec<String> {
    let prog = crate::prog();
    let state = state(home);
    let mut lines = Vec::new();
    let screened = match (state.files, state.mode, state.turned_off) {
        (_, _, true) => format!("turned off in your config (plugins.entries.{PLUGIN_ID})"),
        (true, Some(mode), false) => {
            format!("screened, {} ({})", mode.as_str(), mode.refuses())
        }
        _ => format!("not screened (`{prog} agents connect openclaw` installs the guard)"),
    };
    lines.push(format!("  OpenClaw's own tools: {screened}"));
    let older = record_dir().is_some_and(|dir| dir.join(OLDER_PLUGIN_FILE).exists());
    if older && state.files && !state.turned_off {
        lines.push(if entry_current(home) {
            "  The OpenClaw gateway still runs an earlier version's plugin. Restart it to load \
             this one's:  openclaw gateway restart"
                .into()
        } else {
            format!(
                "  The OpenClaw gateway runs a plugin that is not this version's, and its files \
                 were left as they are. To replace them:  {prog} agents connect openclaw"
            )
        });
    }
    let pro_installed = crate::upsell_io::active_defence_installed();
    // Read from a shell, not from the agent: Pro's answer is for the shell's
    // scope, so the agent's gate is not visible from here.
    let pro = pro_installed.then(pro_status).flatten();
    if let Some(pro) = &pro {
        lines.push(format!("  {}", pro.line_seen_from_outside()));
    } else if pro_installed {
        let host =
            crate::upsell_io::host_install().unwrap_or(crate::upsell_io::HostInstall::Unknown);
        lines.push(format!(
            "  {} is installed here; its status could not be read on this host's \
             loopback (it is not running, or its release does not serve it yet).",
            host.name()
        ));
    }
    let pro = pro.as_ref().map(ProStatus::seen_from_outside);
    if let Some(line) = take_suggestion(Some(Trigger::OwnerAsked), true, pro_installed, pro) {
        lines.push(format!("  {line}"));
    }
    lines
}

/// `innerwarden openclaw status`.
fn cmd_status() -> std::process::ExitCode {
    let home = match innerwarden_agent_guard::hook::home_dir() {
        Ok(home) => home,
        Err(error) => {
            eprintln!("innerwarden openclaw: {error}");
            return std::process::ExitCode::from(2);
        }
    };
    if !crate::observe_io::openclaw_config(&home).is_file() {
        println!("innerwarden openclaw - no OpenClaw config on this account (~/.openclaw/openclaw.json).");
        return std::process::ExitCode::SUCCESS;
    }
    for line in status_lines(&home) {
        println!("{line}");
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod running_plugin_tests {
    use super::openclaw_program;
    use std::path::Path;

    #[test]
    fn the_gateways_program_is_read_from_its_own_command_line() {
        let of = |line: &str| openclaw_program(line.replace(' ', "\0").as_bytes());
        for line in [
            "node /opt/n/bin/openclaw gateway run",
            "/opt/n/bin/node --max-old-space-size=4096 /opt/n/bin/openclaw gateway",
        ] {
            assert_eq!(of(line).as_deref(), Some(Path::new("/opt/n/bin/openclaw")));
        }
        for line in ["node openclaw gateway", "openclaw-gateway", "node", ""] {
            assert_eq!(of(line), None, "{line}");
        }
    }
}
