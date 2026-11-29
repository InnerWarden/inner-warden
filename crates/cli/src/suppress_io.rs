//! Thin I/O for user suppression: read/write the config and run `innerwarden allow` /
//! `innerwarden mute`. All decision logic lives in the pure, tested `suppress` module.
//! Excluded from the coverage floor like the other adapters.

use serde_json::Value;

use crate::suppress::{apply, is_universal_pattern, SuppressConfig};
use crate::suppress_place::{self, Breadth, PlaceRule, PlaceRules, Request};
use innerwarden_agent_guard::threats::GUARD_OPERATOR_FLAG;

/// What `IW_SUPPRESS_CONFIG` may name, in every build: no file at all. The
/// jail hands its hook this, so a `suppress.toml` written in the jail lifts
/// nothing. It only takes suppressions away.
#[cfg(test)]
const NO_SUPPRESSION: &str = crate::graph_io::NO_CONFIG;

/// The suppression config path: `.config/innerwarden/suppress.toml` in the
/// account's own home ([`crate::graph_io::account_config_dir`]), never the
/// `HOME` the caller hands down. A hook runs with the AI agent's environment,
/// and a `suppress.toml` in a home it names, or in a file it names with
/// `IW_SUPPRESS_CONFIG`, lowered the verdict on the very command it lists.
/// `IW_SUPPRESS_CONFIG` is honoured as [`NO_SUPPRESSION`] only, and as any
/// other path in a debug build (the tests).
fn config_path() -> Option<std::path::PathBuf> {
    if let Some(path) = crate::graph_io::override_from_env("IW_SUPPRESS_CONFIG") {
        return Some(path);
    }
    crate::graph_io::account_config_dir().map(|dir| dir.join("suppress.toml"))
}

#[cfg(test)]
use crate::graph_io::honoured_override;

fn load() -> SuppressConfig {
    load_reporting(false)
}

/// The config as it is applied. With `warn`, what the load refused or holds
/// with a caveat is said on stderr, once per process (every caller is a
/// one-shot command or a hook call).
fn load_reporting(warn: bool) -> SuppressConfig {
    let Some((cfg, warnings)) = config_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| SuppressConfig::load(&s))
    else {
        return SuppressConfig::default();
    };
    if warn {
        for warning in warnings {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("innerwarden: {warning}\n").as_bytes(),
            );
        }
    }
    cfg
}

/// Write the config, and report what changed to the guard event stream.
///
/// The reporting lives HERE, not in the `cmd_*` handlers, so it cannot be
/// forgotten by a future subcommand: every mutation reaches disk through this
/// function, so every mutation is recorded. Turning a guard off is a security
/// event; it was previously the only thing the guard did silently.
fn save(cfg: &SuppressConfig) -> Result<(), String> {
    let path = config_path().ok_or("cannot resolve a config path (this account has no home)")?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let before = load();
    // The person's rules by act and place live in the same file, after the
    // patterns: a change of the patterns keeps them as they are.
    let rules = load_rules();
    write_file(&path, cfg, &rules)?;
    let delta = suppression_delta(&before, cfg);
    for (action, pattern) in &delta {
        crate::graph_io::record_suppression_change(action, pattern, counts(cfg));
    }
    // A line in the record is read by whoever looks; the channels are how a
    // person hears that the guard now lets more through. Told once per
    // command, with every change in it, as a switch of mode is.
    if !delta.is_empty() {
        crate::notify_io::fire_text(&suppression_change_text(&delta, in_agent_shell()));
    }
    Ok(())
}

/// The file: the patterns and mutes, then the `[[rule]]` tables.
fn write_file(
    path: &std::path::Path,
    cfg: &SuppressConfig,
    rules: &PlaceRules,
) -> Result<(), String> {
    let mut text = cfg.to_toml();
    let tables = rules.to_toml();
    if !tables.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push('\n');
        text.push_str(&tables);
    }
    std::fs::write(path, text).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// The person's rules by act and place as they are applied ([`PlaceRules::load`]).
fn load_rules() -> PlaceRules {
    load_rules_reporting(false)
}

fn load_rules_reporting(warn: bool) -> PlaceRules {
    let Some((rules, warnings)) = config_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| PlaceRules::load(&s))
    else {
        return PlaceRules::default();
    };
    if warn {
        for warning in warnings {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                format!("innerwarden: {warning}\n").as_bytes(),
            );
        }
    }
    rules
}

/// Write the rules, keep the patterns and mutes, and report the change as
/// every change of the file is reported: to the record and to the channels.
fn save_rules(rules: &PlaceRules, action: &'static str, rule: &PlaceRule) -> Result<(), String> {
    let path = config_path().ok_or("cannot resolve a config path (this account has no home)")?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let cfg = load();
    write_file(&path, &cfg, rules)?;
    let described = format!("{} {}", rule.id, rule.command_line());
    crate::graph_io::record_suppression_change(action, &described, counts(&cfg));
    crate::notify_io::fire_text(&suppression_change_text(
        &[(action, described)],
        in_agent_shell(),
    ));
    Ok(())
}

/// The longest a pattern is quoted in an alert, in characters.
const ALERT_PATTERN_CHARS: usize = 120;

/// PURE. What the configured channels are told about one `allow` or `mute`:
/// each change, its pattern redacted as the record keeps it, and whether an
/// AI agent's shell ran it.
pub(crate) fn suppression_change_text(
    delta: &[(&'static str, String)],
    from_agent_shell: bool,
) -> String {
    let changes: Vec<String> = delta
        .iter()
        .map(|(action, pattern)| {
            let safe = innerwarden_agent_guard::redact::redact_secrets(pattern).text;
            let quoted = if safe.chars().count() > ALERT_PATTERN_CHARS {
                let cut: String = safe.chars().take(ALERT_PATTERN_CHARS).collect();
                format!("{cut}...")
            } else {
                safe
            };
            let what = match *action {
                "allow_added" => "`innerwarden allow` let through",
                "allow_removed" => "`innerwarden allow --remove` took back",
                "mute_rule_added" => "`innerwarden mute` muted the rule",
                "mute_category_added" => "`innerwarden mute` muted the category",
                "mute_rule_removed" => "`innerwarden mute --remove` unmuted the rule",
                "rule_added" => "`innerwarden allow` added the rule",
                "rule_removed" => "`innerwarden allow --remove` took back the rule",
                _ => "`innerwarden mute --remove` unmuted the category",
            };
            format!("{what} \"{quoted}\"")
        })
        .collect();
    let who = if from_agent_shell {
        " It was run inside an AI agent's shell."
    } else {
        ""
    };
    format!(
        "InnerWarden: what the guard lets through changed on this machine. {}.{who} If this was not you, run `innerwarden allow --list` and `innerwarden mute --list`.",
        changes.join("; ")
    )
}

fn counts(cfg: &SuppressConfig) -> (usize, usize, usize) {
    (
        cfg.allow.len(),
        cfg.mute_rules.len(),
        cfg.mute_categories.len(),
    )
}

/// Every add and removal between two configs, as `(action, pattern)`.
///
/// Removals are reported too: narrowing a suppression is not dangerous, but an
/// event stream that shows only the additions cannot be used to reconstruct what
/// was actually in force at a given moment.
fn suppression_delta(
    before: &SuppressConfig,
    after: &SuppressConfig,
) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let pairs: [(&str, &Vec<String>, &Vec<String>); 3] = [
        ("allow", &before.allow, &after.allow),
        ("mute_rule", &before.mute_rules, &after.mute_rules),
        (
            "mute_category",
            &before.mute_categories,
            &after.mute_categories,
        ),
    ];
    for (label, old, new) in pairs {
        for added in new.iter().filter(|v| !old.contains(v)) {
            out.push((
                match label {
                    "allow" => "allow_added",
                    "mute_rule" => "mute_rule_added",
                    _ => "mute_category_added",
                },
                added.clone(),
            ));
        }
        for removed in old.iter().filter(|v| !new.contains(v)) {
            out.push((
                match label {
                    "allow" => "allow_removed",
                    "mute_rule" => "mute_rule_removed",
                    _ => "mute_category_removed",
                },
                removed.clone(),
            ));
        }
    }
    out
}

/// The user's suppression config as it is on disk now, for the dashboard's
/// counts and its "you have since allowed this" line. Never serialised whole:
/// patterns can hold commands with keys in them.
pub(crate) fn current() -> SuppressConfig {
    load()
}

/// [`current`], and the allow patterns the file holds that the load ignores
/// because they match every command, so the dashboard can say they do
/// nothing. Read from the same file, once.
pub(crate) fn current_with_ignored() -> (SuppressConfig, Vec<String>) {
    let Some(text) = config_path().and_then(|p| std::fs::read_to_string(p).ok()) else {
        return (SuppressConfig::default(), Vec::new());
    };
    let ignored = toml::from_str::<SuppressConfig>(&text)
        .unwrap_or_default()
        .allow
        .into_iter()
        .filter(|pattern| is_universal_pattern(pattern))
        .collect();
    (SuppressConfig::load(&text).0, ignored)
}

/// Apply user suppression to a rules verdict (best-effort). Returns an overriding
/// verdict when the command is allowed/muted, else `None`.
///
/// Silent: this runs on every hook call, and what the hook writes to stderr
/// on a block is read by the agent first. The load warnings belong to the
/// person, from `innerwarden check` and the `allow` / `mute` verbs.
pub fn consider(command: &str, verdict: &Value) -> Option<Value> {
    apply(command, verdict, &load_reporting(false))
}

/// Say on stderr what the load of the person's suppressions refused or
/// holds with a caveat, and nothing else. `innerwarden check` calls it before
/// it screens a command the way the hook does, which loads them silently.
pub fn report_load() {
    let _ = load_reporting(true);
}

/// Environment variables an AI coding agent sets in the shell it runs
/// commands in. Any of them set (non-empty) means the caller is, or was
/// started by, such an agent. OpenClaw sets `OPENCLAW_SHELL=exec` in every
/// command its `exec` tool runs, a PTY and a sandbox included (OpenClaw
/// 2026.9.7, `docs/tools/exec.md`).
pub(crate) const AGENT_SHELL_MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    // Hermes Agent v0.23.1 sets it (`true`) for every program it starts,
    // its `terminal` shell included (`hermes_cli/main.py`), measured with
    // its terminal tool on 2026-11-20.
    "HERMES_AGENT",
    // Cursor's terminal documentation (cursor.com/docs/agent/terminal, read
    // 2026-11-24) names it for a shell to tell an agent's run; not every
    // Cursor CLI release sets it, so it is one barrier of several.
    "CURSOR_AGENT",
    // Goose sets `GOOSE_TERMINAL=1` in every shell command it runs (block/goose
    // pull request 7017, read 2026-11-24).
    "GOOSE_TERMINAL",
];

/// Whether this process runs in an AI agent's shell, by its markers.
pub(crate) fn in_agent_shell() -> bool {
    AGENT_SHELL_MARKERS
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
}

/// Whether a change that WIDENS what the guard lets through may run here: in
/// a terminal, or from an operator's script that says so with
/// [`GUARD_OPERATOR_FLAG`] and runs outside an AI agent's shell.
///
/// An AI agent's shell has no terminal, and sets a marker. The guard already
/// refuses the agent running these verbs; this holds where the guard cannot
/// see the call (a renamed copy of the binary, a script the agent wrote). A
/// same-user agent can still allocate a terminal or unset its markers, so
/// this raises the cost, it does not close the route.
pub(crate) fn may_widen(operator_flag: bool) -> bool {
    std::io::IsTerminal::is_terminal(&std::io::stdin()) || (operator_flag && !in_agent_shell())
}

/// The refusal of a change that LOWERS the guard that screens an agent
/// (monitor, a disconnect, an uninstall, a jail) where no person is at a
/// terminal ([`may_widen`]): a missing agent's marker is no proof that a
/// person runs it. Addressed to the person; it names no way past itself.
pub(crate) fn refuse_lowering_without_terminal(verb: &str, what: &str) -> std::process::ExitCode {
    eprintln!(
        "innerwarden {verb}: refused, no terminal. {what} lowers the guard that screens the \
         agent, so it is done by a person at their own terminal. Nothing was changed."
    );
    std::process::ExitCode::from(1)
}

/// [`split_operator_flag`] over the words before `--` only: what follows is
/// the command a jail runs, and its words are its own.
pub(crate) fn split_operator_flag_before_command(rest: &[String]) -> (Vec<String>, bool) {
    let end = rest.iter().position(|a| a == "--").unwrap_or(rest.len());
    let (mut head, operator) = split_operator_flag(&rest[..end]);
    head.extend(rest[end..].iter().cloned());
    (head, operator)
}

/// The refusal, addressed to the person. It names no way past itself: the
/// caller it stops is the agent, which reads it first.
fn refuse_without_terminal(verb: &str) -> std::process::ExitCode {
    eprintln!(
        "innerwarden {verb}: refused, no terminal. Allowing or muting widens what the guard \
         lets an AI agent run, so it is done by a person at their own terminal. Nothing was \
         changed."
    );
    std::process::ExitCode::from(1)
}

/// The arguments with the operator flag taken out, and whether it was there.
pub(crate) fn split_operator_flag(rest: &[String]) -> (Vec<String>, bool) {
    let operator = rest.iter().any(|a| a == GUARD_OPERATOR_FLAG);
    let args = rest
        .iter()
        .filter(|a| *a != GUARD_OPERATOR_FLAG)
        .cloned()
        .collect();
    (args, operator)
}

/// `innerwarden allow [<glob> | --list | --remove <glob>]` - force-allow a command
/// pattern the user trusts (the "stop bugging me about this" list).
pub fn cmd_allow(rest: &[String]) -> std::process::ExitCode {
    let (rest, operator) = split_operator_flag(rest);
    if suppress_place::is_place_request(&rest) {
        return cmd_allow_place(&rest);
    }
    let mut cfg = load_reporting(true);
    match rest.first().map(String::as_str) {
        None | Some("--list") => {
            if cfg.allow.is_empty() {
                println!("innerwarden allow - no command patterns allowed. Add one: innerwarden allow \"<glob>\"");
            } else {
                println!("innerwarden allow - force-allowed command patterns:");
                for p in &cfg.allow {
                    println!("  {p}");
                }
            }
            let rules = load_rules_reporting(true);
            if rules.rules.is_empty() {
                println!(
                    "innerwarden allow - no rules by act and place. Add one: innerwarden allow \
                     --write <folder> | --to <host[:port]> | --read <path> | --run <program> --in \
                     <folder> | --tool <server>/<tool> --value-from <server>"
                );
            } else {
                println!("innerwarden allow - rules by act and place:");
                for rule in &rules.rules {
                    println!("{}", rule_listing(rule));
                }
            }
            std::process::ExitCode::SUCCESS
        }
        Some("--remove") => {
            let Some(pat) = rest.get(1) else {
                eprintln!("innerwarden allow --remove: needs a pattern or a rule id");
                return std::process::ExitCode::from(2);
            };
            let mut rules = load_rules();
            if let Some(at) = rules.rules.iter().position(|rule| &rule.id == pat) {
                let rule = rules.rules.remove(at);
                return match save_rules(&rules, "rule_removed", &rule) {
                    Ok(()) => {
                        println!(
                            "innerwarden - removed rule {}: {}",
                            rule.id,
                            rule.command_line()
                        );
                        std::process::ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("innerwarden: {e}");
                        std::process::ExitCode::from(1)
                    }
                };
            }
            let before = cfg.allow.len();
            cfg.allow.retain(|p| p != pat);
            if cfg.allow.len() == before {
                println!("innerwarden allow - no such pattern: {pat}");
                return std::process::ExitCode::SUCCESS;
            }
            persist_or_fail(&cfg, &format!("removed allow: {pat}"))
        }
        Some(_) => {
            if !may_widen(operator) {
                return refuse_without_terminal("allow");
            }
            // Join so a multi-word pattern given without quotes still works.
            let pat = rest.join(" ");
            if is_universal_pattern(&pat) {
                eprintln!(
                    "innerwarden allow: refused, {pat:?} matches every command and would switch \
                     screening off. To stop blocking, use `innerwarden dry-run`."
                );
                return std::process::ExitCode::from(1);
            }
            if cfg.allow.iter().any(|p| p == &pat) {
                println!("innerwarden allow - already allowed: {pat}");
                return std::process::ExitCode::SUCCESS;
            }
            cfg.allow.push(pat.clone());
            persist_or_fail(&cfg, &format!("commands matching \"{pat}\" now allowed"))
        }
    }
}

/// One rule as `--list` shows it: its id, the line, when and by whom.
fn rule_listing(rule: &PlaceRule) -> String {
    format!(
        "  {}  {}  (added {} by {})",
        rule.id,
        rule.command_line(),
        if rule.added.is_empty() {
            "?"
        } else {
            &rule.added
        },
        if rule.confirmed_by.is_empty() {
            "?"
        } else {
            &rule.confirmed_by
        }
    )
}

/// `innerwarden allow --write <folder> | --read <path> | --to <host[:port]>
/// | --run <program> --in <folder> | --tool <server>/<tool> --value-from
/// <server>`: a rule by act and place ([`crate::suppress_place`]).
///
/// Only a person at a terminal adds one: it is shown what the rule lets
/// through and what it never does, and confirms with `y`, or by typing the
/// place when the place is wide. No operator flag and no `--yes` stand in
/// for that, and an AI agent's shell is refused even where it has found a
/// terminal. The agent's own call is refused by the guard before this runs.
fn cmd_allow_place(args: &[String]) -> std::process::ExitCode {
    if in_agent_shell() {
        eprintln!(
            "innerwarden allow: refused inside an AI agent's shell. A rule lets an AI agent do \
             more, so it is added by the person, from their own terminal. Nothing was changed."
        );
        return std::process::ExitCode::from(1);
    }
    let home = match innerwarden_agent_guard::hook::home_dir() {
        Ok(home) => home,
        Err(e) => {
            eprintln!("innerwarden allow: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| home.clone());
    let request = match suppress_place::parse_request(args, &cwd, &home) {
        Ok(request) => request,
        Err(why) => {
            eprintln!("innerwarden allow: {why}");
            return std::process::ExitCode::from(2);
        }
    };
    let breadth = match suppress_place::breadth(&request, &home) {
        Ok(breadth) => breadth,
        Err(why) => {
            eprintln!("innerwarden allow: refused, {why}. Nothing was changed.");
            return std::process::ExitCode::from(1);
        }
    };
    let mut rules = load_rules_reporting(true);
    let same = |rule: &PlaceRule| {
        rule.act == request.act
            && rule.place == request.place
            && rule.within == request.within
            && rule.value_from == request.value_from
    };
    if let Some(rule) = rules.rules.iter().find(|rule| same(rule)) {
        println!(
            "innerwarden allow - already a rule: {}",
            rule_listing(rule).trim()
        );
        return std::process::ExitCode::SUCCESS;
    }
    match confirm_place(&request, &breadth) {
        Confirmed::Yes => {}
        Confirmed::No => {
            println!("innerwarden allow - not confirmed. Nothing was changed.");
            return std::process::ExitCode::from(1);
        }
        Confirmed::NoTerminal => return refuse_without_terminal("allow"),
    }
    let rule = PlaceRule {
        id: rules.next_id(),
        act: request.act,
        place: request.place,
        within: request.within,
        value_from: request.value_from,
        added: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        confirmed_by: format!("{} at a terminal", person_name()),
    };
    rules.rules.push(rule.clone());
    match save_rules(&rules, "rule_added", &rule) {
        Ok(()) => {
            println!(
                "innerwarden - rule {} added: {}",
                rule.id,
                rule.command_line()
            );
            println!(
                "  Take it back with: innerwarden allow --remove {}",
                rule.id
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("innerwarden: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

enum Confirmed {
    Yes,
    No,
    NoTerminal,
}

/// Ask the person at the terminal (`/dev/tty`), never stdin: what the rule
/// lets through, what it never does, then `y`, or the place typed out when
/// it is wide. No terminal is no.
fn confirm_place(request: &Request, breadth: &Breadth) -> Confirmed {
    use std::io::{Read, Write};
    let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Confirmed::NoTerminal;
    };
    let ask = match breadth {
        Breadth::Narrow => "Add this rule? [y/N] ".to_string(),
        Breadth::TypeToConfirm => format!(
            "{} is a wide place. Type it to confirm: ",
            request.within.as_deref().unwrap_or(&request.place)
        ),
    };
    let prompt = format!("{}\n{ask}", suppress_place::confirmation_text(request));
    if tty
        .write_all(prompt.as_bytes())
        .and_then(|()| tty.flush())
        .is_err()
    {
        return Confirmed::NoTerminal;
    }
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    while answer.len() < 4096 {
        match tty.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => answer.push(byte[0]),
            _ => break,
        }
    }
    let answer = String::from_utf8_lossy(&answer);
    let answer = answer.trim();
    let yes = match breadth {
        Breadth::Narrow => matches!(answer, "y" | "Y" | "yes"),
        Breadth::TypeToConfirm => answer == request.within.as_deref().unwrap_or(&request.place),
    };
    if yes {
        Confirmed::Yes
    } else {
        Confirmed::No
    }
}

/// The person confirming, for the record: the account that ran `sudo`, else
/// this account's name. A name, never proof of who typed it.
fn person_name() -> String {
    let valid =
        |name: String| innerwarden_agent_guard::profiles::is_person_name(&name).then_some(name);
    std::env::var("SUDO_USER")
        .ok()
        .and_then(valid)
        .or_else(|| std::env::var("USER").ok().and_then(valid))
        .or_else(|| std::env::var("LOGNAME").ok().and_then(valid))
        .unwrap_or_else(|| "this account".to_string())
}

/// The person's rules by act and place applied to one screened line, at the
/// end of its verdict: the lifted verdict when a rule covers every act of
/// the refusal, else the verdict as it was. A line with an argument that
/// arrived in a tool result is never lifted here.
pub fn consider_place(
    command: &str,
    verdict: Value,
    tainted: bool,
    context: Option<&innerwarden_agent_guard::mcp::WorkingContext>,
) -> Value {
    let flagged = matches!(
        verdict.get("recommendation").and_then(Value::as_str),
        Some("deny") | Some("review")
    );
    if tainted || !flagged {
        return verdict;
    }
    let Some((cwd, home)) = place_of(context) else {
        return verdict;
    };
    let rules = load_rules();
    match suppress_place::lift(command, &verdict, &cwd, &home, &rules.rules) {
        Some((lifted, _)) => lifted,
        None => verdict,
    }
}

/// The refusal with the one line that lets its act and place through,
/// addressed to the person, when a rule may lift it.
pub fn with_place_suggestion(
    command: &str,
    mut verdict: Value,
    context: Option<&innerwarden_agent_guard::mcp::WorkingContext>,
) -> Value {
    let Some((cwd, home)) = place_of(context) else {
        return verdict;
    };
    let Some(line) = suppress_place::suggestion(command, &verdict, &cwd, &home) else {
        return verdict;
    };
    if let Some(obj) = verdict.as_object_mut() {
        let base = obj
            .get("explanation")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        obj.insert(
            "explanation".into(),
            format!(
                "{base}. For the person, at their own terminal (an agent cannot run it): \
                 `{line}` lets this act in this place through"
            )
            .into(),
        );
        obj.insert("person_rule_line".into(), line.into());
    }
    verdict
}

fn place_of(
    context: Option<&innerwarden_agent_guard::mcp::WorkingContext>,
) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let context = context?;
    let home = context.home.as_deref()?;
    Some((
        std::path::PathBuf::from(&context.cwd),
        std::path::PathBuf::from(home),
    ))
}

/// The person's `--tool` rules applied to a tool call the MCP proxy for
/// `server` refused: a call refused only because a value one of the
/// server's results said goes back to one of its tools is forwarded when a
/// rule lets that server's values reach that tool, with a note saying so.
/// Otherwise the refusal names the one line that would.
pub fn consider_mcp(
    server: &str,
    d: &mut innerwarden_agent_guard::mcp_proxy::router::ProxyDecision,
) {
    let Some(tool) = d.tool_name.clone() else {
        return;
    };
    let findings: Vec<suppress_place::McpFinding<'_>> = d
        .verdict
        .alerts
        .iter()
        .map(|alert| suppress_place::McpFinding {
            rule: &alert.rule,
            block: alert.block,
        })
        .collect();
    if !suppress_place::refused_for_provenance_only(&findings) {
        return;
    }
    let rules = load_rules();
    if let Some(rule) = suppress_place::tool_rule(server, &tool, &rules.rules) {
        for alert in d.verdict.alerts.iter_mut() {
            if alert.rule == "AG-TAINT" {
                alert.block = false;
            }
        }
        d.verdict.allowed = !d.verdict.alerts.iter().any(|alert| alert.block);
        d.verdict
            .alerts
            .push(innerwarden_agent_guard::mcp::VerdictAlert {
                rule: PERSON_RULE_FINDING.to_string(),
                detail: format!(
                    "forwarded: the person's rule {} lets values from {server} reach {tool}",
                    rule.id
                ),
                block: false,
                category: None,
                owasp: None,
                mitre: None,
            });
        return;
    }
    if let Some(line) = suppress_place::tool_suggestion(server, &tool) {
        if let Some(alert) = d
            .verdict
            .alerts
            .iter_mut()
            .find(|alert| alert.block && alert.rule == "AG-TAINT")
        {
            alert.detail.push_str(&format!(
                "; for the person, at their own terminal (an agent cannot run it): `{line}` lets \
                 values from this server reach {tool}"
            ));
        }
    }
}

/// The finding a call forwarded by the person's rule carries.
pub const PERSON_RULE_FINDING: &str = "AG-PERSON-RULE";

/// `innerwarden mute [<rule-id|category> | --list | --remove <x>]` - stop a specific
/// ATR rule or category from counting against a command.
pub fn cmd_mute(rest: &[String]) -> std::process::ExitCode {
    let (rest, operator) = split_operator_flag(rest);
    let mut cfg = load_reporting(true);
    let is_rule = |s: &str| s.to_ascii_uppercase().starts_with("ATR-");
    match rest.first().map(String::as_str) {
        None | Some("--list") => {
            if cfg.mute_rules.is_empty() && cfg.mute_categories.is_empty() {
                println!(
                    "innerwarden mute - nothing muted. Add: innerwarden mute <ATR-rule-id | category>"
                );
            } else {
                println!("innerwarden mute - muted:");
                for r in &cfg.mute_rules {
                    println!("  rule     {r}");
                }
                for c in &cfg.mute_categories {
                    println!("  category {c}");
                }
            }
            std::process::ExitCode::SUCCESS
        }
        Some("--remove") => {
            let Some(x) = rest.get(1) else {
                eprintln!("innerwarden mute --remove: needs a rule id or category");
                return std::process::ExitCode::from(2);
            };
            cfg.mute_rules.retain(|r| r != x);
            cfg.mute_categories.retain(|c| c != x);
            persist_or_fail(&cfg, &format!("unmuted: {x}"))
        }
        Some(x) => {
            if !may_widen(operator) {
                return refuse_without_terminal("mute");
            }
            let target = if is_rule(x) {
                &mut cfg.mute_rules
            } else {
                &mut cfg.mute_categories
            };
            if target.iter().any(|e| e == x) {
                println!("innerwarden mute - already muted: {x}");
                return std::process::ExitCode::SUCCESS;
            }
            target.push(x.to_string());
            persist_or_fail(&cfg, &format!("muted: {x}"))
        }
    }
}

fn persist_or_fail(cfg: &SuppressConfig, ok_msg: &str) -> std::process::ExitCode {
    match save(cfg) {
        Ok(()) => {
            println!("innerwarden - {ok_msg}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("innerwarden: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(allow: &[&str], rules: &[&str], cats: &[&str]) -> SuppressConfig {
        SuppressConfig {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            mute_rules: rules.iter().map(|s| s.to_string()).collect(),
            mute_categories: cats.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// The alert names every change, redacts a key on the pattern, cuts a
    /// long one, and says when an AI agent's shell ran the command.
    #[test]
    fn the_alert_says_what_changed_and_who_ran_it() {
        let text = suppression_change_text(
            &[
                ("allow_added", "curl --password=hunter2secret *".to_string()),
                ("mute_rule_added", "ATR-2026-00001".to_string()),
                ("mute_category_removed", "exfiltration".to_string()),
            ],
            false,
        );
        assert!(
            text.contains("`innerwarden allow` let through \"curl"),
            "{text}"
        );
        assert!(!text.contains("hunter2secret"), "{text}");
        assert!(text.contains("muted the rule \"ATR-2026-00001\""), "{text}");
        assert!(
            text.contains("unmuted the category \"exfiltration\""),
            "{text}"
        );
        assert!(!text.contains("AI agent's shell"), "{text}");
        let long = "x".repeat(400);
        let text = suppression_change_text(&[("allow_added", long)], true);
        assert!(
            text.contains(&format!("\"{}...\"", "x".repeat(ALERT_PATTERN_CHARS))),
            "{text}"
        );
        assert!(
            text.contains("It was run inside an AI agent's shell."),
            "{text}"
        );
    }

    /// Turning a guard off is a security event. This is the one the guard used to
    /// perform in silence: `guard.blocked` recorded every refusal and nothing
    /// recorded the refusals being switched off.
    #[test]
    fn adding_an_allow_is_reported() {
        let delta = suppression_delta(&cfg(&[], &[], &[]), &cfg(&["rm -rf *"], &[], &[]));
        assert_eq!(delta, vec![("allow_added", "rm -rf *".to_string())]);
    }

    #[test]
    fn every_kind_of_suppression_is_reported() {
        let delta = suppression_delta(
            &cfg(&[], &[], &[]),
            &cfg(&["a"], &["ATR-001"], &["exfiltration"]),
        );
        let actions: Vec<&str> = delta.iter().map(|(a, _)| *a).collect();
        assert_eq!(
            actions,
            vec!["allow_added", "mute_rule_added", "mute_category_added"]
        );
    }

    /// Removals are recorded too. An event stream carrying only additions cannot
    /// reconstruct what was in force at a given moment.
    #[test]
    fn removing_a_suppression_is_reported() {
        let delta = suppression_delta(&cfg(&["a", "b"], &[], &[]), &cfg(&["a"], &[], &[]));
        assert_eq!(delta, vec![("allow_removed", "b".to_string())]);
    }

    /// `innerwarden allow --list` writes nothing, so it must report nothing: a
    /// stream that fires on reads trains its reader to ignore it.
    #[test]
    fn an_unchanged_config_reports_nothing() {
        let same = cfg(&["a"], &["ATR-001"], &["x"]);
        assert!(suppression_delta(&same, &same).is_empty());
    }

    /// A file the caller names is never where suppressions come from in a
    /// release build: only "no suppression" is. A debug build (the tests)
    /// takes any path.
    #[test]
    fn a_suppression_file_the_caller_names_is_read_only_in_a_debug_build() {
        for planted in ["/home/agent/plant.toml", "./suppress.toml"] {
            assert_eq!(honoured_override(Some(planted), false), None, "{planted}");
            assert_eq!(
                honoured_override(Some(planted), true),
                Some(std::path::PathBuf::from(planted))
            );
        }
        assert_eq!(
            honoured_override(Some(NO_SUPPRESSION), false),
            Some(std::path::PathBuf::from(NO_SUPPRESSION))
        );
        assert_eq!(honoured_override(Some("  "), true), None);
        assert_eq!(honoured_override(None, true), None);
    }

    #[test]
    fn counts_travel_with_the_event_so_a_reader_sees_the_resulting_posture() {
        assert_eq!(counts(&cfg(&["a", "b"], &["ATR-1"], &[])), (2, 1, 0));
    }
}
