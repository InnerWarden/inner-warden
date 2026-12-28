//! Monitor (`dry-run`) lowers the guard that screens an agent. It is set by
//! a person at their own terminal, or by an operator's script that says so,
//! never by a caller that only lacks an agent's marker. And the agents whose
//! shells say so (Cursor, Goose) are read as agents.
//!
//! Every run uses a scratch home, so nothing touches a real configuration.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_innerwarden")
}

const AGENT_SHELL_MARKERS: [&str; 9] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    "HERMES_AGENT",
    "CURSOR_AGENT",
    "GOOSE_TERMINAL",
];

/// A home whose Claude Code runs an enforcing hook.
fn enforced_home() -> tempfile::TempDir {
    let home = tempfile::TempDir::new().expect("scratch home");
    let claude = home.path().join(".claude");
    std::fs::create_dir_all(&claude).unwrap();
    std::fs::write(
        claude.join("settings.json"),
        serde_json::json!({
            "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [
                { "type": "command", "command": "innerwarden hook --agent claude-code" }
            ] } ] }
        })
        .to_string(),
    )
    .unwrap();
    home
}

fn path_without_codex() -> std::ffi::OsString {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let kept = std::env::split_paths(&path)
        .filter(|dir| !dir.join("codex").exists() && !dir.join("codex.exe").exists());
    std::env::join_paths(kept).expect("folders split from PATH join back")
}

fn command(home: &Path, marker: Option<&str>) -> Command {
    let mut command = Command::new(bin());
    command
        .env("HOME", home)
        .env("IW_GRAPH_FILE", home.join("graph.json"))
        .env("IW_NOTIFY_CONFIG", home.join("absent-notify.toml"))
        .env("INNERWARDEN_AGENT_URL", "off")
        .env("PATH", path_without_codex())
        .env_remove("CODEX_HOME")
        .stdin(Stdio::null());
    for name in AGENT_SHELL_MARKERS {
        command.env_remove(name);
    }
    if let Some(name) = marker {
        command.env(name, "1");
    }
    command
}

fn run(home: &Path, args: &[&str], marker: Option<&str>) -> Output {
    command(home, marker)
        .args(args)
        .output()
        .expect("run innerwarden")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn settings(home: &Path) -> String {
    std::fs::read_to_string(home.join(".claude/settings.json")).unwrap()
}

/// No terminal and no agent's marker: monitor is refused, and nothing is
/// written.
///
/// FAILS ON REVERT: take the `may_widen` check out of `cmd_mode` and the
/// hook is rewritten to record only.
#[test]
fn without_a_terminal_monitor_is_refused_even_with_no_marker() {
    for verb in ["dry-run", "monitor"] {
        let home = enforced_home();
        let before = settings(home.path());
        let out = run(home.path(), &[verb], None);
        assert_eq!(out.status.code(), Some(1), "{verb}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("refused, no terminal"),
            "{verb}: {}",
            stderr(&out)
        );
        assert_eq!(settings(home.path()), before, "{verb} wrote");
    }
}

/// An operator's script that says so is not refused, outside an agent's
/// shell; inside one it is, whatever it says.
#[test]
fn an_operators_script_sets_monitor_outside_an_agents_shell_only() {
    let home = enforced_home();
    let out = run(home.path(), &["dry-run", "--operator"], None);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        settings(home.path()).contains("--monitor"),
        "{}",
        settings(home.path())
    );

    let home = enforced_home();
    let before = settings(home.path());
    let out = run(home.path(), &["dry-run", "--operator"], Some("CLAUDECODE"));
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(settings(home.path()), before);
}

/// Cursor's and Goose's shells are agents' shells: monitor is refused there
/// even for an operator's script.
///
/// FAILS ON REVERT: take `CURSOR_AGENT` or `GOOSE_TERMINAL` out of
/// `AGENT_SHELL_MARKERS` and the line runs.
#[test]
fn cursor_and_goose_shells_are_agents_shells() {
    for marker in ["CURSOR_AGENT", "GOOSE_TERMINAL"] {
        let home = enforced_home();
        let before = settings(home.path());
        let out = run(home.path(), &["dry-run", "--operator"], Some(marker));
        assert_eq!(out.status.code(), Some(1), "{marker}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("refused inside an AI agent's shell"),
            "{marker}: {}",
            stderr(&out)
        );
        assert_eq!(settings(home.path()), before, "{marker} wrote");
    }
}

/// The person at their own terminal sets monitor: run under a terminal
/// `script` gives it, with no agent's marker.
#[cfg(target_os = "linux")]
#[test]
fn the_person_at_a_terminal_sets_monitor() {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: no `script` to give the run a terminal");
        return;
    }
    let home = enforced_home();
    let line = format!("{} dry-run", bin());
    let out = {
        let mut script = Command::new("script");
        script
            .args(["-qec", &line, "/dev/null"])
            .env("HOME", home.path())
            .env("IW_GRAPH_FILE", home.path().join("graph.json"))
            .env("IW_NOTIFY_CONFIG", home.path().join("absent-notify.toml"))
            .env("INNERWARDEN_AGENT_URL", "off")
            .env("PATH", path_without_codex())
            .env_remove("CODEX_HOME")
            .stdin(Stdio::null());
        for name in AGENT_SHELL_MARKERS {
            script.env_remove(name);
        }
        script.output().expect("run script")
    };
    let said = String::from_utf8_lossy(&out.stdout).into_owned() + &stderr(&out);
    assert!(!said.contains("refused"), "{said}");
    assert!(
        settings(home.path()).contains("--monitor"),
        "{said}\n{}",
        settings(home.path())
    );
}

/// `args`, run with no terminal and no agent's marker, is refused for no
/// terminal and writes nothing to the agent's settings.
fn refused_without_a_terminal(args: &[&str]) {
    let home = enforced_home();
    let before = settings(home.path());
    let out = run(home.path(), args, None);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
    assert!(
        stderr(&out).contains("refused, no terminal"),
        "{args:?}: {}",
        stderr(&out)
    );
    assert_eq!(settings(home.path()), before, "{args:?} wrote");
}

/// `args` with the operator's flag, outside an agent's shell, is not
/// refused for want of a terminal.
fn an_operators_script_is_not_refused(args: &[&str]) {
    let home = enforced_home();
    let mut with_flag: Vec<&str> = args.to_vec();
    with_flag.push("--operator");
    let out = run(home.path(), &with_flag, None);
    assert!(
        !stderr(&out).contains("refused, no terminal"),
        "{with_flag:?}: {}",
        stderr(&out)
    );
}

/// FAILS ON REVERT: take the `may_widen` check out of `agents_io::cmd`.
#[test]
fn a_disconnect_needs_a_terminal() {
    refused_without_a_terminal(&["agents", "disconnect", "--all"]);
    refused_without_a_terminal(&["agents", "disconnect", "claude-code"]);
    an_operators_script_is_not_refused(&["agents", "disconnect", "claude-code"]);
}

/// FAILS ON REVERT: take the `may_widen` check out of `agents_io::cmd`.
#[test]
fn a_connect_in_monitor_or_the_default_posture_needs_a_terminal() {
    refused_without_a_terminal(&["agents", "connect", "claude-code", "--monitor"]);
    refused_without_a_terminal(&["agents", "connect", "claude-code", "--guard"]);
    an_operators_script_is_not_refused(&["agents", "connect", "claude-code", "--monitor"]);
}

/// FAILS ON REVERT: take the `may_widen` check out of `cmd_install`.
#[test]
fn an_install_in_monitor_or_the_default_posture_needs_a_terminal() {
    refused_without_a_terminal(&["install", "claude-code", "--monitor"]);
    refused_without_a_terminal(&["install", "claude-code", "--guard"]);
    an_operators_script_is_not_refused(&["install", "claude-code", "--monitor"]);
}

/// FAILS ON REVERT: take the `may_widen` check out of `cmd_uninstall`. Its
/// own dry run changes nothing and stays open.
#[test]
fn an_uninstall_needs_a_terminal() {
    refused_without_a_terminal(&["uninstall", "claude-code"]);
    refused_without_a_terminal(&["uninstall"]);
    refused_without_a_terminal(&["uninstall", "--purge"]);
    an_operators_script_is_not_refused(&["uninstall", "claude-code"]);
    let home = enforced_home();
    let out = run(home.path(), &["uninstall", "--dry-run"], None);
    assert!(!stderr(&out).contains("refused"), "{}", stderr(&out));
}

/// FAILS ON REVERT: take the `may_widen` checks out of `contain_io::cmd`
/// and `cmd_accept`. Its own dry run changes nothing and stays open.
#[test]
fn a_jail_and_accepting_its_files_need_a_terminal() {
    refused_without_a_terminal(&["contain", "--", "true"]);
    refused_without_a_terminal(&["contain", "--setup"]);
    let project = tempfile::TempDir::new().unwrap();
    refused_without_a_terminal(&[
        "contain",
        "--accept-project-files",
        "--project",
        project.path().to_str().unwrap(),
    ]);
    let home = enforced_home();
    let out = run(home.path(), &["contain", "--dry-run", "--", "true"], None);
    assert!(!stderr(&out).contains("refused"), "{}", stderr(&out));
}

/// Setup connects agents in dry run: inside an AI agent's shell it is
/// refused before anything else, for every agent's marker, and nothing is
/// written.
///
/// FAILS ON REVERT: take the `in_agent_shell` check out of
/// `setup_io::cmd` and setup prints its summary and exits 0.
#[test]
fn setup_is_refused_inside_an_agents_shell() {
    for marker in AGENT_SHELL_MARKERS {
        let home = enforced_home();
        let before = settings(home.path());
        let out = run(home.path(), &["setup"], Some(marker));
        assert_eq!(out.status.code(), Some(1), "{marker}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("refused inside an AI agent's shell"),
            "{marker}: {}",
            stderr(&out)
        );
        assert_eq!(settings(home.path()), before, "{marker}: setup wrote");
    }
}

/// The run that was measured: setup in a terminal `script` allocates, every
/// question answered with Enter. With an agent's marker it is refused; with
/// none (a terminal that looks like a person's) the hook already in enforce
/// stays in enforce.
///
/// FAILS ON REVERT: take either the `in_agent_shell` check or
/// `split_already_wired` out of `setup_io::cmd` and the hook is rewritten
/// with `--monitor`.
#[cfg(target_os = "linux")]
#[test]
fn setup_in_a_terminal_an_agent_allocated_keeps_the_hook_in_enforce() {
    use std::io::Write;
    let script = ["/usr/bin/script", "/bin/script"]
        .into_iter()
        .find(|path| Path::new(path).exists());
    let Some(script) = script else {
        eprintln!("no `script` on this host; skipped");
        return;
    };
    for marker in [Some("CLAUDECODE"), None] {
        let home = enforced_home();
        let line = format!("{} setup", bin());
        let mut command = Command::new(script);
        command
            .args(["-qec", line.as_str(), "/dev/null"])
            .env("HOME", home.path())
            .env("IW_GRAPH_FILE", home.path().join("graph.json"))
            .env("IW_NOTIFY_CONFIG", home.path().join("absent-notify.toml"))
            .env("INNERWARDEN_AGENT_URL", "off")
            .env("PATH", path_without_codex())
            .env("SHELL", "/bin/sh")
            .env_remove("CODEX_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in AGENT_SHELL_MARKERS {
            command.env_remove(name);
        }
        if let Some(name) = marker {
            command.env(name, "1");
        }
        let mut child = command.spawn().expect("run script");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&b"\n".repeat(12))
            .unwrap();
        let out = child.wait_with_output().expect("wait for script");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let now = settings(home.path());
        assert!(!now.contains("--monitor"), "{marker:?}: {now}\n{text}");
        assert!(
            now.contains("innerwarden hook"),
            "{marker:?}: {now}\n{text}"
        );
        if marker.is_some() {
            assert!(
                text.contains("refused inside an AI agent's shell"),
                "{marker:?}: {text}"
            );
        }
    }
}

/// Every verb that lowers the guard names `--operator` in its help.
#[test]
fn the_verbs_that_lower_the_guard_name_the_operator_flag() {
    let home = enforced_home();
    for verb in [
        &["uninstall", "--help"][..],
        &["dry-run", "--help"],
        &["monitor", "--help"],
        &["agents", "--help"],
        &["install", "--help"],
        &["contain", "--help"],
    ] {
        let out = run(home.path(), verb, None);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("--operator") && text.contains("outside an agent's shell"),
            "{verb:?}: {text}"
        );
    }
}

/// An agent asks for a terminal (`script -qc`, or a pty its own exec tool
/// opens) and runs a verb that widens the guard from it: with its marker
/// set, the terminal is no person's, and the verb is refused, nothing
/// written. A terminal used to be enough on its own.
///
/// FAILS ON REVERT: let a terminal widen the guard in an agent's shell.
#[cfg(target_os = "linux")]
#[test]
fn a_terminal_an_agent_asks_for_widens_nothing() {
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: no `script` to give the run a terminal");
        return;
    }
    for (args, marker) in [
        ("allow 'git *'", "CLAUDECODE"),
        ("mute privilege-escalation", "OPENCLAW_SHELL"),
        ("graph --clear", "CODEX_SANDBOX"),
    ] {
        let home = enforced_home();
        let before = settings(home.path());
        let line = format!("{} {args}", bin());
        let out = {
            let mut script = Command::new("script");
            script
                .args(["-qec", &line, "/dev/null"])
                .env("HOME", home.path())
                .env("IW_GRAPH_FILE", home.path().join("graph.json"))
                .env("IW_NOTIFY_CONFIG", home.path().join("absent-notify.toml"))
                // The suppress file is the ACCOUNT's (getpwuid), not HOME's:
                // a run whose fix is undone must write into this home, never
                // into the box account's real file.
                .env(
                    "IW_SUPPRESS_CONFIG",
                    home.path().join(".config/innerwarden/suppress.toml"),
                )
                .env("INNERWARDEN_AGENT_URL", "off")
                .env("PATH", path_without_codex())
                .env_remove("CODEX_HOME")
                .stdin(Stdio::null());
            for name in AGENT_SHELL_MARKERS {
                script.env_remove(name);
            }
            script.env(marker, "1");
            script.output().expect("run script")
        };
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &stderr(&out);
        assert!(said.contains("refused"), "{args} under {marker}: {said}");
        assert_eq!(settings(home.path()), before, "{args} under {marker}");
        assert!(
            !home
                .path()
                .join(".config/innerwarden/suppress.toml")
                .exists(),
            "{args} under {marker}: {said}"
        );
    }
}
