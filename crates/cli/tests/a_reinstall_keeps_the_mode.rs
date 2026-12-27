//! A reinstall, a reconnect or an upgrade that names no mode leaves every
//! agent in the mode it is in, by every verb that writes the guard's wiring:
//! `install`, `agents connect`, `agents connect --all`, `agents rewire`
//! (what `upgrade` runs), automatic setup and `enforce`. Only a flag of the
//! person's lowers it, and the same flag from an AI agent's shell is
//! refused.
//!
//! Every run here uses a scratch home, so nothing touches a real
//! configuration.
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output, Stdio};

const AGENT_SHELL_MARKERS: [&str; 7] = [
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    "HERMES_AGENT",
];

/// Each agent, the files its wiring lives in, and what those files hold
/// before anything is wired.
const AGENTS: [(&str, &[(&str, &str)]); 8] = [
    ("claude-code", &[(".claude/settings.json", "{}")]),
    (
        "cursor",
        &[
            (".cursor/hooks.json", ""),
            (
                ".cursor/mcp.json",
                r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","s"]}}}"#,
            ),
        ],
    ),
    (
        "gemini",
        &[(
            ".gemini/settings.json",
            r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","s"]}}}"#,
        )],
    ),
    (
        "codex",
        &[
            (".codex/hooks.json", ""),
            (
                ".codex/config.toml",
                "[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"-y\", \"s\"]\n",
            ),
        ],
    ),
    ("antigravity", &[(".gemini/config/hooks.json", "")]),
    ("hermes", &[(".hermes/config.yaml", "model: x\n")]),
    (
        "openclaw",
        &[(
            ".openclaw/openclaw.json",
            r#"{"mcp":{"servers":{"fs":{"command":"npx","args":["-y","s"]}}}}"#,
        )],
    ),
    (
        "goose",
        &[(
            ".config/goose/config.yaml",
            "extensions:\n  fs:\n    type: stdio\n    enabled: true\n    cmd: npx\n    args:\n      - -y\n      - s\n",
        )],
    ),
];

fn home_of(agent: &str) -> tempfile::TempDir {
    let home = tempfile::TempDir::new().expect("scratch home");
    if agent == "antigravity" {
        std::fs::create_dir_all(home.path().join(".gemini/antigravity-cli")).unwrap();
    }
    for (file, body) in files_of(agent) {
        let path = home.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        if !body.is_empty() {
            std::fs::write(path, body).unwrap();
        }
    }
    home
}

fn files_of(agent: &str) -> &'static [(&'static str, &'static str)] {
    AGENTS.iter().find(|(name, _)| *name == agent).unwrap().1
}

/// The text of every file of the agent's wiring, the mode in it.
fn wiring(home: &Path, agent: &str) -> String {
    files_of(agent)
        .iter()
        .map(|(file, _)| std::fs::read_to_string(home.join(file)).unwrap_or_default())
        .collect()
}

fn run(home: &Path, args: &[&str], marker: Option<&str>) -> Output {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let kept = std::env::split_paths(&path).filter(|dir| !dir.join("codex").exists());
    let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
    command
        .env("HOME", home)
        .env("IW_GRAPH_FILE", home.join("graph.json"))
        .env("INNERWARDEN_AGENT_URL", "off")
        .env("IW_NOTIFY_CONFIG", home.join("absent-notify.toml"))
        .env("PATH", std::env::join_paths(kept).unwrap())
        .env_remove("CODEX_HOME")
        .stdin(Stdio::null());
    for name in AGENT_SHELL_MARKERS {
        command.env_remove(name);
    }
    if let Some(name) = marker {
        command.env(name, "1");
    }
    command.args(args).output().expect("run innerwarden")
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn posture(home: &Path) -> String {
    std::fs::read_to_string(home.join(".config/innerwarden/posture")).unwrap_or_default()
}

/// `check` for every agent at once: each has a home of its own.
fn for_each_agent(check: impl Fn(&'static str) + Sync) {
    std::thread::scope(|scope| {
        for (agent, _) in AGENTS {
            let check = &check;
            scope.spawn(move || check(agent));
        }
    });
}

/// The verbs that name no mode, for `agent`.
fn verbs(agent: &'static str) -> Vec<Vec<&'static str>> {
    let mut verbs = vec![
        vec!["agents", "connect", agent],
        vec!["agents", "connect", "--all"],
        vec!["agents", "rewire"],
        vec!["agents", "auto-connect", "--monitor"],
        vec!["setup"],
    ];
    if agent == "claude-code" {
        verbs.push(vec!["install", "claude-code"]);
        verbs.push(vec!["install"]);
    }
    verbs
}

/// FAILS ON REVERT: settle a run that names no mode to enforce
/// (`ModeAsked::from_flags`), and the strict line refuses less and the
/// monitor one starts refusing.
#[test]
fn no_verb_changes_the_mode_of_any_agent() {
    for_each_agent(|agent| {
        for flag in ["--strict", "--monitor", "--guard"] {
            let home = home_of(agent);
            let connect = ["agents", "connect", agent, flag, "--operator"];
            let out = run(home.path(), &connect, None);
            let (before, stands) = (wiring(home.path(), agent), posture(home.path()));
            assert!(before.contains("innerwarden"), "{agent}: {}", said(&out));
            for verb in verbs(agent) {
                for marker in [None, Some("CLAUDECODE")] {
                    let out = run(home.path(), &verb, marker);
                    assert_eq!(
                        wiring(home.path(), agent),
                        before,
                        "{agent} {flag}, then {verb:?} ({marker:?}): {}",
                        said(&out)
                    );
                    assert_eq!(posture(home.path()), stands, "{agent} {flag} {verb:?}");
                }
            }
        }
    });
}

/// `enforce`, and `--enforce` for one agent, turn a monitor on and leave a
/// strict line strict, whoever runs them.
///
/// FAILS ON REVERT: write plain enforce over a stricter line, or OpenClaw's
/// `enforce` over its `strict`.
#[test]
fn enforce_raises_and_never_lowers() {
    for_each_agent(|agent| {
        for verb in [
            &["enforce"][..],
            &["agents", "connect", agent, "--enforce"][..],
        ] {
            for marker in [None, Some("CLAUDECODE")] {
                let home = home_of(agent);
                run(home.path(), &["agents", "connect", agent, "--strict"], None);
                let strict = wiring(home.path(), agent);
                let out = run(home.path(), verb, marker);
                assert_eq!(
                    wiring(home.path(), agent),
                    strict,
                    "{agent} {verb:?}: {}",
                    said(&out)
                );

                let home = home_of(agent);
                let watch = ["agents", "connect", agent, "--monitor", "--operator"];
                run(home.path(), &watch, None);
                assert!(
                    in_monitor(&wiring(home.path(), agent)),
                    "{agent}: not in monitor"
                );
                let out = run(home.path(), verb, marker);
                assert!(
                    !in_monitor(&wiring(home.path(), agent)),
                    "{agent} {verb:?} left it in monitor: {}",
                    said(&out)
                );
            }
        }
    });
}

fn in_monitor(wiring: &str) -> bool {
    ["--monitor", "advisory", "\"mode\": \"monitor\""]
        .iter()
        .any(|word| wiring.contains(word))
}

/// The person's flag lowers a strict line, and the same line from an AI
/// agent's shell is refused with nothing changed.
#[test]
fn only_the_persons_flag_lowers_a_strict_line() {
    for_each_agent(|agent| {
        for flag in ["--monitor", "--guard"] {
            let home = home_of(agent);
            run(home.path(), &["agents", "connect", agent, "--strict"], None);
            let strict = (wiring(home.path(), agent), posture(home.path()));
            let lower = ["agents", "connect", agent, flag, "--operator"];
            let out = run(home.path(), &lower, Some("CLAUDECODE"));
            assert_eq!(out.status.code(), Some(1), "{agent}: {}", said(&out));
            assert_eq!(
                (wiring(home.path(), agent), posture(home.path())),
                strict,
                "{agent} {flag} from an agent"
            );
            let out = run(home.path(), &lower, None);
            assert_ne!(
                (wiring(home.path(), agent), posture(home.path())),
                strict,
                "{agent} {flag} by the person: {}",
                said(&out)
            );
        }
    });
    // `install`, the same.
    for flag in ["--monitor", "--guard"] {
        let home = home_of("claude-code");
        run(home.path(), &["install", "claude-code", "--strict"], None);
        let strict = wiring(home.path(), "claude-code");
        let lower = ["install", "claude-code", flag, "--operator"];
        run(home.path(), &lower, Some("CLAUDECODE"));
        assert_eq!(wiring(home.path(), "claude-code"), strict);
        run(home.path(), &lower, None);
        assert!(!wiring(home.path(), "claude-code").contains("--block-review"));
    }
}

/// Lines in different modes end in the strictest of them, and it is said.
///
/// FAILS ON REVERT: read the Bash line alone, or the first one.
#[test]
fn mixed_modes_end_in_the_strictest_and_say_so() {
    // Claude Code: only the line on its file tools is strict.
    for verb in [
        &["install", "claude-code"][..],
        &["agents", "connect", "claude-code"][..],
    ] {
        let home = home_of("claude-code");
        run(home.path(), &["install", "claude-code", "--strict"], None);
        let file = home.path().join(".claude/settings.json");
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let mut seen = 0;
        for entry in value["hooks"]["PreToolUse"].as_array_mut().unwrap() {
            if entry["matcher"].as_str().unwrap().contains("Write") {
                continue;
            }
            let line = &mut entry["hooks"][0]["command"];
            *line = line
                .as_str()
                .unwrap()
                .replace("--block-review", "--monitor")
                .into();
            seen += 1;
        }
        assert!(seen > 0);
        std::fs::write(&file, value.to_string()).unwrap();
        let out = run(home.path(), verb, None);
        let after = wiring(home.path(), "claude-code");
        assert!(!after.contains("--monitor"), "{verb:?}: {after}");
        assert!(said(&out).contains("strictest"), "{verb:?}: {}", said(&out));
    }
    // MCP servers: one behind a recording proxy, one behind a refusing one.
    let home = home_of("cursor");
    let bin = env!("CARGO_BIN_EXE_innerwarden");
    let server = |mode: &str| serde_json::json!({"command": bin, "args": ["proxy", "--mode", mode, "--", "npx"]});
    std::fs::write(
        home.path().join(".cursor/mcp.json"),
        serde_json::json!({"mcpServers": {"a": server("advisory"), "b": server("strict")}})
            .to_string(),
    )
    .unwrap();
    let out = run(home.path(), &["agents", "connect", "cursor"], None);
    let after = wiring(home.path(), "cursor");
    assert!(!in_monitor(&after), "{after}");
    // A stricter word the person wrote is not taken down to `guard`.
    assert!(after.contains("\"strict\""), "{after}");
    assert!(said(&out).contains("strictest"), "{}", said(&out));
}

/// A wrapper whose mode does not read is left as it is, whole file and all,
/// and the run fails and says so. A mode the person names is written.
///
/// FAILS ON REVERT: write `guard` over it, which may refuse less than what
/// is there (a proxy given a mode it does not know never starts its server).
#[test]
fn a_wrapper_whose_mode_does_not_read_is_left_as_it_is() {
    let bin = env!("CARGO_BIN_EXE_innerwarden");
    let goose = format!(
        "extensions:\n  a:\n    type: stdio\n    enabled: true\n    cmd: {bin}\n    args: [proxy, --mode, nosuchmode, --, npx]\n"
    );
    let codex = format!(
        "[mcp_servers.a]\ncommand = \"{bin}\"\nargs = [\"proxy\", \"--mode\", \"nosuchmode\", \"--\", \"npx\"]\n\n[mcp_servers.b]\ncommand = \"npx\"\n"
    );
    let cursor = serde_json::json!({"mcpServers": {
        "a": {"command": bin, "args": ["proxy", "--mode", "nosuchmode", "--", "npx"]},
        "b": {"command": bin, "args": ["proxy", "--mode", "advisory", "--", "npx"]}}})
    .to_string();
    for (agent, file, body) in [
        ("cursor", ".cursor/mcp.json", cursor),
        ("codex", ".codex/config.toml", codex),
        ("goose", ".config/goose/config.yaml", goose),
    ] {
        let home = home_of(agent);
        let path = home.path().join(file);
        std::fs::write(&path, &body).unwrap();
        let read = || std::fs::read_to_string(&path).unwrap();
        for more in [&[][..], &["--enforce"][..]] {
            let args = [&["agents", "connect", agent][..], more].concat();
            let out = run(home.path(), &args, None);
            assert_eq!(read(), body, "{args:?}: {}", said(&out));
            assert_eq!(out.status.code(), Some(1), "{args:?}: {}", said(&out));
            assert!(said(&out).contains("could not be read"), "{}", said(&out));
        }
        run(home.path(), &["agents", "rewire"], None);
        assert_eq!(read(), body, "{agent}: rewire");
        let named = ["agents", "connect", agent, "--guard", "--operator"];
        let out = run(home.path(), &named, None);
        assert!(!read().contains("nosuchmode"), "{agent}: {}", said(&out));
    }
}

/// An agent left in monitor by its MCP wrappers alone (automatic setup, or a
/// release from before it had a hook) gets its hook in monitor too, and one
/// left in monitor by its hook gets its wrappers in monitor.
///
/// FAILS ON REVERT: `asked_of_each` answers what was asked, and the half
/// that was not there starts refusing.
#[test]
fn the_half_that_was_missing_joins_the_mode_of_the_other() {
    let home = home_of("cursor");
    let watch = ["agents", "connect", "cursor", "--monitor", "--operator"];
    run(home.path(), &watch, None);
    let whole = wiring(home.path(), "cursor");
    for (file, before) in [
        (".cursor/hooks.json", None),
        (".cursor/mcp.json", Some(files_of("cursor")[1].1)),
    ] {
        let path = home.path().join(file);
        match before {
            Some(body) => std::fs::write(&path, body).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        let out = run(home.path(), &["agents", "connect", "cursor"], None);
        assert_eq!(
            wiring(home.path(), "cursor"),
            whole,
            "{file}: {}",
            said(&out)
        );
    }
}

/// A file that does not read is left byte for byte as it is, and the run
/// fails and says so.
#[test]
fn a_file_that_does_not_read_is_left_as_it_is() {
    for (agent, files) in AGENTS {
        let home = home_of(agent);
        run(home.path(), &["agents", "connect", agent, "--strict"], None);
        let (file, _) = files[0];
        let path = home.path().join(file);
        let broken = format!("{{ : [\n{}", std::fs::read_to_string(&path).unwrap());
        std::fs::write(&path, &broken).unwrap();
        let out = run(home.path(), &["agents", "connect", agent], None);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            broken,
            "{agent}: {}",
            said(&out)
        );
        assert_ne!(out.status.code(), Some(0), "{agent}: {}", said(&out));
    }
}
