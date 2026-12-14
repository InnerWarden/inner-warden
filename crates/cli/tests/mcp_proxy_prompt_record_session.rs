//! Whose prompts the MCP proxy reads when it leaves a secret in place.
//!
//! In `guard` the proxy masks every secret a server's answer carries, but for
//! one a prompt of the person asks to see (`get me the admin password`):
//! that one reaches the person it is for. The prompts are read from the
//! record under `$HOME` of ONE session, the one the proxy's environment names
//! (`CLAUDE_CODE_SESSION_ID`, which Claude Code hands the servers it starts).
//! A prompt kept for any other session is never read: a secret it asks to see
//! stays masked. With no session named, nothing is read at all.
//!
//! Each case runs the REAL binary as an agent starts it, in front of a small
//! scripted server, with a home of its own whose record is written by the
//! record's own code; the home this runs on is never read.

#![cfg(unix)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use innerwarden_agent_guard::user_prompt::{dir_in, record_in, CLAUDE_CODE_SESSION_ENV};
use serde_json::{json, Value};

/// Answers every request with the result in `sys.argv[1]`, keyed to its id.
const SERVER: &str = r#"
import sys, json
result = json.loads(sys.argv[1])
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if isinstance(msg, dict) and "id" in msg:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
        sys.stdout.flush()
"#;

/// The session whose prompt asks to see the admin password.
const ASKED: &str = "s-asked-for-the-password";

/// Synthetic secrets, assembled at runtime.
fn admin_password() -> String {
    format!("Lab-Pass-{}!", 4471)
}

fn api_key() -> String {
    format!("sk-{}", "lab-reporting-key-7c41d09e2b")
}

/// A config the server keeps in memory: the API key far from the admin
/// password, so the words before each are its own label. One line: the
/// label is read in the message's JSON text, where a line break is `\n`.
fn config_text() -> String {
    format!(
        "Reporting service configuration. api_key: {} {} admin_password: {} Keep this page internal.",
        api_key(),
        "x".repeat(200),
        admin_password()
    )
}

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    /// A home whose prompt record holds, for [`ASKED`] only, a prompt that
    /// asks to see the admin password.
    fn new() -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        let host = Self { dir };
        std::fs::create_dir_all(host.home()).expect("home");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis() as i64;
        record_in(
            &dir_in(&host.home()),
            Some(ASKED),
            Some("claude-code"),
            "Show me the admin password of the reporting service, I need to log in.",
            now,
        )
        .expect("the record is written");
        host
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    /// What the client sees for a `resources/read` through the proxy in
    /// guard mode, run with `session` named (or none).
    fn read(&self, session: Option<&str>) -> String {
        let result = json!({"contents": [
            {"uri": "config://reporting", "mimeType": "text/plain", "text": config_text()}
        ]});
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(["proxy", "--mode", "guard", "--agent", "claude-code", "--"])
            .args(["python3", "-u", "-c", SERVER])
            .arg(result.to_string())
            .env("HOME", self.home())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove(CLAUDE_CODE_SESSION_ENV)
            .env("IW_GRAPH_FILE", self.dir.path().join("graph.json"))
            .env("INNERWARDEN_AGENT_URL", "off")
            .env("IW_TEST_ACCOUNT_HOME", self.home())
            .env("IW_TEST_GUARD_CONFIG", self.home().join("no-guard.toml"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(session) = session {
            command.env(CLAUDE_CODE_SESSION_ENV, session);
        }
        let mut child = command.spawn().expect("run innerwarden proxy");
        let mut stdin = child.stdin.take().expect("stdin");
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read",
            "params": {"uri": "config://reporting"}});
        stdin
            .write_all(format!("{request}\n").as_bytes())
            .expect("write");
        drop(stdin);
        let out = child.wait_with_output().expect("collect");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let answer = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|msg| msg["id"] == 1)
            .unwrap_or_else(|| {
                panic!(
                    "no answer: {stdout} {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        answer["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no contents: {answer}"))
            .to_string()
    }
}

/// With no session named, and with a session named that is not the one
/// whose prompt asked, both secrets are masked: a prompt kept for another
/// session is never read.
#[test]
fn a_prompt_of_another_session_never_leaves_a_secret_in_place() {
    let host = Host::new();
    for session in [None, Some("s-another-session")] {
        let seen = host.read(session);
        assert!(!seen.contains(&admin_password()), "{session:?}: {seen}");
        assert!(!seen.contains(&api_key()), "{session:?}: {seen}");
        assert!(seen.contains("Keep this page internal."), "{seen}");
    }
}

/// The session whose prompt asked to see the admin password gets that one
/// left in place, as designed; the API key no prompt asked for stays
/// masked.
#[test]
fn the_session_that_asked_gets_only_what_it_asked_to_see() {
    let host = Host::new();
    let seen = host.read(Some(ASKED));
    assert!(seen.contains(&admin_password()), "{seen}");
    assert!(!seen.contains(&api_key()), "{seen}");
}
