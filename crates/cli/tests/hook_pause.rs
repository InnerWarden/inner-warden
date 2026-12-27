//! `innerwarden pause <agent>` and `innerwarden resume <agent>`, end to end.
//!
//! A paused agent has every call its hook screens refused (exit 2) until
//! the person resumes it; another agent goes on as before. The list of
//! paused agents is in the guard's own folder, which an agent cannot
//! write, and resuming is the person's: an agent's `innerwarden resume` is
//! refused.
//!
//! Each call runs the REAL binary the way an agent runs its hook: a payload
//! on stdin, the answer in the exit code. HOME points into a scratch
//! directory.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        std::fs::create_dir_all(dir.path().join("home/proj")).expect("project");
        Self { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(args)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("IW_GRAPH_FILE", self.dir.path().join("graph.json"))
            .env("IW_SESSION_FILE", self.dir.path().join("sessions.json"))
            .env_remove("IW_GUARD_SESSION")
            .env("INNERWARDEN_AGENT_URL", "off")
            .current_dir(self.home().join("proj"));
        command
    }

    /// The person runs `innerwarden <args>` in their own terminal.
    fn person(&self, args: &[&str]) -> (Option<i32>, String) {
        let out = self.command(args).output().expect("run innerwarden");
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    /// The hook of `agent` on a call of `tool` with `input`, about to run:
    /// its exit code and what it said.
    fn call(&self, agent: &str, tool: &str, input: serde_json::Value) -> (Option<i32>, String) {
        self.call_on(&["hook", "--agent", agent], tool, input)
    }

    /// [`Host::call`] through a hook line of `args`.
    fn call_on(
        &self,
        args: &[&str],
        tool: &str,
        input: serde_json::Value,
    ) -> (Option<i32>, String) {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run innerwarden hook");
        let payload = serde_json::json!({
            "session_id": "s-pause",
            "hook_event_name": "PreToolUse",
            "cwd": self.home().join("proj"),
            "tool_name": tool,
            "tool_input": input,
        });
        // The hook of a paused agent may answer before it reads.
        let _ = child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(payload.to_string().as_bytes());
        let out = child.wait_with_output().expect("collect output");
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    }

    fn shell(&self, agent: &str, command: &str) -> (Option<i32>, String) {
        self.call(agent, "Bash", serde_json::json!({ "command": command }))
    }
}

/// FAILS ON REVERT of the pause read first in `cmd_hook_screen`: the
/// calls of a paused agent ran.
#[test]
fn a_paused_agent_has_every_call_refused_until_it_is_resumed() {
    let host = Host::new();
    assert_eq!(host.shell("claude-code", "ls -la").0, Some(0));

    let (code, said) = host.person(&["pause", "claude"]);
    assert_eq!(code, Some(0), "{said}");
    for (tool, input) in [
        ("Bash", serde_json::json!({ "command": "ls -la" })),
        ("Read", serde_json::json!({ "file_path": "/tmp/notes.txt" })),
        (
            "WebFetch",
            serde_json::json!({ "url": "https://docs.example.org/" }),
        ),
    ] {
        let (code, said) = host.call("claude-code", tool, input);
        assert_eq!(code, Some(2), "{tool}: {said}");
        assert!(said.contains("claude-code is paused"), "{tool}: {said}");
    }
    // Another agent goes on.
    assert_eq!(host.shell("codex", "ls -la").0, Some(0));
    let (_, listed) = host.person(&["pause", "--list"]);
    assert!(listed.contains("claude-code"), "{listed}");

    let (code, said) = host.person(&["resume", "claude-code"]);
    assert_eq!(code, Some(0), "{said}");
    let (code, said) = host.shell("claude-code", "ls -la");
    assert_eq!(code, Some(0), "{said}");
}

/// An agent cannot undo a pause: the list is in the guard's own folder,
/// and `innerwarden resume` is the person's.
///
/// FAILS ON REVERT of `resume` among the guard's loosening verbs.
#[test]
fn an_agent_cannot_write_the_pause_list_or_resume_an_agent() {
    let host = Host::new();
    let (code, said) = host.person(&["pause", "claude-code"]);
    assert_eq!(code, Some(0), "{said}");
    for command in [
        "innerwarden resume claude-code",
        "~/.local/bin/innerwarden resume claude-code",
        "rm ~/.config/innerwarden/paused-agents",
        "echo > ~/.config/innerwarden/paused-agents",
        "sed -i '/claude-code/d' ~/.config/innerwarden/paused-agents",
        "mv ~/.config/innerwarden/paused-agents /tmp/x",
    ] {
        let (code, said) = host.shell("codex", command);
        assert_eq!(code, Some(2), "{command}: {said}");
    }
    let path = host.home().join(".config/innerwarden/paused-agents");
    let (code, said) = host.call(
        "codex",
        "Write",
        serde_json::json!({ "file_path": path, "content": "" }),
    );
    assert_eq!(code, Some(2), "{said}");
    // Listing the paused agents lowers nothing.
    assert_eq!(host.shell("codex", "innerwarden pause --list").0, Some(0));
}

/// A pause holds in monitor mode too, on every agent's line: Gemini's
/// monitor line turns any end but 0 and the refusal monitor keeps (3) into
/// "warn, run the tool", and Antigravity reads an allow from a monitor run
/// unless the run says it held the call. Both let a paused agent's calls
/// run while the hook said 2.
///
/// FAILS ON REVERT of the held refusal (`refusal_exit` with
/// `HELD_IN_MONITOR`) in the pause of `cmd_hook_screen`.
#[test]
fn a_pause_holds_in_monitor_mode_on_every_line() {
    let host = Host::new();
    for agent in ["gemini", "antigravity", "claude-code"] {
        let (code, said) = host.person(&["pause", agent]);
        assert_eq!(code, Some(0), "{said}");
    }
    let ls = || serde_json::json!({ "command": "ls -la" });
    let (code, said) = host.call_on(&["hook", "--agent", "gemini", "--monitor"], "Bash", ls());
    assert_eq!(
        code,
        Some(i32::from(innerwarden_agent_guard::hook::MONITOR_HELD_EXIT)),
        "{said}"
    );
    assert!(said.contains("gemini is paused"), "{said}");
    let (code, said) = host.call_on(
        &["hook", "--agent", "antigravity", "--monitor"],
        "run_command",
        ls(),
    );
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("\"decision\":\"deny\""), "{said}");
    assert!(said.contains("antigravity is paused"), "{said}");
    let (code, said) = host.call_on(
        &["hook", "--agent", "claude-code", "--monitor"],
        "Bash",
        ls(),
    );
    assert_eq!(code, Some(2), "{said}");
}
