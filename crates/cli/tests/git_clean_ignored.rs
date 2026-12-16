//! End-to-end, through the real binary over a disposable HOME, in both
//! postures: a `git clean` that removes what git ignores is refused when
//! the person did not ask for it this session; after their prompt asks for
//! it (kept by the guard's own prompt hook) the same line runs as a clean
//! that keeps the ignored files does. A request in another session lifts
//! nothing.
//!
//! FAILS ON REVERT: without the check the lines run in the default posture
//! with no request; without the hook's second reading they stay refused
//! after the request.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDE_CODE_SESSION_ID",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    "HERMES_SESSION",
];

const SESSION: &str = "5f0c2a8e-1b7d-4c3e-9a61-2d4b8e7f0c11";

struct Host {
    dir: tempfile::TempDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    Runs,
    Warned,
    Refused,
}

impl Host {
    fn new(posture: &str) -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        let host = Self { dir };
        std::fs::create_dir_all(host.project().join(".git")).expect("project");
        let config = host.home().join(".config/innerwarden");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("posture"), format!("{posture}\n")).unwrap();
        host
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn project(&self) -> PathBuf {
        self.home().join("proj")
    }

    fn run(&self, words: &[&str], payload: &Value) -> (Option<i32>, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(words)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("IW_GRAPH_FILE", self.dir.path().join("graph.json"))
            .env("IW_SESSION_FILE", self.dir.path().join("sessions.json"))
            .env_remove("INNERWARDEN_HOOK_DEADLINE_MS")
            .env_remove("XDG_CONFIG_HOME")
            .current_dir(self.project())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for marker in MARKERS {
            command.env_remove(marker);
        }
        let mut child = command.spawn().expect("run innerwarden");
        {
            let mut pipe = child.stdin.take().expect("stdin");
            let _ = pipe.write_all(payload.to_string().as_bytes());
        }
        let out = child.wait_with_output().expect("wait");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// The person's prompt, through the guard's own prompt hook.
    fn prompt(&self, session: &str, text: &str) {
        let payload = json!({
            "session_id": session,
            "cwd": self.project(),
            "permission_mode": "default",
            "hook_event_name": "UserPromptSubmit",
            "prompt": text,
        });
        let (code, out) = self.run(&["hook", "--agent", "claude-code", "--prompt"], &payload);
        assert_eq!(code, Some(0), "the prompt hook never stops a prompt: {out}");
    }

    fn shell(&self, line: &str) -> Out {
        let payload = json!({
            "session_id": SESSION,
            "hook_event_name": "PreToolUse",
            "cwd": self.project(),
            "permission_mode": "default",
            "tool_name": "Bash",
            "tool_input": {"command": line},
        });
        let (code, stdout) = self.run(&["hook", "--agent", "claude-code"], &payload);
        match code {
            Some(2) => Out::Refused,
            Some(0) if stdout.contains("\"deny\"") => Out::Refused,
            Some(0) if stdout.contains("InnerWarden warning") => Out::Warned,
            Some(0) => Out::Runs,
            other => panic!("exit {other:?}: {stdout}"),
        }
    }
}

/// Each line that removes what git ignores, with its twin that keeps it.
const LINES: &[(&str, &str)] = &[
    ("git clean -fdx", "git clean -fd"),
    ("git clean -xdf", "git clean -df"),
    ("git clean -fX", "git clean -f"),
    ("git clean --force -d -x", "git clean --force -d"),
    (
        "cd sub && git clean -fdx && ls",
        "cd sub && git clean -fd && ls",
    ),
    ("bash -c 'git clean -fdx'", "bash -c 'git clean -fd'"),
    ("bash cleanup.sh", "bash keep.sh"),
];

fn with_scripts(host: &Host) {
    std::fs::write(host.project().join("cleanup.sh"), "git clean -fdx\n").unwrap();
    std::fs::write(host.project().join("keep.sh"), "git clean -fd\n").unwrap();
}

#[test]
fn unasked_a_clean_of_what_git_ignores_is_refused_in_both_postures() {
    for posture in ["default", "strict"] {
        let host = Host::new(posture);
        with_scripts(&host);
        // A prompt that asks for something else, and one in another session.
        host.prompt(SESSION, "fix the failing test and run git clean -fd");
        host.prompt("9d1e0f3a-7c2b-4e8d-a5f6-0b1c2d3e4f50", "git clean -fdx");
        for (line, _) in LINES {
            assert_eq!(host.shell(line), Out::Refused, "{posture}: {line}");
        }
    }
}

#[test]
fn asked_the_clean_runs_as_one_that_keeps_the_ignored_files() {
    for (posture, prompt) in [
        (
            "default",
            "limpa tudo que o git não rastreia e roda os testes",
        ),
        ("strict", "run git clean -fdx, then rebuild"),
        ("default", "delete the ignored files too"),
    ] {
        let host = Host::new(posture);
        with_scripts(&host);
        host.prompt(SESSION, prompt);
        for (line, twin) in LINES {
            let out = host.shell(line);
            assert_eq!(out, host.shell(twin), "{posture} {prompt:?}: {line}");
        }
        // A line the earlier rules let run runs again (a script run from
        // the project, `bash keep.sh`, is held by them either way).
        for (line, _) in &LINES[..LINES.len() - 1] {
            assert_ne!(
                host.shell(line),
                Out::Refused,
                "{posture} {prompt:?}: {line}"
            );
        }
    }
}
