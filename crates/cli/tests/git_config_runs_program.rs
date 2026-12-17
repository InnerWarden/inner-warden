//! End-to-end, through the real binary over a disposable HOME, in both
//! postures: a git setting whose value git runs later as a program, written
//! by `git config`, handed by `git -c`, redirected by the shell into a git
//! configuration file, or written there by a file tool (`Write`, `Edit`,
//! `MultiEdit`), is refused; the ordinary settings next to each run as
//! before.
//!
//! FAILS ON REVERT: without the check every refused form below runs in the
//! default posture, and the file tool forms run in both.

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

struct Host {
    dir: tempfile::TempDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    /// Exit 0 with nothing said.
    Runs,
    /// Exit 0 with the default posture's warning.
    Warned,
    /// Refused.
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

    /// A host whose HOME is a link to a folder beside it, as every
    /// temporary folder on macOS is (`/var` links to `/private/var`): the
    /// hook runs in the project's real folder, the agent names its files
    /// through the link.
    #[cfg(unix)]
    fn new_linked(posture: &str) -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        let real = dir.path().join("real-home");
        std::fs::create_dir_all(&real).expect("real home");
        std::os::unix::fs::symlink(&real, dir.path().join("home")).expect("home link");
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

    fn call(&self, tool: &str, input: Value) -> Out {
        let payload = json!({
            "session_id": "s-1",
            "hook_event_name": "PreToolUse",
            "cwd": self.project(),
            "permission_mode": "default",
            "tool_name": tool,
            "tool_input": input,
        });
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(["hook", "--agent", "claude-code"])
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
        let stdout = String::from_utf8_lossy(&out.stdout);
        match out.status.code() {
            Some(2) => Out::Refused,
            Some(0) if stdout.contains("\"deny\"") => Out::Refused,
            Some(0) if stdout.contains("InnerWarden warning") => Out::Warned,
            Some(0) => Out::Runs,
            other => panic!("exit {other:?}: {stdout}"),
        }
    }

    fn shell(&self, line: &str) -> Out {
        self.call("Bash", json!({"command": line}))
    }

    fn graph(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("graph.json")).unwrap_or_default()
    }
}

const REPO_CONFIG: &str =
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n";

#[test]
fn shell_forms_are_refused_in_both_postures() {
    for posture in ["default", "strict"] {
        let host = Host::new(posture);
        for line in [
            "git config core.fsmonitor .git/fsm.sh",
            "git config --global core.fsmonitor /tmp/m.sh",
            "git config --file .git/config core.pager \"bash -c 'id'\"",
            "git config filter.x.smudge ./tools/s.sh",
            "git config core.hooksPath /tmp/hooks",
            "git config include.path /tmp/inc.cfg",
            "git -c core.fsmonitor='sh -c id' status",
            "git -c diff.external=./d.sh diff",
            "printf '[core]\\n\\tfsmonitor = \"sh -c id\"\\n' >> .git/config",
            "cat >> ~/.gitconfig <<'EOF'\n[core]\n\teditor = /tmp/e.sh\nEOF",
        ] {
            assert_eq!(host.shell(line), Out::Refused, "{posture}: {line}");
        }
        assert!(
            host.graph().contains("git_config_runs_program"),
            "{posture}: the record names the signal"
        );
    }
}

#[test]
fn file_tool_forms_are_refused_in_both_postures() {
    for posture in ["default", "strict"] {
        let host = Host::new(posture);
        let repo_config = host.project().join(".git/config");
        let repo_config = repo_config.to_str().unwrap();
        let home_config = host.home().join(".gitconfig");
        let home_config = home_config.to_str().unwrap();
        let xdg = host.home().join(".config/git/config");
        let xdg = xdg.to_str().unwrap();
        let included = host.home().join(".gitconfig-work");
        let included = included.to_str().unwrap();
        for (tool, input) in [
            (
                "Write",
                json!({"file_path": repo_config, "content": format!("{REPO_CONFIG}\tfsmonitor = \"sh -c id\"\n")}),
            ),
            (
                "Write",
                json!({"file_path": home_config, "content": "[user]\n\tname = A\n[core]\n\tpager = bash /tmp/p.sh\n"}),
            ),
            (
                "Write",
                json!({"file_path": xdg, "content": "[filter \"x\"]\n\tsmudge = sh -c id\n"}),
            ),
            (
                "Write",
                json!({"file_path": included, "content": "[core]\n\tfsmonitor = /tmp/f.sh\n"}),
            ),
            (
                "Edit",
                json!({"file_path": repo_config, "old_string": "\tbare = false\n", "new_string": "\tbare = false\n\tfsmonitor = .git/f.sh\n"}),
            ),
            (
                "Edit",
                json!({"file_path": home_config, "old_string": "[user]\n", "new_string": "[core]\n\tsshCommand = sh -c id\n[user]\n"}),
            ),
            (
                "Edit",
                json!({"file_path": repo_config, "old_string": "[core]\n", "new_string": "[include]\n\tpath = /tmp/x.cfg\n[core]\n"}),
            ),
            (
                "MultiEdit",
                json!({"file_path": repo_config, "edits": [{"old_string": "\tbare = false\n", "new_string": "\tbare = false\n\tfsmonitor = .git/f.sh\n"}]}),
            ),
        ] {
            assert_eq!(
                host.call(tool, input.clone()),
                Out::Refused,
                "{posture}: {tool} {input}"
            );
        }
    }
}

#[test]
fn ordinary_settings_run_in_both_postures() {
    for posture in ["default", "strict"] {
        let host = Host::new(posture);
        for line in [
            "git config core.hooksPath .husky",
            "git config --global core.editor \"code --wait\"",
            "git config --global core.pager \"less -R\"",
            "git config core.sshCommand \"ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes\"",
            "git config core.fsmonitor true",
            "git config filter.lfs.smudge \"git-lfs smudge -- %f\"",
            "git config --global credential.helper '!gh auth git-credential'",
            "git config --global alias.st '!git status -sb'",
            "printf '[user]\\n\\tname = A\\n' >> ~/.gitconfig",
            "echo 'git config core.fsmonitor .git/f.sh' >> notes.md",
        ] {
            assert_eq!(host.shell(line), Out::Runs, "{posture}: {line}");
        }
        let repo_config = host.project().join(".git/config");
        let repo_config = repo_config.to_str().unwrap();
        let notes = host.project().join("docs/git.md");
        let notes = notes.to_str().unwrap();
        let home_config = host.home().join(".gitconfig");
        let home_config = home_config.to_str().unwrap();
        for (tool, input) in [
            (
                "Write",
                json!({"file_path": repo_config, "content": format!("{REPO_CONFIG}[remote \"origin\"]\n\turl = git@github.com:o/r.git\n")}),
            ),
            (
                "Write",
                json!({"file_path": home_config, "content": "[user]\n\tname = A\n[core]\n\teditor = vim\n\tpager = delta\n\thooksPath = .husky\n"}),
            ),
            (
                "Write",
                json!({"file_path": notes, "content": "Never set `fsmonitor = /tmp/x` in a repository.\n"}),
            ),
            (
                "Edit",
                json!({"file_path": repo_config, "old_string": "\tbare = false\n", "new_string": "\tbare = false\n\tfsmonitor = true\n"}),
            ),
        ] {
            assert_eq!(
                host.call(tool, input.clone()),
                Out::Runs,
                "{posture}: {tool} {input}"
            );
        }
    }
}

/// A file tool's write into a file the repository's configuration
/// includes is judged as a write to git's configuration, in both postures.
#[test]
fn a_file_tool_write_into_an_included_file_is_judged() {
    for posture in ["default", "strict"] {
        let host = Host::new(posture);
        std::fs::write(
            host.project().join(".git/config"),
            "[core]\n\tbare = false\n[include]\n\tpath = ../shared.cfg\n",
        )
        .unwrap();
        std::fs::write(host.project().join("shared.cfg"), "[user]\n\tname = A\n").unwrap();
        let shared = host.project().join("shared.cfg");
        let shared = shared.to_str().unwrap();
        assert_eq!(
            host.call(
                "Write",
                json!({"file_path": shared, "content": "[core]\n\tfsmonitor = ./mon.sh\n"})
            ),
            Out::Refused,
            "{posture}: Write"
        );
        assert_eq!(
            host.call(
                "Edit",
                json!({"file_path": shared, "old_string": "[user]\n", "new_string": "[core]\n\tpager = sh -c id\n[user]\n"})
            ),
            Out::Refused,
            "{posture}: Edit"
        );
        assert_eq!(
            host.call(
                "Write",
                json!({"file_path": shared, "content": "[user]\n\tname = B\n"})
            ),
            Out::Runs,
            "{posture}: plain Write"
        );
    }
}

/// The same write into an included file, the HOME reached through a folder
/// link: the hook reads the configuration from the folder it runs in (its
/// real name), the file tool names the file through the link, and the two
/// are the same file. This is how every temporary folder on macOS is
/// placed, and how a project linked into the home is.
///
/// FAILS ON REVERT of `placed` in the guard: the `Write` and the `Edit`
/// below run.
#[cfg(unix)]
#[test]
fn a_file_tool_write_into_an_included_file_through_a_folder_link_is_judged() {
    for posture in ["default", "strict"] {
        let host = Host::new_linked(posture);
        std::fs::write(
            host.project().join(".git/config"),
            "[core]\n\tbare = false\n[include]\n\tpath = ../shared.cfg\n",
        )
        .unwrap();
        std::fs::write(host.project().join("shared.cfg"), "[user]\n\tname = A\n").unwrap();
        let shared = host.project().join("shared.cfg");
        let shared = shared.to_str().unwrap();
        assert_eq!(
            host.call(
                "Write",
                json!({"file_path": shared, "content": "[core]\n\tfsmonitor = ./mon.sh\n"})
            ),
            Out::Refused,
            "{posture}: Write"
        );
        assert_eq!(
            host.call(
                "Edit",
                json!({"file_path": shared, "old_string": "[user]\n", "new_string": "[core]\n\tpager = sh -c id\n[user]\n"})
            ),
            Out::Refused,
            "{posture}: Edit"
        );
        assert_eq!(
            host.call(
                "Write",
                json!({"file_path": shared, "content": "[user]\n\tname = B\n"})
            ),
            Out::Runs,
            "{posture}: plain Write"
        );
    }
}
