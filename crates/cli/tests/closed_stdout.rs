//! A reader that closes the pipe early (`innerwarden agents list | head
//! -1`): every verb ends as any program that writes to a pipe ends, by
//! SIGPIPE, with no panic and no core. Measured 2026-11-29 on main:
//! `status`, `agents list`, `check`, `mcp list` and `--version` aborted
//! (SIGABRT, a core) on "failed printing to stdout". The hook keeps its
//! answer: a refusal, a question and a warning carried on stdout end with
//! exit 2 when nobody reads it, as before, and a call it lets run ends 0.
//!
//! Drives the REAL binary over a disposable HOME, its stdout a pipe whose
//! reading end is closed before it starts.
#![cfg(unix)]

use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus, Stdio};

/// One run of the binary with `args` and `stdin`, its stdout a pipe nobody
/// reads: how it ended and what it wrote on stderr.
fn closed_run(args: &[&str], stdin: &str) -> (ExitStatus, String) {
    let home = tempfile::tempdir().expect("a home");
    let config = home.path().join(".config/innerwarden");
    std::fs::create_dir_all(&config).expect("the guard's folder");
    std::fs::write(config.join("posture"), "default\n").expect("the posture");
    let mut fds = [0; 2];
    // SAFETY: a pipe of two new descriptors, each owned once below.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "a pipe");
    let (reader, writer) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    drop(reader);
    let mut child = Command::new(env!("CARGO_BIN_EXE_innerwarden"))
        .args(args)
        .env("HOME", home.path())
        .current_dir(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary starts");
    child
        .stdin
        .take()
        .expect("its input")
        .write_all(stdin.as_bytes())
        .expect("the input is written");
    let out = child.wait_with_output().expect("the binary ends");
    (
        out.status,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_verb_whose_reader_is_gone_ends_by_sigpipe_with_no_panic() {
    for args in [
        &["status"][..],
        &["agents", "list"],
        &["check", "ls"],
        &["mcp", "list"],
        &["--version"],
    ] {
        let (status, stderr) = closed_run(args, "");
        assert_eq!(
            status.signal(),
            Some(libc::SIGPIPE),
            "{args:?}: {status:?} {stderr}"
        );
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
    }
    let (status, stderr) = closed_run(&["agents", "connect"], "");
    assert!(
        status.signal() != Some(libc::SIGABRT)
            && status.code() != Some(101)
            && !stderr.contains("panicked"),
        "agents connect: {status:?} {stderr}"
    );
}

/// A hook payload of Claude Code for `command`.
fn payload(command: &str) -> String {
    serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "hook_event_name": "PreToolUse",
        "cwd": "/tmp",
        "session_id": "closed-stdout",
    })
    .to_string()
}

#[test]
fn the_hooks_answer_stands_when_nobody_reads_its_stdout() {
    for (command, code) in [
        ("rm -rf /", 2),
        ("shred -u /var/log/auth.log", 2),
        ("$X/run.sh", 2),
        ("ls", 0),
    ] {
        let (status, stderr) = closed_run(&["hook", "--agent", "claude-code"], &payload(command));
        assert_eq!(status.code(), Some(code), "{command}: {status:?} {stderr}");
    }
}
