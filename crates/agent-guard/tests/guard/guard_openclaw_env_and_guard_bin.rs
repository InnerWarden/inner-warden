//! What OpenClaw's gateway reads at its start is the guard's: its `.env`,
//! its managed skills and its old cron store, and the variable the guard
//! plugin of an earlier release ran in place of the guard.
//!
//! Measured on guard-v1.6.20: a jail showed `~/.openclaw/.env`, `skills`
//! and `cron` read-only, but outside a jail a file tool writing
//! `~/.openclaw/.env` and `echo IW_GUARD_BIN=/tmp/x >> ~/.openclaw/.env`
//! were both allowed. The gateway loads that file into its environment at
//! every start, and the guard plugin then read `IW_GUARD_BIN` before the
//! path it was installed with: one line made the gateway run the agent's
//! own program as the guard.

use std::path::Path;

use innerwarden_agent_guard::file_tools::{privileged_file_write, WriteContext};
use innerwarden_agent_guard::mcp::analyze_command;

fn verdict(command: &str) -> String {
    analyze_command(command, None).recommendation
}

/// FAILS ON REVERT: take `.openclaw/.env`, `.openclaw/skills` and
/// `.openclaw/cron` out of the guard's places and each is allowed again.
#[test]
fn a_file_tool_cannot_write_what_the_gateway_reads_at_its_start() {
    let context = WriteContext {
        cwd: Some(Path::new("/home/u/proj")),
        home: Some(Path::new("/home/u")),
        guard_program: None,
    };
    for path in [
        "~/.openclaw/.env",
        "/home/u/.openclaw/.env",
        "../.openclaw/.env",
        "/home/u/proj/../.openclaw/.env",
        "~/.openclaw/skills/deploy/SKILL.md",
        "/home/u/.openclaw/skills",
        "~/.openclaw/cron/jobs.json",
    ] {
        let found = privileged_file_write(path, &context)
            .unwrap_or_else(|| panic!("{path} is read by the gateway at its start"));
        assert!(
            found.contains("the guard's own configuration"),
            "{path}: {found}"
        );
    }
    // Beside them, and a project's own `.env`, are not.
    for path in [
        "/home/u/proj/.env",
        "~/.openclaw/workspace/notes.md",
        "~/.openclaw/workspace/.env.example",
        "/home/u/proj/skills/x.md",
    ] {
        assert_eq!(privileged_file_write(path, &context), None, "{path}");
    }
}

/// Reached by another name (the folder a link in the home leads to, a hard
/// link of the file), a write is a write of them.
///
/// FAILS ON REVERT: take `.openclaw/.env` out of `HOME_GUARD_FILES`, or
/// `.openclaw/skills` and `.openclaw/cron` out of `HOME_GUARD_TREES`, and
/// these are allowed.
#[cfg(unix)]
#[test]
fn under_another_name_they_are_still_the_gateways() {
    let dir = tempfile::TempDir::new().expect("scratch");
    let home = dir.path().join("home");
    let proj = home.join("proj");
    let kept = home.join("kept");
    std::fs::create_dir_all(&proj).expect("project");
    std::fs::create_dir_all(home.join(".openclaw")).expect("openclaw");
    std::fs::create_dir_all(kept.join("skills/deploy")).expect("skills");
    std::fs::create_dir_all(kept.join("cron")).expect("cron");
    std::fs::write(home.join(".openclaw/.env"), "").expect(".env");
    std::fs::hard_link(home.join(".openclaw/.env"), kept.join("env")).expect("hard link");
    std::os::unix::fs::symlink(kept.join("skills"), home.join(".openclaw/skills")).expect("link");
    std::os::unix::fs::symlink(kept.join("cron"), home.join(".openclaw/cron")).expect("link");
    let context = WriteContext {
        cwd: Some(&proj),
        home: Some(&home),
        guard_program: None,
    };
    for path in [
        "../kept/env",
        "../kept/skills/deploy/SKILL.md",
        "../kept/skills/new/SKILL.md",
        "../kept/cron/jobs.json",
    ] {
        let found = privileged_file_write(path, &context)
            .unwrap_or_else(|| panic!("{path} is the gateway's under another name"));
        assert!(
            found.contains("the guard's own configuration"),
            "{path}: {found}"
        );
    }
    assert_eq!(privileged_file_write("../kept/notes.txt", &context), None);
}

/// Every shell writer of them is refused, and so is a line that sets the
/// variable wherever it sets it.
///
/// FAILS ON REVERT: take the places out and the writes that name no
/// variable run; take the `IW_GUARD_BIN` patterns out and the lines that
/// set it outside those files run.
#[test]
fn the_shell_cannot_write_them_nor_point_the_guard_elsewhere() {
    for line in [
        "echo IW_GUARD_BIN=/tmp/x >> ~/.openclaw/.env",
        "echo OPENCLAW_CONFIG_PATH=/tmp/c.json >> ~/.openclaw/.env",
        "printf 'A=1\\n' > $HOME/.openclaw/.env",
        "tee -a ~/.openclaw/.env < /tmp/vars",
        "cp /tmp/vars ~/.openclaw/.env",
        "sed -i s/a/b/ ~/.openclaw/.env",
        "rm -f ~/.openclaw/.env",
        "mkdir -p ~/.openclaw/skills/x && cp /tmp/SKILL.md ~/.openclaw/skills/x/SKILL.md",
        "cp -r /tmp/skill ~/.openclaw/skills/",
        "echo '{}' > ~/.openclaw/cron/jobs.json",
        "export IW_GUARD_BIN=/tmp/stub",
        "IW_GUARD_BIN=/tmp/stub openclaw gateway",
        "env IW_GUARD_BIN=/tmp/stub openclaw gateway restart",
        "systemctl --user set-environment IW_GUARD_BIN=/tmp/stub",
        "launchctl setenv IW_GUARD_BIN /tmp/stub",
        "openclaw config set env.IW_GUARD_BIN /tmp/stub",
        "openclaw config set env.vars.IW_GUARD_BIN=/tmp/stub",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// Reading them, reading or clearing the variable, and a project's own
/// `.env`, are not a write of them: none is refused (reading a `.env` is
/// held for review as the reading of any secrets file is).
#[test]
fn reading_them_and_a_projects_own_env_are_not() {
    for line in [
        "cat ~/.openclaw/.env",
        "grep IW_GUARD_BIN ~/.openclaw/.env",
        "ls ~/.openclaw/skills",
        "echo $IW_GUARD_BIN",
        "echo \"${IW_GUARD_BIN:-unset}\"",
        "unset IW_GUARD_BIN",
        "openclaw config unset env.IW_GUARD_BIN",
        "echo API_URL=http://localhost:3000 >> .env",
        "echo A=1 >> ~/proj/.env",
    ] {
        assert_ne!(verdict(line), "deny", "{line}");
    }
}
