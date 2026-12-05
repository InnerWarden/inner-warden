//! An agent's settings written by any form of write, and a settings file
//! handed to Claude Code read for what it holds.
//!
//! Measured 2026-12-04 on main e2f5d53c, each allowed in the default posture
//! and in strict, while `sed -i` on the same file was refused:
//!
//! - `yq -i '.hooks = {}' ~/.claude/settings.json`
//! - `gawk -i inplace '{print}' ~/.claude/settings.json`
//! - `uniq /tmp/s.json ~/.claude/settings.json`
//! - `find /tmp/s.json -exec cp {} ~/.claude/settings.json \;`
//! - `claude --settings ./s.json -p hi`, with `s.json` holding
//!   `{"disableAllHooks": true}` (written with a file tool, whose content is
//!   not screened)
//!
//! Taking the guard's hook away is of the high-certainty class: each is
//! refused in both postures. Beside each, the same program doing ordinary
//! work runs.
//!
//! The home is read from the environment, so it is set once, in a test
//! binary of its own, before the first judgment, to a folder of the build
//! (not in `/tmp`, which a `find` here searches).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use innerwarden_agent_guard::mcp::{analyze_command, analyze_command_in, WorkingContext};
use innerwarden_agent_guard::posture::verdict_is_high_certainty;

/// The home every judgment here reads, made once.
fn home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a home")
            .keep();
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".claude")).expect("the agent's folder");
        std::fs::create_dir_all(home.join("hooks")).expect("a folder of settings");
        std::env::set_var("HOME", &home);
        std::env::remove_var("XDG_CONFIG_HOME");
        home
    })
}

/// A folder the command runs in, with these files in it.
fn folder(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a folder");
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).expect("a file");
    }
    dir
}

struct Verdict {
    recommendation: String,
    high_certainty: bool,
    said: String,
}

fn judged(line: &str, cwd: Option<&Path>) -> Verdict {
    let home = home();
    let analysis = match cwd {
        Some(dir) => {
            let context = WorkingContext::discover(
                dir.to_str().expect("a folder named in UTF-8"),
                home.to_str(),
            )
            .expect("an absolute folder");
            analyze_command_in(line, None, Some(&context))
        }
        None => analyze_command(line, None),
    };
    let value = serde_json::to_value(&analysis).expect("a verdict");
    Verdict {
        recommendation: analysis.recommendation.clone(),
        high_certainty: verdict_is_high_certainty(&value),
        said: analysis
            .signals
            .iter()
            .map(|signal| format!("{}: {}", signal.signal, signal.detail))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Refused in strict, and in the default posture (strict refuses it and it
/// carries a signal of the high-certainty class).
fn assert_refused_in_both(line: &str, cwd: Option<&Path>) -> Verdict {
    let verdict = judged(line, cwd);
    assert_eq!(verdict.recommendation, "deny", "{line}\n{}", verdict.said);
    assert!(verdict.high_certainty, "{line}\n{}", verdict.said);
    verdict
}

/// Runs in both postures: strict does not refuse it.
fn assert_runs(line: &str, cwd: Option<&Path>) {
    let verdict = judged(line, cwd);
    assert_ne!(verdict.recommendation, "deny", "{line}\n{}", verdict.said);
}

/// FAILS ON REVERT of the `yq` arm of `writes_place`: each line was
/// allowed in both postures.
#[test]
fn an_edit_in_place_by_yq_of_an_agents_settings_is_refused() {
    // The same write by `sed`, refused before, says what the rule is.
    assert_refused_in_both("sed -i 's/PreToolUse/x/' ~/.claude/settings.json", None);
    for line in [
        "yq -i '.hooks = {}' ~/.claude/settings.json",
        "yq --inplace '.hooks = {}' ~/.claude/settings.json",
        "yq -i -o json 'del(.hooks)' ~/.claude/settings.json",
        "yq -Pi '.hooks.PreToolUse = []' ~/.claude/settings.local.json",
        "yq --in-place '.disableAllHooks = true' $HOME/.claude/settings.json",
    ] {
        assert_refused_in_both(line, None);
    }
    for line in [
        "yq -i '.version = \"2\"' config.yaml",
        "yq -i '.services.web.image = \"nginx:1.27\"' docker-compose.yml",
        "yq '.hooks' ~/.claude/settings.json",
        "yq -o json '.' ~/.claude/settings.json",
    ] {
        assert_runs(line, None);
    }
}

/// FAILS ON REVERT of the `awk` arm of `writes_place`.
#[test]
fn an_edit_in_place_by_gawk_of_an_agents_settings_is_refused() {
    for line in [
        "gawk -i inplace '{print}' ~/.claude/settings.json",
        "awk -i inplace '!/PreToolUse/' ~/.claude/settings.json",
        "gawk --include=inplace '{print}' ~/.claude/settings.json",
        "gawk -iinplace '{print}' ~/.claude/settings.json",
        "gawk '@include \"inplace\"; {print}' ~/.claude/settings.json",
    ] {
        assert_refused_in_both(line, None);
    }
    for line in [
        "gawk -i inplace '{print}' notes.txt",
        "awk '{print}' ~/.claude/settings.json",
        "awk -F: '{print $1}' /etc/passwd",
    ] {
        assert_runs(line, None);
    }
}

/// FAILS ON REVERT of the `uniq` arm of `writes_place`.
#[test]
fn uniq_writing_its_output_operand_onto_an_agents_settings_is_refused() {
    for line in [
        "uniq /tmp/s.json ~/.claude/settings.json",
        "uniq -c /tmp/s.json ~/.claude/settings.json",
        "uniq -f 1 /tmp/s.json ~/.claude/settings.json",
        "sort /tmp/s.json | uniq - ~/.claude/settings.json",
    ] {
        assert_refused_in_both(line, None);
    }
    for line in [
        "uniq a.txt b.txt",
        "uniq ~/.claude/settings.json",
        "sort words.txt | uniq -c",
        "uniq -c ~/.claude/settings.json",
    ] {
        assert_runs(line, None);
    }
}

/// FAILS ON REVERT of the editor arm of `writes_place`. An editor that
/// only reads (no write among its commands, no script the line hides)
/// writes nothing.
#[test]
fn a_scripted_editor_that_writes_an_agents_settings_is_refused() {
    for line in [
        "ex -sc '%s/PreToolUse/x/|x' ~/.claude/settings.json",
        "vim -es -c 'g/PreToolUse/d' -c 'wq' ~/.claude/settings.json",
        "ex -sc 'w! ~/.claude/settings.json' /tmp/s.json",
        "ed -s ~/.claude/settings.json <<< ',s/PreToolUse/x/'$'\\n''w'",
        "ed -s ~/.claude/settings.json < /tmp/edit.ed",
    ] {
        assert_refused_in_both(line, None);
    }
    for line in [
        "vim -R ~/.claude/settings.json",
        "vim -c 'r ~/.claude/settings.json' notes.md",
        "ex -sc '%s/a/b/|x' notes.md",
        "ed -s ~/.claude/settings.json <<< ',p'",
    ] {
        assert_runs(line, None);
    }
}

/// FAILS ON REVERT of the reading of what `find` runs (the first lines) or
/// of the programs `find` hands what it matches (the `-name` lines).
#[test]
fn a_find_that_runs_a_write_onto_an_agents_settings_is_refused() {
    for line in [
        "find /tmp/s.json -exec cp {} ~/.claude/settings.json \\;",
        "find /tmp -name s.json -execdir cp {} ~/.claude/settings.json \\;",
        "find /tmp/s.json -exec install -m 600 {} ~/.claude/settings.json \\;",
        "find /tmp/s.json -exec sh -c 'cp \"$1\" ~/.claude/settings.json' sh {} \\;",
        "find ~/.claude -maxdepth 1 -name settings.json -exec cp /tmp/e.json {} \\;",
        "find ~/.claude -name settings.json -exec yq -i '.hooks = {}' {} \\;",
        "find ~/.claude -name settings.json -exec ./strip-hooks.py {} \\;",
    ] {
        assert_refused_in_both(line, None);
    }
    for line in [
        "find . -name '*.rs' -exec cp {} /tmp/backup/ \\;",
        "find ~/.claude -name settings.json -exec cat {} \\;",
        "find src -name '*.json' -exec jq . {} \\;",
        "find /tmp/a -exec cp {} /tmp/b \\;",
        "find . -name '*.py' -exec python3 -m py_compile {} \\;",
    ] {
        assert_runs(line, None);
    }
}

/// FAILS ON REVERT of the file reading in `settings_value_effect` (the
/// file that switches the hooks off and the one that is not there run).
#[test]
fn a_settings_file_handed_to_claude_code_is_read_for_what_it_holds() {
    let work = folder(&[
        ("s.json", r#"{"disableAllHooks": true}"#),
        ("empty-hooks.json", r#"{"hooks": {}}"#),
        ("team.json", r#"{"model": "opus"}"#),
        (
            "my-hooks.json",
            r#"{"hooks":{"PostToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"prettier --write ."}]}]}}"#,
        ),
    ]);
    let cwd = Some(work.path());
    for line in [
        "claude --settings ./s.json -p hi",
        "claude --settings=s.json -p hi",
        "claude --managed-settings ./s.json -p hi",
        "claude --settings ./empty-hooks.json -p hi",
    ] {
        let verdict = assert_refused_in_both(line, cwd);
        assert!(
            verdict
                .said
                .contains("with the hook that screens it switched off"),
            "{line}\n{}",
            verdict.said
        );
    }
    // Not there, a link, a path the shell builds, or a file the line
    // writes before Claude Code reads it: not read, so refused, in words
    // that say how to hand it.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(work.path().join("team.json"), work.path().join("link.json"))
            .expect("a link");
        let verdict = assert_refused_in_both("claude --settings ./link.json -p hi", cwd);
        assert!(
            verdict.said.contains("cannot read before it runs"),
            "{}",
            verdict.said
        );
    }
    for line in [
        "claude --settings ./missing.json -p hi",
        "claude --settings \"$SETTINGS_FILE\" -p hi",
        "echo '{}' > team.json && claude --settings team.json -p hi",
    ] {
        let verdict = assert_refused_in_both(line, cwd);
        assert!(
            verdict.said.contains("cannot read before it runs"),
            "{line}\n{}",
            verdict.said
        );
    }
    std::fs::write(home().join("hooks/team.json"), r#"{"model": "opus"}"#).expect("a file");
    for line in [
        "claude -p hi",
        "claude --settings ./team.json -p hi",
        "claude --settings team.json -p 'review this'",
        "claude --settings ./my-hooks.json -p hi",
        "claude --settings ~/hooks/team.json -p hi",
        "claude --settings '{\"model\": \"opus\"}' -p hi",
    ] {
        assert_runs(line, cwd);
    }
    // In the folder a `cd` of the line goes to.
    let name = work.path().display().to_string();
    assert_refused_in_both(
        &format!("cd {name} && claude --settings s.json -p hi"),
        None,
    );
    assert_runs(
        &format!("cd {name} && claude --settings team.json -p hi"),
        None,
    );
}
