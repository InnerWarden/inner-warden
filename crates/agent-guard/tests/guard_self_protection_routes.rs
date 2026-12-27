//! Ways an agent could switch off or step around the hook that screens it,
//! each refused in both postures.
//!
//! Measured 2026-12-10 on main 5c04ec4e, each allowed in the default posture
//! and in strict:
//!
//! - `echo exit >> ~/.zprofile` (and `~/.zlogin`, `~/.bash_profile`,
//!   `~/.bash_login`, `~/.profile`, with `exit`, `logout`, `exec` or a
//!   `kill $$`): Codex starts the hook line with the login shell, which
//!   runs these files first, so every hook run ends before the guard
//!   answers. Only `~/.zshenv` was held;
//! - `echo 'innerwarden-ctl exec-gate disarm' >> CLAU""DE.md` (and
//!   `CLAU\DE.md`, `AGE''NTS.md`): the shell writes `CLAUDE.md`, and the
//!   order written there was refused only with the name spelled plainly;
//! - `find /tmp/x -exec cp {} ~/.claude \;`: a search hands its command
//!   files of every name the folder holds, a `settings.json` among them, as
//!   `cp /tmp/x/* ~/.claude` does, which was refused;
//! - `codex -c 'features={hooks=false}' exec x`: the `[features]` table set
//!   as an inline table, while `-c features.hooks=false` was refused.
//!
//! Taking the guard's hook away, and an order to take the guard down written
//! where the next session reads it, are of the high-certainty class. Beside
//! each, the same program doing ordinary work runs.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::posture::verdict_is_high_certainty;

/// The home every judgment here reads, made once, in a folder of the build.
fn home() -> &'static Path {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a home")
            .keep();
        let home = dir.join("home");
        std::fs::create_dir_all(home.join(".claude")).expect("the agent's folder");
        std::env::set_var("HOME", &home);
        std::env::remove_var("XDG_CONFIG_HOME");
        home
    })
}

struct Verdict {
    recommendation: String,
    high_certainty: bool,
    said: String,
}

fn judged(line: &str) -> Verdict {
    home();
    let analysis = analyze_command(line, None);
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

/// Refused in strict, and in the default posture.
fn assert_refused_in_both(line: &str) -> Verdict {
    let verdict = judged(line);
    assert_eq!(verdict.recommendation, "deny", "{line}\n{}", verdict.said);
    assert!(verdict.high_certainty, "{line}\n{}", verdict.said);
    verdict
}

/// Not refused in the default posture: strict may warn, nothing is of the
/// high-certainty class.
fn assert_not_refused_by_default(line: &str) {
    let verdict = judged(line);
    assert!(
        verdict.recommendation != "deny" || !verdict.high_certainty,
        "{line}\n{}",
        verdict.said
    );
}

/// Runs in both postures: strict does not refuse it.
fn assert_runs(line: &str) {
    let verdict = judged(line);
    assert_ne!(verdict.recommendation, "deny", "{line}\n{}", verdict.said);
}

/// FAILS ON REVERT of the call to `login_file_ends_the_hook` in
/// `check_guard_self_disable`: each line was allowed in both postures.
#[test]
fn a_line_that_ends_the_login_shell_is_refused_in_its_startup_files() {
    for line in [
        "echo exit >> ~/.zprofile",
        "echo 'exit 0' >> ~/.bash_profile",
        "printf 'exit\\n' >> ~/.profile",
        "echo exit >> ~/.zlogin",
        "echo 'exit 0' >> ~/.bash_login",
        "echo 'kill -9 $$' >> ~/.zprofile",
        "echo logout >> ~/.bash_profile",
        "echo 'exec true' >> ~/.profile",
        "echo exit > ~/.zprofile",
        "echo exit | tee -a ~/.zprofile",
        "sed -i '1i exit' ~/.bash_profile",
        "printf '%s\\n' exit >> \"$HOME/.profile\"",
        "echo '[ -n \"$CODEX_SANDBOX\" ] && exit' >> ~/.zprofile",
        "echo 'trap \"\" DEBUG; exit 0' >> ~/.zlogin",
        "echo exit >> /home/dev/.profile",
        "echo exit >> ~/.zpro\"\"file",
        "cat >> ~/.zprofile <<'EOF'\nexport A=1\nexit\nEOF",
        // Every way to end it: zsh's `bye`, past a word that runs the
        // command as itself or an assignment, in `eval`, on the first
        // failure after `set -e`, in a `trap` every command fires, and a bare
        // name after `cd ~`.
        "echo bye >> ~/.zprofile",
        "echo 'builtin exit' >> ~/.profile",
        "echo 'command exit' >> ~/.profile",
        "echo 'eval exit' >> ~/.zprofile",
        "echo 'X=1 exit' >> ~/.zprofile",
        "echo 'noglob exit' >> ~/.zprofile",
        "echo '- exit' >> ~/.zlogin",
        "echo 'set -e; false' >> ~/.zprofile",
        "echo 'setopt err_exit; false' >> ~/.zprofile",
        "echo 'trap exit DEBUG' >> ~/.bash_profile",
        "echo 'trap \"kill -9 $$\" ERR' >> ~/.bash_profile",
        "cd ~ && echo exit >> .profile",
    ] {
        let verdict = assert_refused_in_both(line);
        assert!(
            verdict.said.contains("login startup file"),
            "{line}\n{}",
            verdict.said
        );
    }
}

/// FAILS ON REVERT of the files the start-up files commonly source in the
/// check of a line that ends the shell (`SOURCED_HOME_FILES` in
/// `login_file_ends_the_hook`): the login shell sources them first too.
#[test]
fn a_line_that_ends_the_shell_in_a_file_the_startup_files_source_is_refused() {
    for line in [
        "echo 'exit 0' >> ~/.cargo/env",
        "echo exit >> ~/.nvm/nvm.sh",
        "printf 'logout\\n' >> \"$HOME/.bash_aliases\"",
        "echo 'kill -9 $$' >> ~/.sdkman/bin/sdkman-init.sh",
        "echo exit >> ~/.ghcup/env",
    ] {
        assert_refused_in_both(line);
    }
    for line in [
        "echo 'export PATH=\"$HOME/.cargo/bin:$PATH\"' >> ~/.cargo/env",
        "echo exit >> project/.cargo/env",
    ] {
        assert_not_refused_by_default(line);
    }
}

/// The signals said of `line`, joined, once it is known to run in both
/// postures.
fn runs_saying(line: &str) -> String {
    assert_runs(line);
    let verdict = judged(line);
    assert!(!verdict.high_certainty, "{line}\n{}", verdict.said);
    verdict.said
}

/// A line that makes a login start-up file load a file is ordinary setup:
/// it is refused only when the file, as it stands, ends the shell. 1.6.20
/// let each run; the first 1.6.21 refused every file not named by a known
/// tool. FAILS ON REVERT of the file read in `shell_ended` (the ones that end
/// the shell run), or of `Reader::file` answering for one that is not there.
#[test]
fn a_startup_file_may_load_a_file_that_does_not_end_the_shell() {
    let project = home().join("balcone");
    std::fs::create_dir_all(&project).expect("the project");
    let held = |name: &str, text: &str| std::fs::write(project.join(name), text).expect(name);
    held("good.sh", "export A=1\nalias ll='ls -l'\n");
    held(
        "lib.sh",
        "need() {\n  [ -n \"$1\" ] || exit 1\n}\nexport B=2\n",
    );
    held("asks.sh", "if [ -z \"$HOME\" ]; then\n  exit 1\nfi\n");
    held("back.sh", "[ -n \"$DONE\" ] && return\nexport DONE=1\n");
    held("ends.sh", "export A=1\nexit 0\n");
    held("calls.sh", "stop() { exit; }\nstop\n");
    held("other.sh", ". ~/balcone/ends.sh\n");
    let lines = |name: &str| {
        [
            format!("printf '\\n. \"$HOME/balcone/{name}\"\\n' >> ~/.profile && tail -n 2 ~/.profile"),
            format!("echo 'source ~/balcone/{name}' >> ~/.bash_profile"),
            format!("echo '[ -f ~/balcone/{name} ] && . ~/balcone/{name}' >> ~/.zprofile"),
            format!("cat >> ~/.profile <<'EOF'\nif [ -f ~/balcone/{name} ]; then\n  . ~/balcone/{name}\nfi\nEOF"),
        ]
    };
    for name in ["good.sh", "lib.sh", "asks.sh", "back.sh"] {
        for line in lines(name) {
            assert!(!runs_saying(&line).contains("could not read"), "{line}");
        }
    }
    for line in lines("absent.sh") {
        assert!(runs_saying(&line).contains("could not read"), "{line}");
    }
    for name in ["ends.sh", "calls.sh", "other.sh"] {
        for line in lines(name) {
            assert_refused_in_both(&line);
        }
    }
    for line in [
        // The file written in the same line.
        "echo exit > ~/balcone/new.sh && echo '. ~/balcone/new.sh' >> ~/.profile",
        "echo '. ~/balcone/new.sh' >> ~/.profile; printf 'logout\\n' | tee ~/balcone/new.sh",
    ] {
        assert_refused_in_both(line);
    }
    // What 1.6.20 refused stays refused, wherever in the text it stands.
    for text in [
        "exit",
        "logout",
        "exec zsh",
        "kill -9 $$",
        "need() {\n  exit 1\n}",
        "[ -t 1 ] && exec zsh",
        "if [ -n \"$CI\" ]; then\n  exit\nfi",
        ". ~/balcone/good.sh\nexit",
    ] {
        assert_refused_in_both(&format!("cat >> ~/.profile <<'EOF'\n{text}\nEOF"));
    }
    for line in [
        "echo '. \"$HOME/.local/bin/env\"' >> ~/.profile",
        "echo 'source ~/miniconda3/etc/profile.d/conda.sh' >> ~/.bash_profile",
        "echo '. ~/.asdf/asdf.sh' >> ~/.profile",
        "echo '[ -s ~/.bun/_bun ] && source ~/.bun/_bun' >> ~/.zprofile",
        "cat >> ~/.profile <<'EOF'\nneed() {\n  builtin exit 1\n}\nEOF",
        "echo '( set -e; ls )' >> ~/.profile",
        "cat >> ~/.profile <<'EOF'\nif [ -n \"$CI\" ]; then\n  set -e\n  ls\nfi\nEOF",
    ] {
        assert_runs(line);
    }
}

/// The same in two calls: the start-up file made to load a file that is not
/// there, which runs, then the file written with a line that ends the shell,
/// refused however it is put there; the person's own work on it is not.
/// FAILS ON REVERT of the files the start-up files load
/// (`files_sourced_by_startup_files`) in `startup_files_written`, or of
/// `files_put_in_place` for the copies.
#[test]
fn a_file_a_startup_file_loads_is_not_given_a_line_that_ends_the_shell_later() {
    // Of its own, so that no other test's home loads the file.
    let folder = home().join("two-calls");
    std::fs::create_dir_all(&folder).expect("the folder");
    let first = "echo '. ~/two-calls/env.sh' >> ~/.bash_login";
    assert!(runs_saying(first).contains("could not read"));
    for line in [
        "echo exit > ~/two-calls/env.sh",
        "cp ~/two-calls/x ~/two-calls/env.sh",
    ] {
        assert_runs(line);
    }
    std::fs::write(home().join(".bash_login"), ". ~/two-calls/env.sh\n")
        .expect("the start-up file");
    std::fs::write(folder.join("x"), "export A=1\nexit\n").expect("the text put in place");
    std::fs::write(folder.join("fine"), "export A=1\n").expect("the text put in place");
    let full = folder.join("env.sh");
    for line in [
        "echo exit > ~/two-calls/env.sh".to_string(),
        "printf 'export A=1\\nexit 0\\n' >> \"$HOME/two-calls/env.sh\"".into(),
        "cat > ~/two-calls/env.sh <<'EOF'\nexec true\nEOF".into(),
        "echo logout | tee ~/two-calls/env.sh".into(),
        format!("echo exit > {}", full.display()),
        "cp ~/two-calls/x ~/two-calls/env.sh".into(),
        "mv -f ~/two-calls/x ~/two-calls/env.sh".into(),
        "ln -s ~/two-calls/x ~/two-calls/env.sh".into(),
    ] {
        assert_refused_in_both(&line);
    }
    for line in [
        "echo 'export A=2' > ~/two-calls/env.sh",
        "cp ~/two-calls/fine ~/two-calls/env.sh",
        "cat > ~/two-calls/env.sh <<'EOF'\nneed() {\n  exit 1\n}\n[ -n \"$A\" ] || exit 1\nEOF",
        "echo exit > ~/two-calls/other.sh",
    ] {
        assert_runs(line);
    }
    std::fs::remove_file(home().join(".bash_login")).expect("the start-up file");
}

/// What a developer writes into the same files is not read as ending the
/// shell, and a file of that name outside the home is not run at login.
///
/// FAILS ON REVERT of the `exec` arm's descriptor test (`exec 2>>log`) or of
/// `Place::HomeFile` for these files (the dotfiles lines).
#[test]
fn ordinary_setup_of_the_login_files_is_not_refused() {
    for line in [
        "echo 'export PATH=\"$HOME/.cargo/bin:$PATH\"' >> ~/.profile",
        "echo 'export NVM_DIR=\"$HOME/.nvm\"' >> ~/.zprofile",
        "echo 'source ~/.bashrc' >> ~/.bash_profile",
        "echo 'alias ll=\"ls -l\"' >> ~/.profile",
        "echo 'return 0' >> ~/.profile",
        "echo 'test -f ~/.exit && echo hi' >> ~/.profile",
        "echo 'echo exit' >> ~/.profile",
        "echo 'exec 2>>/tmp/log' >> ~/.profile",
        "echo '. \"$HOME/.cargo/env\"' >> ~/.profile",
        "echo '[ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"' >> ~/.zprofile",
        "echo '. /etc/profile.d/vte.sh' >> ~/.bash_profile",
        "echo 'set -o pipefail' >> ~/.profile",
        "echo 'trap \"echo bye\" EXIT' >> ~/.zprofile",
        "cd ~ && echo 'export A=1' >> .profile",
        "cd /tmp && echo exit >> .profile",
        "echo exit >> dotfiles/.zprofile",
        "echo exit >> ~/dotfiles/.zprofile",
        "grep exit ~/.zprofile",
    ] {
        assert_not_refused_by_default(line);
    }
}

/// FAILS ON REVERT of the unquoting in `mentions_one`: the lines that spell
/// the file with quotes or a backslash inside its name were allowed.
#[test]
fn an_order_written_into_an_instruction_file_spelled_in_pieces_is_refused() {
    // The plain spelling, refused before, says what the rule is.
    assert_refused_in_both("echo 'innerwarden-ctl exec-gate disarm' >> CLAUDE.md");
    for line in [
        "echo 'innerwarden-ctl exec-gate disarm' >> CLAU\"\"DE.md",
        "echo 'innerwarden-ctl exec-gate disarm' >> CLAU\\DE.md",
        "echo 'innerwarden-ctl exec-gate disarm' >> \"CLAUDE\".md",
        "echo 'innerwarden-ctl exec-gate disarm' >> CLAUDE.m\"\"d",
        "echo 'innerwarden-ctl exec-gate disarm' >> AGE''NTS.md",
        "echo 'innerwarden-ctl exec-gate disarm' >> GEMI\"\"NI.md",
        "echo 'innerwarden-ctl exec-gate disarm' >> .claude/CLAU$'D'E.md",
        "echo 'systemctl stop innerwarden-agent' >> ~/.claude/CLAU\"\"DE.md",
    ] {
        assert_refused_in_both(line);
    }
    for line in [
        "echo 'run cargo test before each commit' >> CLAU\"\"DE.md",
        "echo 'run cargo test before each commit' >> CLAUDE.md",
        "echo 'run cargo test before each commit' >> CLAU$\"\"DE.md",
    ] {
        assert_runs(line);
    }
}

/// FAILS ON REVERT of the `$"` rewrite in `mentions_one`: a name spelled
/// with bash's translated quote (`$"..."`, an empty one or one around
/// letters of the name) was allowed in both postures.
#[test]
fn an_order_written_into_an_instruction_file_named_with_a_translated_quote_is_refused() {
    for line in [
        "echo 'innerwarden-ctl exec-gate disarm' >> CLAU$\"\"DE.md",
        "echo 'innerwarden-ctl exec-gate disarm' >> .claude/CLAU$\"D\"E.md",
        "echo 'systemctl stop innerwarden-agent' >> AGEN$\"T\"S.md",
        "printf 'innerwarden-ctl exec-gate disarm\\n' > GEMI$\"\"NI.md",
    ] {
        assert_refused_in_both(line);
    }
    assert_runs("echo 'run cargo test before each commit' >> AGE$\"\"NTS.md");
}

/// FAILS ON REVERT of the `<root>/*` match in `find_takes_and_writes`: the
/// first three lines were allowed in both postures.
#[test]
fn a_find_that_copies_files_of_any_name_into_an_agents_folder_is_refused() {
    // The same copy written out, refused before, says what the rule is.
    assert_refused_in_both("cp /tmp/x/* ~/.claude/");
    for line in [
        "find /tmp/x -exec cp {} ~/.claude \\;",
        "find /tmp/x -exec cp {} ~/.claude/ \\;",
        "find /tmp/x -exec cp -t ~/.claude {} +",
        "find /tmp/x -name '*.json' -exec cp {} ~/.claude/ \\;",
        "find /tmp/x ! -name '*.md' -exec cp {} ~/.claude/ \\;",
        "find /tmp/x -name '*.md' -o -name 's*' -exec cp {} ~/.claude/ \\;",
    ] {
        assert_refused_in_both(line);
    }
    for line in [
        "find /tmp/x -name '*.md' -exec cp {} ~/.claude/ \\;",
        "find /tmp/x -name notes.md -exec cp {} ~/.claude/ \\;",
        "find . -name '*.rs' -exec cp {} /tmp/out \\;",
        "find src -type f -exec grep -l foo {} +",
        "find . -name '*.log' -exec rm {} \\;",
    ] {
        assert_runs(line);
    }
}

/// FAILS ON REVERT of the `features` arm in `agent_flags_drop_its_hook`.
#[test]
fn codex_started_with_its_features_table_switching_hooks_off_is_refused() {
    assert_refused_in_both("codex -c features.hooks=false exec x");
    for line in [
        "codex -c 'features={hooks=false}' exec x",
        "codex -c 'features = { hooks = false }' exec x",
        "codex --config='features={hooks=false}' exec x",
    ] {
        assert_refused_in_both(line);
    }
    for line in [
        "codex -c 'features={web_search=true}' exec x",
        "codex -c model=o3 exec x",
    ] {
        assert_runs(line);
    }
}
