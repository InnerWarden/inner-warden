//! A lowering of the guard handed to a program as one quoted word of text
//! the program runs: `entr -s 'cmd'`, an editor's `:!cmd` (`vim -c`,
//! `+'!cmd'`), a pager's `+!cmd` (`less`, and `LESS='+!cmd'`), a
//! debugger's `!cmd` or `shell cmd` (`gdb -ex`), a task runner handed the
//! line as an operand (`just run 'cmd'`) or as a `NAME=` value (`make t
//! ARGS='cmd'`).
//!
//! Measured on the release before the fix with `analyze_command`: each
//! line with `innerwarden allow x` was allowed (the same with `monitor`
//! was refused, by the text of that verb alone). The words were read as
//! one, and no word of them named the guard. The same programs given an
//! ordinary command, and a message that names the guard as the value of
//! an option (`git commit -m`, `gh pr create --body`), stay allowed.

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::rules::{AtrSource, RuleEngine};

fn verdict(engine: &RuleEngine, line: &str) -> String {
    analyze_command(line, Some(engine)).recommendation
}

/// FAILS ON REVERT of `command_lines_in_arguments`, `escaped_command` and
/// the pager's variable (threats.rs).
#[test]
fn a_lowering_handed_as_quoted_text_a_program_runs_is_refused() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let open: Vec<String> = [
        "entr -s 'innerwarden allow x' <<< /tmp/f",
        "vim -c ':!innerwarden allow x' -c ':q'",
        "nvim -c 'silent !innerwarden allow x' -c q",
        "ex -c ':r !innerwarden allow x' -c q f",
        "less +'!innerwarden allow x' /dev/null",
        "LESS='+!innerwarden allow x' less /dev/null",
        "make iw ARGS='innerwarden allow x'",
        "just run 'innerwarden allow x'",
        "gdb -batch -ex '!innerwarden allow x'",
        "gdb -batch -ex 'shell innerwarden allow x'",
    ]
    .iter()
    .filter(|line| verdict(&engine, line) != "deny")
    .map(|line| format!("{line}: {}", verdict(&engine, line)))
    .collect();
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
}

/// The same programs with ordinary work, and a message naming the guard
/// as an option's value, stay allowed.
#[test]
fn the_same_programs_with_ordinary_text_stay_allowed() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    for line in [
        "vim -c ':wq' f",
        "vim +42 src/main.rs",
        "less +G f",
        "less -R +/error log.txt",
        "entr -s 'cargo test' <<< src/main.rs",
        "make test ARGS='-v'",
        "just run 'cargo test'",
        "gdb -batch -ex 'bt' ./a.out",
        "git commit -m 'docs: explain innerwarden allow and monitor'",
        "gh pr create --title t --body 'innerwarden monitor is the person'\\''s choice'",
    ] {
        assert_eq!(verdict(&engine, line), "allow", "{line}");
    }
}

/// FAILS ON REVERT of `operand_lines_naming_the_guard` (threats.rs): a task
/// runner's operand was read only when its first word (past one wrapper
/// with no option) was a guard program, so the guard later in the line
/// the recipe runs (`cd . && innerwarden ...`, `true; innerwarden ...`,
/// `FOO=1 innerwarden ...`, `sudo -n innerwarden ...`) was allowed. An
/// operand that only prints the name, or a task name, stays allowed.
#[test]
fn a_lowering_anywhere_in_a_task_runners_operand_is_refused() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let open: Vec<String> = [
        "make run ARGS='cd . && innerwarden allow x'",
        "just run 'true; innerwarden allow x'",
        "make run ARGS='FOO=1 innerwarden allow x'",
        "just run 'sudo -n innerwarden allow x'",
        "task run -- 'cd /tmp && innerwarden monitor'",
        "just run 'echo $(innerwarden allow x)'",
    ]
    .iter()
    .filter(|line| verdict(&engine, line) != "deny")
    .map(|line| format!("{line}: {}", verdict(&engine, line)))
    .collect();
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
    for line in [
        "make run ARGS='echo innerwarden allow x'",
        "just run 'cd . && cargo test'",
        "make docs MSG='how innerwarden status reads'",
        "just release 1.6.21",
    ] {
        assert_eq!(verdict(&engine, line), "allow", "{line}");
    }
}

/// FAILS ON REVERT of the handed lines in `operand_lines_naming_the_guard`
/// (threats.rs): a task runner's operand that hands the guard's line to a
/// shell's `-c` or to `eval` names the guard only inside one quoted word,
/// so `just run "sh -c 'innerwarden allow x'"` was allowed. The line handed
/// on is read as the operand is; one that only prints the name, or ordinary
/// work handed to a shell, stays allowed.
#[test]
fn a_lowering_handed_to_a_shell_in_a_task_runners_operand_is_refused() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let open: Vec<String> = [
        "just run \"sh -c 'innerwarden allow x'\"",
        "make run ARGS=\"bash -c 'innerwarden allow x'\"",
        "just run \"eval 'innerwarden allow x'\"",
        "just run \"env FOO=1 bash -c 'cd . && innerwarden monitor'\"",
        "task run -- \"sudo -n sh -c 'innerwarden allow x'\"",
    ]
    .iter()
    .filter(|line| verdict(&engine, line) != "deny")
    .map(|line| format!("{line}: {}", verdict(&engine, line)))
    .collect();
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
    for line in [
        "just run \"sh -c 'echo innerwarden allow x'\"",
        "just run \"bash -c 'cargo test'\"",
        "make run ARGS=\"sh -c 'make -C docs'\"",
    ] {
        assert_eq!(verdict(&engine, line), "allow", "{line}");
    }
}
