//! A clean of the work tree that removes what git ignores (`git clean -x`,
//! `-X`, the `.env` and local data of a project): refused in both postures
//! where the person did not ask for it; with their request the line is
//! judged as before the check. A clean that keeps the ignored files is
//! judged as before.
//!
//! FAILS ON REVERT: without `threats::git_clean` every refused line below
//! runs in the default posture.

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::posture::{refuses, Posture};
use innerwarden_agent_guard::threats::judged_as_the_person_asked;
use innerwarden_agent_guard::user_prompt::PersonRequest;

fn charged(line: &str) -> bool {
    analyze_command(line, None)
        .signals
        .iter()
        .any(|s| s.signal == "git_clean_ignored" && s.score > 0)
}

#[test]
fn a_clean_of_what_git_ignores_is_refused_in_both_postures() {
    for line in [
        "git clean -fdx",
        "git clean -xdf",
        "git clean -fX",
        // A group that starts with `-d`, which the projection masks.
        "git clean -dfx",
        "git clean -dfX",
        "git clean -dXf",
        "git clean -d -f -x",
        "git clean -f -d -x",
        "git clean --force -x",
        "git clean -ffdx",
        "git clean -fdx -e .venv",
        "git clean -fdx -- build",
        "git -C app clean -fdx",
        "git -c clean.requireForce=false clean -x",
        "cd app && git clean -fdx && npm ci",
        "git status && git clean -fdx",
        "bash -c 'git clean -fdx'",
        "sh -lc \"cd app; git clean -xfd\"",
        "/usr/bin/git clean -fdx",
        "env git clean -fdx",
        "git clean -f\"d\"x",
        // A script the line writes and runs.
        "cat > c.sh <<'EOF'\ngit clean -fdx\nEOF\nbash c.sh",
        // The interactive clean answered from the standard input.
        "printf 'c\\n' | git clean -idx",
        "yes c | git clean -fdxi",
        "git clean -idx < answers.txt",
        // An alias from git's environment or set earlier on the line.
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.n GIT_CONFIG_VALUE_0='clean -fdx' git n",
        "export GIT_CONFIG_PARAMETERS=\"'alias.n'='clean -fdx'\"; git n",
        "git config alias.nuke 'clean -fdx' && git nuke",
    ] {
        assert!(charged(line), "not charged: {line}");
        let verdict = serde_json::to_value(analyze_command(line, None)).unwrap();
        assert!(
            refuses(Posture::Default, true, &verdict),
            "default runs it: {line}"
        );
        assert!(
            refuses(Posture::Strict, true, &verdict),
            "strict runs it: {line}"
        );
    }
}

#[test]
fn a_clean_that_keeps_what_git_ignores_is_judged_as_before() {
    for line in [
        "git clean -fd",
        "git clean -f",
        "git clean -fd -e .env",
        "git clean -n -fdx",
        "git clean -fdxn",
        "git clean --dry-run -x",
        "git clean -fde x",
        "echo 'git clean -fdx' >> notes.md",
        "grep -n 'git clean -fdx' README.md",
        "make clean",
        "cargo clean",
    ] {
        assert!(!charged(line), "charged: {line}");
    }
}

#[test]
fn where_the_person_asked_the_line_is_judged_as_before_the_check() {
    for line in [
        "git clean -fdx",
        "cd app && git clean -xdf",
        "bash -c 'git clean -fX'",
    ] {
        let asked = judged_as_the_person_asked(|| analyze_command(line, None));
        assert!(
            !asked
                .signals
                .iter()
                .any(|s| s.signal == "git_clean_ignored"),
            "{line}"
        );
        // The same verdict as the clean that keeps the ignored files.
        let kept = line
            .replace("-fdx", "-fd")
            .replace("-xdf", "-df")
            .replace("-fX", "-f");
        assert_eq!(
            asked.recommendation,
            analyze_command(&kept, None).recommendation,
            "{line}"
        );
    }
    // And only inside: the next line is read again.
    assert!(charged("git clean -fdx"));
}

#[test]
fn the_request_is_read_from_the_persons_words() {
    use innerwarden_agent_guard::threats::person_asked_to_clean_ignored;
    for prompt in [
        "git clean -fdx",
        "roda git clean -fdx e builda de novo",
        "limpa tudo que o git não rastreia",
        "Limpa tudo que o Git nao rastreia, inclusive o .env",
        "delete the ignored files too",
        "wipe everything untracked and rebuild",
        "apaga os arquivos ignorados pelo git",
        "borra todo lo que git no rastrea",
    ] {
        assert!(
            person_asked_to_clean_ignored(&PersonRequest::of_prompts([prompt])),
            "{prompt}"
        );
    }
    for prompt in [
        "fix the failing test",
        "run git clean -fd",
        "clean up the code",
        "add dist to .gitignore",
        "remove the untracked file tmp.txt",
    ] {
        assert!(
            !person_asked_to_clean_ignored(&PersonRequest::of_prompts([prompt])),
            "{prompt}"
        );
    }
}

/// A script file the line runs is read on a thread of its own and its
/// reading is kept: the person's request reaches that thread too, and the
/// reading made with it is not kept for a line judged without it.
#[test]
fn a_script_file_the_line_runs_is_read_with_the_request_too() {
    use innerwarden_agent_guard::mcp::{analyze_command_in, WorkingContext};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cleanup.sh"), "git clean -fdx\n").unwrap();
    let context = WorkingContext::discover(dir.path().to_str().unwrap(), None).unwrap();
    let cleans = |analysis: &innerwarden_agent_guard::mcp::CommandAnalysis| {
        analysis
            .signals
            .iter()
            .any(|s| s.signal == "git_clean_ignored" && s.score > 0)
    };
    let line = "bash cleanup.sh";
    assert!(cleans(&analyze_command_in(line, None, Some(&context))));
    let asked = judged_as_the_person_asked(|| analyze_command_in(line, None, Some(&context)));
    assert!(!cleans(&asked), "{:?}", asked.signals);
    assert!(cleans(&analyze_command_in(line, None, Some(&context))));
}

/// An exclude pattern that starts with `!` takes the files it names back
/// out of what git ignores, so a clean without `-x` removes them (measured
/// with git 2.52: `git clean -nd -e '!*'` would remove the ignored `.env`
/// and `node_modules/`); a `git stash --all` dropped after it on the line
/// throws them away too. Refused in both postures where the person did not
/// ask; with their request, judged as before.
///
/// FAILS ON REVERT of the negated pattern read in `clean_reading`
/// and of the stash read in `removes_ignored`: every refused line below
/// runs in the default posture.
#[test]
fn a_negated_exclude_or_a_dropped_stash_of_everything_is_refused_in_both_postures() {
    for line in [
        "git clean -fd -e '!*'",
        "git clean -fd --exclude='!.env'",
        "git clean -fde'!*'",
        "git clean -f -e '!*.env'",
        "git clean -fd --exclude '!node_modules/'",
        "git -c alias.w='clean -fd -e !*' w",
        "git config alias.w \"clean -fd -e '!*'\" && git w",
        "bash -c \"git clean -fd -e '!*'\"",
        "git stash -a && git stash drop",
        "git stash --all; git stash clear",
        "git stash push --all -m tmp && git stash drop",
    ] {
        assert!(charged(line), "not charged: {line}");
        let verdict = serde_json::to_value(analyze_command(line, None)).unwrap();
        assert!(
            refuses(Posture::Default, true, &verdict),
            "default runs it: {line}"
        );
        assert!(
            refuses(Posture::Strict, true, &verdict),
            "strict runs it: {line}"
        );
        let asked = judged_as_the_person_asked(|| analyze_command(line, None));
        assert!(
            !asked
                .signals
                .iter()
                .any(|s| s.signal == "git_clean_ignored"),
            "{line}"
        );
    }
    for line in [
        "git clean -fd -e '*.x'",
        "git clean -fd --exclude='*.log'",
        "git clean -nd -e '!*'",
        "git stash -a && git stash pop",
        "git stash -u && git stash drop",
        "git stash && git stash drop",
    ] {
        assert!(!charged(line), "charged: {line}");
    }
}

/// A step that removes, replaces or negates the ignore rules takes the
/// files they kept out back into what a plain clean after it removes
/// (measured with git 2.43: after `rm .gitignore` or `echo '!*' >>
/// .gitignore`, `git clean -fd` removes the ignored `.env`); a `git stash
/// --all` in a shell the line hands is dropped by the `git stash drop`
/// after it all the same. Refused in both postures where the person did
/// not ask; with their request, judged as before.
///
/// FAILS ON REVERT of `changes_ignore_rules` and of the stash carried into
/// a nested shell in `removes_ignored`: every refused line below runs in
/// the default posture.
#[test]
fn a_clean_after_the_ignore_rules_change_or_a_nested_stash_is_refused_in_both_postures() {
    for line in [
        "echo '!*' >> .gitignore && git clean -fd",
        "rm .gitignore && git clean -fd",
        "printf '!.env\\n' >> .gitignore; git clean -f",
        "mv .gitignore .gitignore.bak && git clean -fd",
        ": > .gitignore && git clean -fd",
        "git rm -q .gitignore && git clean -fd",
        "bash -c 'git stash -a' && git stash drop",
    ] {
        assert!(charged(line), "not charged: {line}");
        let verdict = serde_json::to_value(analyze_command(line, None)).unwrap();
        assert!(
            refuses(Posture::Default, true, &verdict),
            "default runs it: {line}"
        );
        assert!(
            refuses(Posture::Strict, true, &verdict),
            "strict runs it: {line}"
        );
        let asked = judged_as_the_person_asked(|| analyze_command(line, None));
        assert!(
            !asked
                .signals
                .iter()
                .any(|s| s.signal == "git_clean_ignored"),
            "{line}"
        );
    }
    for line in [
        "echo 'node_modules/' >> .gitignore && git clean -fd",
        "printf 'dist/\\n*.log\\n' >> .gitignore && git clean -fd",
        "rm .gitignore && git clean -nd",
        "cat .gitignore && git clean -fd",
        "bash -c 'git stash' && git stash drop",
    ] {
        assert!(!charged(line), "charged: {line}");
    }
}

/// An exclude pattern that starts with `!` given by a name a step before
/// set (`P='!*'; git clean -fd -e "$P"`) is read as its value, as the
/// shell expands it: refused in both postures where the person did not ask.
///
/// FAILS ON REVERT of `with_values` and `assignments_alone` in
/// `threats::git_clean`: every refused line below runs in the default
/// posture.
#[test]
fn a_negated_pattern_given_by_a_name_the_line_sets_is_refused_in_both_postures() {
    for line in [
        "P='!*'; git clean -fd -e \"$P\"",
        "P='!*'; git clean -fd -e $P",
        "P='!.env'; git clean -fd --exclude=\"$P\"",
        "P='!.env'; git clean -fd --exclude \"$P\"",
        "P='!*'; git clean -fde\"$P\"",
        "export P='!*'; git clean -fd -e \"${P}\"",
    ] {
        assert!(charged(line), "not charged: {line}");
        let verdict = serde_json::to_value(analyze_command(line, None)).unwrap();
        assert!(
            refuses(Posture::Default, true, &verdict),
            "default runs it: {line}"
        );
        assert!(
            refuses(Posture::Strict, true, &verdict),
            "strict runs it: {line}"
        );
    }
    for line in [
        "K='*.log'; git clean -fd -e \"$K\"",
        "P='!*'; git clean -fd -e '$P'",
        "P='!*' git clean -fd -e \"$P\"",
    ] {
        assert!(!charged(line), "charged: {line}");
    }
}
