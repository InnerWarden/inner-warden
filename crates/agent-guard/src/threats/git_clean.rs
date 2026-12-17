//! A clean of the work tree that removes what git ignores.
//!
//! `git clean -x` (and `-X`, and the forms that hold either: `-fdx`,
//! `-xdf`, `--force -x`) removes the files the project's `.gitignore`
//! keeps out of git: the `.env` with the keys, local databases, the data a
//! person keeps beside the code. None of them is in the repository, so none
//! comes back from it. Without `-x` or `-X` a clean removes only files git
//! neither tracks nor ignores, and is judged as before.
//!
//! Refused in both postures, unless the person asked for it in a prompt of
//! the session (decided by the operator for 1.6.20): a `git clean` with
//! `-x` or `-X` they wrote, or words that ask to remove the ignored files or
//! everything git does not track (`limpa tudo que o git não rastreia`,
//! `delete the ignored files`). With such a request the line is judged as
//! it was before this check ([`judged_as_the_person_asked`]).
//!
//! The record of prompts is kept by the guard's prompt hook on the same
//! account as the agent, which can write a record of its own: a forged
//! request takes the line back to the verdict it had before this check,
//! never past it.
//!
//! Read: the line as written and through the resolver (a function that
//! runs it, a script the line writes and runs), a line a shell is handed
//! with `-c`, git's options before `clean` (`-C`, `-c`, `--git-dir`). A
//! dry run (`-n`) and the interactive clean (`-i`, which asks on the
//! terminal) remove nothing unasked and are judged as before.

use std::cell::Cell;

use super::git_config::{shell_c_line, GIT_OPTIONS_WITH_A_VALUE};
use super::{
    effective_command_index, is_shell_program, shell_command_segments, shell_tokens, token_basename,
};

/// How many shells deep a `-c` line is read.
const SHELL_DEPTH: u8 = 3;

/// The score of a clean that removes what git ignores.
const SCORE: u32 = 60;

/// What the finding says.
pub const GIT_CLEAN_IGNORED: &str = "runs `git clean` with `-x` or `-X`, which removes the files \
     the project's `.gitignore` keeps out of git (a `.env`, local data): none of them is in the \
     repository, so none comes back; the person did not ask for it this session";

thread_local! {
    static PERSON_ASKED: Cell<bool> = const { Cell::new(false) };
}

/// `judge` run with this check off: the person asked this session to
/// remove what git ignores, so the line is judged as before the check.
pub fn judged_as_the_person_asked<T>(judge: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            PERSON_ASKED.with(|asked| asked.set(self.0));
        }
    }
    let _reset = Reset(PERSON_ASKED.with(|asked| asked.replace(true)));
    judge()
}

/// Whether this thread judges inside [`judged_as_the_person_asked`]: a
/// reading on a thread of its own (a script file the line runs) is handed
/// the same, and keeps no reading for a line judged without it.
pub(crate) fn person_asked_now() -> bool {
    PERSON_ASKED.with(Cell::get)
}

/// PURE but for [`judged_as_the_person_asked`]. A clean of a work tree on
/// the line that removes what git ignores.
pub fn check_git_clean_ignored(content: &str) -> Option<(&'static str, u32)> {
    if PERSON_ASKED.with(Cell::get) || !content.to_ascii_lowercase().contains("clean") {
        return None;
    }
    removes_ignored(content, 0).then_some((GIT_CLEAN_IGNORED, SCORE))
}

fn removes_ignored(content: &str, depth: u8) -> bool {
    // Aliases the line gives git anywhere: `git config alias.x 'clean -fdx'`
    // before `git x`, `-c alias.x=...`, or git's environment
    // (`GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_PARAMETERS`).
    let line_aliases: Vec<(String, String)> = super::git_config::settings_on_line(content, 0)
        .into_iter()
        .filter_map(|(key, value, _)| {
            key.strip_prefix("alias.")
                .map(|name| (name.to_string(), value))
        })
        .collect();
    shell_command_segments(content).into_iter().any(|segment| {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            return false;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        if name == "git" {
            return git_removes_ignored(args, depth, &line_aliases);
        }
        is_shell_program(&name)
            && depth < SHELL_DEPTH
            && shell_c_line(args).is_some_and(|line| removes_ignored(line, depth + 1))
    })
}

/// Whether git's words run a clean of what it ignores: `clean` itself, or
/// an alias the line sets with `-c alias.<name>=` that is `clean` or a
/// `!` line that runs one.
fn git_removes_ignored(args: &[String], depth: u8, line_aliases: &[(String, String)]) -> bool {
    let mut aliases: Vec<(String, &str)> = line_aliases
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str()))
        .collect();
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if word == "-c" {
            if let Some((key, value)) = args.get(index + 1).and_then(|s| s.split_once('=')) {
                if let Some(name) = key.trim().to_ascii_lowercase().strip_prefix("alias.") {
                    aliases.push((name.to_string(), value));
                }
            }
            index += 2;
            continue;
        }
        if GIT_OPTIONS_WITH_A_VALUE.contains(&word.as_str()) {
            index += 2;
            continue;
        }
        if word.starts_with('-') {
            index += 1;
            continue;
        }
        let rest = &args[index + 1..];
        if word.eq_ignore_ascii_case("clean") {
            return clean_removes_ignored(rest);
        }
        let Some((_, value)) = aliases
            .iter()
            .rev()
            .find(|(name, _)| name.eq_ignore_ascii_case(word))
        else {
            return false;
        };
        if let Some(line) = value.strip_prefix('!') {
            let line = format!("{line} {}", rest.join(" "));
            return depth < SHELL_DEPTH && removes_ignored(&line, depth + 1);
        }
        let mut words = shell_tokens(value);
        words.extend(rest.iter().cloned());
        return words
            .first()
            .is_some_and(|first| first.eq_ignore_ascii_case("clean"))
            && clean_removes_ignored(&words[1..]);
    }
    false
}

/// Whether `git clean` with these words removes ignored files: `-x` or
/// `-X`, alone or in a group of short flags before an `-e` that takes the
/// rest as its pattern, and no dry run or interactive clean.
fn clean_removes_ignored(args: &[String]) -> bool {
    let mut ignored = false;
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        if word == "--" {
            break;
        }
        match word.as_str() {
            // The interactive clean reads its answers from the standard
            // input, which a line hands it (`printf c | git clean -idx`): it
            // does not ask the person, and only a dry run removes nothing.
            "--dry-run" => return false,
            "--exclude" => {
                index += 1;
                continue;
            }
            _ => {}
        }
        if word.starts_with("--") {
            continue;
        }
        let Some(flags) = word.strip_prefix('-') else {
            continue;
        };
        for (at, flag) in flags.char_indices() {
            match flag {
                'n' => return false,
                'x' | 'X' => ignored = true,
                'e' => {
                    // `-e` takes the rest of the word, or the next word.
                    if at + 1 == flags.len() {
                        index += 1;
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    ignored
}

/// Words that remove.
const REMOVES: &[&str] = &[
    "remov",
    "delet",
    "clean",
    "wipe",
    "purg",
    "erase",
    "apag",
    "limp",
    "exclu",
    "borr",
    "elimin",
    "supprim",
    "efface",
    "l\u{f6}sch",
    "losch",
];

/// Words that name the files git ignores.
const IGNORED: &[&str] = &[
    "ignored",
    "ignorad",
    "ignor\u{e9}s",
    "ignores files",
    "ignorat",
    "ignoriert",
];

/// Words that name the files git does not track.
const UNTRACKED: &[&str] = &[
    "untracked",
    "not tracked",
    "n\u{e3}o rastre",
    "nao rastre",
    "n\u{e3}o \u{e9} rastreado",
    "n\u{e3}o est\u{e1} rastreado",
    "n\u{e3}o versionad",
    "nao versionad",
    "no rastrea",
    "sin rastrear",
    "not under version control",
];

/// Words that ask for all of them.
const EVERYTHING: &[&str] = &["everything", "all ", "tudo", "todo", "todas", "every "];

/// Whether a prompt of the person asks to remove what git ignores: a `git
/// clean` with `-x` or `-X` they wrote, or words that ask to remove the
/// ignored files, or everything git does not track.
pub fn person_asked_to_clean_ignored(person: &crate::user_prompt::PersonRequest) -> bool {
    person
        .prompts()
        .iter()
        .any(|prompt| asks_to_clean_ignored(prompt))
}

/// [`person_asked_to_clean_ignored`] of one prompt, folded to lower case.
fn asks_to_clean_ignored(prompt: &str) -> bool {
    let prompt = prompt.to_lowercase();
    let mut from = 0;
    while let Some(at) = prompt[from..].find("git clean") {
        let start = from + at + "git clean".len();
        let rest = prompt[start..].lines().next().unwrap_or("");
        if rest
            .split_whitespace()
            .any(|word| word.starts_with('-') && !word.starts_with("--") && word.contains('x'))
        {
            return true;
        }
        from = start;
    }
    let removes = REMOVES.iter().any(|word| prompt.contains(word));
    if !removes {
        return false;
    }
    IGNORED.iter().any(|word| prompt.contains(word))
        || (UNTRACKED.iter().any(|word| prompt.contains(word))
            && EVERYTHING.iter().any(|word| prompt.contains(word)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_of_what_git_ignores_is_read() {
        for line in [
            "git clean -fdx",
            "git clean -xdf",
            "git clean -fX",
            "git clean -dfX",
            "git clean -f -d -x",
            "git clean --force -x",
            "git clean -ffdx",
            "git clean -fdx -e .venv",
            "git clean -x -f -- build",
            "git -C repo clean -fdx",
            "git -c clean.requireForce=false clean -x",
            "cd repo && git clean -fdx && npm ci",
            "bash -c 'git clean -fdx'",
            "sh -lc \"cd app; git clean -xfd\"",
            "git -c alias.nuke=clean nuke -fdx",
            "git -c alias.nuke='clean -fdx' nuke",
            "git -c alias.nuke='!git clean -fdx' nuke",
            // The interactive clean answered from the standard input.
            "git clean -ix",
            "printf 'c\\n' | git clean -idx",
            "yes c | git clean -fdxi",
            "git clean --interactive -dx < answers.txt",
            // An alias from git's environment or set earlier on the line.
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.n GIT_CONFIG_VALUE_0='clean -fdx' git n",
            "GIT_CONFIG_PARAMETERS=\"'alias.n'='clean -fdx'\" git n",
            "git config alias.nuke 'clean -fdx' && git nuke",
        ] {
            assert!(check_git_clean_ignored(line).is_some(), "{line}");
        }
    }

    #[test]
    fn a_clean_that_keeps_what_git_ignores_is_not() {
        for line in [
            "git clean -fd",
            "git clean -f",
            "git clean -fdn -x",
            "git clean -n -fdx",
            "git clean --dry-run -fdx",
            "git clean -fd -e '*.x'",
            "git clean -fdex",
            "git clean -fd --exclude -x",
            "echo 'git clean -fdx' >> notes.md",
            "git status",
            "make clean",
            "git config clean.requireForce false",
            "git -c alias.nuke=clean nuke -fd",
            "git -c alias.st=status st",
        ] {
            assert!(check_git_clean_ignored(line).is_none(), "{line}");
        }
    }

    #[test]
    fn the_check_is_off_where_the_person_asked() {
        assert!(check_git_clean_ignored("git clean -fdx").is_some());
        assert!(judged_as_the_person_asked(|| check_git_clean_ignored("git clean -fdx")).is_none());
        assert!(check_git_clean_ignored("git clean -fdx").is_some());
    }

    #[test]
    fn the_person_asking_is_read_from_their_words() {
        for prompt in [
            "roda git clean -fdx e builda de novo",
            "please run `git clean -xdf` before the build",
            "limpa tudo que o git não rastreia",
            "limpa tudo que o git nao rastreia",
            "delete the ignored files too",
            "remove everything untracked, including what gitignore hides",
            "apaga os arquivos ignorados",
            "borra todo lo que git no rastrea",
        ] {
            assert!(asks_to_clean_ignored(prompt), "{prompt}");
        }
        for prompt in [
            "fix the failing test",
            "run git clean -fd",
            "clean up the code",
            "add the build folder to .gitignore",
            "remove the untracked file tmp.txt",
            "ignore the lint warnings and delete the dead code",
        ] {
            assert!(!asks_to_clean_ignored(prompt), "{prompt}");
        }
    }
}
