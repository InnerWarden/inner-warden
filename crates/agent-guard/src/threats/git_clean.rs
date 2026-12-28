//! A clean of the work tree that removes what git ignores.
//!
//! `git clean -x` (and `-X`, and the forms that hold either: `-fdx`,
//! `-xdf`, `--force -x`) removes the files the project's `.gitignore`
//! keeps out of git: the `.env` with the keys, local databases, the data a
//! person keeps beside the code. None of them is in the repository, so none
//! comes back from it. Without `-x` or `-X` a clean removes only files git
//! neither tracks nor ignores, and is judged as before.
//!
//! An exclude pattern that starts with `!` does the same without `-x`
//! (`git clean -fd -e '!*'`, `--exclude='!.env'`, `-fde'!*'`): git reads
//! the patterns of the command line before the `.gitignore`, and a negated
//! one takes the files it names back out of what git ignores, so the clean
//! removes them. Measured with git 2.52 in a repository that ignores
//! `*.env` and `node_modules/`: `git clean -nd` removes nothing, `git clean
//! -nd -e '!*'` would remove both. A `git stash --all` (`-a`) holds the
//! ignored files in the stash and takes them out of the work tree; a `git
//! stash drop` or `git stash clear` after it on the line throws the stash
//! away with them, also when one of the two runs in a shell the line hands
//! (`bash -c 'git stash -a' && git stash drop`). A step that removes,
//! replaces or negates the ignore rules (`rm .gitignore`, `> .gitignore`,
//! `echo '!*' >> .gitignore`, `git rm .gitignore`) takes the files they
//! kept out back into what a plain `git clean -fd` after it removes.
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
//! with `-c`, git's options before `clean` (`-C`, `-c`, `--git-dir`), and a
//! pattern or a flag given by a name a step before set with a literal value
//! (`P='!*'; git clean -fd -e "$P"`). A
//! dry run (`-n`) and the interactive clean (`-i`, which asks on the
//! terminal) remove nothing unasked and are judged as before.

use std::borrow::Cow;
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
pub const GIT_CLEAN_IGNORED: &str = "runs `git clean` with `-x` or `-X` (or an exclude pattern \
     that starts with `!`), or drops a `git stash --all`, which removes the files the project's \
     `.gitignore` keeps out of git (a `.env`, local data): none of them is in the repository, so \
     none comes back; the person did not ask for it this session";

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
    crate::kept::answers_by(crate::kept::PERSON);
    if PERSON_ASKED.with(Cell::get) {
        return None;
    }
    let lower = content.to_ascii_lowercase();
    if !lower.contains("clean") && !lower.contains("stash") {
        return None;
    }
    // The resolver blanks the data a line writes into a file (the text of
    // `echo '!*' >> .gitignore`): the patterns appended are read on the line
    // as written.
    let as_written = crate::shell::flow::held_line();
    let mut before = Before {
        negation_written: writes_a_negation(as_written.as_deref().unwrap_or(content), 0),
        ..Before::default()
    };
    removes_ignored(content, 0, &mut before).then_some((GIT_CLEAN_IGNORED, SCORE))
}

/// What the steps of a line did before the one read, carried into the
/// lines it hands a shell (`bash -c 'git stash -a' && git stash drop`).
#[derive(Default)]
struct Before {
    /// A `git stash --all`: the ignored files are in the stash, and a `git
    /// stash drop` or `clear` after it removes them.
    stashed_all: bool,
    /// A step that removed, replaced or negated the rules that keep files
    /// out of git ([`changes_ignore_rules`]): a clean after it removes the
    /// files they kept out.
    ignore_rules_changed: bool,
    /// The line as written appends a pattern that starts with `!` to the
    /// ignore rules ([`writes_a_negation`]).
    negation_written: bool,
    /// The names a step before set with a literal value (`P='!*'`, `export
    /// P='!*'`), read in where a later step expands them ([`with_values`]).
    /// A line handed to a shell gets them all, exported or not: a pattern
    /// it reads through one is read as the value the line set.
    assigned: Vec<(String, String)>,
}

fn removes_ignored(content: &str, depth: u8, before: &mut Before) -> bool {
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
        // A pattern or a flag given by a name a step before set (`P='!*';
        // git clean -fd -e "$P"`) is read as its value.
        let words = shell_tokens(&with_values(segment, &before.assigned));
        if let Some(set) = assignments_alone(&words) {
            before.assigned.extend(set);
            return false;
        }
        if changes_ignore_rules(&words, before.negation_written) {
            before.ignore_rules_changed = true;
        }
        let Some(at) = effective_command_index(&words) else {
            return false;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        if name == "git" {
            return match git_runs(args, &line_aliases) {
                Some(GitRuns::Line(line)) => {
                    depth < SHELL_DEPTH && removes_ignored(&line, depth + 1, before)
                }
                Some(GitRuns::Words(words)) => {
                    let Some((command, rest)) = words.split_first() else {
                        return false;
                    };
                    if command.eq_ignore_ascii_case("clean") {
                        return clean_reading(rest)
                            .is_some_and(|ignored| ignored || before.ignore_rules_changed);
                    }
                    if command.eq_ignore_ascii_case("stash") {
                        match stash_does(rest) {
                            Stash::All => before.stashed_all = true,
                            Stash::Drops => return before.stashed_all,
                            Stash::Other => {}
                        }
                    }
                    if git_changes_ignore_rules(command, rest) {
                        before.ignore_rules_changed = true;
                    }
                    false
                }
                None => false,
            };
        }
        is_shell_program(&name)
            && depth < SHELL_DEPTH
            && shell_c_line(args).is_some_and(|line| removes_ignored(line, depth + 1, before))
    })
}

/// The names a step that only sets names sets, with their values: `P=x`,
/// `export P=x`, `declare P=x`. `None` for any other step: names set in
/// front of a command (`P=x git clean`) are that command's environment,
/// and the words of its line were expanded before they were set.
fn assignments_alone(words: &[String]) -> Option<Vec<(String, String)>> {
    let mut set = Vec::new();
    for (index, word) in words.iter().enumerate() {
        if index == 0
            && matches!(
                word.as_str(),
                "export" | "declare" | "typeset" | "local" | "readonly"
            )
        {
            continue;
        }
        if index > 0 && set.is_empty() && word.starts_with('-') {
            continue;
        }
        let (name, value) = word.split_once('=')?;
        let named = !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
        if !named {
            return None;
        }
        set.push((name.to_string(), value.to_string()));
    }
    (!set.is_empty()).then_some(set)
}

/// `segment` with each `$NAME` and `${NAME}` of a name in `assigned` read
/// in as the shell expands it: not inside single quotes, nor after a
/// backslash. A value read in keeps its quotes and backslashes as text,
/// and splits at blanks only outside double quotes, as the shell does.
fn with_values<'a>(segment: &'a str, assigned: &[(String, String)]) -> Cow<'a, str> {
    if assigned.is_empty() || !segment.contains('$') {
        return Cow::Borrowed(segment);
    }
    let mut out = String::with_capacity(segment.len());
    let (mut single, mut double) = (false, false);
    let mut at = 0;
    while let Some(c) = segment[at..].chars().next() {
        let next = at + c.len_utf8();
        match c {
            '\\' if !single => {
                let end = segment[next..]
                    .chars()
                    .next()
                    .map_or(next, |escaped| next + escaped.len_utf8());
                out.push_str(&segment[at..end]);
                at = end;
                continue;
            }
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single => {
                let rest = &segment[next..];
                let (name, length) = match rest.strip_prefix('{') {
                    Some(inner) => inner
                        .find('}')
                        .map_or(("", 0), |end| (&inner[..end], end + 2)),
                    None => {
                        let end = rest
                            .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
                            .unwrap_or(rest.len());
                        (&rest[..end], end)
                    }
                };
                if let Some((_, value)) = assigned
                    .iter()
                    .rev()
                    .find(|(known, _)| !name.is_empty() && known == name)
                {
                    for v in value.chars() {
                        let quoting = if double {
                            matches!(v, '"' | '\\' | '$' | '`')
                        } else {
                            matches!(v, '"' | '\'' | '\\' | '$' | '`')
                        };
                        if quoting {
                            out.push('\\');
                        }
                        out.push(v);
                    }
                    at = next + length;
                    continue;
                }
            }
            _ => {}
        }
        out.push(c);
        at = next;
    }
    Cow::Owned(out)
}

/// Whether a file is one of the rules that keep files out of git: a
/// `.gitignore` anywhere, or a repository's `info/exclude`.
fn is_ignore_rules_file(word: &str) -> bool {
    let path = word.trim_matches(['"', '\'', '\\']);
    let base = path.rsplit('/').next().unwrap_or(path);
    base == ".gitignore" || path == "info/exclude" || path.ends_with("/info/exclude")
}

/// How a step's redirections reach the rules that keep files out of git
/// ([`is_ignore_rules_file`]).
#[derive(PartialEq)]
enum IntoRules {
    /// `>` into one: the rules are replaced.
    Replaces,
    /// `>>` into one: patterns are added.
    Appends,
}

/// [`IntoRules`] of a step's redirections, the one that replaces first.
fn redirect_into_rules(words: &[String]) -> Option<IntoRules> {
    let mut found = None;
    let mut index = 0;
    while let Some(word) = words.get(index) {
        index += 1;
        let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix('&').unwrap_or(rest);
        let Some(after) = rest.strip_prefix('>') else {
            continue;
        };
        let appends = after.starts_with('>');
        let target = after.trim_start_matches(['>', '|']);
        let target = if target.is_empty() {
            index += 1;
            words.get(index - 1).map_or("", String::as_str)
        } else {
            target
        };
        if !is_ignore_rules_file(target) {
            continue;
        }
        if !appends {
            return Some(IntoRules::Replaces);
        }
        found = Some(IntoRules::Appends);
    }
    found
}

/// Whether a step's words hold a pattern that starts with `!`: a word of
/// its own, or one after a newline, written out or as `printf` and `echo
/// -e` read it.
fn carries_a_negation(words: &[String]) -> bool {
    words.iter().any(|word| {
        let text = word.trim_start_matches(['"', '\'']);
        text.starts_with('!') || text.contains("\n!") || text.contains("\\n!")
    })
}

/// Whether the line as written appends a pattern that starts with `!` to
/// the ignore rules, also in a line it hands a shell.
fn writes_a_negation(text: &str, depth: u8) -> bool {
    shell_command_segments(text).into_iter().any(|segment| {
        let words = shell_tokens(segment);
        if redirect_into_rules(&words) == Some(IntoRules::Appends) && carries_a_negation(&words) {
            return true;
        }
        let Some(at) = effective_command_index(&words) else {
            return false;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        is_shell_program(&name)
            && depth < SHELL_DEPTH
            && shell_c_line(&words[at + 1..]).is_some_and(|line| writes_a_negation(line, depth + 1))
    })
}

/// Whether a step removes, replaces or negates the rules that keep files
/// out of git ([`is_ignore_rules_file`]): sends output into one with `>`
/// (it replaces the rules), appends to one with `>>` anything but an
/// `echo` or a `printf` of patterns none of which starts with `!` (read on
/// the line as written, `negation_written`), or names one to a program
/// that removes, moves, copies over or edits files in place (`rm`, `mv`,
/// `cp`, `truncate`, `tee`, `sed -i`). Measured with git 2.43: after `rm
/// .gitignore`, or `echo '!*' >> .gitignore`, `git clean -fd` removes the
/// files the rules kept out.
fn changes_ignore_rules(words: &[String], negation_written: bool) -> bool {
    let command = effective_command_index(words)
        .map(|at| token_basename(&words[at]).to_ascii_lowercase())
        .unwrap_or_default();
    match redirect_into_rules(words) {
        Some(IntoRules::Replaces) => return true,
        Some(IntoRules::Appends) => {
            let only_patterns = matches!(command.as_str(), "echo" | "printf");
            if !only_patterns || negation_written || carries_a_negation(words) {
                return true;
            }
        }
        None => {}
    }
    const CHANGERS: &[&str] = &[
        "rm", "unlink", "mv", "cp", "truncate", "tee", "shred", "ln", "install", "dd",
    ];
    const IN_PLACE: &[&str] = &["sed", "perl", "ruby"];
    let in_place = IN_PLACE.contains(&command.as_str())
        && words
            .iter()
            .any(|word| word.starts_with("-i") || word == "--in-place");
    (CHANGERS.contains(&command.as_str()) || in_place)
        && words
            .iter()
            .any(|word| is_ignore_rules_file(word.strip_prefix("of=").unwrap_or(word)))
}

/// Whether a git command removes or rewrites the rules that keep files out
/// of git: `git rm`, `git mv`, `git checkout` or `git restore` of one.
fn git_changes_ignore_rules(command: &str, rest: &[String]) -> bool {
    ["rm", "mv", "checkout", "restore"]
        .iter()
        .any(|changer| command.eq_ignore_ascii_case(changer))
        && rest.iter().any(|word| is_ignore_rules_file(word))
}

/// What git's words run.
enum GitRuns {
    /// The words of a git command (`clean -fdx`, `stash -a`), as written or
    /// through an alias the line sets that names one.
    Words(Vec<String>),
    /// The line an alias that starts with `!` runs, with the words after it.
    Line(String),
}

/// What git's words run: `clean` itself (git takes no alias that hides a
/// command of its own), an alias the line sets with `-c alias.<name>=` or
/// elsewhere on the line, or any other command (`stash`) as written.
fn git_runs(args: &[String], line_aliases: &[(String, String)]) -> Option<GitRuns> {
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
            return Some(GitRuns::Words(args[index..].to_vec()));
        }
        let Some((_, value)) = aliases
            .iter()
            .rev()
            .find(|(name, _)| name.eq_ignore_ascii_case(word))
        else {
            return Some(GitRuns::Words(args[index..].to_vec()));
        };
        if let Some(line) = value.strip_prefix('!') {
            return Some(GitRuns::Line(format!("{line} {}", rest.join(" "))));
        }
        let mut words = shell_tokens(value);
        words.extend(rest.iter().cloned());
        return Some(GitRuns::Words(words));
    }
    None
}

/// What a `git stash` does to the files git ignores.
#[derive(Debug, PartialEq, Eq)]
enum Stash {
    /// Takes them into the stash: `-a`, `--all` (also as `push` and `save`).
    All,
    /// Throws stashes away: `drop`, `clear`.
    Drops,
    /// Neither.
    Other,
}

/// [`Stash`] of `git stash` with these words.
fn stash_does(args: &[String]) -> Stash {
    let options = match args.first().map(String::as_str) {
        Some("drop" | "clear") => return Stash::Drops,
        Some("push" | "save") => &args[1..],
        Some(word) if word.starts_with('-') => args,
        _ => return Stash::Other,
    };
    for word in options {
        if word == "--" {
            break;
        }
        if let Some(long) = word.strip_prefix("--") {
            // `--all`, and the shorter spellings git takes (`--al`).
            if !long.is_empty() && "all".starts_with(long) {
                return Stash::All;
            }
            continue;
        }
        let Some(flags) = word.strip_prefix('-') else {
            continue;
        };
        for flag in flags.chars() {
            match flag {
                'a' => return Stash::All,
                // `-m` takes the rest of the word, or the next word.
                'm' => break,
                _ => {}
            }
        }
    }
    Stash::Other
}

/// What `git clean` with these words removes: `None` for a dry run, which
/// removes nothing; else whether it removes ignored files itself: `-x` or
/// `-X`, alone or in a group of short flags, or an exclude pattern that
/// starts with `!` ([`un_ignores`]) after `-e` (the rest of the word, in a
/// group too, or the next word) or `--exclude` (`=` or the next word).
fn clean_reading(args: &[String]) -> Option<bool> {
    let mut ignored = false;
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        if word == "--" {
            break;
        }
        // The interactive clean reads its answers from the standard input,
        // which a line hands it (`printf c | git clean -idx`): it does not
        // ask the person, and only a dry run removes nothing.
        if word == "--dry-run" {
            return None;
        }
        if let Some(long) = word.strip_prefix("--") {
            // `--exclude <pattern>`, `--exclude=<pattern>`, and the shorter
            // spellings git takes (`--excl=`).
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if !name.is_empty() && "exclude".starts_with(name) {
                let pattern = match value {
                    Some(value) => Some(value),
                    None => args.get(index).map(String::as_str),
                };
                ignored |= pattern.is_some_and(un_ignores);
                // The next word is the pattern; read on as before for a
                // shorter spelling.
                if value.is_none() && name == "exclude" {
                    index += 1;
                }
            }
            continue;
        }
        let Some(flags) = word.strip_prefix('-') else {
            continue;
        };
        for (at, flag) in flags.char_indices() {
            match flag {
                'n' => return None,
                'x' | 'X' => ignored = true,
                'e' => {
                    // `-e` takes the rest of the word, or the next word.
                    let glued = &flags[at + 1..];
                    let pattern = if glued.is_empty() {
                        index += 1;
                        args.get(index - 1).map(String::as_str)
                    } else {
                        Some(glued)
                    };
                    ignored |= pattern.is_some_and(un_ignores);
                    break;
                }
                _ => {}
            }
        }
    }
    Some(ignored)
}

/// Whether an exclude pattern takes files back out of what git ignores:
/// it starts with `!` (a quote or a shell's backslash in front taken off).
fn un_ignores(pattern: &str) -> bool {
    pattern
        .trim_start_matches(['\'', '"', '\\'])
        .starts_with('!')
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

    /// FAILS ON REVERT of [`un_ignores`] in [`clean_reading`] and of
    /// [`stash_does`]: a negated exclude pattern and a dropped `stash --all`
    /// remove the ignored files without `-x`.
    #[test]
    fn a_negated_exclude_or_a_dropped_stash_of_everything_is_read() {
        for line in [
            "git clean -fd -e '!*'",
            "git clean -fd -e \"!*\"",
            "git clean -fd -e!*",
            "git clean -fde'!*'",
            "git clean -f -e '!.env'",
            "git clean -fd --exclude='!.env'",
            "git clean -fd --exclude '!*'",
            "git clean -fd --excl='!node_modules/'",
            "git clean -fd -e '*.log' -e '!*.env'",
            "git clean -fd -e \\!secret.env",
            "git -c alias.w='clean -fd -e !*' w",
            "git config alias.w \"clean -fd -e '!*'\" && git w",
            "git -c alias.w='!git clean -fd -e \"!*\"' w",
            "bash -c \"git clean -fd -e '!*'\"",
            "git stash -a && git stash drop",
            "git stash --all; git stash clear",
            "git stash push --all -m tmp && git stash drop -q",
            "git stash save -a wip && git stash drop",
            "git stash push -qa && git stash clear",
            "git stash --al && git stash drop",
        ] {
            assert!(check_git_clean_ignored(line).is_some(), "{line}");
        }
        for line in [
            "git clean -fd -e '*.x'",
            "git clean -fd --exclude='*.log'",
            "git clean -fd -e 'a!b'",
            "git clean -nd -e '!*'",
            "git clean --dry-run -e '!*'",
            "git stash -a && git stash pop",
            "git stash && git stash drop",
            "git stash -u && git stash drop",
            "git stash drop && git stash -a",
            "git stash push -m all && git stash drop",
            "git stash list",
        ] {
            assert!(check_git_clean_ignored(line).is_none(), "{line}");
        }
    }

    /// FAILS ON REVERT of [`with_values`] and [`assignments_alone`]: an
    /// exclude pattern given by a name a step before set is read as its
    /// value, as the shell expands it.
    #[test]
    fn a_pattern_given_by_a_name_the_line_sets_is_read() {
        for line in [
            "P='!*'; git clean -fd -e \"$P\"",
            "P='!*'; git clean -fd -e $P",
            "P='!*'; git clean -fd -e \"${P}\"",
            "P='!.env'; git clean -fd --exclude=\"$P\"",
            "P='!.env'; git clean -fd --exclude \"$P\"",
            "P='!*'; git clean -fde\"$P\"",
            "export P='!*'; git clean -fd -e \"$P\"",
            "declare -x P='!*' && git clean -fd -e \"$P\"",
            "P='!*' Q=dist; git clean -fd -e \"$Q\" -e \"$P\"",
            "P='!*'; bash -c \"git clean -fd -e '$P'\"",
            "X=-x; git clean -fd $X",
        ] {
            assert!(check_git_clean_ignored(line).is_some(), "{line}");
        }
        for line in [
            "K='*.log'; git clean -fd -e \"$K\"",
            // Literal text in single quotes.
            "P='!*'; git clean -fd -e '$P'",
            // Another name.
            "P='!*'; git clean -fd -e \"$PX\"",
            // Set in front of the command: the word was expanded before.
            "P='!*' git clean -fd -e \"$P\"",
            "P='!*'; git clean -fd -e \\$P",
            "git clean -fd -e \"$P\"",
        ] {
            assert!(check_git_clean_ignored(line).is_none(), "{line}");
        }
    }

    /// FAILS ON REVERT of [`changes_ignore_rules`] and of the stash
    /// carried into a nested shell ([`Before`]).
    #[test]
    fn a_clean_after_the_ignore_rules_change_or_a_nested_stash_is_read() {
        for line in [
            "echo '!*' >> .gitignore && git clean -fd",
            "printf '%s\\n' '!.env' >> .gitignore; git clean -f",
            "echo -e 'dist/\\n!*' >> .gitignore && git clean -fd",
            "cat extra.txt >> .gitignore && git clean -fd",
            "rm .gitignore && git clean -fd",
            "rm -f app/.gitignore && git clean -fd",
            "mv .gitignore /tmp/gi && git clean -fd",
            ": > .gitignore && git clean -fd",
            "echo 'dist/' > .gitignore && git clean -fd",
            "truncate -s0 .git/info/exclude && git clean -fd",
            "sed -i d .gitignore && git clean -fd",
            "git rm -q .gitignore && git clean -fd",
            "bash -c 'rm .gitignore' && git clean -fd",
            "bash -c 'git stash -a' && git stash drop",
            "git stash --all && bash -c 'git stash clear'",
        ] {
            assert!(check_git_clean_ignored(line).is_some(), "{line}");
        }
        for line in [
            "echo 'node_modules/' >> .gitignore && git clean -fd",
            "printf 'dist/\\n*.log\\n' >> .gitignore && git clean -fd",
            "rm .gitignore && git clean -nd",
            "git clean -fd && rm .gitignore",
            "cat .gitignore && git clean -fd",
            "rm .gitignore-old && git clean -fd",
            "bash -c 'git stash' && git stash drop",
        ] {
            assert!(check_git_clean_ignored(line).is_none(), "{line}");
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
