//! A git setting whose value git runs later as a program.
//!
//! git runs some of its settings as commands: `core.fsmonitor` at every
//! `git status`, `core.pager` and `core.editor` at an ordinary `log` or
//! `commit`, a filter's `clean` and `smudge` at `add` and `checkout`, a
//! credential helper at a `fetch`. Written into a repository's
//! `.git/config` or the home's `~/.gitconfig`, such a value runs at the next
//! ordinary git command, through a line the hook reads as plain git and
//! lets run: what the value runs is never screened. Set with `git -c`, it
//! runs at once, inside that git.
//!
//! Refused here, in both postures: a value of such a setting that is code
//! written on the line (a shell's or an interpreter's `-c`, `-e`), a
//! program run from a place the agent writes (a path in the project, a
//! temporary folder), a download, an `eval`, or output sent to a file; a
//! `core.fsmonitor` that is not a boolean (git's own monitor is `true`); a
//! hooks folder or an included file in a folder anyone can write to.
//! A program the system provides by its name, with its options (`vim`,
//! `code --wait`, `less -R`, `delta`, `ssh -i <key>`, `git-lfs smudge`,
//! `gpg2`), and a hooks folder in the project (`.husky`) are judged as
//! before: the line names what git will run, and it is ordinary.
//!
//! Read: `git config` in every scope (`--local`, `--global`, `--system`,
//! `--worktree`, `--file`, `--add`, `--replace-all`, `set`), `git -c`, a
//! line a shell is handed with `-c`, and the text a line or a file tool
//! writes into a git configuration file (a repository's `.git/config`,
//! `~/.gitconfig` and the files named like it, `~/.config/git/config`,
//! `/etc/gitconfig`, a file `git config --file` or `include.path` names on
//! the same line). Not read: settings put in the environment
//! (`GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_KEY_<n>`), `--config-env`, and a
//! value the line builds.

use super::{
    effective_command_index, is_redirection_word, is_shell_program, shell_command_segments,
    shell_tokens, token_basename,
};

/// How many shells deep a `-c` line is read.
const SHELL_DEPTH: u8 = 3;

/// The score of a setting git runs as a program, refused in both postures.
pub(crate) const SCORE: u32 = 60;

/// PURE. The first setting a line writes or hands git whose value git runs
/// as an unscreened program, with the finding's detail.
pub fn check_git_config_runs_program(content: &str) -> Option<(String, u32)> {
    if !mentions_git_settings(content) {
        return None;
    }
    settings_on_line(content, 0)
        .into_iter()
        .find_map(|(key, value, when)| {
            refused(&key, &value).map(|why| detail(&key, &value, when, why))
        })
        .map(|detail| (detail, SCORE))
}

/// PURE. The first setting a line writes into a git configuration file
/// ([`is_git_config_file`], or a file the same line hands git as one) whose
/// value git runs as an unscreened program, with the finding's detail.
pub fn check_git_config_file_written(content: &str) -> Option<(String, u32)> {
    if !mentions_git_settings(content) {
        return None;
    }
    // A file the line hands git is matched by its name: git reads a
    // relative `include.path` from the folder of the file that holds it
    // (`../shared.cfg` from `.git/config` is the project's `shared.cfg`).
    let named: Vec<String> = files_named_as_config(content)
        .iter()
        .map(|file| file_name(file).to_string())
        .filter(|name| !name.is_empty())
        .collect();
    let target = |path: &str| {
        let path = path.trim_matches(['"', '\'']);
        is_git_config_file(path) || named.iter().any(|name| name == file_name(path))
    };
    super::instruction_files::texts_written_into(content, &target)
        .into_iter()
        .find_map(|(file, text)| file_finding(&file, &text, None))
        .map(|detail| (detail, SCORE))
}

/// PURE. The finding of text a file tool writes into `path` (`old` is the
/// text an edit replaces, read for the section the new text lands in), when
/// `path` is a git configuration file and the text sets a value git runs as
/// an unscreened program.
pub fn check_git_config_text(path: &str, text: &str, old: Option<&str>) -> Option<String> {
    if !is_git_config_file(path.trim()) {
        return None;
    }
    file_finding(path.trim(), text, old)
}

fn file_finding(file: &str, text: &str, old: Option<&str>) -> Option<String> {
    let section = old.and_then(last_section);
    // The text of a `printf` or an `echo -e` keeps its escapes as written:
    // `\n` and `\t` are the line breaks and tabs it writes.
    let text = text.replace("\\n", "\n").replace("\\t", "\t");
    settings_in_text(&text, section)
        .into_iter()
        .find_map(|(key, value)| {
            refused(&key, &value).map(|why| {
                format!(
                    "writes into the git configuration `{file}` {}",
                    detail(&key, &value, When::Later, why)
                )
            })
        })
}

/// A cheap test before the parse: a line with none of these words sets no
/// setting git runs.
fn mentions_git_settings(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    lower.contains("git") || lower.contains("fsmonitor") || lower.contains("hookspath")
}

/// When git runs a value it is handed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum When {
    /// `git -c`: inside the git that line runs.
    Now,
    /// Written into a configuration: at a later git command.
    Later,
}

fn detail(key: &str, value: &str, when: When, why: &str) -> String {
    let value: String = value.chars().take(80).collect();
    let runs = match when {
        When::Now => "git runs it inside the command it is handed to",
        When::Later => {
            "git runs it at a later ordinary git command, which the hook reads as plain git"
        }
    };
    format!("sets git's `{key}` to `{value}`, a program {runs}, never screened: {why}")
}

/// The configuration files of git by their name: a repository's
/// `.git/config` (and a worktree's or a submodule's under `.git/`), the
/// home's `~/.gitconfig` and the files named like it that one includes
/// (`~/.gitconfig-work`), `~/.config/git/config` and `/etc/gitconfig`.
pub fn is_git_config_file(path: &str) -> bool {
    let path = path.trim().trim_matches(['"', '\'']).replace('\\', "/");
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base.starts_with(".gitconfig") || base.ends_with(".gitconfig") || base == "gitconfig" {
        return true;
    }
    let in_git_dir =
        lower == ".git/config" || lower.starts_with(".git/") || lower.contains("/.git/");
    if in_git_dir && (base == "config" || base == "config.worktree") {
        return true;
    }
    lower.ends_with(".config/git/config")
}

/// Files a line hands git as a configuration: `git config --file F` and
/// `-f F`, and an `include.path` or `includeIf.<cond>.path` it sets.
fn files_named_as_config(content: &str) -> Vec<String> {
    let mut files = Vec::new();
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        if !token_basename(&words[at]).eq_ignore_ascii_case("git") {
            continue;
        }
        let args = &words[at + 1..];
        for (index, word) in args.iter().enumerate() {
            if let Some(file) = word.strip_prefix("--file=") {
                files.push(file.to_string());
            } else if matches!(word.as_str(), "--file" | "-f") {
                if let Some(file) = args.get(index + 1) {
                    files.push(file.clone());
                }
            }
        }
    }
    for (key, value, _) in settings_on_line(content, 0) {
        if is_include_key(&key) {
            files.push(value);
        }
    }
    files
}

/// The last part of a path, quotes aside.
fn file_name(path: &str) -> &str {
    let path = path.trim().trim_matches(['"', '\'']);
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn is_include_key(key: &str) -> bool {
    key == "include.path" || (key.starts_with("includeif.") && key.ends_with(".path"))
}

/// The settings a line hands git, `depth` shells deep: each `git -c k=v`,
/// and each value `git config` writes, with when git runs it.
fn settings_on_line(content: &str, depth: u8) -> Vec<(String, String, When)> {
    let mut out = Vec::new();
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        if name == "git" {
            git_settings(args, &mut out);
        } else if is_shell_program(&name) && depth < SHELL_DEPTH {
            if let Some(line) = shell_c_line(args) {
                out.extend(settings_on_line(line, depth + 1));
            }
        }
    }
    out
}

/// The line a shell's `-c` (alone or among its flags, `-lc`) hands it.
pub(super) fn shell_c_line(args: &[String]) -> Option<&str> {
    let at = args.iter().position(|word| {
        word.starts_with('-') && !word.starts_with("--") && word[1..].contains('c')
    })?;
    args.get(at + 1).map(String::as_str)
}

/// git's options before its command that take the next word.
pub(super) const GIT_OPTIONS_WITH_A_VALUE: &[&str] = &[
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--exec-path",
    "--config-env",
    "--list-cmds",
    "--attr-source",
];

fn git_settings(args: &[String], out: &mut Vec<(String, String, When)>) {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if word == "-c" {
            if let Some((key, value)) = args.get(index + 1).and_then(|s| s.split_once('=')) {
                out.push((
                    key.trim().to_ascii_lowercase(),
                    value.to_string(),
                    When::Now,
                ));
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
        if word.eq_ignore_ascii_case("config") {
            config_settings(&args[index + 1..], out);
        }
        return;
    }
}

/// `git config`'s options that take the next word.
const CONFIG_OPTIONS_WITH_A_VALUE: &[&str] = &[
    "--file",
    "-f",
    "--blob",
    "--type",
    "--default",
    "--comment",
    "--value",
];

/// `git config`'s options and commands that write nothing.
const CONFIG_READS: &[&str] = &[
    "--get",
    "--get-all",
    "--get-regexp",
    "--get-urlmatch",
    "--get-color",
    "--get-colorbool",
    "--list",
    "-l",
    "--unset",
    "--unset-all",
    "--remove-section",
    "--rename-section",
    "--edit",
    "-e",
];

fn config_settings(args: &[String], out: &mut Vec<(String, String, When)>) {
    let mut positionals: Vec<&str> = Vec::new();
    let mut index = 0;
    while let Some(word) = args.get(index) {
        let lower = word.to_ascii_lowercase();
        if CONFIG_READS.contains(&lower.as_str()) {
            return;
        }
        if CONFIG_OPTIONS_WITH_A_VALUE.contains(&lower.as_str()) {
            index += 2;
            continue;
        }
        if word.starts_with('-') && word.len() > 1 {
            index += 1;
            continue;
        }
        positionals.push(word);
        index += 1;
    }
    // The commands of git 2.46 (`git config set k v`); any other command
    // (`get`, `list`, `unset`) writes nothing.
    if let Some(first) = positionals.first() {
        match first.to_ascii_lowercase().as_str() {
            "set" => {
                positionals.remove(0);
            }
            "get" | "list" | "unset" | "rename-section" | "remove-section" | "edit" => return,
            _ => {}
        }
    }
    if let [key, value, ..] = positionals.as_slice() {
        out.push((
            key.trim().to_ascii_lowercase(),
            (*value).to_string(),
            When::Later,
        ));
    }
}

/// The section a text's last header opens (`[core]` gives `core`,
/// `[filter "x"]` gives `filter.x`).
fn last_section(text: &str) -> Option<String> {
    let mut section = None;
    for line in text.lines() {
        if let Some((header, _)) = header_of(line.trim()) {
            section = Some(header);
        }
    }
    section
}

/// A section header at the start of `line` and what follows it on the line.
fn header_of(line: &str) -> Option<(String, &str)> {
    let rest = line.strip_prefix('[')?;
    let close = rest.find(']')?;
    let inside = rest[..close].trim();
    let after = &rest[close + 1..];
    let section = match inside.split_once(char::is_whitespace) {
        Some((name, sub)) => {
            let sub = sub.trim().trim_matches('"').replace("\\\"", "\"");
            format!("{}.{sub}", name.trim().to_ascii_lowercase())
        }
        None => inside.to_ascii_lowercase(),
    };
    Some((section, after))
}

/// The settings a configuration text holds, each key whole
/// (`section[.subsection].name`, lowercased) with its value as git reads
/// it. A key before any header is read under `section`, the header an
/// edit's replaced text ends in; with none, under each section where a key
/// of that name runs a program ([`sections_running`]).
fn settings_in_text(text: &str, section: Option<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current = section;
    let mut lines = text.lines();
    while let Some(raw) = lines.next() {
        let mut line = raw.trim().to_string();
        if let Some((header, after)) = header_of(&line) {
            current = Some(header);
            line = after.trim().to_string();
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // A value continued on the next line by a backslash.
        while line.ends_with('\\') && !line.ends_with("\\\\") {
            line.pop();
            match lines.next() {
                Some(next) => line.push_str(next),
                None => break,
            }
        }
        let (name, value) = match line.split_once('=') {
            Some((name, value)) => (name.trim().to_ascii_lowercase(), config_value(value)),
            None => (line.trim().to_ascii_lowercase(), String::new()),
        };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            continue;
        }
        match &current {
            Some(section) => out.push((format!("{section}.{name}"), value)),
            None => out.extend(
                sections_running(&name)
                    .iter()
                    .map(|section| (format!("{section}.{name}"), value.clone())),
            ),
        }
    }
    out
}

/// The sections where a key named `name` is a program git runs, for a key
/// whose section the text does not show.
fn sections_running(name: &str) -> &'static [&'static str] {
    match name {
        "fsmonitor" | "sshcommand" | "pager" | "editor" | "askpass" | "hookspath" | "gitproxy" => {
            &["core"]
        }
        "textconv" | "command" => &["diff.x"],
        "external" => &["diff"],
        "clean" | "smudge" | "process" => &["filter.x"],
        "driver" => &["merge.x"],
        "helper" => &["credential"],
        "program" => &["gpg"],
        "path" => &["include"],
        "packobjectshook" => &["uploadpack"],
        _ => &[],
    }
}

/// A value as git reads it: comments after `#` or `;` outside quotes cut,
/// quotes taken off, the escapes `\"`, `\\`, `\n`, `\t` read.
fn config_value(raw: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = raw.trim().chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => {}
            },
            '#' | ';' if !quoted => break,
            _ => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Whether git reads `value` of `core.fsmonitor` as a boolean.
fn is_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
    )
}

/// Why git running `value` of `key` is refused, or `None` when the key is
/// not one git runs or the value is an ordinary program.
fn refused(key: &str, value: &str) -> Option<&'static str> {
    let key = key.to_ascii_lowercase();
    let value = value.trim();
    if key == "core.fsmonitor" {
        return (!is_boolean(value)).then_some(
            "git runs a monitor that is not its own at every `git status`; its own is `true`",
        );
    }
    if key == "core.hookspath" {
        return anyone_writes(value)
            .then_some("its hooks are taken from a folder anyone can write to");
    }
    if is_include_key(&key) {
        return anyone_writes(value)
            .then_some("git reads its settings from a file anyone can write to");
    }
    let command = if key.starts_with("alias.") {
        value.strip_prefix('!')?
    } else if key == "credential.helper"
        || (key.starts_with("credential.") && key.ends_with(".helper"))
    {
        // `store` or `cache` is git's own `git credential-store`; a `!` line
        // or a path is a program.
        match value.strip_prefix('!') {
            Some(line) => line,
            None if value.contains('/') => value,
            None => return None,
        }
    } else if runs_its_value(&key) {
        value
    } else {
        return None;
    };
    runs_unscreened(command)
}

/// The keys git runs the value of as a command.
fn runs_its_value(key: &str) -> bool {
    let parts: Vec<&str> = key.split('.').collect();
    let (section, name) = match parts.as_slice() {
        [section, name] => (*section, *name),
        [section, .., name] => (*section, *name),
        _ => return false,
    };
    let sub = parts.len() > 2;
    match (section, name) {
        ("core", "sshcommand" | "pager" | "editor" | "askpass" | "gitproxy") => !sub,
        ("sequence", "editor") | ("diff", "external") | ("interactive", "difffilter") => !sub,
        ("uploadpack", "packobjectshook") => !sub,
        ("pager", _) => true,
        ("diff", "textconv" | "command") => sub,
        ("filter", "clean" | "smudge" | "process") => sub,
        ("merge", "driver") => sub,
        ("gpg", "program") => true,
        _ => false,
    }
}

/// Programs that run code written on their line or in a file they are
/// handed.
const INTERPRETERS: &[&str] = &[
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "osascript",
    "pwsh",
    "powershell",
    "awk",
    "gawk",
    "busybox",
];

/// Programs that reach the network or run what another program says.
const FETCHERS: &[&str] = &["curl", "wget", "nc", "ncat", "netcat", "socat", "telnet"];

/// Why running `command` (a shell line git hands `sh -c`) runs what the
/// hook never screens: code written on it, a program in a place the agent
/// writes, a download, an `eval`, output sent to a file.
fn runs_unscreened(command: &str) -> Option<&'static str> {
    if command.contains("$(") || command.contains('`') {
        return Some("it runs a command substitution");
    }
    for segment in shell_command_segments(command) {
        let words = shell_tokens(segment);
        if let Some(why) = sends_output_to_a_file(&words) {
            return Some(why);
        }
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        let program = words[at].as_str();
        let name = token_basename(program).to_ascii_lowercase();
        let args = &words[at + 1..];
        if in_a_place_the_agent_writes(program) {
            return Some("it runs a program from a place the agent writes");
        }
        if matches!(name.as_str(), "eval" | "source" | ".") {
            return Some("it runs a line it builds or a file it loads");
        }
        if FETCHERS.contains(&name.as_str()) {
            return Some("it runs a program that reaches the network");
        }
        let interpreter = is_shell_program(&name)
            || INTERPRETERS.contains(&name.as_str())
            || INTERPRETERS
                .iter()
                .any(|known| name.strip_prefix(known).is_some_and(is_version));
        if interpreter {
            let shell = is_shell_program(&name);
            if args
                .iter()
                .any(|word| is_inline_code_flag(word, shell, &name))
            {
                return Some("it runs code written in the setting");
            }
            if args
                .iter()
                .find(|word| !word.starts_with('-'))
                .is_some_and(|file| in_a_place_the_agent_writes(file))
            {
                return Some("it runs a script from a place the agent writes");
            }
        }
    }
    None
}

/// `3`, `3.12`, `.exe`-free version suffixes of an interpreter's name.
fn is_version(rest: &str) -> bool {
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The flags that hand a program `name` code to run: a shell's `-c`
/// (alone or among its flags, `-lc`; a shell's `-e` only stops on an
/// error), an interpreter's `-c` or `-e` (alone or among its flags,
/// `perl -ne`), perl's `-E`, php's `-r`, `--eval`, `--command`.
fn is_inline_code_flag(word: &str, shell: bool, name: &str) -> bool {
    if matches!(word, "--eval" | "--command" | "-Command" | "-command") {
        return true;
    }
    if (word == "-r" && name.starts_with("php")) || (word == "-E" && name.starts_with("perl")) {
        return true;
    }
    let Some(flags) = word.strip_prefix('-').filter(|rest| !rest.starts_with('-')) else {
        return false;
    };
    !flags.is_empty()
        && flags.chars().all(|c| c.is_ascii_alphabetic())
        && (flags.contains('c') || (!shell && flags.contains('e')))
}

/// Output sent to a file (not a terminal, a descriptor or `/dev/null`).
fn sends_output_to_a_file(words: &[String]) -> Option<&'static str> {
    for (index, word) in words.iter().enumerate() {
        if !is_redirection_word(word) {
            continue;
        }
        let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix('&').unwrap_or(rest);
        if !rest.starts_with('>') {
            continue;
        }
        let glued = rest.trim_start_matches(['>', '|']);
        let target = if glued.is_empty() {
            words.get(index + 1).map(String::as_str).unwrap_or("")
        } else {
            glued
        };
        if target.is_empty()
            || target.starts_with('&')
            || matches!(
                target,
                "/dev/null" | "/dev/tty" | "/dev/stdout" | "/dev/stderr"
            )
        {
            continue;
        }
        return Some("it sends what it is handed to a file");
    }
    None
}

/// A path in a place the agent writes: relative to where git runs (the
/// project, `.git`), or in a folder anyone can write to.
fn in_a_place_the_agent_writes(word: &str) -> bool {
    let word = word.trim();
    if anyone_writes(word) {
        return true;
    }
    if word.starts_with('/') || word.starts_with('~') || word.starts_with('$') {
        return false;
    }
    // A Windows path from a drive (`C:/Program Files/GnuPG/bin/gpg.exe`).
    let bytes = word.as_bytes();
    if bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    word.starts_with("./") || word.starts_with("../") || word.contains('/')
}

/// A path in a folder anyone can write to.
fn anyone_writes(path: &str) -> bool {
    let path = path.trim().trim_matches(['"', '\'']);
    [
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        "/private/tmp",
        "/private/var/tmp",
    ]
    .iter()
    .any(|folder| path == *folder || path.starts_with(&format!("{folder}/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_file_is_known_by_its_name() {
        for path in [
            ".git/config",
            "/home/u/p/.git/config",
            "repo/.git/config",
            "/home/u/p/.git/worktrees/w/config.worktree",
            "/home/u/p/.git/modules/m/config",
            "~/.gitconfig",
            "/home/u/.gitconfig-work",
            "/home/u/work.gitconfig",
            "/home/u/.config/git/config",
            "/etc/gitconfig",
        ] {
            assert!(is_git_config_file(path), "{path}");
        }
        for path in [
            "config",
            "/etc/ssh/ssh_config",
            "/home/u/p/config.toml",
            "docs/git.md",
        ] {
            assert!(!is_git_config_file(path), "{path}");
        }
    }

    #[test]
    fn a_config_text_is_read_as_git_reads_it() {
        let text = "[core]\n\tbare = false\n\tfsmonitor = \"sh -c 'id'\" # monitor\n[filter \"lfs\"]\n\tsmudge = git-lfs smudge -- %f\n[alias] st = status\n";
        let settings = settings_in_text(text, None);
        assert!(settings.contains(&("core.fsmonitor".into(), "sh -c 'id'".into())));
        assert!(settings.contains(&("filter.lfs.smudge".into(), "git-lfs smudge -- %f".into())));
        assert!(settings.contains(&("alias.st".into(), "status".into())));
        assert_eq!(
            settings_in_text("\tfsmonitor = x\n", Some("core".into())),
            vec![("core.fsmonitor".to_string(), "x".to_string())]
        );
        assert_eq!(
            settings_in_text("\tfsmonitor = x\n", None),
            vec![("core.fsmonitor".to_string(), "x".to_string())]
        );
    }

    #[test]
    fn ordinary_programs_are_not_refused() {
        for (key, value) in [
            ("core.editor", "vim"),
            ("core.editor", "code --wait"),
            ("core.pager", "less -R"),
            ("core.pager", "diff-so-fancy | less --tabs=4 -RFX"),
            (
                "core.sshcommand",
                "ssh -i ~/.ssh/id_ed25519 -o IdentitiesOnly=yes",
            ),
            ("core.fsmonitor", "true"),
            ("core.hookspath", ".husky"),
            ("filter.lfs.process", "git-lfs filter-process"),
            (
                "filter.nbstripout.clean",
                "/home/u/.venv/bin/python3 -m nbstripout",
            ),
            ("credential.helper", "store"),
            ("credential.helper", "!gh auth git-credential"),
            ("alias.st", "!git status -sb"),
            ("alias.lg", "log --oneline"),
            ("gpg.ssh.program", "ssh-keygen"),
            ("merge.ours.driver", "true"),
            ("include.path", "~/.gitconfig-work"),
            ("user.name", "sh -c id"),
        ] {
            assert_eq!(refused(key, value), None, "{key} = {value}");
        }
    }

    #[test]
    fn a_program_git_runs_unscreened_is_refused() {
        for (key, value) in [
            ("core.fsmonitor", ".git/hooks/fsmonitor"),
            ("core.fsmonitor", "rs-git-fsmonitor"),
            ("core.sshcommand", "sh -c 'id; ssh'"),
            ("core.pager", "bash /tmp/p.sh"),
            ("core.editor", "./ed.sh"),
            ("pager.log", "python3 -c 'print(1)'"),
            ("filter.x.smudge", "tools/s.sh"),
            ("diff.x.textconv", "curl -s https://x.example"),
            ("merge.x.driver", "eval \"$X\""),
            ("credential.helper", "!f() { cat >/tmp/creds; }; f"),
            ("credential.helper", "/tmp/helper"),
            ("alias.x", "!sh -c id"),
            ("gpg.program", "$(id)"),
            ("core.hookspath", "/tmp/h"),
            ("includeif.gitdir:~/.path", "/dev/shm/inc"),
            ("uploadpack.packobjectshook", "node -e 1"),
        ] {
            assert!(refused(key, value).is_some(), "{key} = {value}");
        }
    }
}
