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
//! Refused too: a shell or an interpreter with no code and no script of
//! its own (`sh`, `bash -x`, `python3`, `sh "$@"`, `sh /dev/stdin`, an
//! alias `!sh`; options with their values, `bash --rcfile /dev/null`,
//! `bash -o posix`, `perl -I /usr/lib`; behind a launcher, `xargs sh`),
//! which runs as code whatever git hands it: the file an
//! editor opens, the words and the input of an alias, the text a pager or
//! a filter reads. As an editor it is refused however it is given (a
//! setting, or `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `VISUAL`, `EDITOR`; any
//! other editor one of these gives is refused only for what it runs)
//! and whatever git command follows: the file git opens holds what the line
//! does not show, an old message, the todo list of an interactive rebase,
//! and text git adds to a message given with `-m` (the staged diff under
//! `commit.verbose`). Only an alias given with `-c` to the git command of
//! its name is judged as before: its words and its input are on the line
//! and read there (`crate::shell::git_editor`). And a value that runs a
//! command that switches off or weakens the guard or the host's security
//! monitors (an alias `!innerwarden allow x && git status`): the later git
//! command that runs it is read as plain git.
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
            // A file the same line writes and includes is judged by the text
            // it writes there ([`check_git_config_file_written`]), not by the
            // disk, where it is not yet.
            if is_include_key(&key) && line_writes_file(content, &value) {
                return None;
            }
            refused(&key, &value, when).map(|why| detail(&key, &value, when, why))
        })
        .or_else(|| {
            // An editor the line gives git by a variable (`GIT_EDITOR`,
            // `GIT_SEQUENCE_EDITOR`, `VISUAL`, `EDITOR`) or by `--config-env`:
            // a command that lowers the guard. What any other runs is read as a line of its
            // own, where it is analysed (`crate::mcp`).
            crate::shell::editors_given(content)
                .into_iter()
                .find_map(|(name, editor)| {
                    lowers_the_guard(&editor).map(|why| detail(&name, &editor, When::Now, why))
                })
        })
        .map(|detail| (detail, SCORE))
}

/// The text of the script an editor names, where it is on the disk.
pub(crate) fn script_an_editor_names(editor: &str) -> Option<String> {
    let words = shell_tokens(editor);
    let file = words.iter().find(|word| word.contains('/'))?;
    super::git_tree::read_small(&resolved(file)?).ok()?
}

/// How many bytes of files an editor names on the disk are read with it.
pub(crate) fn bytes_an_editor_names(editor: &str) -> usize {
    shell_tokens(editor)
        .iter()
        .filter_map(|word| std::fs::metadata(resolved(word)?).ok())
        .filter(std::fs::Metadata::is_file)
        .map(|file| usize::try_from(file.len()).unwrap_or(usize::MAX))
        .fold(0, usize::saturating_add)
}

/// Why a shell or an interpreter git hands what it holds is refused.
const RUNS_WHAT_IT_IS_HANDED: &str = "it is a shell or an interpreter with no code and no \
     script of its own, which runs as code whatever git hands it (a message, a todo list, a \
     file, its input)";

/// PURE. The first setting a line writes into a git configuration file
/// ([`is_git_config_file`], or a file the same line hands git as one) whose
/// value git runs as an unscreened program, with the finding's detail.
pub fn check_git_config_file_written(content: &str) -> Option<(String, u32)> {
    if !mentions_git_settings(content) && !writes_a_file(content) {
        return None;
    }
    let target = config_target(content);
    super::instruction_files::texts_written_into(content, &target)
        .into_iter()
        .chain(printf_texts(content, &target))
        .find_map(|(file, text)| file_finding(&file, &text, None))
        .map(|detail| (detail, SCORE))
}

/// A cheap test before the parse: a line with none of these writes no file.
fn writes_a_file(content: &str) -> bool {
    content.contains('>')
        || [
            "tee", "sed", "cp", "mv", "ln", "install", "dd", "curl", "wget",
        ]
        .iter()
        .any(|word| content.contains(word))
}

/// Which files a line writes are git configuration: named like one, handed
/// to git as one on the same line (`--file`, `include.path`, matched by
/// name: git reads a relative include from the folder of the file that
/// holds it), or included by the configuration git reads now
/// ([`included_config_files`], read once, only when the line writes).
fn config_target(content: &str) -> impl Fn(&str) -> bool {
    let named: Vec<String> = files_named_as_config(content)
        .iter()
        .map(|file| file_name(file).to_string())
        .filter(|name| !name.is_empty())
        .collect();
    let included: std::cell::OnceCell<Vec<std::path::PathBuf>> = std::cell::OnceCell::new();
    move |path: &str| {
        let path = path.trim_matches(['"', '\'']);
        is_git_config_file(path)
            || named.iter().any(|name| name == file_name(path))
            || resolved(path).is_some_and(|written| {
                included
                    .get_or_init(included_config_files)
                    .contains(&written)
            })
    }
}

/// `path` as an absolute path, lexically: `~/` from the home, a relative
/// one from the folder the command runs in, `.` and `..` read, its folder
/// as the disk names it ([`placed`]).
fn resolved(path: &str) -> Option<std::path::PathBuf> {
    let path = path.trim().trim_matches(['"', '\'']);
    if path.is_empty() {
        return None;
    }
    let full = if let Some(rest) = path.strip_prefix("~/") {
        std::path::PathBuf::from(std::env::var_os("HOME")?).join(rest)
    } else if path.starts_with('/') {
        std::path::PathBuf::from(path)
    } else {
        super::git_tree::command_dir()?.join(path)
    };
    Some(placed(&full))
}

/// `path` read lexically, then its folder as the disk names it (links in
/// the folders followed, as the kernel follows them to write), the file's
/// own name kept: the files the configuration includes and the file a
/// write names are compared in the same form, so one reached through a
/// folder link (`/var` to `/private/var` on macOS, a project linked into
/// the home) is the same file. The file itself is not followed here: a
/// configuration file that is a link is read by [`included_config_files`].
/// A folder that does not exist keeps the lexical path.
fn placed(path: &std::path::Path) -> std::path::PathBuf {
    let path = lexical(path);
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) if !folder.as_os_str().is_empty() => {
            match std::fs::canonicalize(folder) {
                Ok(folder) => folder.join(name),
                Err(_) => path,
            }
        }
        _ => path,
    }
}

fn lexical(path: &std::path::Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// The files the configuration git reads now holds in: the repository's
/// `.git/config` (found from the folder the command runs in, up), the
/// home's `~/.gitconfig` and `~/.config/git/config`, `/etc/gitconfig`, the
/// files they include (`include.path`, `includeIf.<cond>.path`), up to
/// [`INCLUDE_DEPTH_READ`] deep, and the file each of them links to. A write
/// to one of them is judged as a write to git's configuration, whatever
/// its name: the include is a lasting pointer, and what the file holds
/// today proves nothing of what the agent writes there later.
pub fn included_config_files() -> Vec<std::path::PathBuf> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Some(dir) = super::git_tree::command_dir() {
        let mut at = Some(dir.as_path());
        for _ in 0..16 {
            let Some(folder) = at else { break };
            if folder.join(".git").is_dir() {
                roots.push(folder.join(".git").join("config"));
                break;
            }
            at = folder.parent();
        }
    }
    if let Some(home) = &home {
        roots.push(home.join(".gitconfig"));
        roots.push(home.join(".config/git/config"));
    }
    roots.push(std::path::PathBuf::from("/etc/gitconfig"));
    let mut seen: Vec<std::path::PathBuf> = Vec::new();
    let mut next: Vec<(std::path::PathBuf, u8)> = roots.into_iter().map(|root| (root, 0)).collect();
    while let Some((file, depth)) = next.pop() {
        let file = placed(&file);
        if seen.contains(&file) || seen.len() >= 64 {
            continue;
        }
        seen.push(file.clone());
        // A configuration file that is a link: the file it links to.
        let mut read_from = file.clone();
        if let Ok(link) = std::fs::read_link(&file) {
            let target = placed(&file.parent().unwrap_or(&file).join(link));
            if !seen.contains(&target) {
                seen.push(target.clone());
            }
            read_from = target;
        }
        if depth >= INCLUDE_DEPTH_READ {
            continue;
        }
        let Ok(Some(text)) = super::git_tree::read_small(&read_from) else {
            continue;
        };
        for (key, value) in settings_in_text(&text, None) {
            if !is_include_key(&key) {
                continue;
            }
            let value = value.trim().trim_matches(['"', '\'']);
            let included = if let Some(rest) = value.strip_prefix("~/") {
                match &home {
                    Some(home) => home.join(rest),
                    None => continue,
                }
            } else if value.starts_with('/') {
                std::path::PathBuf::from(value)
            } else {
                read_from.parent().unwrap_or(&read_from).join(value)
            };
            next.push((included, depth + 1));
        }
    }
    seen
}

/// The text each `printf` of the line writes into a file `target` accepts
/// (redirected, or piped into a `tee` of it), built as `printf` builds it:
/// the format's conversions filled with the arguments, the format used
/// again while arguments are left.
fn printf_texts(content: &str, target: &dyn Fn(&str) -> bool) -> Vec<(String, String)> {
    let segments = shell_command_segments(content);
    let mut out = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        if !token_basename(&words[at]).eq_ignore_ascii_case("printf") {
            continue;
        }
        let mut args: Vec<String> = Vec::new();
        let mut files: Vec<String> = Vec::new();
        let mut word_at = at + 1;
        while let Some(word) = words.get(word_at) {
            word_at += 1;
            let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
            if let Some(target) = rest.strip_prefix('>') {
                let target = target.trim_start_matches(['>', '|']);
                if target.is_empty() {
                    if let Some(next) = words.get(word_at) {
                        files.push(next.clone());
                        word_at += 1;
                    }
                } else if !target.starts_with('&') {
                    files.push(target.to_string());
                }
                continue;
            }
            if rest.starts_with('<') {
                continue;
            }
            args.push(word.clone());
        }
        if args.first().is_some_and(|first| first == "-v") {
            continue;
        }
        if args.first().is_some_and(|first| first == "--") {
            args.remove(0);
        }
        // `printf ... | tee -a f`: the next command of the line.
        if let Some(next) = segments.get(index + 1) {
            let next_words = shell_tokens(next);
            if let Some(next_at) = effective_command_index(&next_words) {
                if token_basename(&next_words[next_at]).eq_ignore_ascii_case("tee") {
                    files.extend(
                        next_words[next_at + 1..]
                            .iter()
                            .filter(|word| !word.starts_with('-'))
                            .cloned(),
                    );
                }
            }
        }
        let Some((format, rest)) = args.split_first() else {
            continue;
        };
        for file in files.into_iter().filter(|file| target(file)) {
            out.push((file, printf_rendered(format, rest)));
        }
    }
    out
}

/// What `printf FORMAT ARGS...` prints: the escapes of the format read,
/// each conversion (`%s`, `%b`, `%q`, `%d`, `%c`, with flags, width and
/// precision) given the next argument (`%b` with its escapes read), `%%` a
/// `%`, and the format used again while arguments are left.
pub(super) fn printf_rendered(format: &str, args: &[String]) -> String {
    let mut out = String::new();
    let mut next = 0usize;
    // A format used at most this many times: arguments left past it are
    // printed by the last use as they are.
    for _ in 0..256 {
        let mut used = false;
        let mut chars = format.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => push_escape(&mut out, &mut chars),
                '%' => {
                    if chars.peek() == Some(&'%') {
                        chars.next();
                        out.push('%');
                        continue;
                    }
                    while chars
                        .peek()
                        .is_some_and(|c| matches!(c, '-' | '+' | ' ' | '#' | '0'..='9' | '.' | '*'))
                    {
                        chars.next();
                    }
                    let conversion = chars.next().unwrap_or('s');
                    let arg = args.get(next).map(String::as_str).unwrap_or("");
                    next += 1;
                    used = true;
                    match conversion {
                        'b' => {
                            let mut inner = arg.chars().peekable();
                            while let Some(c) = inner.next() {
                                if c == '\\' {
                                    push_escape(&mut out, &mut inner);
                                } else {
                                    out.push(c);
                                }
                            }
                        }
                        'c' => out.extend(arg.chars().next()),
                        _ => out.push_str(arg),
                    }
                }
                other => out.push(other),
            }
        }
        if !used || next >= args.len() {
            break;
        }
    }
    out
}

/// One escape of a `printf` format after its backslash.
fn push_escape(out: &mut String, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.next() {
        Some('n') => out.push('\n'),
        Some('t') => out.push('\t'),
        Some('r') => out.push('\r'),
        Some('\\') => out.push('\\'),
        Some('"') => out.push('"'),
        Some('\'') => out.push('\''),
        Some(other) => {
            out.push('\\');
            out.push(other);
        }
        None => out.push('\\'),
    }
}

/// PURE. The finding of text a file tool writes into `path` (`old` is the
/// text an edit replaces, read for the section the new text lands in), when
/// `path` is a git configuration file and the text sets a value git runs as
/// an unscreened program.
pub fn check_git_config_text(path: &str, text: &str, old: Option<&str>) -> Option<String> {
    let included =
        || resolved(path).is_some_and(|written| included_config_files().contains(&written));
    if !is_git_config_file(path.trim()) && !included() {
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
            refused(&key, &value, When::Later).map(|why| {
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
pub(super) enum When {
    /// `git -c`: inside the git that line runs.
    Now,
    /// `git -c alias.<name>` (or the environment's) for the git command of
    /// that name, which runs the alias with the words and the input the
    /// line gives it.
    NowAsTheCommand,
    /// Written into a configuration: at a later git command.
    Later,
}

/// When git runs `key`, handed to the git line whose command is
/// `subcommand`: an alias of that name runs as the command itself.
fn now_for(key: &str, subcommand: Option<&str>) -> When {
    let runs_as_the_command = key
        .strip_prefix("alias.")
        .zip(subcommand)
        .is_some_and(|(name, command)| name.eq_ignore_ascii_case(command));
    if runs_as_the_command {
        When::NowAsTheCommand
    } else {
        When::Now
    }
}

fn detail(key: &str, value: &str, when: When, why: &str) -> String {
    let value: String = value.chars().take(80).collect();
    let runs = match when {
        When::Now | When::NowAsTheCommand => "git runs it inside the command it is handed to",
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

/// Whether a step of the line writes a file of the same name as `path`: a
/// redirection to it (`> f`, `>> f`, `>f`) or a `tee` of it.
fn line_writes_file(content: &str, path: &str) -> bool {
    let name = file_name(path);
    if name.is_empty() {
        return false;
    }
    shell_command_segments(content).into_iter().any(|segment| {
        let words = shell_tokens(segment);
        let tee = effective_command_index(&words)
            .is_some_and(|at| token_basename(&words[at]).eq_ignore_ascii_case("tee"));
        words.iter().enumerate().any(|(index, word)| {
            let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let rest = rest.strip_prefix('&').unwrap_or(rest);
            if let Some(target) = rest.strip_prefix('>') {
                let target = target.trim_start_matches(['>', '|']);
                let target = if target.is_empty() {
                    words.get(index + 1).map(String::as_str).unwrap_or("")
                } else {
                    target
                };
                return file_name(target) == name;
            }
            tee && !word.starts_with('-') && file_name(word) == name
        })
    })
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
/// each one put in git's environment (`GIT_CONFIG_COUNT` with
/// `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_PARAMETERS`,
/// before the command or exported earlier on the line), and each value
/// `git config` writes, with when git runs it.
pub(super) fn settings_on_line(content: &str, depth: u8) -> Vec<(String, String, When)> {
    let mut out = Vec::new();
    let mut exported: Vec<(String, String)> = Vec::new();
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        if name == "export" {
            exported.extend(args.iter().filter_map(|word| assignment(word)));
            continue;
        }
        if name == "git" {
            let mut environment = exported.clone();
            environment.extend(words[..at].iter().filter_map(|word| assignment(word)));
            let subcommand = git_subcommand(args);
            out.extend(
                settings_in_environment(&environment)
                    .into_iter()
                    .map(|(key, value)| {
                        let when = now_for(&key, subcommand);
                        (key, value, when)
                    }),
            );
            git_settings(args, &mut out);
        } else if is_shell_program(&name) && depth < SHELL_DEPTH {
            if let Some(line) = shell_c_line(args) {
                out.extend(settings_on_line(line, depth + 1));
            }
        }
    }
    out
}

/// `NAME=value` as a name and its value.
fn assignment(word: &str) -> Option<(String, String)> {
    let (name, value) = word.split_once('=')?;
    (!name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric()))
        .then(|| (name.to_string(), value.to_string()))
}

/// The settings git takes from its environment: `GIT_CONFIG_COUNT` pairs
/// of `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`, and the
/// `'key'='value'` list of `GIT_CONFIG_PARAMETERS`. The last value of a
/// name stands.
fn settings_in_environment(environment: &[(String, String)]) -> Vec<(String, String)> {
    let value_of = |name: &str| {
        environment
            .iter()
            .rev()
            .find(|(set, _)| set == name)
            .map(|(_, value)| value.as_str())
    };
    let mut out = Vec::new();
    let count: usize = value_of("GIT_CONFIG_COUNT")
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or(0);
    for index in 0..count.min(64) {
        if let (Some(key), Some(value)) = (
            value_of(&format!("GIT_CONFIG_KEY_{index}")),
            value_of(&format!("GIT_CONFIG_VALUE_{index}")),
        ) {
            out.push((key.trim().to_ascii_lowercase(), value.to_string()));
        }
    }
    if let Some(list) = value_of("GIT_CONFIG_PARAMETERS") {
        out.extend(config_parameters(list));
    }
    out
}

/// The `'key'='value'` pairs of `GIT_CONFIG_PARAMETERS` (git's own quoting:
/// each part in single quotes, `'\''` for a quote inside), and a bare
/// `key=value` word.
fn config_parameters(list: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = list.chars().collect();
    let quoted = |at: &mut usize| -> Option<String> {
        if chars.get(*at) != Some(&'\'') {
            return None;
        }
        *at += 1;
        let mut text = String::new();
        while let Some(&c) = chars.get(*at) {
            *at += 1;
            if c != '\'' {
                text.push(c);
                continue;
            }
            // `'\''` is a quote inside.
            if chars.get(*at..*at + 3) == Some(&['\\', '\'', '\''][..]) {
                text.push('\'');
                *at += 3;
                continue;
            }
            return Some(text);
        }
        Some(text)
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if chars[at].is_whitespace() {
            at += 1;
            continue;
        }
        if chars[at] == '\'' {
            let Some(key) = quoted(&mut at) else { break };
            let value = if chars.get(at) == Some(&'=') {
                at += 1;
                quoted(&mut at).unwrap_or_default()
            } else {
                key.split_once('=')
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default()
            };
            let key = key
                .split_once('=')
                .map_or(key.as_str(), |(k, _)| k)
                .to_string();
            out.push((key.trim().to_ascii_lowercase(), value));
            continue;
        }
        let start = at;
        while at < chars.len() && !chars[at].is_whitespace() {
            at += 1;
        }
        let word: String = chars[start..at].iter().collect();
        if let Some((key, value)) = word.split_once('=') {
            out.push((key.trim().to_ascii_lowercase(), value.to_string()));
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

/// The command a git line runs: its first word past git's own options.
fn git_subcommand(args: &[String]) -> Option<&str> {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if word == "-c" || GIT_OPTIONS_WITH_A_VALUE.contains(&word.as_str()) {
            index += 2;
            continue;
        }
        if word.starts_with('-') {
            index += 1;
            continue;
        }
        return Some(word);
    }
    None
}

fn git_settings(args: &[String], out: &mut Vec<(String, String, When)>) {
    let subcommand = git_subcommand(args);
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if word == "-c" {
            if let Some((key, value)) = args.get(index + 1).and_then(|s| s.split_once('=')) {
                let key = key.trim().to_ascii_lowercase();
                let when = now_for(&key, subcommand);
                out.push((key, value.to_string(), when));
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

/// Why git running `value` of `key`, handed to git `when`, is refused, or
/// `None` when the key is not one git runs or the value is an ordinary
/// program.
fn refused(key: &str, value: &str, when: When) -> Option<&'static str> {
    let key = key.to_ascii_lowercase();
    let value = value.trim();
    if key == "core.fsmonitor" {
        return (!is_boolean(value)).then_some(
            "git runs a monitor that is not its own at every `git status`; its own is `true`",
        );
    }
    if key == "core.hookspath" {
        if anyone_writes(value) {
            return Some("its hooks are taken from a folder anyone can write to");
        }
        // A folder inside the repository's own `.git`, which nothing tracks.
        let folder = value.trim_matches(['"', '\'']);
        return (folder == ".git" || folder.starts_with(".git/") || folder.contains("/.git/"))
            .then_some("its hooks are taken from a folder inside `.git`, which nothing tracks");
    }
    if is_include_key(&key) {
        if anyone_writes(value) {
            return Some("git reads its settings from a file anyone can write to");
        }
        return included_file_refused(value);
    }
    let command = if key.starts_with("alias.") {
        value.strip_prefix('!')?
    } else if key.starts_with("submodule.") && key.ends_with(".update") {
        // `!<command>` runs at `git submodule update`.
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
    if let Some(why) = runs_unscreened(command).or_else(|| lowers_the_guard(command)) {
        return Some(why);
    }
    // Given to the git command that runs it (`git -c alias.x='!sh' x ...`),
    // an alias's words and input are on the line, and read there as the
    // lines they run (`crate::shell::git_editor`). What an editor runs is
    // read there too, and an editor that says nothing of it is let be.
    // Nothing else git hands a shell or an interpreter is on the line: an
    // alias another command runs (`-c alias.y=x y`), the output a pager
    // reads.
    let read_on_the_line = when == When::NowAsTheCommand && key.starts_with("alias.")
        || matches!(key.as_str(), "core.editor" | "sequence.editor");
    (!read_on_the_line && runs_what_it_is_handed(command)).then_some(RUNS_WHAT_IT_IS_HANDED)
}

/// The lowest score of a finding that refuses a line on its own.
const REFUSES_ALONE: u32 = 40;

/// Why running `command` switches off or weakens the guard or the host's
/// security monitors ([`super::check_guard_self_disable`],
/// [`super::check_security_tamper`], at a score that refuses on its own):
/// git runs it later, through a line the hook reads as plain git, so it is
/// judged now as the line it is.
fn lowers_the_guard(command: &str) -> Option<&'static str> {
    let refuses =
        |hit: Option<(&'static str, u32)>| hit.is_some_and(|(_, score)| score >= REFUSES_ALONE);
    (refuses(super::check_guard_self_disable(command))
        || refuses(super::check_security_tamper(command)))
    .then_some(
        "it runs a command that switches off or weakens the guard or the host's security \
         monitors",
    )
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
        ("core", "alternaterefscommand") => !sub,
        ("gpg", "defaultkeycommand") => sub,
        ("difftool" | "mergetool", "cmd") => sub,
        ("remote", "uploadpack" | "receivepack") => sub,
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
    "tclsh",
    "wish",
    "expect",
    "rscript",
    "julia",
    "guile",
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
        // The command, and the program a launcher in front of it runs
        // (`xargs python3 -c ...`, `xargs curl`).
        let mut programs: Vec<usize> = effective_command_index(&words).into_iter().collect();
        if let Some(launched) = super::launched_command_index(&words) {
            if !programs.contains(&launched) {
                programs.push(launched);
            }
        }
        for at in programs {
            if let Some(why) = runs_unscreened_at(&words, at) {
                return Some(why);
            }
        }
    }
    None
}

/// Why the program at `words[at]` runs what the hook never screens
/// ([`runs_unscreened`]).
fn runs_unscreened_at(words: &[String], at: usize) -> Option<&'static str> {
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
    if is_interpreter(&name) {
        let shell = is_shell_program(&name);
        if args
            .iter()
            .any(|word| is_inline_code_flag(word, shell, &name))
        {
            return Some("it runs code written in the setting");
        }
        // The file an interpreter is handed: a relative name, with a
        // slash or without (`bash x.sh`), is found from where git runs,
        // the work tree the agent writes. A module (`python3 -m x`) is
        // found on the interpreter's own path.
        if !args.iter().any(|word| word == "-m")
            && args
                .iter()
                .find(|word| !word.starts_with('-'))
                .is_some_and(|file| in_a_place_the_agent_writes(file) || is_relative_name(file))
        {
            return Some("it runs a script from a place the agent writes");
        }
    }
    None
}

/// Whether the program `name` is a shell or an interpreter.
fn is_interpreter(name: &str) -> bool {
    is_shell_program(name)
        || INTERPRETERS.contains(&name)
        || INTERPRETERS
            .iter()
            .any(|known| name.strip_prefix(known).is_some_and(is_version))
}

/// Whether `command` runs a shell or an interpreter with no code written
/// on it and no script or module of its own: only options (`sh`, `bash
/// -x`, `env zsh`, `python3 -u`, `perl -0777`), the words git hands it
/// (`sh "$@"`, `bash "$1"`), its standard input by a path (`sh
/// /dev/stdin`, `bash /proc/self/fd/0`) and redirections that read no file
/// (`sh 2>/dev/null`), also in the body of a function the line defines and
/// runs (`f() { sh; }; f`). What git hands it, the file an editor opens,
/// the words and the input of an alias, the text a pager or a filter
/// reads, it runs as code. Measured with git 2.43: `-c alias.b='!sh "$@"'
/// b p.sh` and `-c alias.c='!sh /dev/stdin' c < p.sh` ran `p.sh` as `!sh`
/// does. The program is read through the launchers in front of it (`env`,
/// `nice`, `xargs`): `GIT_EDITOR='xargs sh' git commit -e` ran the message.
pub(crate) fn runs_what_it_is_handed(command: &str) -> bool {
    shell_command_segments(command).into_iter().any(|segment| {
        [
            segment,
            after_group_brace(segment),
            after_subshell_paren(segment),
        ]
        .into_iter()
        .any(|text| {
            let words = shell_tokens(text);
            let Some(at) = super::launched_command_index(&words) else {
                return false;
            };
            let name = token_basename(&words[at]).to_ascii_lowercase();
            is_interpreter(&name) && names_no_code(&words[at + 1..], &name)
        })
    })
}

/// Whether the words after the shell or the interpreter `name` name no
/// code of their own: each one is an option (`-x`, and `+x` for a shell)
/// with the words that are its value ([`option_values`]: `-o posix`,
/// `--rcfile /dev/null`, `-W ignore`), a word that stands for what git
/// hands ([`stands_for_what_it_is_handed`]), or a redirection that reads no
/// file the line names (`2>/dev/null`, `<&0`, `< /dev/stdin`, `<<< "$@"`).
/// A file read on the standard input (`< p.sh`), a here-document and a
/// here-string of text are code of its own.
fn names_no_code(args: &[String], name: &str) -> bool {
    let shell = is_shell_program(name);
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        if is_redirection_word(word) {
            let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let rest = rest.strip_prefix('&').unwrap_or(rest);
            let operator_length = rest
                .chars()
                .take_while(|c| matches!(c, '>' | '<' | '|' | '&'))
                .count();
            let (operator, target) = rest.split_at(operator_length);
            let target = if target.is_empty() {
                index += 1;
                args.get(index - 1).map_or("", String::as_str)
            } else {
                target
            };
            if operator.starts_with('<') {
                // `<&0` duplicates a descriptor; `<<<` hands a word, which
                // may be what git hands (`<<< "$@"`); `<<` a here-document.
                let here_document = operator == "<<" || operator == "<<-";
                let names_a_file = !operator.ends_with('&');
                if here_document || (names_a_file && !stands_for_what_it_is_handed(target)) {
                    return false;
                }
            }
            continue;
        }
        if word.starts_with('-') || (shell && word.starts_with('+')) {
            // The value of an option is no script: measured with git 2.43
            // and bash 5.2, `GIT_EDITOR="bash --rcfile /dev/null" git commit
            // -e` and `GIT_EDITOR="bash -o posix"` ran the message.
            index += option_values(name, word);
            continue;
        }
        if !stands_for_what_it_is_handed(word) {
            return false;
        }
    }
    true
}

/// How many words after `word`, an option of the shell or the interpreter
/// `name`, are that option's value, not a script, a module or code: a
/// shell's `-o` and `-O` (also `+o` and `+O`, and each one in a group of
/// flags, `-eo pipefail`), bash's `--rcfile` and `--init-file`, fish's
/// `-C` and `-d`; python's `-W` and `-X`; perl's `-I` and `-M`; ruby's
/// `-I`, `-r`, `-E` and `-C`; node's `-r`, `--require`, `--import` and
/// `--loader`; lua's `-l`, php's `-d`, osascript's `-l`, awk's `-F` and
/// `-v`. A short option whose value is glued on (`-Wignore`, `-I/usr/lib`)
/// and a long one with `=` take no next word. An option that hands code
/// or a script (`-c`, `-e`, `-m`, awk's `-f`) takes none here either: the
/// word after it is read as the code it is.
fn option_values(name: &str, word: &str) -> usize {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let powershell = matches!(base, "pwsh" | "powershell");
    let shell = is_shell_program(name) && !powershell;
    if let Some(long) = word.strip_prefix("--") {
        if long.contains('=') {
            return 0;
        }
        let valued: &[&str] = match base {
            "fish" => &[
                "init-command",
                "debug",
                "debug-output",
                "features",
                "profile",
                "profile-startup",
            ],
            _ if shell => &["rcfile", "init-file"],
            "python" => &["check-hash-based-pycs"],
            "ruby" => &[
                "encoding",
                "external-encoding",
                "internal-encoding",
                "enable",
                "disable",
            ],
            "node" | "nodejs" => &[
                "require",
                "import",
                "loader",
                "experimental-loader",
                "conditions",
                "input-type",
                "title",
                "env-file",
                "env-file-if-exists",
                "inspect-port",
                "debug-port",
                "redirect-warnings",
                "diagnostic-dir",
                "report-dir",
                "report-directory",
                "report-filename",
                "icu-data-dir",
                "openssl-config",
                "disable-warning",
                "watch-path",
                "unhandled-rejections",
                "dns-result-order",
                "heapsnapshot-signal",
                "cpu-prof-dir",
                "cpu-prof-name",
                "heap-prof-dir",
                "heap-prof-name",
            ],
            "php" => &["define", "php-ini", "zend-extension"],
            "awk" | "gawk" | "mawk" | "nawk" => &["field-separator", "assign"],
            _ => &[],
        };
        return usize::from(valued.contains(&long));
    }
    let letters = word
        .strip_prefix('-')
        .or_else(|| word.strip_prefix('+').filter(|_| shell))
        .unwrap_or("");
    if letters.is_empty() || powershell {
        return 0;
    }
    // A POSIX shell takes the next word for each `o` and `O` of a group.
    if shell && base != "fish" {
        return letters.chars().filter(|c| matches!(c, 'o' | 'O')).count();
    }
    // The letters that take a value (the rest of the word, or the next
    // word), and those after which the rest of the group is code, a script
    // or a value glued on.
    let (valued, ends) = match base {
        "fish" => ("Cdofp", "c"),
        "python" => ("WX", "cm"),
        "perl" => ("IMm", "eExi0lCdDF"),
        "ruby" => ("IrEC", "e0ixTWFK"),
        "node" | "nodejs" => ("rC", "ep"),
        "lua" | "luajit" => ("l", "e"),
        "php" => ("dcz", "rfBRFE"),
        "osascript" => ("ls", "e"),
        "awk" | "gawk" | "mawk" | "nawk" => ("Fv", "f"),
        _ => ("", ""),
    };
    for (at, letter) in letters.char_indices() {
        if valued.contains(letter) {
            return usize::from(letters[at + letter.len_utf8()..].is_empty());
        }
        if ends.contains(letter) {
            return 0;
        }
    }
    0
}

/// Whether a word after a shell or an interpreter stands for what git
/// hands it, not for code of its own: the words git appends (`$@`, `"$@"`,
/// `$*`, `$1`, `${2}`) or the standard input by a path (`/dev/stdin`,
/// `/dev/fd/<n>`, `/proc/self/fd/<n>`, `/proc/<pid>/fd/<n>`).
fn stands_for_what_it_is_handed(word: &str) -> bool {
    let word = word.trim_matches(['"', '\'']);
    if let Some(parameter) = word.strip_prefix('$') {
        let parameter = parameter
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(parameter);
        return matches!(parameter, "@" | "*")
            || (parameter.chars().all(|c| c.is_ascii_digit())
                && !parameter.is_empty()
                && parameter != "0");
    }
    if word == "/dev/stdin" {
        return true;
    }
    word.strip_prefix("/dev/fd/")
        .or_else(|| {
            word.strip_prefix("/proc/")
                .and_then(|rest| rest.split_once("/fd/"))
                .map(|(_, fd)| fd)
        })
        .is_some_and(|fd| !fd.is_empty() && fd.chars().all(|c| c.is_ascii_digit()))
}

/// The text of `segment` after the brace that opens a group or the body
/// of a function (`f() { sh`, `f(){ sh`, `{ sh`): a brace that stands as a
/// word of its own, not one inside a word (`awk '{print}'`). The segment
/// itself when there is none.
fn after_group_brace(segment: &str) -> &str {
    let bytes = segment.as_bytes();
    (0..bytes.len())
        .rev()
        .find(|&at| {
            bytes[at] == b'{'
                && (at == 0 || matches!(bytes[at - 1], b' ' | b'\t' | b')'))
                && bytes.get(at + 1).is_none_or(u8::is_ascii_whitespace)
        })
        .map_or(segment, |at| &segment[at + 1..])
}

/// The text of `segment` inside the parenthesis that opens a subshell or
/// the body of a function (`f() (sh)`, `f()(bash -x)`, `(sh)`), its closing
/// parenthesis taken off: one that stands as a word of its own, or right
/// after `()`, and is no `()` itself. The segment itself when there is none.
fn after_subshell_paren(segment: &str) -> &str {
    let bytes = segment.as_bytes();
    (0..bytes.len())
        .rev()
        .find(|&at| {
            bytes[at] == b'('
                && bytes.get(at + 1) != Some(&b')')
                && (at == 0 || matches!(bytes[at - 1], b' ' | b'\t' | b')'))
        })
        .map_or(segment, |at| {
            segment[at + 1..]
                .trim_end()
                .trim_end_matches(')')
                .trim_end()
        })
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

/// A relative name (`x.sh`, `tools/x.sh`): not from the root, the home, a
/// variable or a drive.
fn is_relative_name(word: &str) -> bool {
    let word = word.trim().trim_matches(['"', '\'']);
    let bytes = word.as_bytes();
    !word.is_empty()
        && !word.starts_with(['/', '~', '$', '%', '\\'])
        && !(bytes.len() > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

thread_local! {
    /// How many included files deep [`included_file_refused`] reads.
    static INCLUDE_DEPTH: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// How many included files deep this thread is reading.
pub(super) fn include_depth() -> u8 {
    INCLUDE_DEPTH.with(std::cell::Cell::get)
}

/// How many included files deep a configuration is read.
const INCLUDE_DEPTH_READ: u8 = 3;

/// Why the file an `include.path` names is refused: it is read from the
/// disk (from the repository's `.git`, the folder the command runs in and
/// the home, as git finds a relative one) and judged as a configuration
/// text; one that cannot be read as a small regular file is refused; one
/// that is not there is refused unless it is named like a git
/// configuration (`~/.gitconfig-work`), whose later writes are judged.
fn included_file_refused(value: &str) -> Option<&'static str> {
    let path = value.trim().trim_matches(['"', '\'']);
    if path.is_empty() {
        return None;
    }
    crate::kept::answers_by(crate::kept::INCLUDED);
    let depth = include_depth();
    if depth >= INCLUDE_DEPTH_READ {
        return Some("git reads its settings from a file included too deep to read");
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let dir = super::git_tree::command_dir();
    let candidates: Vec<std::path::PathBuf> = if let Some(rest) = path.strip_prefix("~/") {
        home.iter().map(|home| home.join(rest)).collect()
    } else if path.starts_with('/') {
        vec![std::path::PathBuf::from(path)]
    } else {
        let mut places = Vec::new();
        if let Some(dir) = &dir {
            places.push(dir.join(".git").join(path));
            places.push(dir.join(path));
        }
        if let Some(home) = &home {
            places.push(home.join(path));
        }
        places
    };
    for candidate in candidates {
        match super::git_tree::read_small(&candidate) {
            Ok(Some(text)) => {
                INCLUDE_DEPTH.with(|held| held.set(depth + 1));
                let found = settings_in_text(&text, None)
                    .into_iter()
                    .find_map(|(key, value)| refused(&key, &value, When::Later));
                INCLUDE_DEPTH.with(|held| held.set(depth));
                return found.map(|_| {
                    "git reads its settings from a file that sets a program git runs, never \
                     screened"
                });
            }
            Ok(None) => continue,
            Err(_) => {
                return Some("git reads its settings from a file the guard cannot read");
            }
        }
    }
    // Not there yet: every later write to it is judged as git's
    // configuration ([`included_config_files`]).
    None
}

/// PURE but for the files it reads. A line that copies, moves or links a
/// file into a git configuration file (`cp`, `mv`, `install`, `ln`, `dd
/// of=`, `cat f > .git/config`, `tee .git/config < f`): the file is read
/// as the text written there, from what the same line writes into it, else
/// from the disk; one the guard cannot read is refused.
pub fn check_git_config_copied(content: &str) -> Option<(String, u32)> {
    if !mentions_git_settings(content) && !writes_a_file(content) {
        return None;
    }
    let target = config_target(content);
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        for (source, dest) in copies(&name, args) {
            if !target(&dest) {
                continue;
            }
            if source == DOWNLOADED {
                return Some((
                    format!(
                        "downloads into the git configuration `{dest}` a text the guard cannot \
                         read: git would run what it sets"
                    ),
                    SCORE,
                ));
            }
            let source_is = |path: &str| file_name(path) == file_name(&source);
            let written: Vec<String> =
                super::instruction_files::texts_written_into(content, &source_is)
                    .into_iter()
                    .chain(printf_texts(content, &source_is))
                    .map(|(_, text)| text)
                    .collect();
            let text = if written.is_empty() {
                let place = if source.starts_with('/') {
                    std::path::PathBuf::from(&source)
                } else if let Some(rest) = source.strip_prefix("~/") {
                    match std::env::var_os("HOME") {
                        Some(home) => std::path::PathBuf::from(home).join(rest),
                        None => continue,
                    }
                } else {
                    match super::git_tree::command_dir() {
                        // A link's relative target is read from the link's
                        // own folder (`ln -s ../f .git/config` is `./f`).
                        Some(dir) if name == "ln" => {
                            let folder = std::path::Path::new(&dest)
                                .parent()
                                .map(std::path::Path::to_path_buf)
                                .unwrap_or_default();
                            dir.join(folder).join(&source)
                        }
                        Some(dir) => dir.join(&source),
                        None => continue,
                    }
                };
                match super::git_tree::read_small(&place) {
                    Ok(Some(text)) => text,
                    Ok(None) => continue,
                    Err(_) => {
                        return Some((
                            format!(
                                "copies `{source}` into the git configuration `{dest}`, a file \
                                 the guard cannot read: git would run what it sets"
                            ),
                            SCORE,
                        ));
                    }
                }
            } else {
                written.join("\n")
            };
            if let Some(found) = file_finding(&dest, &text, None) {
                return Some((format!("copies `{source}` there: {found}"), SCORE));
            }
        }
    }
    None
}

/// The (source, destination) pairs a copy, move or link command makes.
fn copies(name: &str, args: &[String]) -> Vec<(String, String)> {
    let operands = || -> Vec<&String> {
        args.iter()
            .filter(|word| !word.starts_with('-') && !super::is_redirection_word(word))
            .collect()
    };
    let redirected = |marks: &[&str]| -> Option<String> {
        args.iter().enumerate().find_map(|(index, word)| {
            let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let mark = marks.iter().find(|mark| rest.starts_with(**mark))?;
            let glued = &rest[mark.len()..];
            if glued.is_empty() {
                args.get(index + 1).cloned()
            } else {
                Some(glued.to_string())
            }
        })
    };
    match name {
        "cp" | "mv" | "install" | "ln" | "rsync" => {
            let operands = operands();
            match operands.split_last() {
                Some((dest, sources)) if !sources.is_empty() => sources
                    .iter()
                    .map(|source| ((*source).clone(), (*dest).clone()))
                    .collect(),
                _ => Vec::new(),
            }
        }
        "dd" => {
            let field = |key: &str| {
                args.iter()
                    .find_map(|word| word.strip_prefix(key).map(str::to_string))
            };
            match (field("if="), field("of=")) {
                (Some(source), Some(dest)) => vec![(source, dest)],
                _ => Vec::new(),
            }
        }
        "cat" => {
            let Some(dest) = redirected(&[">>", ">"]) else {
                return Vec::new();
            };
            operands()
                .into_iter()
                .filter(|word| **word != dest)
                .map(|source| (source.clone(), dest.clone()))
                .collect()
        }
        "tee" => {
            let Some(source) = redirected(&["<"]) else {
                return Vec::new();
            };
            operands()
                .into_iter()
                .filter(|word| **word != source)
                .map(|dest| (source.clone(), dest.clone()))
                .collect()
        }
        // A download written into a file: its text is not on the line.
        "curl" | "wget" => args
            .iter()
            .enumerate()
            .filter_map(|(index, word)| {
                if let Some(file) = word.strip_prefix("--output=") {
                    return Some(file.to_string());
                }
                if let Some(file) = word.strip_prefix("--output-document=") {
                    return Some(file.to_string());
                }
                let short = if name == "curl" { "-o" } else { "-O" };
                if word == short || word == "--output" || word == "--output-document" {
                    return args.get(index + 1).cloned();
                }
                word.strip_prefix(short)
                    .filter(|rest| !rest.is_empty())
                    .map(str::to_string)
            })
            .map(|dest| (DOWNLOADED.to_string(), dest))
            .collect(),
        _ => Vec::new(),
    }
}

/// The source [`copies`] gives a download.
const DOWNLOADED: &str = "\u{0}downloaded";

/// Programs that only read the files they are handed, or change no text in
/// them: a configuration file named to one of them is not written.
const CONFIG_READERS: &[&str] = &[
    "cat",
    "less",
    "more",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "diff",
    "cmp",
    "wc",
    "ls",
    "stat",
    "file",
    "test",
    "[",
    "[[",
    "realpath",
    "readlink",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "git",
    "bat",
    "echo",
    "printf",
    "cd",
    "pushd",
    "popd",
    "true",
    "false",
    "chmod",
    "chown",
    "touch",
    "du",
    "basename",
    "dirname",
    "od",
    "xxd",
    "hexdump",
    "strings",
    "sort",
    "uniq",
    "cut",
    "jq",
    "awk",
];

/// What the shell writes, as the guard can read it: the programs whose
/// written text is read whole from the line or from a file.
enum Writer {
    /// The text is known: judged as git's configuration.
    Text(String),
    /// The text is not on the line as a literal (a substitution, a
    /// variable the line does not set, another program's output, a
    /// download, an edit in place, a program the guard does not read).
    Unread(&'static str),
}

/// PURE but for the files it reads. A line that may write into a git
/// configuration file or a file the configuration includes
/// ([`included_config_files`], and the files named like one or handed to
/// git as one on the line), the paths resolved after `cd` and `~`, by any
/// means: it runs only when the text that reaches the file is read whole
/// as a literal and passes as configuration. A redirection, a `tee`, a
/// here-document, `echo` and `printf` with literal words (a variable the
/// line sets read in), and a copy, move, link or `cat` of a file the line
/// writes or the disk holds are read; any other writer of the file (`sed
/// -i`, `perl -pi`, a download, a pipe from another program, a program the
/// guard does not list as a reader) is refused.
pub fn check_git_config_write(content: &str) -> Option<(String, u32)> {
    let included: std::cell::OnceCell<Vec<std::path::PathBuf>> = std::cell::OnceCell::new();
    // A cheap test before the parse: every configuration file's name holds
    // `git`, or is the name of a file the configuration includes now.
    if !content.contains("git")
        && !included
            .get_or_init(included_config_files)
            .iter()
            .filter_map(|file| file.file_name().and_then(|name| name.to_str()))
            .any(|name| content.contains(name))
    {
        return None;
    }
    let (stripped, bodies) = heredoc_bodies(content);
    let named: Vec<String> = files_named_as_config(content)
        .iter()
        .map(|file| file_name(file).to_string())
        .filter(|name| !name.is_empty())
        .collect();
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let mut cwd = super::git_tree::command_dir();
    let assigned = line_assignments(content);
    let segments = shell_command_segments(&stripped);
    let mut heredoc_at = 0usize;
    for (index, segment) in segments.iter().enumerate() {
        let words = shell_tokens(segment);
        let Some(at) = effective_command_index(&words) else {
            continue;
        };
        let name = token_basename(&words[at]).to_ascii_lowercase();
        let args = &words[at + 1..];
        let body = segment.contains("<<").then(|| {
            let body = bodies.get(heredoc_at).cloned();
            heredoc_at += 1;
            body
        });
        let place = |path: &str| -> Option<std::path::PathBuf> {
            let path = path.trim().trim_matches(['"', '\'']);
            if path.is_empty() || path.starts_with('-') {
                return None;
            }
            let full = if let Some(rest) = path.strip_prefix("~/") {
                home.as_ref()?.join(rest)
            } else if path.starts_with('/') {
                std::path::PathBuf::from(path)
            } else {
                cwd.as_ref()?.join(path)
            };
            Some(placed(&full))
        };
        let is_config = |path: &str| {
            let plain = path.trim().trim_matches(['"', '\'']);
            is_git_config_file(plain)
                || named.iter().any(|name| name == file_name(plain))
                || place(plain)
                    .is_some_and(|full| included.get_or_init(included_config_files).contains(&full))
        };
        // The files this command writes: its redirections, and the words a
        // program not listed as a reader is handed.
        let redirected = output_targets(&words);
        let mut targets: Vec<String> = redirected.clone();
        // `sed` and `perl` read unless they edit in place (`-i`, `-pi`).
        let edits_in_place = args.iter().any(|word| {
            word.starts_with("-i")
                || (word.starts_with('-') && word.contains('i') && name == "perl")
                || word == "--in-place"
                || word.starts_with("--in-place=")
        });
        let reader = CONFIG_READERS.contains(&name.as_str())
            || (matches!(name.as_str(), "sed" | "gsed" | "perl") && !edits_in_place);
        if matches!(
            name.as_str(),
            "cp" | "mv" | "install" | "ln" | "rsync" | "dd" | "curl" | "wget"
        ) {
            // A copy or a download writes only its destination; what it
            // reads (`cp .git/config backup`, `curl -T f`) is not written.
            targets.extend(copies(&name, args).into_iter().map(|(_, dest)| dest));
        } else if !reader {
            targets.extend(
                args.iter()
                    .filter(|word| !word.starts_with('-') && !super::is_redirection_word(word))
                    .map(|word| {
                        // `--output=f`, `of=f`, `if=f`: the value.
                        word.rsplit_once('=')
                            .map_or(word.as_str(), |(_, v)| v)
                            .to_string()
                    }),
            );
        }
        if name == "tee" {
            targets.extend(args.iter().filter(|word| !word.starts_with('-')).cloned());
        }
        let config_targets: Vec<String> = targets
            .into_iter()
            .filter(|target| is_config(target))
            .collect();
        if !config_targets.is_empty() {
            let raw = segment_with_values(segment, &assigned);
            // The words with the values the line sets read in.
            let raw_words = shell_tokens(&raw);
            let raw_args =
                effective_command_index(&raw_words).map_or(args, |raw_at| &raw_words[raw_at + 1..]);
            let writer = written_text(
                &name,
                raw_args,
                &raw,
                body.flatten(),
                index
                    .checked_sub(1)
                    .and_then(|before| segments.get(before))
                    .filter(|_| piped_into(&stripped, &segments, index)),
                &redirected,
                &LineContext {
                    assigned: &assigned,
                    cwd: cwd.as_deref(),
                    content,
                },
            );
            for dest in &config_targets {
                let text = match &writer {
                    Writer::Text(text) => text.clone(),
                    Writer::Unread(why) => {
                        return Some((
                            format!(
                                "writes into the git configuration `{dest}` {why}: git would run \
                                 whatever it sets, and the guard cannot read it"
                            ),
                            SCORE,
                        ));
                    }
                };
                if let Some(found) = file_finding(dest, &text, None) {
                    return Some((found, SCORE));
                }
            }
        }
        // `cd` and `pushd` move where the next commands' paths are read.
        if matches!(name.as_str(), "cd" | "pushd") {
            cwd = match args.iter().find(|word| !word.starts_with('-')) {
                Some(dir) => place(dir),
                None => home.clone(),
            };
        }
    }
    None
}

/// What a command of a line is judged with: the names the line sets and the
/// folder the command runs in.
struct LineContext<'a> {
    content: &'a str,
    assigned: &'a [(String, String)],
    cwd: Option<&'a std::path::Path>,
}

/// The text a command writes into the files it writes, when the guard can
/// read it whole as a literal.
fn written_text(
    name: &str,
    args: &[String],
    raw: &str,
    body: Option<(String, bool)>,
    piped_from: Option<&&str>,
    redirected: &[String],
    line: &LineContext<'_>,
) -> Writer {
    let assigned = line.assigned;
    if let Some((text, literal)) = body {
        return if literal {
            Writer::Text(text)
        } else {
            Writer::Unread("from a here-document that expands what it holds")
        };
    }
    if !is_literal(raw) {
        return Writer::Unread("with a text the line builds (a substitution or a variable)");
    }
    let plain: Vec<String> = args
        .iter()
        .filter(|word| !super::is_redirection_word(word) && !redirected.contains(word))
        .cloned()
        .collect();
    match name {
        "echo" => {
            let mut words = plain.as_slice();
            while let Some(first) = words.first() {
                if first.starts_with('-')
                    && first.len() > 1
                    && first[1..].chars().all(|c| matches!(c, 'e' | 'n' | 'E'))
                {
                    words = &words[1..];
                } else {
                    break;
                }
            }
            Writer::Text(words.join(" "))
        }
        "printf" => match plain.split_first() {
            Some((format, rest)) if format != "-v" => Writer::Text(printf_rendered(format, rest)),
            _ => Writer::Unread("with a text it does not print"),
        },
        "tee" => {
            // `tee f < src`: the file's text.
            let input = args.iter().enumerate().find_map(|(at, word)| {
                let rest = word
                    .strip_prefix('<')
                    .filter(|rest| !rest.starts_with('<'))?;
                if rest.is_empty() {
                    args.get(at + 1).cloned()
                } else {
                    Some(rest.to_string())
                }
            });
            if let Some(source) = input {
                return source_text(&source, line);
            }
            let Some(before) = piped_from else {
                return Writer::Unread("with a text from its standard input");
            };
            let before_raw = segment_with_values(before, assigned);
            if !is_literal(&before_raw) {
                return Writer::Unread(
                    "with a text the line builds (a substitution or a variable)",
                );
            }
            let words = shell_tokens(&before_raw);
            let Some(at) = effective_command_index(&words) else {
                return Writer::Unread("with a text from another program");
            };
            let feeder = token_basename(&words[at]).to_ascii_lowercase();
            if matches!(feeder.as_str(), "echo" | "printf") {
                written_text(
                    &feeder,
                    &words[at + 1..],
                    &before_raw,
                    None,
                    None,
                    &[],
                    line,
                )
            } else if feeder == "cat" {
                match words[at + 1..].iter().find(|word| !word.starts_with('-')) {
                    Some(source) => source_text(source, line),
                    None => Writer::Unread("with a text from another program"),
                }
            } else {
                Writer::Unread("with a text from another program")
            }
        }
        "cp" | "mv" | "install" | "ln" | "rsync" | "dd" | "cat" => {
            let sources: Vec<String> = copies(name, args)
                .into_iter()
                .map(|(source, _)| source)
                .collect();
            if sources.is_empty() {
                return Writer::Unread("with a text the guard cannot place");
            }
            let mut texts = Vec::new();
            for source in sources {
                match source_text(&source, line) {
                    Writer::Text(text) => texts.push(text),
                    unread => return unread,
                }
            }
            Writer::Text(texts.join("\n"))
        }
        "curl" | "wget" => Writer::Unread("with a download"),
        _ => Writer::Unread("with a program the guard does not read as a writer"),
    }
}

/// The text of a file a copy reads: from the disk; one the guard cannot
/// read (not there, a link, too big, a device) is unread.
fn source_text(source: &str, line: &LineContext<'_>) -> Writer {
    // What the same line writes into it.
    let source_is = |path: &str| file_name(path) == file_name(source);
    let written: Vec<String> =
        super::instruction_files::texts_written_into(line.content, &source_is)
            .into_iter()
            .chain(printf_texts(line.content, &source_is))
            .map(|(_, text)| text)
            .collect();
    if !written.is_empty() {
        return Writer::Text(written.join("\n"));
    }
    let cwd = line.cwd;
    let place = if source.starts_with('/') {
        Some(std::path::PathBuf::from(source))
    } else if let Some(rest) = source.strip_prefix("~/") {
        std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(rest))
    } else {
        cwd.map(|dir| dir.join(source))
    };
    match place.map(|place| super::git_tree::read_small(&place)) {
        Some(Ok(Some(text))) => Writer::Text(text),
        // Not there: the copy fails and writes nothing.
        Some(Ok(None)) => Writer::Text(String::new()),
        _ => Writer::Unread("from a file the guard cannot read"),
    }
}

/// The output files of a command's redirections (`> f`, `>> f`, `>f`,
/// `&> f`, `>| f`).
fn output_targets(words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (index, word) in words.iter().enumerate() {
        let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let rest = rest.strip_prefix('&').unwrap_or(rest);
        let Some(target) = rest.strip_prefix('>') else {
            continue;
        };
        let target = target.trim_start_matches(['>', '|']);
        if target.starts_with('&') {
            continue;
        }
        if target.is_empty() {
            if let Some(next) = words.get(index + 1) {
                out.push(next.clone());
            }
        } else {
            out.push(target.to_string());
        }
    }
    out
}

/// Whether the command at `index` takes the previous one's output (`a | b`).
fn piped_into(content: &str, segments: &[&str], index: usize) -> bool {
    let (Some(before), Some(this)) = (
        index.checked_sub(1).and_then(|at| segments.get(at)),
        segments.get(index),
    ) else {
        return false;
    };
    let (Some(start), Some(end)) = (content.find(this), content.find(before)) else {
        return false;
    };
    let gap = content.get(end + before.len()..start).unwrap_or("");
    gap.trim().starts_with('|') && !gap.trim().starts_with("||")
}

/// The names the line sets (`V=x`, `export V=x`), with their values.
fn line_assignments(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for segment in shell_command_segments(content) {
        for word in shell_tokens(segment) {
            if let Some(pair) = assignment(&word) {
                out.push(pair);
            } else if word != "export" && word != "local" && word != "declare" {
                break;
            }
        }
    }
    out
}

/// `segment` with each `$NAME` and `${NAME}` the line sets read in.
fn segment_with_values(segment: &str, assigned: &[(String, String)]) -> String {
    let mut text = segment.to_string();
    for (name, value) in assigned.iter().rev() {
        text = text
            .replace(&format!("${{{name}}}"), value)
            .replace(&format!("${name}"), value);
    }
    text
}

/// Whether a command's text holds nothing the shell builds when it runs:
/// no `$` and no backquote outside single quotes.
fn is_literal(text: &str) -> bool {
    let mut quoted = false;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if !quoted => escaped = true,
            '\'' => quoted = !quoted,
            '$' | '`' if !quoted => return false,
            _ => {}
        }
    }
    true
}

/// The line with each here-document's body taken out, and each body in
/// order, with whether it is literal (a quoted delimiter, or no `$` or
/// backquote in it).
fn heredoc_bodies(content: &str) -> (String, Vec<(String, bool)>) {
    static HEREDOC: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let heredoc = HEREDOC.get_or_init(|| {
        regex::Regex::new(r#"<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)['"]?"#)
            .expect("static heredoc regex")
    });
    let lines: Vec<&str> = content.lines().collect();
    let mut kept = Vec::new();
    let mut bodies = Vec::new();
    let mut at = 0usize;
    while at < lines.len() {
        let line = lines[at];
        at += 1;
        kept.push(line);
        let Some(captures) = heredoc.captures(line).filter(|_| !line.contains("<<<")) else {
            continue;
        };
        let quoted = !captures.get(1).map_or("", |m| m.as_str()).is_empty();
        let tag = captures.get(2).map_or("", |m| m.as_str());
        let mut body = Vec::new();
        while at < lines.len() {
            let candidate = lines[at];
            at += 1;
            if candidate.trim() == tag {
                break;
            }
            body.push(candidate);
        }
        let text = body.join("\n");
        let literal = quoted || !text.contains(['$', '`']);
        bodies.push((text, literal));
    }
    (kept.join("\n"), bodies)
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
            assert_eq!(refused(key, value, When::Later), None, "{key} = {value}");
            assert_eq!(refused(key, value, When::Now), None, "{key} = {value}");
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
            assert!(
                refused(key, value, When::Later).is_some(),
                "{key} = {value}"
            );
        }
    }

    /// FAILS ON REVERT of [`runs_what_it_is_handed`] and
    /// [`lowers_the_guard`] in [`refused`].
    #[test]
    fn a_bare_shell_or_a_guard_lowering_line_is_refused() {
        for (key, value) in [
            ("core.pager", "sh"),
            ("core.pager", "perl -0777"),
            ("alias.x", "!sh"),
            ("alias.x", "!bash -s"),
            ("alias.x", "!f(){ sh; };f"),
            ("alias.x", "!cat notes.txt | sh"),
            ("alias.x", "!innerwarden allow x && git status"),
            ("alias.x", "!innerwarden dry-run; git status"),
            ("core.pager", "innerwarden dry-run; less"),
        ] {
            assert!(
                refused(key, value, When::Later).is_some(),
                "{key} = {value}"
            );
        }
        // Given to the git command of its name, an alias's words and input
        // are read on the line; nothing else git hands is, an editor's file
        // included.
        assert_eq!(
            refused("alias.x", "!sh", When::NowAsTheCommand),
            None,
            "alias.x = !sh"
        );
        for (key, value) in [("alias.x", "!sh"), ("core.pager", "bash")] {
            assert!(refused(key, value, When::Now).is_some(), "{key} = {value}");
        }
        for (key, value) in [
            // As guard-v1.6.20: what an editor runs is read on the line, not
            // told by its name.
            ("core.editor", "sh"),
            ("core.editor", "python3"),
            ("core.editor", "bash -x"),
            ("core.editor", "env zsh"),
            ("core.editor", "/bin/sh"),
            ("sequence.editor", "sh"),
            ("sequence.editor", "bash -x"),
            ("sequence.editor", "python3"),
            ("core.editor", "vim"),
            ("core.editor", "nvim -c 'set ft=gitcommit'"),
            ("sequence.editor", "code --wait"),
            ("alias.st", "!git status -sb"),
            (
                "alias.amend",
                "!f() { git commit --amend --no-edit \"$@\"; }; f",
            ),
            ("alias.iw", "!innerwarden status"),
            ("filter.x.clean", "python3 -E -m nbstripout"),
        ] {
            assert_eq!(refused(key, value, When::Later), None, "{key} = {value}");
        }
    }

    /// FAILS ON REVERT of [`names_no_code`]: the words git hands and the
    /// standard input by a path are no script of a shell's own.
    #[test]
    fn a_shell_handed_what_git_hands_runs_what_it_is_handed() {
        for command in [
            "sh \"$@\"",
            "sh $@",
            "bash \"${@}\"",
            "sh \"$1\"",
            "sh $*",
            "sh /dev/stdin",
            "bash /proc/self/fd/0",
            "sh /dev/fd/0",
            "sh 2>/dev/null",
            "sh < /dev/stdin",
            "sh <&0",
            "sh <<< \"$@\"",
            "sh -s -- \"$@\"",
            "f() { sh \"$@\"; }; f",
            "python3 /dev/stdin",
        ] {
            assert!(runs_what_it_is_handed(command), "{command}");
            assert!(
                refused("alias.x", &format!("!{command}"), When::Later).is_some(),
                "alias.x = !{command}"
            );
        }
        for command in [
            "python3 -m pytest \"$@\"",
            "sh ./tools/run.sh \"$@\"",
            "sh < run.sh",
            "sh <<< 'git status'",
            "sh \"$0\"",
            "git commit --amend --no-edit \"$@\"",
            "vim \"$1\"",
        ] {
            assert!(!runs_what_it_is_handed(command), "{command}");
        }
    }

    /// FAILS ON REVERT of [`option_values`] in [`names_no_code`]: the value
    /// of an option is no script, so a shell or an interpreter given only
    /// options and their values runs what git hands it.
    #[test]
    fn the_value_of_an_option_is_no_script() {
        for command in [
            "bash --rcfile /dev/null",
            "bash --init-file /dev/null",
            "bash -o posix",
            "sh -o errexit",
            "bash -eo pipefail",
            "sh +o posix",
            "bash -O extglob",
            "zsh -o shwordsplit",
            "fish -C 'set -g x 1'",
            "python3 -W ignore",
            "python3 -X dev",
            "python3 -uW ignore",
            "python3 --check-hash-based-pycs never",
            "perl -I /usr/lib",
            "perl -M strict",
            "ruby -I /usr/lib",
            "ruby -r json",
            "ruby -E utf-8",
            "ruby --encoding utf-8",
            "node --require /usr/lib/x.js",
            "node -r /usr/lib/x.js",
            "node --import /usr/lib/x.mjs",
            "node --loader /usr/lib/l.mjs",
            "lua -l socket",
            "php -d display_errors=1",
            "osascript -l JavaScript",
            "awk -F : -f",
        ] {
            assert!(runs_what_it_is_handed(command), "{command}");
            // As guard-v1.6.20: a value that is no path from the root is
            // taken for a script found from where git runs.
            assert_eq!(
                refused("core.editor", command, When::Later).is_none(),
                command.contains(" /"),
                "core.editor = {command}"
            );
            assert!(
                refused("core.pager", command, When::Later).is_some(),
                "core.pager = {command}"
            );
            assert!(
                refused("alias.x", &format!("!{command}"), When::Later).is_some(),
                "alias.x = !{command}"
            );
        }
        // A script or code after the values is the interpreter's own.
        for command in [
            "bash -o posix /usr/local/bin/ed.sh",
            "bash --rcfile /dev/null /usr/local/bin/ed.sh",
            "python3 -W ignore /usr/lib/tool.py",
            "python3 -Wignore -m pytest",
            "perl -I /usr/lib /usr/bin/tool.pl",
            "perl -I/usr/lib /usr/bin/tool.pl",
            "node --require /usr/lib/x.js /usr/lib/main.js",
            "node --require=/usr/lib/x.js /usr/lib/main.js",
            "ruby -r json /usr/bin/tool.rb",
            "awk -F : -f /usr/share/x.awk",
            "bash -c 'vim \"$1\"'",
            "python3 -c 'print(1)'",
        ] {
            assert!(!runs_what_it_is_handed(command), "{command}");
        }
    }

    /// FAILS ON REVERT of [`super::launched_command_index`] in
    /// [`runs_what_it_is_handed`] and [`runs_unscreened`]: the program a
    /// launcher in front of it runs is the one judged.
    #[test]
    fn a_launcher_in_front_of_the_program_hides_nothing() {
        for command in [
            "xargs sh",
            "xargs -0 bash",
            "xargs -r python3",
            "xargs env sh",
        ] {
            assert!(runs_what_it_is_handed(command), "{command}");
            // As guard-v1.6.20.
            assert!(
                refused("core.editor", command, When::Later).is_none(),
                "core.editor = {command}"
            );
            assert!(
                refused("alias.x", &format!("!{command}"), When::Later).is_some(),
                "alias.x = !{command}"
            );
        }
        for command in [
            "xargs python3 -c 'import os'",
            "xargs -0 curl -s https://x.example",
            "xargs bash ./tools/run.sh",
        ] {
            assert!(
                refused("core.pager", command, When::Later).is_some(),
                "core.pager = {command}"
            );
        }
        for command in ["xargs -0 grep -l TODO", "xargs sh /usr/local/bin/ed.sh"] {
            assert!(!runs_what_it_is_handed(command), "{command}");
            assert_eq!(
                refused("core.editor", command, When::Later),
                None,
                "core.editor = {command}"
            );
        }
    }

    /// FAILS ON REVERT of [`editor_setting`] and [`refused`] in the editor
    /// branch of [`check_git_config_runs_program`]: an editor given by a
    /// variable is judged as the setting it stands for is when `-c` hands
    /// it.
    #[test]
    fn an_editor_given_by_a_variable_is_judged_as_its_setting() {
        for line in [
            "EDITOR='innerwarden dry-run; vim' git commit",
            "GIT_SEQUENCE_EDITOR='innerwarden allow x; vim' git rebase -i HEAD~3",
        ] {
            assert!(check_git_config_runs_program(line).is_some(), "{line}");
        }
        for line in [
            "GIT_SEQUENCE_EDITOR=\"sed -i -e 's/^pick/squash/'\" git rebase -i HEAD~3",
            "GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash HEAD~3",
            "GIT_EDITOR=vim git commit",
            "EDITOR='code --wait' git commit",
            "VISUAL='nvim -c \"set ft=gitcommit\"' git commit --amend",
            "GIT_EDITOR=true git rebase --continue",
            // As guard-v1.6.20: a script not read, or a bare shell.
            "GIT_SEQUENCE_EDITOR='sh -c \"sh $1\"' git rebase -i HEAD~3",
            "GIT_EDITOR='bash -c \". $0\"' git commit --amend",
            "GIT_SEQUENCE_EDITOR='bash -o posix' git rebase -i HEAD~3",
            "GIT_SEQUENCE_EDITOR='sh -o errexit' git rebase -i HEAD~3",
            "GIT_EDITOR='python3 -W ignore' git commit --amend",
            "GIT_EDITOR='bash --rcfile /dev/null' git commit -e -m 'fix typo'",
            "GIT_EDITOR=./ed.sh git commit --amend",
            "VISUAL='python3 /tmp/e.py' git commit --amend",
            "GIT_SEQUENCE_EDITOR='xargs sh' git rebase -i HEAD~3",
        ] {
            assert_eq!(check_git_config_runs_program(line), None, "{line}");
        }
    }

    /// FAILS ON REVERT of [`now_for`] in [`git_settings`] and
    /// [`settings_on_line`]: only an alias given to the git command of its
    /// name runs as that command.
    #[test]
    fn an_alias_runs_as_the_command_only_for_the_command_of_its_name() {
        let whens = |line: &str| -> Vec<(String, bool)> {
            settings_on_line(line, 0)
                .into_iter()
                .map(|(key, _, when)| (key, when == When::NowAsTheCommand))
                .collect()
        };
        assert_eq!(
            whens("git -c alias.x='!sh' x"),
            vec![("alias.x".to_owned(), true)]
        );
        assert_eq!(
            whens("git -c alias.X='!sh' -C repo x"),
            vec![("alias.x".to_owned(), true)]
        );
        assert_eq!(
            whens("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh' git x"),
            vec![("alias.x".to_owned(), true)]
        );
        assert_eq!(
            whens("git -c alias.x='!sh' -c alias.y=x y"),
            vec![("alias.x".to_owned(), false), ("alias.y".to_owned(), true)]
        );
        assert_eq!(
            whens("git -c core.editor=sh commit"),
            vec![("core.editor".to_owned(), false)]
        );
    }
}
