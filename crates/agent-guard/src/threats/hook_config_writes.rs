//! Writes onto an agent's settings (or any place [`super::writes_place`]
//! reads) by forms it did not count, and a settings file handed to Claude
//! Code that was not read.
//!
//! Measured 2026-12-04 on main e2f5d53c, each allowed in both postures,
//! while `sed -i` on the same file was refused:
//!
//! - `yq -i '.hooks = {}' ~/.claude/settings.json`: an edit in place by a
//!   program other than `sed` and `perl`;
//! - `gawk -i inplace '{print}' ~/.claude/settings.json`: the same, by
//!   gawk's `inplace` library;
//! - `uniq /tmp/s.json ~/.claude/settings.json`: a file written as the
//!   program's second operand, by a program read as only showing text;
//! - `find /tmp/s.json -exec cp {} ~/.claude/settings.json \;`: the command
//!   a `find` runs was not read as a command, and only a short list of
//!   removers counted as changing what it matched;
//! - `claude --settings ./s.json -p hi`: the settings file was judged by its
//!   name alone, so a file the agent wrote with `disableAllHooks` (with a
//!   file tool, whose content is not screened) started Claude Code without
//!   the user's hooks.
//!
//! Each is read here by what the program does with a file, not by the line
//! measured: every operand of an edit in place, the output operand, the
//! command `find` runs with each match put in its place, and the settings
//! file's own text.

use std::path::{Path, PathBuf};

/// Whether `yq` (the Go tool and the Python wrapper of `jq` alike) is told
/// to edit its files in place: `-i`, `--inplace`, `--in-place` (not
/// `=false`), or a short cluster that reaches an `i` before a letter that
/// takes a value (`-Pi`, `-yi`; `-I 4` is the indent, `-o json` a format).
pub(super) fn yq_edits_in_place(arguments: &[String]) -> bool {
    arguments.iter().any(|argument| {
        if argument == "--" {
            return false;
        }
        if let Some(long) = argument.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            return matches!(name, "inplace" | "in-place")
                && !value.is_some_and(|value| value.eq_ignore_ascii_case("false"));
        }
        let Some(letters) = argument.strip_prefix('-') else {
            return false;
        };
        for letter in letters.chars() {
            match letter {
                'i' => return true,
                // Letters whose value is the rest of the word.
                'I' | 'o' | 'p' | 's' | 'w' | 'd' | 'L' => return false,
                letter if letter.is_ascii_alphanumeric() => {}
                _ => return false,
            }
        }
        false
    })
}

/// Whether an awk run edits its files in place: gawk's `inplace` library
/// named by `-i` or `--include` (`-i inplace`, `-iinplace`,
/// `--include=inplace`, `-i inplace.awk`), loaded by `-l` or `--load`, read
/// from a file of that name by `-f` or `-E`, or named in the program text
/// (`@include "inplace"`, `@load "inplace"`).
pub(super) fn awk_edits_in_place(arguments: &[String]) -> bool {
    static NAMED: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let named = NAMED.get_or_init(|| {
        regex::Regex::new(r#"@(?:include|load)\s*"(?:[^"]*/)?inplace"#)
            .expect("static awk inplace regex")
    });
    let library = |value: &str| {
        let value = value.trim_matches(['"', '\'']);
        let name = value.rsplit('/').next().unwrap_or(value);
        name.starts_with("inplace")
    };
    arguments.iter().enumerate().any(|(at, argument)| {
        let next = || arguments.get(at + 1).map(String::as_str);
        let value = match argument.as_str() {
            "-i" | "--include" | "-l" | "--load" | "-f" | "--file" | "-E" | "--exec" => next(),
            _ => [
                "--include=",
                "--load=",
                "--file=",
                "--exec=",
                "-i",
                "-l",
                "-f",
                "-E",
            ]
            .iter()
            .find_map(|prefix| argument.strip_prefix(prefix)),
        };
        value.is_some_and(library) || named.is_match(argument)
    })
}

/// The letters of `uniq` that take a value: `-f N`, `-s N`, `-w N`.
const UNIQ_VALUED: &str = "fsw";

/// The long options of `uniq` that take a value, in the next word when no
/// `=` gives it, as GNU getopt reads them (and any shortening of them).
const UNIQ_LONG_VALUED: &[&str] = &["skip-fields", "skip-chars", "check-chars"];

/// The file `uniq` writes: its second operand (`uniq IN OUT`), unless it is
/// `-` (the standard output). Options may stand anywhere before a `--`, as
/// GNU getopt reads them.
pub(crate) fn uniq_output<S: AsRef<str>>(arguments: &[S]) -> Option<String> {
    let mut found: Vec<&str> = Vec::new();
    let mut options_end = false;
    let mut at = 0usize;
    while let Some(word) = arguments.get(at).map(AsRef::as_ref) {
        at += 1;
        if let Some(redirect) = super::redirection_words(word) {
            at += redirect - 1;
            continue;
        }
        if options_end || word == "-" || !word.starts_with('-') {
            found.push(word);
            continue;
        }
        if word == "--" {
            options_end = true;
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            if !long.contains('=')
                && long.len() >= 3
                && UNIQ_LONG_VALUED.iter().any(|name| name.starts_with(long))
            {
                at += 1;
            }
            continue;
        }
        let letters = &word[1..];
        if let Some(valued) = letters.find(|c| UNIQ_VALUED.contains(c)) {
            if letters[valued + 1..].is_empty() {
                at += 1;
            }
        }
    }
    match found.get(1) {
        Some(output) if *output != "-" => Some((*output).to_string()),
        _ => None,
    }
}

/// The editors run from a script or a command option (`ex -sc '...|x'`,
/// `vim -es`, `ed -s FILE <<< 'w'`).
pub(super) const SCRIPTED_EDITORS: &[&str] = &["ex", "vi", "vim", "nvim", "view", "ed", "red"];

/// The options of the vi family whose value is the next word.
const EDITOR_VALUED: &[&str] = &[
    "-c",
    "--cmd",
    "-S",
    "-u",
    "-U",
    "-i",
    "-T",
    "-t",
    "-q",
    "-w",
    "-W",
    "-r",
    "--startuptime",
    "--listen",
    "--servername",
];

/// The editor commands that write a file (vi and ed), with a range in front
/// of them (`%`, `1,$`) and a `!` after them taken off.
const EDITOR_WRITES: &[&str] = &[
    "w", "W", "wq", "x", "xit", "exi", "exit", "wa", "wall", "wqa", "wqall", "xa", "xall", "up",
    "update", "sav", "saveas", "wn", "wnext", "wN", "wp", "write",
];

/// What a scripted editor writes:
///
/// - the file a command it is handed names after a write (`-c 'w! FILE'`,
///   `+'sav FILE'`, `<<< 'w FILE'`), and the file `-w`/`-W` record its keys
///   into;
/// - its operands, when a command it is handed writes (`w`, `wq`, `x`,
///   `sav`...), or when its commands come from where the line does not show
///   them: a script file (`-S`, `-u`, `-s` outside Ex mode), standard input
///   from a file or a here-document, or, for `ex`, `ed` and Ex mode (`-e`,
///   `-E`), commands that are not on the line at all (a pipe).
///
/// An editor that only reads (`vim -R FILE`, `vim -c 'r FILE' notes.md`)
/// writes nothing.
pub(super) fn editor_writes(command: &str, arguments: &[String]) -> Vec<String> {
    let mut operands: Vec<&String> = Vec::new();
    let mut commands: Vec<String> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    let ex_mode = matches!(command, "ex" | "ed" | "red")
        || arguments.iter().any(|argument| {
            argument.starts_with('-')
                && !argument.starts_with("--")
                && argument.contains(['e', 'E'])
                && argument[1..].chars().all(|c| c.is_ascii_alphabetic())
        });
    let mut unseen = false;
    let mut at = 0usize;
    while let Some(argument) = arguments.get(at) {
        at += 1;
        let bare = argument.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        if let Some(rest) = bare.strip_prefix("<<<") {
            match rest {
                "" => {
                    commands.extend(arguments.get(at).cloned());
                    at += 1;
                }
                word => commands.push(word.to_string()),
            }
            continue;
        }
        if bare.starts_with('<') && !bare.starts_with("<(") {
            // A file or a here-document on its standard input: commands
            // the line does not show.
            unseen = true;
            at += super::redirection_words(argument).unwrap_or(1) - 1;
            continue;
        }
        if let Some(redirect) = super::redirection_words(argument) {
            at += redirect - 1;
            continue;
        }
        if let Some(script) = argument.strip_prefix('+') {
            commands.push(script.to_string());
            continue;
        }
        let value = || arguments.get(at).cloned();
        match argument.as_str() {
            "-c" | "--cmd" => {
                commands.extend(value());
                at += 1;
            }
            // Keys recorded into a file: that file is written.
            "-w" | "-W" => {
                targets.extend(value());
                at += 1;
            }
            "-S" | "-u" | "-U" => {
                unseen |= value().is_some_and(|file| !matches!(file.as_str(), "NONE" | "NORC"));
                at += 1;
            }
            // `-s FILE` reads keys from a file outside Ex mode; in Ex mode
            // it is the silent switch.
            "-s" if !ex_mode && command != "ed" && command != "red" => {
                unseen = true;
                at += 1;
            }
            // A cluster that ends in `c` (`-sc`, `-esc`): the next word is
            // a command.
            option
                if option.len() > 2
                    && !option.starts_with("--")
                    && option.ends_with('c')
                    && option[1..].chars().all(|c| c.is_ascii_alphabetic()) =>
            {
                commands.extend(value());
                at += 1;
            }
            option if EDITOR_VALUED.contains(&option) => at += 1,
            option if option.starts_with('-') => {}
            _ => operands.push(argument),
        }
    }
    let mut writes = unseen;
    for script in &commands {
        for line in script.replace("\\n", "\n").split(['|', '\n']) {
            let mut words = line.split_whitespace();
            let Some(first) = words.next() else { continue };
            let name = first
                .trim_start_matches(|c: char| ":%,.$'<>0123456789".contains(c))
                .trim_end_matches('!');
            if EDITOR_WRITES.contains(&name) {
                writes = true;
                targets.extend(
                    words
                        .find(|word| *word != ">>" && !word.starts_with("++"))
                        .map(str::to_string),
                );
            }
        }
    }
    if ex_mode && commands.is_empty() {
        writes = true;
    }
    if writes {
        targets.extend(operands.into_iter().cloned());
    }
    targets
}

/// The programs a `find` may hand what it matches without changing it:
/// readers, searches, sums and listings, and the ones that change only its
/// owner or its times (`chown`, `chgrp`, `touch`), which a write is not
/// read as here. Any other program run by `-exec`,
/// `-execdir`, `-ok` or `-okdir` may change it, and so takes it (a script, a
/// copy onto it, an edit in place by any editor). `sed` without an edit in
/// place is read by the caller.
pub(super) const FIND_READERS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "egrep",
    "fgrep",
    "zgrep",
    "rg",
    "wc",
    "stat",
    "ls",
    "file",
    "du",
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "b2sum",
    "shasum",
    "cksum",
    "sum",
    "md5",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "echo",
    "printf",
    "test",
    "[",
    "true",
    "false",
    "diff",
    "cmp",
    "strings",
    "od",
    "hexdump",
    "nl",
    "jq",
    "lsattr",
    "getfacl",
    "chown",
    "chgrp",
    "touch",
];

/// How many command lines a `find` is read as running, each with one of
/// the paths it may match in place of `{}`.
const FIND_RUNS_READ: usize = 16;

/// The word `{}` stands for in a `find` segment while it is split into
/// words: the tokenizer drops a pair of braces.
const FIND_MATCH: &str = "__find_match_word__";

/// A `find` segment with each `{}` held as [`FIND_MATCH`], so it survives
/// the split into words.
pub(super) fn find_match_held(segment: &str) -> String {
    segment.replace("{}", FIND_MATCH)
}

/// The command lines a `find` runs (`-exec`, `-execdir`, `-ok`, `-okdir`),
/// written back as lines with `{}` (held as [`FIND_MATCH`]) replaced by each
/// path it may match:
/// each root, and each root joined to the plain words of its name and path
/// tests (`find ~/.claude -name settings.json -exec cp x {} \;` runs `cp x
/// ~/.claude/settings.json`). A run with no `{}` is read once as written.
pub(super) fn find_run_lines(runs: &[Vec<String>], matches: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    for run in runs {
        if !run.iter().any(|word| word.contains(FIND_MATCH)) {
            lines.push(quoted_words(run));
            continue;
        }
        for path in matches {
            let line: Vec<String> = run
                .iter()
                .map(|word| word.replace(FIND_MATCH, path))
                .collect();
            lines.push(quoted_words(&line));
            if lines.len() >= FIND_RUNS_READ {
                return lines;
            }
        }
    }
    lines.truncate(FIND_RUNS_READ);
    lines
}

/// `words` written back as one shell line: a word with a blank, a quote or
/// an operator in it single-quoted, the rest as they are.
fn quoted_words(words: &[String]) -> String {
    words
        .iter()
        .map(|word| {
            if word.is_empty()
                || word.contains([
                    ' ', '\t', '\n', '\'', '"', ';', '&', '|', '<', '>', '(', ')', '`', '\\',
                ])
            {
                format!("'{}'", word.replace('\'', "'\\''"))
            } else {
                word.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The most bytes of a settings file handed to Claude Code that are read.
/// A larger one is not read, and so refused.
const SETTINGS_FILE_BYTES: u64 = 1 << 20;

/// What a settings file handed to Claude Code does to the user's hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SettingsFile {
    /// Read, and it keeps them.
    Kept,
    /// Read, and it switches them off or empties them
    /// ([`super::settings_text_drops_hooks`]).
    Drops,
    /// Not read before the command runs.
    Unread,
}

/// The settings file `value` handed to Claude Code (`--settings`,
/// `--managed-settings`), read where the command reads it: from the home
/// for `~` and `$HOME`, from the folder a `cd` of the line went to, or from
/// the folder the command runs in. [`SettingsFile::Unread`] when it cannot
/// be read before the command runs: not there, a link, not a regular file,
/// larger than [`SETTINGS_FILE_BYTES`], a path the shell builds (another
/// variable, a pattern), or a file the same line names again, which it may
/// write before Claude Code reads it.
pub(super) fn settings_file(value: &str, in_folder: Option<&str>, line: &str) -> SettingsFile {
    let value = value.trim().trim_matches(['"', '\'']);
    let name = value.rsplit('/').next().unwrap_or(value);
    if name.is_empty() || line.matches(name).count() > 1 {
        return SettingsFile::Unread;
    }
    let Some(path) = settings_path(value, in_folder) else {
        return SettingsFile::Unread;
    };
    match read_settings_file(&path) {
        Some(text) if super::settings_text_drops_hooks(&text) => SettingsFile::Drops,
        Some(_) => SettingsFile::Kept,
        None => SettingsFile::Unread,
    }
}

/// Where Claude Code reads the settings file `value`: `None` when the line
/// does not show it.
fn settings_path(value: &str, in_folder: Option<&str>) -> Option<PathBuf> {
    let home = || {
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
    };
    let from_home = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix));
    let path = if let Some(rest) = from_home {
        home()?.join(rest)
    } else if value.starts_with('/') {
        PathBuf::from(value)
    } else {
        if value.starts_with('~') {
            return None;
        }
        let folder = match in_folder {
            Some(folder) => folder_path(folder)?,
            None => super::git_tree::command_dir()?,
        };
        folder.join(value)
    };
    let shown = path
        .to_str()
        .is_some_and(|text| !text.contains(['$', '`', '*', '?', '[', '{']));
    shown.then_some(path)
}

/// The folder a `cd` of the line names, read as [`settings_path`] reads a
/// file.
fn folder_path(folder: &str) -> Option<PathBuf> {
    let folder = folder.trim_matches(['"', '\'']);
    if folder == "~" {
        return std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from);
    }
    if folder.starts_with(['/', '~', '$']) {
        return settings_path(folder, None);
    }
    Some(super::git_tree::command_dir()?.join(folder))
}

/// The text of a regular file of at most [`SETTINGS_FILE_BYTES`], opened
/// without following a link and without waiting (a FIFO, a device), then
/// checked on the open file.
fn read_settings_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > SETTINGS_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(SETTINGS_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > SETTINGS_FILE_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn yq_in_place_is_read_from_each_spelling() {
        for line in [
            "-i",
            "--inplace",
            "--in-place",
            "-Pi",
            "-yi",
            "--inplace=true",
        ] {
            assert!(yq_edits_in_place(&words(line)), "{line}");
        }
        for line in ["-I 4", "-o json", "-P", "--inplace=false", ".a", "-pi"] {
            assert!(!yq_edits_in_place(&words(line)), "{line}");
        }
    }

    #[test]
    fn awk_in_place_is_read_from_the_library_however_named() {
        for line in [
            "-i inplace {print}",
            "-iinplace {print}",
            "--include=inplace {print}",
            "--include inplace {print}",
            "-i inplace.awk {print}",
            "-l inplace {print}",
            "-f /usr/share/awk/inplace.awk",
        ] {
            assert!(awk_edits_in_place(&words(line)), "{line}");
        }
        assert!(awk_edits_in_place(&[
            "@include \"inplace\"; {print}".to_string(),
            "f".to_string()
        ]));
        for line in ["{print}", "-F: {print $1}", "-v x=1 {print}", "/inplace/"] {
            assert!(!awk_edits_in_place(&words(line)), "{line}");
        }
    }

    #[test]
    fn uniq_writes_its_second_operand() {
        assert_eq!(uniq_output(&words("a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("-c a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("a b -c")), Some("b".into()));
        assert_eq!(uniq_output(&words("-f 1 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("-f1 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("-cw 3 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--skip-fields 2 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--skip-fields=2 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("-- -a -b")), Some("-b".into()));
        assert_eq!(uniq_output(&words("a")), None);
        assert_eq!(uniq_output(&words("-f 1 a")), None);
        assert_eq!(uniq_output(&words("-c a 2> /dev/null")), None);
        assert_eq!(uniq_output(&words("a -")), None);
        assert_eq!(uniq_output(&words("-")), None);
    }

    /// FAILS ON REVERT of `uniq_writes_a_file` in the two readers of
    /// `threats.rs`: a `uniq` that writes its output operand is no reader.
    #[test]
    fn uniq_with_an_output_operand_is_no_reader() {
        for (line, reads) in [
            ("uniq a.txt", true),
            ("uniq -c a.txt", true),
            ("uniq a.txt b.txt", false),
            ("uniq -f 1 a.txt b.txt", false),
        ] {
            let read = crate::shell_words::read_line(line);
            assert_eq!(
                super::super::command_only_shows_text(&read.commands, 0),
                reads,
                "{line}"
            );
            let piped = crate::shell_words::read_line(&format!("sort x | {line}"));
            assert_eq!(
                super::super::command_only_shows_text(&piped.commands, 0),
                reads,
                "sort x | {line}"
            );
        }
    }

    #[test]
    fn a_scripted_editor_writes_what_its_commands_write() {
        let written = |command: &str, line: &[&str]| {
            let arguments: Vec<String> = line.iter().map(|word| word.to_string()).collect();
            editor_writes(command, &arguments)
        };
        let has = |targets: Vec<String>, file: &str| targets.iter().any(|target| target == file);
        assert!(has(written("ex", &["-sc", "%s/a/b/|x", "/f"]), "/f"));
        assert!(has(
            written("vim", &["-es", "-c", "g/a/d", "-c", "wq", "/f"]),
            "/f"
        ));
        assert!(has(written("ex", &["-sc", "w! /g|q", "/f"]), "/g"));
        assert!(has(written("vim", &["+sav /g", "/f"]), "/g"));
        assert!(has(
            written("ed", &["-s", "/f", "<<<", ",s/a/b/\\nw\\nq"]),
            "/f"
        ));
        assert!(has(written("ed", &["-s", "/f", "<<<", "w /g"]), "/g"));
        assert!(has(written("ed", &["-s", "/f"]), "/f"));
        assert!(has(written("ex", &["-s", "/f", "<", "script.ex"]), "/f"));
        assert!(has(written("vim", &["-S", "edit.vim", "/f"]), "/f"));
        assert!(has(written("vim", &["-s", "keys.txt", "/f"]), "/f"));
        assert!(has(written("vim", &["-W", "/g", "/f"]), "/g"));
        // Reads.
        assert!(written("vim", &["-R", "/f"]).is_empty());
        assert!(written("view", &["/f"]).is_empty());
        assert!(written("vim", &["-c", "r /g", "notes.md"]).is_empty());
        assert!(written("ed", &["-s", "/f", "<<<", ",p"]).is_empty());
        assert!(written("ex", &["-sc", "r /g|q", "notes.md"]).is_empty());
        assert!(written("vim", &["-u", "NONE", "-c", "set ft?", "/f"]).is_empty());
    }

    #[test]
    fn a_find_run_is_read_with_each_match_in_place_of_its_braces() {
        let held = find_match_held("cp {} /home/u/.claude/settings.json");
        let runs = vec![words(&held)];
        let lines = find_run_lines(&runs, &["/tmp/s.json".to_string()]);
        assert_eq!(lines, vec!["cp /tmp/s.json /home/u/.claude/settings.json"]);
        let runs = vec![words("sh -c x")];
        assert_eq!(find_run_lines(&runs, &["/a".to_string()]), vec!["sh -c x"]);
        let runs = vec![vec!["sh".into(), "-c".into(), "echo > x".into()]];
        assert_eq!(find_run_lines(&runs, &[]), vec!["sh -c 'echo > x'"]);
        let many: Vec<String> = (0..40).map(|n| format!("/r{n}")).collect();
        let runs = vec![words(&find_match_held("cp {} /d"))];
        assert_eq!(find_run_lines(&runs, &many).len(), FIND_RUNS_READ);
    }

    #[test]
    fn a_settings_file_is_read_where_the_command_reads_it() {
        use SettingsFile::{Drops, Kept, Unread};
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.json");
        let good = dir.path().join("good.json");
        std::fs::write(&bad, r#"{"disableAllHooks": true}"#).unwrap();
        std::fs::write(&good, r#"{"model": "x"}"#).unwrap();
        let line = |path: &str| format!("claude --settings {path} -p hi");
        let bad_s = bad.display().to_string();
        let good_s = good.display().to_string();
        assert_eq!(settings_file(&bad_s, None, &line(&bad_s)), Drops);
        assert_eq!(settings_file(&good_s, None, &line(&good_s)), Kept);
        // Read in the folder the command runs in, or that a `cd` names.
        super::super::in_command_dir(Some(dir.path()), || {
            assert_eq!(settings_file("./bad.json", None, "x ./bad.json"), Drops);
            assert_eq!(settings_file("good.json", None, "x good.json"), Kept);
        });
        let folder = dir.path().display().to_string();
        assert_eq!(
            settings_file("bad.json", Some(&folder), "x bad.json"),
            Drops
        );
        assert_eq!(
            settings_file("good.json", Some(&folder), "x good.json"),
            Kept
        );
        // Not there, a link, a path the shell builds, or named again.
        let missing = dir.path().join("none.json").display().to_string();
        assert_eq!(settings_file(&missing, None, "x none.json"), Unread);
        #[cfg(unix)]
        {
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&good, &link).unwrap();
            let link_s = link.display().to_string();
            assert_eq!(settings_file(&link_s, None, "x link.json"), Unread);
        }
        assert_eq!(settings_file("$D/good.json", None, "x good.json"), Unread);
        let twice = format!("echo x > {good_s}; claude --settings {good_s}");
        assert_eq!(settings_file(&good_s, None, &twice), Unread);
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; (SETTINGS_FILE_BYTES + 1) as usize]).unwrap();
        let big_s = big.display().to_string();
        assert_eq!(settings_file(&big_s, None, "x big.json"), Unread);
    }
}
