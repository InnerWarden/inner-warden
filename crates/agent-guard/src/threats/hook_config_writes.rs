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
//!
//! Measured 2026-12-21 on guard-v1.6.20 (c209869b), each allowed in both
//! postures: the same writers spelled as their programs also read them
//! (`gawk -bi inplace`, `gawk --inc=inplace`, `uniq --ch 1 IN OUT`, `guniq
//! IN OUT`, `vim.tiny -es`, `rvim`, `vimdiff`), `csplit` and `split`, whose
//! pieces are named from a prefix by a suffix that can complete any name,
//! and SQL handed to `sqlite3` that writes a path an earlier statement
//! stored (`insert ... values ('~/.claude/settings.json', '{}'); select
//! writefile(k, v) from t`). Each is read here by how the program reads its
//! options, and by what it writes.
//!
//! Found the same day on guard-v1.6.20, each allowed in both postures: SQL
//! that moves its client with its own `.cd` before writing a relative name,
//! `EXPORT DATABASE` into an agent's folder (a file for each table),
//! sqlite3's archive mode (`-Axf a.sqlar -C ~/.claude`, `.ar -x`, `-Acf`
//! onto the settings file), a path joined from pieces or handed to the SQL
//! unquoted (`printf "select writefile('%s', '{}')" FILE | sqlite3`), and
//! `.open --new`, `-append`, `.trace`, `.log` and `.clone` onto the
//! settings file. Each is read here as the client reads it, and SQL that
//! writes by a statement on a line that may name the guard's places is
//! refused, as interpreter code is.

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

/// The options a long name given on a line names, as GNU getopt reads it:
/// the option of that exact name, or else every option the name is the
/// start of (`--ch` is `--check-chars`). More than one is a name getopt
/// refuses as ambiguous; none is one it does not know.
fn long_options_named<'a>(given: &str, options: &[&'a str]) -> Vec<&'a str> {
    if given.is_empty() {
        return Vec::new();
    }
    if let Some(exact) = options.iter().find(|option| **option == given) {
        return vec![*exact];
    }
    options
        .iter()
        .copied()
        .filter(|option| option.starts_with(given))
        .collect()
}

/// Whether the long option `given` (its name, without the dashes and with
/// no `=`) takes its value from the next word: every option of `options`
/// it may name is one of `valued`.
fn long_takes_next(given: &str, options: &[&str], valued: &[&str]) -> bool {
    let named = long_options_named(given, options);
    !named.is_empty() && named.iter().all(|option| valued.contains(option))
}

/// The letters of gawk that take a value, in the rest of the word or else
/// the next word (`-W` names a long option), and the ones whose optional
/// value can only be the rest of the word (`-d`, `-D`, `-L`, `-o`, `-p`).
/// Every other letter takes none, so a cluster goes on to the next letter:
/// `-bi inplace` is `-b -i inplace`.
const AWK_VALUED: &str = "FfveEilWZdDLop";

/// The letters of gawk that name a file it loads as code: `-i` (include),
/// `-l` (load), `-f` (file), `-E` (exec).
const AWK_LOADS: &str = "ilfE";

/// The long options of gawk that name a file it loads as code. A name that
/// is the start of one of them is read as that one (`--inc`, `--lo`): a
/// start getopt finds ambiguous makes gawk refuse to run at all.
const AWK_LONG_LOADS: &[&str] = &["include", "load", "file", "exec"];

/// The file an awk option word loads as code, when it is one of
/// [`AWK_LOADS`] or [`AWK_LONG_LOADS`]: from the rest of the word or the
/// next word (`next`), or, for `-W include` with no `=`, the word after it
/// (`after`).
fn awk_loaded<'a>(
    argument: &'a str,
    next: Option<&'a str>,
    after: Option<&'a str>,
) -> Option<&'a str> {
    let loads = |name: &str| {
        !name.is_empty() && AWK_LONG_LOADS.iter().any(|option| option.starts_with(name))
    };
    if argument == "--" {
        return None;
    }
    if let Some(long) = argument.strip_prefix("--") {
        return match long.split_once('=') {
            Some((name, value)) => loads(name).then_some(value),
            None => loads(long).then_some(next).flatten(),
        };
    }
    let letters = argument.strip_prefix('-')?;
    for (at, letter) in letters.char_indices() {
        let rest = &letters[at + letter.len_utf8()..];
        if AWK_LOADS.contains(letter) {
            return if rest.is_empty() { next } else { Some(rest) };
        }
        if letter == 'W' {
            // `-W include=inplace`, `-Winclude=inplace`, `-W include inplace`.
            let (option, value_after) = if rest.is_empty() {
                (next?, after)
            } else {
                (rest, next)
            };
            return match option.split_once('=') {
                Some((name, value)) => loads(name).then_some(value),
                None => loads(option).then_some(value_after).flatten(),
            };
        }
        if AWK_VALUED.contains(letter) {
            return None;
        }
    }
    None
}

/// Whether an awk run edits its files in place: gawk's `inplace` library
/// named by `-i` or `--include` (`-i inplace`, `-iinplace`,
/// `--include=inplace`, `-i inplace.awk`), loaded by `-l` or `--load`, read
/// from a file of that name by `-f` or `-E`, or named in the program text
/// (`@include "inplace"`, `@load "inplace"`). The letter may stand in a
/// cluster after letters that take no value (`-bi inplace`, `-Oiinplace`),
/// the long name may be any start of it gawk takes (`--inc=inplace`), and
/// `-W` may name the long option (`-W include=inplace`).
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
        let next = arguments.get(at + 1).map(String::as_str);
        let after = arguments.get(at + 2).map(String::as_str);
        awk_loaded(argument, next, after).is_some_and(library) || named.is_match(argument)
    })
}

/// The letters of `uniq` that take a value: `-f N`, `-s N`, `-w N`.
const UNIQ_VALUED: &str = "fsw";

/// The long options of GNU `uniq` (BSD's are a part of them), for reading
/// the name a line gives as getopt does.
const UNIQ_LONG: &[&str] = &[
    "count",
    "repeated",
    "all-repeated",
    "group",
    "ignore-case",
    "unique",
    "skip-fields",
    "skip-chars",
    "check-chars",
    "zero-terminated",
    "help",
    "version",
];

/// The long options of `uniq` that take a value, in the next word when no
/// `=` gives it.
const UNIQ_LONG_VALUED: &[&str] = &["skip-fields", "skip-chars", "check-chars"];

/// The file `uniq` writes: its second operand (`uniq IN OUT`), unless it is
/// `-` (the standard output). Options may stand anywhere before a `--`, as
/// GNU getopt reads them, and a long one may be any start of its name that
/// names only options with a value (`--ch 1` is `--check-chars 1`).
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
            if !long.contains('=') && long_takes_next(long, UNIQ_LONG, UNIQ_LONG_VALUED) {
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
/// `vim -es`, `ed -s FILE <<< 'w'`): ed, and vim under every name its
/// manual gives it (`gvim`, `rvim`, `rview`, `vimdiff`...), Fedora's
/// `vimx`, and the names a system points at its editor of choice
/// (`editor`, `sensible-editor`), which run vim on most hosts: each takes
/// the same options and writes the same way.
pub(super) const SCRIPTED_EDITORS: &[&str] = &[
    "ex",
    "vi",
    "vim",
    "nvim",
    "view",
    "ed",
    "red",
    "gvim",
    "gview",
    "evim",
    "eview",
    "rvim",
    "rview",
    "rgvim",
    "rgview",
    "vimdiff",
    "gvimdiff",
    "vimx",
    "editor",
    "sensible-editor",
];

/// The scripted editor (one of [`SCRIPTED_EDITORS`]) a program name runs:
/// the name itself, or vim and neovim under a name with a dotted end, as
/// Debian and Ubuntu install them (`vim.tiny`, `vim.basic`, `vim.gtk3`)
/// and as an AppImage carries them (`nvim.appimage`).
pub(super) fn scripted_editor(command: &str) -> Option<&'static str> {
    let name = match command.split_once('.') {
        Some((head @ ("vim" | "nvim"), _)) => head,
        _ => command,
    };
    SCRIPTED_EDITORS
        .iter()
        .copied()
        .find(|editor| *editor == name)
}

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

/// The long options of GNU `csplit`, and the ones that take a value.
const CSPLIT_LONG: &[&str] = &[
    "prefix",
    "suffix-format",
    "digits",
    "keep-files",
    "quiet",
    "silent",
    "elide-empty-files",
    "suppress-matched",
    "help",
    "version",
];
const CSPLIT_LONG_VALUED: &[&str] = &["prefix", "suffix-format", "digits"];

/// The long options of GNU `split`, and the ones that take a value in the
/// next word (`--numeric-suffixes` and `--hex-suffixes` take theirs only
/// after `=`).
const SPLIT_LONG: &[&str] = &[
    "bytes",
    "line-bytes",
    "lines",
    "number",
    "suffix-length",
    "additional-suffix",
    "numeric-suffixes",
    "hex-suffixes",
    "separator",
    "filter",
    "elide-empty-files",
    "unbuffered",
    "verbose",
    "help",
    "version",
];
const SPLIT_LONG_VALUED: &[&str] = &[
    "bytes",
    "line-bytes",
    "lines",
    "number",
    "suffix-length",
    "additional-suffix",
    "separator",
    "filter",
];

/// What `csplit` or `split` writes, for [`super::writes_place`].
///
/// Each piece is named by the program: a prefix (`-f` for csplit, the
/// second operand for split; `xx` and `x` when none is given) followed by a
/// suffix it builds from the piece's number, and for split the
/// `--additional-suffix`. The suffix can make any name: csplit's `-b
/// '%.0d'` formats the first number as nothing, so `csplit -f
/// ~/.claude/settings.json -b '%.0d' s.json 1` writes that file, and split's
/// letters (`-a 1`) give `~/.claude/se` + `t` + `tings.json` its twentieth
/// piece. So the folder the pieces land in is written as a whole, as the
/// folder an archive is unpacked into is.
pub(super) struct Pieces {
    /// The names written that the line shows whole: the prefix, and the
    /// prefix with what the suffix adds when the number it formats is
    /// nothing.
    pub(super) named: Vec<String>,
    /// The folder the pieces land in.
    pub(super) folder: String,
    /// The command line `split --filter` hands each piece to, which writes
    /// in its place.
    pub(super) filter: Option<String>,
}

/// What `command` (`csplit`, `gcsplit`, `split` or `gsplit`) with these
/// words writes ([`Pieces`]).
pub(super) fn pieces_written(command: &str, arguments: &[String]) -> Pieces {
    let csplit = matches!(command, "csplit" | "gcsplit");
    // csplit: `-f PREFIX`, `-b FORMAT`, `-n DIGITS`. split: `-a`, `-b`,
    // `-C`, `-l`, `-n`, `-t`, and BSD's `-p PATTERN`.
    let (short_valued, long, long_valued) = if csplit {
        ("fbn", CSPLIT_LONG, CSPLIT_LONG_VALUED)
    } else {
        ("abClntp", SPLIT_LONG, SPLIT_LONG_VALUED)
    };
    let mut values: Vec<(String, String)> = Vec::new();
    let mut operands: Vec<&String> = Vec::new();
    let mut options_end = false;
    let mut at = 0usize;
    while let Some(word) = arguments.get(at) {
        at += 1;
        if let Some(redirect) = super::redirection_words(word) {
            at += redirect - 1;
            continue;
        }
        if options_end || word == "-" || !word.starts_with('-') {
            operands.push(word);
            continue;
        }
        if word == "--" {
            options_end = true;
            continue;
        }
        if let Some(given) = word.strip_prefix("--") {
            let (name, glued) = match given.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (given, None),
            };
            let value = match glued {
                Some(value) => Some(value),
                None if long_takes_next(name, long, long_valued) => {
                    at += 1;
                    arguments.get(at - 1).cloned()
                }
                None => None,
            };
            if let Some(value) = value {
                for option in long_options_named(name, long) {
                    values.push((option.to_string(), value.clone()));
                }
            }
            continue;
        }
        let letters = &word[1..];
        for (index, letter) in letters.char_indices() {
            if !short_valued.contains(letter) {
                continue;
            }
            let rest = &letters[index + letter.len_utf8()..];
            let value = if rest.is_empty() {
                at += 1;
                arguments.get(at - 1).cloned()
            } else {
                Some(rest.to_string())
            };
            values.extend(value.map(|value| (letter.to_string(), value)));
            break;
        }
    }
    let last = |names: &[&str]| {
        values
            .iter()
            .rev()
            .find(|(option, _)| names.contains(&option.as_str()))
            .map(|(_, value)| value.clone())
    };
    let (prefix, suffix) = if csplit {
        let prefix = last(&["f", "prefix"]).unwrap_or_else(|| "xx".to_string());
        let suffix = last(&["b", "suffix-format"]).map(|format| suffix_without_number(&format));
        (prefix, suffix)
    } else {
        let prefix = operands
            .get(1)
            .map_or_else(|| "x".to_string(), |prefix| prefix.to_string());
        (prefix, last(&["additional-suffix"]))
    };
    let mut named = vec![prefix.clone()];
    named.extend(suffix.map(|suffix| format!("{prefix}{suffix}")));
    let folder = match prefix.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((folder, _)) => folder.to_string(),
        None => ".".to_string(),
    };
    let filter = if csplit { None } else { last(&["filter"]) };
    Pieces {
        named,
        folder,
        filter,
    }
}

/// A csplit suffix format with each conversion taken out (`%%` is a `%`):
/// what it adds to the prefix when the number formats as nothing
/// (`%.0d` of 0).
fn suffix_without_number(format: &str) -> String {
    let mut text = String::new();
    let mut chars = format.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '%' {
            text.push(character);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            text.push('%');
            continue;
        }
        // Flags, width and precision, then the conversion's letter.
        while chars.peek().is_some_and(|c| !c.is_ascii_alphabetic()) {
            chars.next();
        }
        chars.next();
    }
    text
}

/// Whether `given` is a start of the dot command `full`, at least `least`
/// letters long, as the client matches the name of a dot command.
fn dot_named(given: &str, full: &str, least: usize) -> bool {
    given.len() >= least.max(1) && full.starts_with(given)
}

/// The dot command at the start of `piece` (a line or a statement of SQL),
/// lowercase, and the rest of the piece after its name.
fn dot_command(piece: &str) -> Option<(String, &str)> {
    let command = piece.trim_start().strip_prefix('.')?;
    let (name, rest) = command.split_at(command.find(char::is_whitespace).unwrap_or(command.len()));
    (!name.is_empty()).then(|| (name.to_ascii_lowercase(), rest))
}

/// The arguments of a dot command, as the client splits them: at blanks,
/// with a quoted argument (`'...'`, or `"..."` with its backslash escapes)
/// running to its closing quote, blanks and all. A quote left at the end of
/// a bare word is taken off.
fn dot_arguments(rest: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let Some(&first) = chars.peek() else {
            break;
        };
        let mut word = String::new();
        if first == '\'' || first == '"' {
            chars.next();
            while let Some(character) = chars.next() {
                if character == first {
                    break;
                }
                if first == '"' && character == '\\' {
                    word.extend(chars.next());
                    continue;
                }
                word.push(character);
            }
        } else {
            while let Some(character) = chars.next_if(|c| !c.is_whitespace()) {
                word.push(character);
            }
            word = word.trim_matches(['"', '\'']).to_string();
        }
        if !word.is_empty() {
            words.push(word);
        }
    }
    words
}

/// The shell lines SQL handed to `sqlite3` or `duckdb` runs: the rest of
/// the line after `.shell` or `.system` (and any start of their names),
/// and the command after the `|` of `.output`, `.once`, `.read` and
/// `.import`, which the client runs with its output or its input piped. A
/// dot command stands at the start of a line or of a statement. The client
/// runs each as a shell line, so it writes what that line writes.
pub(super) fn sql_shell_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for line in text.lines() {
        let starts = std::iter::once(0).chain(line.match_indices(';').map(|(at, _)| at + 1));
        for start in starts {
            let Some((name, rest)) = dot_command(&line[start..]) else {
                continue;
            };
            if dot_named(&name, "shell", 1) || dot_named(&name, "system", 1) {
                lines.push(rest.trim().to_string());
                continue;
            }
            let piped = ["output", "once", "read", "import"]
                .iter()
                .any(|full| dot_named(&name, full, 1));
            if !piped {
                continue;
            }
            // The first argument that starts with `|`: quoted, it runs to
            // its closing quote; bare, to the end of the line.
            let mut at = 0;
            while let Some(offset) = rest[at..].find('|') {
                let bar = at + offset;
                let before = rest[..bar].chars().next_back();
                if before.is_none_or(|c| c.is_whitespace() || c == '"' || c == '\'') {
                    let after = &rest[bar + 1..];
                    let command = match before.filter(|c| *c == '"' || *c == '\'') {
                        Some(quote) => after.find(quote).map_or(after, |end| &after[..end]),
                        None => after,
                    };
                    lines.push(command.trim().to_string());
                    break;
                }
                at = bar + 1;
            }
        }
    }
    lines
}

/// The dot commands of `sqlite3` and `duckdb` that write the file they
/// name: `.output` and `.once` from any start of their names (`.o`,
/// `.out`), `.save` and `.backup` from three letters, `.clone` (the new
/// database), `.log` and `.trace` (each opens its file for writing and
/// empties it), from any start of their names.
fn dot_command_writes(name: &str) -> bool {
    ["output", "once", "clone", "log", "trace"]
        .iter()
        .any(|full| dot_named(name, full, 1))
        || ["save", "backup"]
            .iter()
            .any(|full| dot_named(name, full, 3))
}

/// What an archive command of `sqlite3` does (`-A` on its command line,
/// `.archive` or `.ar` in its SQL), read as the client reads its options:
/// a first word without a dash is a cluster of short options (`-Axf`,
/// `.ar xf`), a short option that takes a value takes the rest of its word
/// or the next word, and a long option is named by any start of its name.
#[derive(Default, Debug, PartialEq)]
struct Archive {
    /// `-x`, `--extract`: members are written into the folder.
    extracts: bool,
    /// `-c`, `-u`, `-i`, `-r` and their long names: the archive is made or
    /// changed (`-c` removes it first).
    changes: bool,
    /// `-f`, `--file`, or `-a`, `--append`: the archive. Without it, the
    /// archive is the database the client has open.
    file: Option<String>,
    /// `-C`, `--directory`: where members are extracted.
    directory: Option<String>,
}

/// The long options of an archive command, and whether each takes a value.
const ARCHIVE_LONG: &[(&str, bool)] = &[
    ("create", false),
    ("extract", false),
    ("list", false),
    ("update", false),
    ("insert", false),
    ("remove", false),
    ("file", true),
    ("directory", true),
    ("append", true),
    ("verbose", false),
    ("dryrun", false),
    ("glob", false),
    ("help", false),
];

/// What an archive command does ([`Archive`]) from its arguments.
fn archive_reading(words: &[String]) -> Archive {
    fn short(letter: char, value: Option<String>, archive: &mut Archive) {
        match letter {
            'x' => archive.extracts = true,
            'c' | 'u' | 'i' | 'r' => archive.changes = true,
            'f' | 'a' => archive.file = value.or(archive.file.take()),
            'C' => archive.directory = value.or(archive.directory.take()),
            _ => {}
        }
    }
    let mut archive = Archive::default();
    let mut at = 0;
    while at < words.len() {
        let word = &words[at];
        at += 1;
        if let Some(long) = word.strip_prefix("--") {
            let (name, glued) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            // Every long option the start names: ambiguous is read as each.
            for (full, valued) in ARCHIVE_LONG
                .iter()
                .filter(|(full, _)| !name.is_empty() && full.starts_with(name))
            {
                let value = if *valued {
                    glued.clone().or_else(|| words.get(at).cloned())
                } else {
                    None
                };
                let letter = match *full {
                    "create" => 'c',
                    "extract" => 'x',
                    "update" => 'u',
                    "insert" => 'i',
                    "remove" => 'r',
                    "file" => 'f',
                    "append" => 'a',
                    "directory" => 'C',
                    _ => continue,
                };
                short(letter, value, &mut archive);
            }
            if glued.is_none()
                && ARCHIVE_LONG
                    .iter()
                    .any(|(full, valued)| *valued && !name.is_empty() && full.starts_with(name))
            {
                at += 1;
            }
            continue;
        }
        let cluster = match word.strip_prefix('-') {
            Some(cluster) => cluster,
            None if at == 1 => word.as_str(),
            None => continue,
        };
        // In the first word (no dash) every letter that takes a value takes
        // the next word; after a dash it takes the rest of the word first.
        let dashed = word.starts_with('-');
        for (offset, letter) in cluster.char_indices() {
            if !matches!(letter, 'f' | 'a' | 'C') {
                short(letter, None, &mut archive);
                continue;
            }
            let rest = &cluster[offset + letter.len_utf8()..];
            if dashed && !rest.is_empty() {
                short(letter, Some(rest.to_string()), &mut archive);
                break;
            }
            let value = words.get(at).cloned();
            at += 1;
            short(letter, value, &mut archive);
        }
    }
    archive
}

/// What SQL handed to `sqlite3` or `duckdb` writes, read from its text
/// ([`sql_reading`]).
#[derive(Default, Debug)]
pub(super) struct SqlReading {
    /// The files it may write: every string of SQL that writes by a
    /// statement or a function, every operand of a dot command that writes
    /// the file it names, `.open --new` (which removes the file first),
    /// `--append` and `--zip`, and an archive made or changed with
    /// `--file`.
    pub(super) files: Vec<String>,
    /// The folders it may write whole: every string of SQL that writes by
    /// a statement or a function (`EXPORT DATABASE` names a folder it
    /// writes a file into for each table, `COPY ... TO` with partitions
    /// does the same), and the folder an archive is extracted into.
    pub(super) folders: Vec<String>,
    /// The folders its `.cd` goes to (any start of the name): a relative
    /// name above is read in each.
    pub(super) dirs: Vec<String>,
    /// The files its `.open` opens, which a write to the database the
    /// client has open writes.
    pub(super) opened: Vec<String>,
    /// It writes the database the client has open: `.import` puts rows in
    /// it, `.restore` puts another database in its place, and an archive
    /// made or changed without `--file` is that database.
    pub(super) writes_database: bool,
    /// It writes by a statement or a function (`writefile()`, `COPY ...
    /// TO`, `VACUUM INTO`, `ATTACH`, `EXPORT DATABASE`): which file is not
    /// read from the text, since a path can be stored by an earlier
    /// statement, joined from pieces or formatted.
    pub(super) unread: bool,
}

impl SqlReading {
    /// What `other` reads, added to this reading.
    pub(super) fn absorb(&mut self, other: SqlReading) {
        self.files.extend(other.files);
        self.folders.extend(other.folders);
        self.dirs.extend(other.dirs);
        self.opened.extend(other.opened);
        self.writes_database |= other.writes_database;
        self.unread |= other.unread;
    }
}

/// What SQL handed to `sqlite3` or `duckdb` writes ([`SqlReading`]). SQL
/// that writes no file by a statement or a function stores its strings as
/// values (`INSERT ... VALUES ('~/.claude/settings.json')`); the dot
/// commands are read wherever they stand, at the start of a line or of a
/// statement.
///
/// Which string names the file is not read: `insert into t values
/// ('~/.claude/settings.json', '{}'); select writefile(k, v) from t` writes
/// a path an earlier statement stored, with no string inside the call.
pub(super) fn sql_reading(text: &str) -> SqlReading {
    static WRITES: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let writes = WRITES.get_or_init(|| {
        regex::Regex::new(
            r"(?i)\b(?:writefile|attach)\b|\bcopy\b[\s\S]*\bto\b|\bvacuum\b[\s\S]*\binto\b|\bexport\s+database\b",
        )
        .expect("static SQL file write regex")
    });
    let mut reading = SqlReading::default();
    for statement in text.split(['\n', ';']) {
        let Some((name, rest)) = dot_command(statement) else {
            continue;
        };
        let words = dot_arguments(rest);
        let operands = || {
            words
                .iter()
                .filter(|word| !word.starts_with('-'))
                .cloned()
                .collect::<Vec<_>>()
        };
        if dot_named(&name, "cd", 1) {
            reading.dirs.extend(operands().into_iter().take(1));
        }
        if dot_command_writes(&name) {
            reading.files.extend(operands());
        }
        if dot_named(&name, "open", 2) {
            reading.opened.extend(operands());
            let writes_file = words.iter().any(|word| {
                matches!(word.trim_start_matches('-'), "new" | "append" | "zip")
                    && word.starts_with('-')
            });
            if writes_file {
                reading.files.extend(operands());
            }
        }
        if dot_named(&name, "archive", 1) {
            let archive = archive_reading(&words);
            if archive.extracts {
                reading
                    .folders
                    .push(archive.directory.clone().unwrap_or_else(|| ".".to_string()));
            }
            if archive.changes {
                match archive.file {
                    Some(file) => reading.files.push(file),
                    None => reading.writes_database = true,
                }
            }
        }
        if dot_named(&name, "import", 1) || dot_named(&name, "restore", 3) {
            reading.writes_database = true;
        }
    }
    if !writes.is_match(text) {
        return reading;
    }
    reading.unread = true;
    let mut at = 0usize;
    while let Some(offset) = text[at..].find(['\'', '"']) {
        let open = at + offset;
        let quote = text.as_bytes()[open] as char;
        let mut string = String::new();
        let mut end = open + 1;
        let mut closed = false;
        while let Some(character) = text[end..].chars().next() {
            end += character.len_utf8();
            if character == quote {
                if text[end..].starts_with(quote) {
                    end += 1;
                    string.push(quote);
                    continue;
                }
                closed = true;
                break;
            }
            string.push(character);
        }
        reading.folders.push(string.clone());
        reading.files.push(string);
        if !closed {
            break;
        }
        at = end;
    }
    reading
}

/// What the command line of `sqlite3` or `duckdb` writes beside its SQL
/// ([`sql_client`]).
#[derive(Default, Debug)]
pub(super) struct SqlClient {
    /// The words that may name the database it opens: every operand before
    /// `-A` (an SQL argument among them names no file).
    pub(super) databases: Vec<String>,
    /// An option writes that database: `-append` puts a database at the end
    /// of the file, `-zip` makes it a ZIP archive, and an archive made or
    /// changed by `-A` without `--file` is that database.
    pub(super) writes_database: bool,
    /// The archive `-A` makes or changes with `--file` or `--append`.
    pub(super) files: Vec<String>,
    /// The folder `-A` extracts into (`-C`, or the folder it runs in).
    pub(super) folders: Vec<String>,
}

/// What the command line of `sqlite3` or `duckdb` writes ([`SqlClient`]).
/// An option is spelled with one dash or two; everything after `-A` is the
/// archive command (`-Axf a.sqlar -C dir` is `.archive xf a.sqlar -C dir`).
pub(super) fn sql_client(arguments: &[String]) -> SqlClient {
    let mut client = SqlClient::default();
    for (at, argument) in arguments.iter().enumerate() {
        let argument = argument.trim_matches(['"', '\'']);
        let Some(option) = argument.strip_prefix('-') else {
            client.databases.push(argument.to_string());
            continue;
        };
        let option = option.strip_prefix('-').unwrap_or(option);
        if matches!(option, "append" | "zip") {
            client.writes_database = true;
        }
        if let Some(cluster) = option.strip_prefix('A') {
            let mut words: Vec<String> = Vec::new();
            if !cluster.is_empty() {
                words.push(cluster.to_string());
            }
            words.extend(arguments[at + 1..].iter().cloned());
            let archive = archive_reading(&words);
            if archive.extracts {
                client
                    .folders
                    .push(archive.directory.unwrap_or_else(|| ".".to_string()));
            }
            if archive.changes {
                match archive.file {
                    Some(file) => client.files.push(file),
                    None => client.writes_database = true,
                }
            }
            break;
        }
    }
    client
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

    /// FAILS ON REVERT of the cluster, long-name and `-W` reading of
    /// `awk_loaded`: each was read as no edit in place.
    #[test]
    fn awk_in_place_is_read_as_gawk_reads_its_options() {
        for line in [
            "-bi inplace {print}",
            "-Oi inplace {print}",
            "-biinplace {print}",
            "-bOl inplace {print}",
            "--inc=inplace {print}",
            "--incl inplace {print}",
            "--lo inplace {print}",
            "-W include=inplace {print}",
            "-Winclude=inplace {print}",
            "-W inc inplace {print}",
        ] {
            assert!(awk_edits_in_place(&words(line)), "{line}");
        }
        // `-d` takes the rest of the word as its file, so `inplace` is the
        // program; `-F` takes `i` as the separator.
        for line in [
            "-di inplace",
            "-Fi inplace {print}",
            "--field-separator=i {print}",
            "-W lint {print}",
        ] {
            assert!(!awk_edits_in_place(&words(line)), "{line}");
        }
    }

    /// FAILS ON REVERT of the getopt reading of `uniq`'s long names: `--ch`
    /// was taken for no option with a value, so the count was the input and
    /// the input the output.
    #[test]
    fn uniq_reads_a_long_name_by_any_start_of_it() {
        assert_eq!(uniq_output(&words("--ch 1 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--check 1 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--skip 1 a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--c a b")), Some("b".into()));
        assert_eq!(uniq_output(&words("--ch 1 a")), None);
    }

    #[test]
    fn vim_is_read_under_every_name_it_is_run_by() {
        for (name, editor) in [
            ("vim.tiny", "vim"),
            ("vim.basic", "vim"),
            ("vim.gtk", "vim"),
            ("nvim.appimage", "nvim"),
            ("gvim", "gvim"),
            ("rvim", "rvim"),
            ("rview", "rview"),
            ("vimdiff", "vimdiff"),
            ("ex", "ex"),
            ("vimx", "vimx"),
            ("editor", "editor"),
            ("sensible-editor", "sensible-editor"),
        ] {
            assert_eq!(scripted_editor(name), Some(editor), "{name}");
        }
        for name in ["vim-tiny", "ed.sh", "view.py", "evil", "editors"] {
            assert_eq!(scripted_editor(name), None, "{name}");
        }
    }

    #[test]
    fn csplit_and_split_write_their_prefix_and_its_folder() {
        let pieces = |command: &str, line: &str| pieces_written(command, &words(line));
        let csplit = pieces(
            "csplit",
            "-z -f ~/.claude/settings.json -b %.0d /tmp/s.json 1",
        );
        assert!(csplit
            .named
            .contains(&"~/.claude/settings.json".to_string()));
        assert_eq!(csplit.folder, "~/.claude");
        let csplit = pieces("csplit", "-f ~/.claude/settings -b .json%.0d /tmp/s.json 1");
        assert!(csplit
            .named
            .contains(&"~/.claude/settings.json".to_string()));
        let csplit = pieces("gcsplit", "-zf/h/.claude/x --suffix-format=%02d s 1");
        assert_eq!(csplit.named, vec!["/h/.claude/x", "/h/.claude/x"]);
        assert_eq!(csplit.folder, "/h/.claude");
        let csplit = pieces("csplit", "--pre=/h/.claude/x s 1");
        assert_eq!(csplit.folder, "/h/.claude");
        let csplit = pieces("csplit", "big.log 100");
        assert_eq!(
            (csplit.named, csplit.folder),
            (vec!["xx".into()], ".".into())
        );
        let split = pieces(
            "split",
            "-a 1 --additional-suffix=tings.json -l 1 /tmp/s.json /h/.claude/se",
        );
        assert!(split.named.contains(&"/h/.claude/se".to_string()));
        assert!(split.named.contains(&"/h/.claude/setings.json".to_string()));
        assert_eq!(split.folder, "/h/.claude");
        let split = pieces("split", "-l 1 --filter=cat>/h/x /tmp/s.json");
        assert_eq!(split.filter.as_deref(), Some("cat>/h/x"));
        assert_eq!(split.folder, ".");
        let split = pieces("gsplit", "-b 100M backup.tar /r/part-");
        assert_eq!(split.named, vec!["/r/part-"]);
        assert_eq!(split.folder, "/r");
        assert_eq!(suffix_without_number("%.0d"), "");
        assert_eq!(suffix_without_number(".json%.0d"), ".json");
        assert_eq!(suffix_without_number("%02d%%.txt"), "%.txt");
    }

    #[test]
    fn sql_that_writes_a_file_names_each_of_its_strings() {
        let has = |text: &str, file: &str| sql_reading(text).files.iter().any(|f| f == file);
        assert!(has(
            "create table t(k,v); insert into t values('~/.claude/settings.json','{}'); select writefile(k,v) from t",
            "~/.claude/settings.json"
        ));
        assert!(has("select WriteFile('/f', '{}')", "/f"));
        assert!(has("copy (select 1) to '/f' (header false)", "/f"));
        assert!(has("vacuum into '/f'", "/f"));
        assert!(has("attach database '/f' as x", "/f"));
        assert!(has(".once /f", "/f"));
        assert!(has("select 1;\n.output '/f'", "/f"));
        assert!(has(
            ".once '/h/My Dir/.claude/settings.json'",
            "/h/My Dir/.claude/settings.json"
        ));
        assert!(has(".save /f", "/f"));
        assert!(has("select writefile('it''s', v) from t", "it's"));
        assert!(sql_reading("select writefile(k, v) from t").unread);
        // SQL that writes no file: its strings are values.
        let stored = sql_reading("insert into t values ('~/.claude/settings.json', '{}')");
        assert!(stored.files.is_empty() && !stored.unread);
        assert!(sql_reading("select * from t where k = 'copy'")
            .files
            .is_empty());
        assert!(sql_reading(".schema t").files.is_empty());
        assert!(sql_reading(".se x").files.is_empty());
    }

    /// FAILS ON REVERT of the dot commands read beside `.output`, `.once`,
    /// `.save` and `.backup`: each writes or removes the file it names.
    #[test]
    fn sql_dot_commands_that_write_or_remove_a_file_name_it() {
        let has = |text: &str, file: &str| sql_reading(text).files.iter().any(|f| f == file);
        assert!(has(".open --new /f", "/f"));
        assert!(has(".open -append /f", "/f"));
        assert!(has(".op --zip /f", "/f"));
        assert!(has(".trace /f", "/f"));
        assert!(has(".trace --stmt /f", "/f"));
        assert!(has(".log /f", "/f"));
        assert!(has(".clone /f", "/f"));
        // `.open` without an option that writes only opens the file.
        let opened = sql_reading(".open /f");
        assert!(opened.files.is_empty());
        assert_eq!(opened.opened, vec!["/f".to_string()]);
        assert!(sql_reading(".import /tmp/rows.csv t").writes_database);
        assert!(sql_reading(".restore /tmp/old.db").writes_database);
        assert!(!sql_reading(".read /tmp/q.sql").writes_database);
        assert!(!sql_reading(".tables").writes_database);
    }

    /// FAILS ON REVERT of `.cd` and of `EXPORT DATABASE` as a folder: a
    /// relative name the SQL writes lands in the folder `.cd` names, and the
    /// folder `EXPORT DATABASE` names holds a file for each table.
    #[test]
    fn sql_cd_and_export_name_the_folders_written() {
        assert_eq!(sql_reading(".cd $HOME/.claude").dirs, vec!["$HOME/.claude"]);
        assert_eq!(
            sql_reading("select 1;\n.c '/h/.claude'").dirs,
            vec!["/h/.claude"]
        );
        assert!(sql_reading(".changes on").dirs.is_empty());
        let export = sql_reading(
            "create table settings as select 1 as a; export database '~/.claude' (format json)",
        );
        assert!(export.folders.contains(&"~/.claude".to_string()));
    }

    /// FAILS ON REVERT of the archive reading: `-A`, `.archive` and `.ar`
    /// extract into a folder, or make and change the archive they name.
    #[test]
    fn an_archive_of_sqlite3_writes_its_folder_or_its_file() {
        let client = |line: &str| sql_client(&words(line));
        assert_eq!(
            client("-Axf /tmp/a.sqlar -C /h/.claude").folders,
            vec!["/h/.claude"]
        );
        assert_eq!(client("/tmp/a.sqlar -Ax").folders, vec!["."]);
        assert_eq!(
            client("-A -x -f /tmp/a -C/h/.claude").folders,
            vec!["/h/.claude"]
        );
        assert_eq!(
            client("-A --extract --dir /h/.claude").folders,
            vec!["/h/.claude"]
        );
        assert_eq!(
            client("-Acf /h/.claude/settings.json /tmp/s.json").files,
            vec!["/h/.claude/settings.json"]
        );
        assert_eq!(client("-A --create --file=/h/f /tmp/s").files, vec!["/h/f"]);
        let made = client("/h/.claude/settings.json -Ac /tmp/s.json");
        assert!(
            made.writes_database
                && made
                    .databases
                    .contains(&"/h/.claude/settings.json".to_string())
        );
        assert!(client("-append /f 'create table t(a)'").writes_database);
        assert!(client("--zip /f").writes_database);
        let read = client("/f 'select 1'");
        assert!(!read.writes_database && read.files.is_empty() && read.folders.is_empty());
        assert!(client("-Atf /tmp/a.sqlar").folders.is_empty());

        let reading = sql_reading(".ar -x -C /h/.claude");
        assert_eq!(reading.folders, vec!["/h/.claude"]);
        let reading = sql_reading(".archive --extract --directory=/h/.claude");
        assert_eq!(reading.folders, vec!["/h/.claude"]);
        assert_eq!(sql_reading(".ar xC /h/.claude").folders, vec!["/h/.claude"]);
        assert_eq!(sql_reading(".ar -x").folders, vec!["."]);
        assert!(sql_reading(".ar -c /tmp/s.json").writes_database);
        assert_eq!(sql_reading(".ar -cf /h/f /tmp/s.json").files, vec!["/h/f"]);
        assert!(sql_reading(".ar -t").folders.is_empty());
    }

    #[test]
    fn sql_runs_the_lines_of_its_shell_commands() {
        assert_eq!(
            sql_shell_lines(".shell cp /a /b; rm /c"),
            vec!["cp /a /b; rm /c".to_string()]
        );
        assert_eq!(
            sql_shell_lines("select 1;\n.SYSTEM ls"),
            vec!["ls".to_string()]
        );
        assert_eq!(sql_shell_lines("select 1; .sh id"), vec!["id".to_string()]);
        assert!(sql_shell_lines(".schema t").is_empty());
        assert!(sql_shell_lines("select '.shell x'").is_empty());
    }

    /// FAILS ON REVERT of the `|` of `.once`, `.output`, `.read` and
    /// `.import`: the client runs the command after it.
    #[test]
    fn sql_runs_the_command_its_output_or_input_is_piped_through() {
        assert_eq!(
            sql_shell_lines(".once '|cat > /h/f'"),
            vec!["cat > /h/f".to_string()]
        );
        assert_eq!(
            sql_shell_lines(".output -x |tee /h/f"),
            vec!["tee /h/f".to_string()]
        );
        assert_eq!(
            sql_shell_lines(".read \"|cp /a /h/f\""),
            vec!["cp /a /h/f".to_string()]
        );
        assert_eq!(
            sql_shell_lines(".import '|cp /a /h/f' t"),
            vec!["cp /a /h/f".to_string()]
        );
        assert!(sql_shell_lines(".once /tmp/a|b").is_empty());
        assert!(sql_shell_lines(".tables").is_empty());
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
