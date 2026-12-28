//! The fail-closed rule: deny when the line holds a guard CLI name or a
//! guard-lowering verb AND a command the reading cannot vouch for.

use super::super::guard_lowering::{GUARD_UNITS, SYSTEMCTL_VALUED};
use super::super::program_places::{
    arguments_of, cargo_run_program_glued, cargo_run_program_option, Arguments,
};
use super::super::{
    ctl_verb_loosens, guard_package_base, guard_verb_loosens, package_runner_head,
    skip_leading_options, GUARD_PROGRAMS as NAMES, GUARD_VERB_HEADS, SHELLS,
};
use super::lexer::{Command, Lexed, Lexer, Word, EXPANSION};
use super::tokens::{guard_letters, guard_tokens};

const MAX_DEPTH: usize = 6;
const KEYWORDS: &[&str] = &[
    "then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "fi", "done", "time",
    "coproc",
];
/// Programs that run the command named after their own options.
/// (name, options that take a value, positional words before the command).
const LAUNCHERS: &[(&str, &[&str], usize)] = &[
    (
        "sudo",
        &["-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"],
        0,
    ),
    ("doas", &["-u", "-C"], 0),
    ("env", &["-u", "-C"], 0),
    ("nice", &["-n"], 0),
    ("ionice", &["-c", "-n", "-p"], 0),
    ("nohup", &[], 0),
    ("setsid", &[], 0),
    ("stdbuf", &["-i", "-o", "-e"], 0),
    ("timeout", &["-s", "-k"], 1),
    ("command", &[], 0),
    ("builtin", &[], 0),
    ("exec", &["-a"], 0),
    (
        "xargs",
        &["-I", "-n", "-P", "-d", "-E", "-L", "-s", "-a"],
        0,
    ),
    ("parallel", &["-j"], 0),
    ("watch", &["-n"], 0),
    ("chroot", &[], 1),
    ("flock", &["-w", "-E"], 1),
    ("caffeinate", &[], 0),
    ("unbuffer", &[], 0),
    ("strace", &["-o", "-e", "-p"], 0),
    ("npx", &["-p", "--package", "-w", "--workspace"], 0),
    ("bunx", &["-p", "--package"], 0),
    ("pnpx", &["--package"], 0),
    ("busybox", &[], 0),
];
/// Commands whose arguments are data: they run none of them.
const ONLY_DATA: &[&str] = &[
    "grep", "egrep", "fgrep", "cat", "head", "tail", "wc", "cut", "tr", "ls", "echo", "rg",
    "printf", "test", "[", "[[", "export", "declare", "typeset", "local", "readonly", "true",
    "false", ":", "cd", "pushd", "mkdir", "touch", "rm", "basename", "dirname", "which", "type",
    "man", "less", "more", "file", "stat", "diff", "sort", "uniq", "sed", "awk", "jq", "tee", "cp",
    "mv", "ln", "chmod", "chown", "git", "gh",
];

/// Programs that print text other than the text they were given.
const TRANSFORMERS: &[&str] = &[
    "printf", "tr", "sed", "gsed", "awk", "gawk", "mawk", "rev", "cut", "base64", "base32", "xxd",
    "od", "perl", "python", "ruby", "node", "paste", "fold", "iconv", "openssl", "gunzip", "zcat",
    "gzip", "bzip2", "xz", "uudecode", "dd", "envsubst", "m4", "jq", "hexdump", "tac", "php",
    "lua",
];
/// Programs that run the code they are handed in their own language.
const INTERPRETERS: &[&str] = &[
    "python",
    "py",
    "pypy",
    "node",
    "nodejs",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "lua",
    "luajit",
    "awk",
    "gawk",
    "mawk",
    "osascript",
    "tclsh",
    "expect",
    "groovy",
    "julia",
    "rscript",
];
/// What code that starts a program holds, in one of those languages.
const RUN_MARKERS: &[&str] = &[
    "system",
    "exec",
    "popen",
    "spawn",
    "subprocess",
    "fork",
    "child_process",
    "`",
    "qx",
    // Perl's `open(F, "cmd |")`, Ruby's and Tcl's `open("|cmd")`, PHP's
    // `proc_open`.
    "open(",
    "proc_open",
    "getline",
    // Ruby's `%x(...)` and `Open3`, PHP's `passthru`.
    "%x(",
    "%x{",
    "%x[",
    "%x<",
    "%x|",
    "open3",
    "passthru",
    "| \"",
    "|\"",
    "\" |",
    "\"|",
    "| '",
    "|'",
    "' |",
    "'|",
];

/// `python3.12` is `python`.
fn strip_version(base: &str) -> &str {
    base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

/// A guard CLI name stands in `text` (lowercase) as a word of its own, in any
/// quoting: code in another language is not split the shell's way.
fn names_guard_raw(text: &str) -> bool {
    let bytes = text.as_bytes();
    NAMES.iter().any(|name| {
        text.match_indices(name).any(|(at, _)| {
            let left = at == 0 || !(wordy(bytes[at - 1]) || bytes[at - 1] == b'.');
            left && name_ends_at(text, at + name.len())
        })
    })
}

/// A byte that goes on a word of a name: `innerwarden-agent` is not
/// `innerwarden`.
fn wordy(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Whether a guard CLI name that ends at `end` in `text` ends a word there:
/// nothing more of a name, nor a folder, after it (`.exe` allowed).
fn name_ends_at(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    match bytes.get(end) {
        None => true,
        Some(b'/') => false,
        Some(b'.') => {
            !bytes
                .get(end + 1)
                .is_some_and(|b| b.is_ascii_alphanumeric())
                || text[end..].starts_with(".exe")
        }
        Some(b) => !wordy(*b),
    }
}

/// A guard CLI name glued after the `p` of a cluster of short options
/// (`-pinnerwarden`, `-qpinnerwarden`), in a line (lowercase) that names
/// `cargo`: the package `cargo run` builds and runs, named as `-p
/// innerwarden` names it. The token reading takes the cluster for one word
/// and [`names_guard_raw`] the letters before the name for more of it, so
/// without this the line named no guard and was not read at all (`cargo
/// run -pinnerwarden -- "$(printf mon)itor"`). One pass: each byte is
/// looked at once, whatever the line repeats.
fn names_guard_glued_to_cargo(text: &str) -> bool {
    if !text.contains("cargo") {
        return false;
    }
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        // A `-` that starts a word, then letters: a cluster of short options.
        let cluster = bytes[at] == b'-' && (at == 0 || !wordy(bytes[at - 1]));
        at += 1;
        if !cluster {
            continue;
        }
        while at < bytes.len() && bytes[at].is_ascii_alphabetic() {
            if bytes[at] == b'p' {
                let value = &text[at + 1..];
                if NAMES
                    .iter()
                    .any(|name| value.starts_with(name) && name_ends_at(text, at + 1 + name.len()))
                {
                    return true;
                }
            }
            at += 1;
        }
    }
    false
}

/// What code that finds a function by a name it computes holds: the call
/// that starts a program may then be named nowhere in it
/// (`getattr(os, 'sy' + 'stem')`, `Kernel.send(...)`, `eval`).
const DYNAMIC_LOOKUPS: &[&str] = &[
    "getattr",
    "__import__",
    "importlib",
    "__builtins__",
    "__dict__",
    "globals(",
    "locals(",
    "vars(",
    "eval",
    "compile(",
    "send(",
    "public_send",
    "method(",
    "call_user_func",
    "methodcaller",
];

/// Whether code builds a name by joining quoted pieces: `'sy' + 'stem'`,
/// PHP's `'sy'.'stem'`, Lua's `'sy'..'stem'`, `''.join(...)`.
fn code_joins_quoted_pieces(low: &str) -> bool {
    let bytes = low.as_bytes();
    let quote = |b: u8| b == b'\'' || b == b'"';
    bytes.iter().enumerate().any(|(at, &b)| {
        if !quote(b) {
            return false;
        }
        let rest = low[at + 1..].trim_start();
        let after_op = rest
            .strip_prefix("..")
            .or_else(|| rest.strip_prefix('+'))
            .or_else(|| rest.strip_prefix('.'));
        match after_op {
            Some(tail) if !rest.starts_with(".join") => tail
                .trim_start()
                .as_bytes()
                .first()
                .is_some_and(|&c| quote(c)),
            _ => false,
        }
    }) || low.contains("''.join")
        || low.contains("\"\".join")
}

/// Whether code for one of [`INTERPRETERS`] holds a way to start a program,
/// or finds a function by a name it computes, which may be one that does.
pub(super) fn code_starts_a_program(code: &str) -> bool {
    let low = code.to_ascii_lowercase();
    RUN_MARKERS.iter().any(|m| low.contains(m))
        || DYNAMIC_LOOKUPS.iter().any(|m| low.contains(m))
        || code_joins_quoted_pieces(&low)
}

/// Code for an interpreter that names a guard CLI and starts a program.
fn code_runs_guard<'a>(texts: impl Iterator<Item = &'a str>) -> bool {
    let (mut named, mut runs) = (false, false);
    for text in texts {
        let low = text.to_ascii_lowercase();
        named |= names_guard_raw(&low);
        runs |= code_starts_a_program(&low);
    }
    named && runs
}

fn is_interpreter(words: &[Word]) -> bool {
    let head = command_index(words);
    words.get(head.at).is_some_and(|cmd| {
        !cmd.dynamic() && INTERPRETERS.contains(&strip_version(&base_of(&cmd.lit)))
    })
}

fn base_of(lit: &str) -> String {
    let low = lit.to_ascii_lowercase();
    let base = low.rsplit('/').next().unwrap_or("");
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

/// The index after the class that opens at `p[at]` (`[a-z]`, `[!x]`,
/// `[[:alpha:]]`, `[]x]`).
fn class_end(p: &[char], at: usize) -> usize {
    let mut end = at + 1;
    if matches!(p.get(end), Some('!' | '^')) {
        end += 1;
    }
    if p.get(end) == Some(&']') {
        end += 1;
    }
    while end < p.len() && p[end] != ']' {
        if p[end] == '[' && matches!(p.get(end + 1), Some(':' | '.' | '=')) {
            let closer = p[end + 1];
            let mut k = end + 2;
            while k + 1 < p.len() && !(p[k] == closer && p[k + 1] == ']') {
                k += 1;
            }
            end = k + 2;
        } else {
            end += 1;
        }
    }
    (end + 1).min(p.len())
}

/// Whether `pattern` (a glob, a class read as any one char) can match `name`.
fn glob_can_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = name.chars().collect();
    let (mut pi, mut si) = (0, 0);
    let (mut star, mut mark) = (usize::MAX, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == '[' {
            // A class is read as any one char.
            pi = class_end(&p, pi);
            si += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The guard CLI the program a package runner runs names: the package
/// without the version or tag npm reads after it (`innerwarden@latest`,
/// `innerwarden@1.6.20`), as [`super::super::guard_package_base`] reads it.
fn package_guard_name(word: &Word) -> Option<&'static str> {
    if word.dynamic() || word.lit.contains(EXPANSION) {
        return None;
    }
    let low = word.lit.to_ascii_lowercase();
    let package = guard_package_base(&low);
    NAMES.iter().find(|name| **name == package).copied()
}

/// The guard CLI the command word of a command names ([`guard_name`]), or
/// the package a runner before it runs ([`package_guard_name`]).
fn run_guard_name(word: &Word, head: &Head) -> Option<&'static str> {
    guard_name(word).or_else(|| {
        if head.package {
            package_guard_name(word)
        } else {
            None
        }
    })
}

/// Whether a command of `commands` runs a guard CLI as a package, named
/// with a version or a tag (`npx innerwarden@latest`): the name is then a
/// word of the line, as `innerwarden` is.
fn runs_guard_package(commands: &[Command]) -> bool {
    commands.iter().any(|command| {
        let head = command_index(&command.words);
        head.package
            && command
                .words
                .get(head.at)
                .and_then(package_guard_name)
                .is_some()
    })
}

/// The guard's programs and units, by the name a word gives with its folder
/// and a `.service` taken off: the CLI by any of its names, Active
/// Defence's daemons as their units are named.
fn names_guard_program_or_unit(word: &Word) -> bool {
    if word.dynamic() || word.lit.contains(EXPANSION) {
        return false;
    }
    let base = base_of(&word.lit);
    let base = base.strip_suffix(".service").unwrap_or(&base);
    NAMES.contains(&base) || GUARD_UNITS.contains(&base)
}

/// Whether one of the guard's units ([`GUARD_UNITS`]) stands in `text`
/// (lowercase) as a word of its own, its folder or `.service` beside it
/// allowed: `innerwarden-agent`, `innerwarden-agent.service`.
fn names_guard_unit_raw(text: &str) -> bool {
    let bytes = text.as_bytes();
    GUARD_UNITS.iter().any(|unit| {
        text.match_indices(unit).any(|(at, _)| {
            let end = at + unit.len();
            let left = at == 0 || !(wordy(bytes[at - 1]) || bytes[at - 1] == b'.');
            let right = match bytes.get(end) {
                None => true,
                Some(b'.') => text[end..].starts_with(".service"),
                Some(b) => !wordy(*b) && *b != b'/',
            };
            left && right
        })
    })
}

/// The first operand of a command whose program the text does not show
/// that only reads what the guard's unit is: a service manager's own read
/// verbs.
const GUARD_UNIT_READS: &[&str] = &[
    "status",
    "show",
    "cat",
    "is-active",
    "is-enabled",
    "is-failed",
    "list-units",
    "list-unit-files",
    "list-dependencies",
    "help",
];

/// Programs that start, stop and change services: (name, the place of the
/// verb among the operands, the options that take the next word as their
/// value). `systemctl stop UNIT`, `service UNIT stop`, `sv -w 7 stop UNIT`.
const SERVICE_MANAGERS: &[(&str, usize, &[&str])] = &[
    ("systemctl", 0, SYSTEMCTL_VALUED),
    ("launchctl", 0, &[]),
    ("initctl", 0, &[]),
    ("sv", 0, &["-w"]),
    ("service", 1, &[]),
    ("rc-service", 1, &[]),
];

/// Options of the service managers known to take no value. Any other
/// option (and one of a manager's own [`SERVICE_MANAGERS`] values is read
/// first) may take the next word as its value.
const SERVICE_FLAGS: &[&str] = &[
    "-a",
    "--all",
    "-r",
    "--recursive",
    "--reverse",
    "--after",
    "--before",
    "--with-dependencies",
    "-l",
    "--full",
    "--value",
    "--show-types",
    "-i",
    "--ignore-inhibitors",
    "--dry-run",
    "-q",
    "--quiet",
    "--no-warn",
    "--wait",
    "--no-block",
    "--user",
    "--system",
    "--session",
    "--global",
    "--failed",
    "--no-wall",
    "--no-reload",
    "--no-ask-password",
    "-f",
    "--force",
    "--runtime",
    "--now",
    "--plain",
    "--firmware-setup",
    "--no-pager",
    "--no-legend",
    "-T",
    "--show-transaction",
    "--read-only",
    "--mkdir",
    "--marked",
    "--enable",
    "--no-wait",
    "-v",
    "--verbose",
    "-w",
    "-s",
    "-I",
    "-N",
    "--ifexists",
    "--ifinactive",
    "--ifnotstarted",
    "--ifstarted",
];

/// The operands among a service manager's words `args`: each word that is
/// not one of its options or the value of one, every word after `--`.
/// `valued`: its options that take the next word as their value. With
/// `unknown_takes_value`, an option it does not know as a flag
/// ([`SERVICE_FLAGS`]) and given no `=` takes the next word as well: the
/// operands as they stand when that option takes a value.
fn service_operands<'a>(
    args: &'a [Word],
    valued: &[&str],
    unknown_takes_value: bool,
) -> Vec<&'a Word> {
    let mut operands = Vec::new();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let option = !word.dynamic()
            && !word.lit.contains(EXPANSION)
            && word.lit.len() > 1
            && word.lit.starts_with('-');
        if !option {
            operands.push(word);
            continue;
        }
        if word.lit == "--" {
            operands.extend(words);
            break;
        }
        let lit = word.lit.as_str();
        if valued.contains(&lit)
            || (unknown_takes_value && !lit.contains('=') && !SERVICE_FLAGS.contains(&lit))
        {
            words.next();
        }
    }
    operands
}

/// The options of `cargo run` that take the next word as their value.
const CARGO_RUN_VALUED: &[&str] = &[
    "-p",
    "--package",
    "--bin",
    "--example",
    "-F",
    "--features",
    "-j",
    "--jobs",
    "--profile",
    "--target",
    "--target-dir",
    "--manifest-path",
    "--lockfile-path",
    "--message-format",
    "--color",
    "--config",
    "-Z",
    "-C",
];

/// Options of `cargo run` whose value changes how it builds, never what it
/// runs: a value in double quotes the text does not show is still the
/// option's. `--config`, `--manifest-path`, `-C`, `-Z` and the options that
/// name the program are not here: a value there may set a runner or pick
/// another package.
const CARGO_RUN_INERT_VALUED: &[&str] = &[
    "-F",
    "--features",
    "-j",
    "--jobs",
    "--target-dir",
    "--message-format",
    "--color",
];

/// The guard CLI `cargo run` builds and runs among `args` (the words after
/// `cargo`), and the place of the word that names it: the value of `-p`,
/// `--package`, `--bin` or `--example`, as its own word or glued on
/// (`--bin=innerwarden`, `-pinnerwarden`), before `--`.
fn cargo_run_guard(args: &[Word]) -> Option<(usize, &'static str)> {
    let shown: Vec<&str> = args
        .iter()
        .filter(|a| !a.dynamic())
        .map(|a| a.lit.as_str())
        .collect();
    if arguments_of("cargo", &shown) != Arguments::Run {
        return None;
    }
    let named = |text: &str| {
        let base = base_of(text);
        NAMES.iter().find(|name| **name == base).copied()
    };
    for (at, arg) in args.iter().enumerate() {
        if arg.dynamic() {
            continue;
        }
        if arg.lit == "--" {
            break;
        }
        if let Some(value) = cargo_run_program_glued(&arg.lit) {
            if let Some(name) = named(value) {
                return Some((at, name));
            }
        } else if cargo_run_program_option(&arg.lit) {
            let Some(value) = args.get(at + 1).filter(|value| !value.dynamic()) else {
                continue;
            };
            if let Some(name) = named(&value.lit) {
                return Some((at + 1, name));
            }
        }
    }
    None
}

/// The words `cargo run` hands the program it builds, among `after` (the
/// words after the one naming it): every word after `--`, and before it
/// each word that is not one of cargo's own options or the value of one.
/// A value the text does not show is handed on where the shell may split
/// it (an expansion outside double quotes, a pattern), or where the option
/// may change what runs: it may be more than one word, and any of them the
/// program's. One in double quotes of an option that only changes the
/// build ([`CARGO_RUN_INERT_VALUED`], `--features "$F"`) is one word, the
/// option's.
fn cargo_run_handed(after: &[Word]) -> Vec<Word> {
    let mut handed = Vec::new();
    let mut options = true;
    let mut at = 0;
    while let Some(word) = after.get(at) {
        at += 1;
        if options && !word.dynamic() {
            if word.lit == "--" {
                options = false;
                continue;
            }
            if word.lit.len() > 1 && word.lit.starts_with('-') {
                if CARGO_RUN_VALUED.contains(&word.lit.as_str())
                    && after.get(at).is_some_and(|value| {
                        !value.dynamic()
                            || (CARGO_RUN_INERT_VALUED.contains(&word.lit.as_str())
                                && !value.glob
                                && !value.bare_expansion)
                    })
                {
                    at += 1;
                }
                continue;
            }
        }
        handed.push(word.clone());
    }
    handed
}

/// The guard CLI a command word names, if it does.
fn guard_name(word: &Word) -> Option<&'static str> {
    let base = base_of(&word.lit);
    if base.contains(EXPANSION) {
        return None;
    }
    if let Some(name) = NAMES.iter().find(|n| **n == base) {
        return Some(name);
    }
    if word.glob && base.contains(['*', '?', '[']) {
        return NAMES.iter().find(|n| glob_can_match(&base, n)).copied();
    }
    None
}

fn is_assignment(word: &Word) -> bool {
    let lit = &word.lit;
    let Some(eq) = lit.find('=') else {
        return false;
    };
    let name = lit[..eq].trim_end_matches('+');
    let name = name.split('[').next().unwrap_or("");
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn plain(word: &Word) -> bool {
    !word.quoted && !word.dynamic()
}

/// Where the command word is, and how the line got to it.
struct Head {
    /// The index of the command word: after assignments, keywords, launchers.
    at: usize,
    /// A launcher stands before it.
    launched: bool,
    /// `xargs` or `parallel` stands before it: its input adds arguments.
    fed: bool,
    /// The string that launcher puts a line of its input in place of, when
    /// an option names one (`-I@`).
    replace: Option<String>,
    /// The launcher before it is a package runner (`npx`, `npm exec`): the
    /// command word is a package, named with a version or a tag.
    package: bool,
}

fn command_index(words: &[Word]) -> Head {
    let mut k = 0;
    let (mut launched, mut fed, mut package) = (false, false, false);
    let mut replace = None;
    while let Some(word) = words.get(k) {
        if is_assignment(word) && !word.lit.starts_with(EXPANSION) {
            k += 1;
            continue;
        }
        if plain(word) && KEYWORDS.contains(&word.lit.as_str()) {
            k += 1;
            continue;
        }
        if plain(word) && word.lit == "function" {
            k += 2;
            continue;
        }
        let base = base_of(&word.lit);
        // `npm exec`, `pnpm dlx`, `yarn dlx`, `bun x`: a runner of two words,
        // the manager's own options before its verb (`npm -y exec`, `pnpm
        // --silent dlx`), the runner's options, then the package it runs.
        let runner = (!word.dynamic() && matches!(base.as_str(), "npm" | "pnpm" | "yarn" | "bun"))
            .then(|| {
                package_runner_head(
                    &base,
                    words[k + 1..]
                        .iter()
                        .map(|next| (!next.dynamic()).then_some(next.lit.as_str())),
                )
            })
            .flatten();
        if let Some(head) = runner {
            k += 1 + head;
            launched = true;
            package = true;
            while let Some(next) = words.get(k) {
                let lit = next.lit.as_str();
                if next.dynamic() || lit.len() < 2 || !lit.starts_with('-') {
                    break;
                }
                k += 1;
                if lit == "--" {
                    break;
                }
                if matches!(lit, "-p" | "--package" | "-w" | "--workspace") {
                    k += 1;
                }
            }
            continue;
        }
        let Some((_, valued, positional)) = LAUNCHERS
            .iter()
            .find(|(n, _, _)| *n == base && !word.dynamic())
        else {
            break;
        };
        if base == "command" && looks_up(&words[k + 1..]) {
            break;
        }
        k += 1;
        launched = true;
        fed |= base == "xargs" || base == "parallel";
        package = matches!(base.as_str(), "npx" | "bunx" | "pnpx");
        let mut skipped = 0;
        while let Some(next) = words.get(k) {
            let lit = next.lit.as_str();
            if lit.starts_with('-') && lit.len() > 1 && !next.dynamic() {
                k += 1;
                if base == "xargs" || base == "parallel" {
                    replace = replace_string(lit, words.get(k)).or(replace);
                }
                if valued.contains(&lit) {
                    k += 1;
                }
            } else if is_assignment(next) && base == "env" {
                k += 1;
            } else if skipped < *positional {
                skipped += 1;
                k += 1;
            } else {
                break;
            }
        }
    }
    Head {
        at: k,
        launched,
        fed,
        replace,
        package,
    }
}

/// The string an option of `xargs` or `parallel` names to be replaced with a
/// line of the input: `-I R`, `-IR`, `-iR`, `--replace=R`.
fn replace_string(option: &str, next: Option<&Word>) -> Option<String> {
    let named = if option == "-I" {
        next.map(|w| w.lit.as_str())?
    } else {
        option
            .strip_prefix("-I")
            .or_else(|| option.strip_prefix("-i"))
            .or_else(|| option.strip_prefix("--replace="))?
    };
    (!named.is_empty()).then(|| named.to_string())
}

/// The options after `command` hold `-v` or `-V`: it prints where each name
/// is found and runs none of them, so it is no launcher there.
fn looks_up(after: &[Word]) -> bool {
    after
        .iter()
        .take_while(|w| !w.dynamic() && w.lit.len() > 1 && w.lit.starts_with('-') && w.lit != "--")
        .any(|w| !w.lit.starts_with("--") && w.lit.contains(['v', 'V']))
}

fn lits(words: &[Word]) -> Vec<String> {
    words.iter().map(|w| w.lit.clone()).collect()
}

/// The words after a command word that is not spelled out, read as the
/// arguments of a guard CLI, lower it. A word among them that is not spelled
/// out may be empty when the line runs, or an operand, so they are read both
/// ways: without it, and with what is spelled of it.
fn spells_lowering(arguments: &[Word]) -> bool {
    let unspelled = |w: &Word| w.dynamic() || w.lit.contains(EXPANSION);
    let without: Vec<String> = arguments
        .iter()
        .filter(|w| !unspelled(w))
        .map(|w| w.lit.clone())
        .collect();
    let with: Vec<String> = arguments
        .iter()
        .map(|w| {
            let spelled: String = w.lit.chars().filter(|c| *c != EXPANSION).collect();
            if spelled.is_empty() {
                "x".to_string()
            } else {
                spelled
            }
        })
        .collect();
    [without, with]
        .iter()
        .any(|read| loosens("innerwarden", read) || loosens("innerwarden-ctl", read))
}

fn loosens(name: &str, arguments: &[String]) -> bool {
    if name == "innerwarden-ctl" {
        return ctl_verb_loosens(arguments);
    }
    let own = skip_leading_options(arguments);
    if own
        .first()
        .is_some_and(|verb| verb.eq_ignore_ascii_case("host"))
    {
        return ctl_verb_loosens(&own[1..]);
    }
    guard_verb_loosens(arguments)
}

/// The first argument is a literal verb that lowers nothing.
fn safe_first_verb(arguments: &[Word]) -> bool {
    arguments.first().is_some_and(|first| {
        !first.dynamic()
            && first.lit.starts_with(|c: char| c.is_ascii_lowercase())
            && first
                .lit
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !GUARD_VERB_HEADS.contains(&first.lit.as_str())
            // `host` hands the words after it to Active Defence's ctl.
            && first.lit != "host"
    })
}

fn literal(words: &[Word]) -> bool {
    words.iter().all(|w| !w.dynamic())
}

/// What a shell's own arguments say it runs.
struct ShellArgs<'a> {
    /// The string after `-c`.
    code: Option<&'a Word>,
    /// No `-c` and no script file: the script comes from its input.
    reads_input: bool,
    /// Words read to find that out.
    scanned: usize,
}

fn from_input(arg: &Word) -> bool {
    arg.substitution
        || arg.lit == "-"
        || arg.lit.starts_with("/dev/stdin")
        || arg.lit.starts_with("/dev/fd/")
        || arg.lit.starts_with("/proc/self/fd/")
}

/// Options run to the first operand or `--`; a cluster that ends in `o` or
/// `O` takes the next word (`-eo pipefail`, `-O extglob`); with `c` in any
/// cluster the first operand is the code.
fn shell_arguments(args: &[Word]) -> ShellArgs<'_> {
    let (mut has_c, mut has_s) = (false, false);
    let mut j = 0;
    while let Some(arg) = args.get(j) {
        let lit = arg.lit.as_str();
        if !arg.dynamic() && lit == "-" {
            // A lone `-` ends the options, as `--` does.
            j += 1;
            break;
        }
        if arg.dynamic() || lit.len() < 2 || !(lit.starts_with('-') || lit.starts_with('+')) {
            break;
        }
        j += 1;
        if lit == "--" {
            break;
        }
        if lit.starts_with("--") {
            if matches!(lit, "--rcfile" | "--init-file") {
                j += 1;
            }
            continue;
        }
        if lit.starts_with('-') {
            has_c |= lit.contains('c');
            has_s |= lit.contains('s');
        }
        if lit.ends_with(['o', 'O']) {
            j += 1;
        }
    }
    let operand = args.get(j);
    ShellArgs {
        code: operand.filter(|_| has_c),
        reads_input: !has_c && (has_s || operand.is_none_or(from_input)),
        scanned: j + 1,
    }
}

/// A shell (or `source`) that reads its script from its input.
fn stdin_shell(words: &[Word]) -> bool {
    let head = command_index(words);
    let Some(cmd) = words.get(head.at) else {
        return false;
    };
    if cmd.dynamic() {
        return false;
    }
    let base = base_of(&cmd.lit);
    let args = &words[head.at + 1..];
    if base == "source" || base == "." {
        return args.first().is_some_and(from_input);
    }
    if !SHELLS.contains(&base.as_str()) {
        return false;
    }
    if head.fed {
        return true;
    }
    shell_arguments(args).reads_input
}

/// The files the line creates, by base name.
#[derive(Default)]
struct Created {
    names: Vec<String>,
    /// One was made from a source the reading cannot name.
    dynamic: bool,
}

fn created_files(commands: &[Command]) -> Created {
    let mut created = Created::default();
    for command in commands {
        for target in &command.writes {
            created.names.push(base_of(&target.lit));
        }
        let head = command_index(&command.words);
        let Some(cmd) = command.words.get(head.at) else {
            continue;
        };
        let args: Vec<&Word> = command.words[head.at + 1..]
            .iter()
            .filter(|a| !a.lit.starts_with('-'))
            .collect();
        match base_of(&cmd.lit).as_str() {
            "cp" | "ln" | "mv" | "install" | "rsync" | "scp" => {
                if let Some((last, sources)) = args.split_last() {
                    created.names.push(base_of(&last.lit));
                    for source in sources {
                        // With one operand the copy keeps the source's name.
                        created.dynamic |= source.dynamic();
                    }
                    if sources.is_empty() {
                        created.dynamic |= last.dynamic();
                    }
                }
            }
            "tee" => created.names.extend(args.iter().map(|a| base_of(&a.lit))),
            "dd" => {
                for arg in &args {
                    if let Some(file) = arg.lit.strip_prefix("of=") {
                        created.names.push(base_of(file));
                    }
                }
            }
            _ => {}
        }
    }
    created
        .names
        .retain(|name| !name.is_empty() && !name.contains(EXPANSION));
    created
}

/// A command of the line runs a file the line created.
fn runs_created(commands: &[Command], created: &Created) -> bool {
    if created.names.is_empty() {
        return false;
    }
    let made = |word: &Word| created.names.contains(&base_of(&word.lit));
    commands.iter().any(|command| {
        let head = command_index(&command.words);
        let Some(cmd) = command.words.get(head.at) else {
            return false;
        };
        if made(cmd) {
            return true;
        }
        let base = base_of(&cmd.lit);
        (SHELLS.contains(&base.as_str()) || base == "source" || base == ".")
            && command.words[head.at + 1..].iter().any(made)
    })
}

/// `env -S` text with its own escapes read: `\_` and the blank escapes are a
/// space, any other escaped char is that char.
fn env_split(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('_' | 't' | 'n' | 'r' | 'f' | 'v') | None => out.push(' '),
            Some(other) => out.push(other),
        }
    }
    out
}

/// A word that is handed over as code, with the `sh` reading of a `$'...'`
/// in it: `$` and a plain string, so the program expands what follows.
fn push_code(found: &mut Vec<(String, bool, bool)>, code: &Word) {
    found.push((code.lit.clone(), code.expansion, true));
    if code.ansi_c {
        match &code.sh_alt {
            Some(alt) if code.ansi_len == code.lit.len() => {
                found.push((alt.clone(), code.expansion, true))
            }
            // More than this reading can follow: taken as code it cannot read.
            _ => found.push((String::new(), true, true)),
        }
    }
}

/// The body of an unquoted here-document as the program that reads it gets
/// it: the escapes of the line's shell taken off, each of its expansions one
/// [`EXPANSION`].
fn heredoc_script(body: &str) -> String {
    let b = body.as_bytes();
    let n = b.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        let c = b[i];
        let next = b.get(i + 1).copied();
        match (c, next) {
            (b'\\', Some(b'\n')) => i += 2,
            (b'\\', Some(d @ (b'$' | b'`' | b'\\'))) => {
                out.push(d);
                i += 2;
            }
            (b'$', Some(open @ (b'{' | b'('))) => {
                let close = if open == b'{' { b'}' } else { b')' };
                let mut level = 0usize;
                let mut end = i + 1;
                while end < n {
                    if b[end] == open {
                        level += 1;
                    } else if b[end] == close {
                        level -= 1;
                        if level == 0 {
                            break;
                        }
                    }
                    end += 1;
                }
                out.push(1);
                i = (end + 1).min(n);
            }
            (b'$', Some(d)) if d.is_ascii_alphabetic() || d == b'_' => {
                let mut end = i + 1;
                while end < n && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
                    end += 1;
                }
                out.push(1);
                i = end;
            }
            (b'$', Some(b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!' | b'0'..=b'9')) => {
                out.push(1);
                i += 2;
            }
            (b'`', _) => {
                let mut end = i + 1;
                while end < n && b[end] != b'`' {
                    end += if b[end] == b'\\' { 2 } else { 1 };
                }
                out.push(1);
                i = (end + 1).min(n);
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The strings among `words` that a program will read as shell code:
/// (the code, whether the line's own expansions are part of it, whether an
/// expansion in it is in doubt by itself).
fn code_strings(words: &[Word], head: &Head) -> Vec<(String, bool, bool)> {
    let mut found = Vec::new();
    let join = |words: &[Word]| {
        words
            .iter()
            .map(|w| w.lit.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let outer = |words: &[Word]| words.iter().any(|w| w.expansion);
    let mut scanned = 0usize;
    for (i, word) in words.iter().enumerate() {
        if word.dynamic() {
            continue;
        }
        let base = base_of(&word.lit);
        let rest = &words[i + 1..];
        if scanned > words.len() * 4 + 256 {
            // Too many option runs to read: not decided.
            found.push((String::new(), true, true));
            break;
        }
        if SHELLS.contains(&base.as_str()) {
            let shell = shell_arguments(rest);
            scanned += shell.scanned;
            if let Some(code) = shell.code {
                push_code(&mut found, code);
            }
        } else if matches!(base.as_str(), "su" | "script" | "flock" | "runuser" | "sg") {
            // Their `-c` may stand after an operand (`flock FILE -c CODE`).
            scanned += rest.len();
            for (j, arg) in rest.iter().enumerate() {
                let lit = arg.lit.as_str();
                if arg.dynamic() || !lit.starts_with('-') {
                    continue;
                }
                if let Some(code) = lit
                    .strip_prefix("--command=")
                    .or_else(|| lit.strip_prefix("--session-command="))
                {
                    found.push((code.to_string(), arg.expansion, true));
                } else if matches!(lit, "--command" | "--session-command")
                    || (!lit.starts_with("--") && lit.contains('c'))
                {
                    if let Some(code) = rest.get(j + 1) {
                        push_code(&mut found, code);
                    }
                }
            }
            if base == "sg" {
                let own: Vec<Word> = rest
                    .iter()
                    .filter(|a| !a.lit.starts_with('-'))
                    .skip(1)
                    .cloned()
                    .collect();
                found.push((join(&own), outer(&own), true));
            }
        } else if base == "env" {
            // Its options, to the first word that is not one.
            let mut j = 0;
            while let Some(arg) = rest.get(j) {
                let lit = arg.lit.as_str();
                if arg.dynamic() || lit.len() < 2 || !lit.starts_with('-') || lit == "--" {
                    break;
                }
                j += 1;
                if let Some(code) = lit.strip_prefix("--split-string=") {
                    found.push((env_split(code), arg.expansion, true));
                } else if lit.starts_with("--") {
                    let takes_value = matches!(lit, "--split-string" | "--unset" | "--chdir");
                    if lit == "--split-string" {
                        if let Some(code) = rest.get(j) {
                            found.push((env_split(&code.lit), code.expansion, true));
                        }
                    }
                    j += usize::from(takes_value);
                } else if let Some(at) = lit.find(['S', 'u', 'C']) {
                    let value = &lit[at + 1..];
                    let split = lit.as_bytes()[at] == b'S';
                    if value.is_empty() {
                        if let Some(code) = rest.get(j).filter(|_| split) {
                            found.push((env_split(&code.lit), code.expansion, true));
                        }
                        j += 1;
                    } else if split {
                        found.push((env_split(value), arg.expansion, true));
                    }
                }
            }
            scanned += j + 1;
        } else if (base == "watch" || base == "parallel") && i < head.at {
            let own: Vec<Word> = rest
                .iter()
                .skip_while(|a| a.lit.starts_with('-'))
                .cloned()
                .collect();
            found.push((join(&own), false, false));
        }
    }
    let Some(cmd) = words.get(head.at) else {
        return found;
    };
    if cmd.dynamic() {
        return found;
    }
    let args = &words[head.at + 1..];
    match base_of(&cmd.lit).as_str() {
        "eval" => found.push((join(args), outer(args), true)),
        "trap" => {
            if let Some(code) = args
                .iter()
                .find(|a| !a.lit.starts_with('-') || a.lit == "-")
            {
                found.push((code.lit.clone(), code.expansion, true));
            }
        }
        "ssh" => {
            let own = ssh_command(args, &mut found);
            for arg in own {
                found.push((arg.lit.clone(), false, false));
            }
            found.push((join(own), false, false));
        }
        _ => {}
    }
    found
}

/// The keywords of `ssh -o` whose value is a command that ssh runs.
const SSH_COMMAND_KEYS: &[&str] = &[
    "proxycommand",
    "localcommand",
    "remotecommand",
    "knownhostscommand",
];

/// The command a `-o` value sets, when its keyword takes a command or is
/// not spelled out. ssh reads `Key=value`, `Key value` and `Key = value`,
/// the keyword in any case.
fn ssh_option_command(value: &str) -> Option<&str> {
    let value = value.trim_start();
    let end = value.find(|c: char| c == '=' || c.is_whitespace())?;
    let key = value[..end].to_ascii_lowercase();
    if !key.contains(EXPANSION) && !SSH_COMMAND_KEYS.contains(&key.as_str()) {
        return None;
    }
    let rest = value[end..].trim_start();
    Some(rest.strip_prefix('=').unwrap_or(rest).trim_start())
}

/// The options of `ssh` that take a value, as its option reading has them.
const SSH_VALUED: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// The words `ssh` hands the far shell as its command: what stands after the
/// options and the host. An option's value is not the host (`-p 2222 web1`),
/// and options may stand after the host as well. The value of a `-o` is
/// pushed as code when its keyword names a command that ssh runs.
fn ssh_command<'a>(args: &'a [Word], found: &mut Vec<(String, bool, bool)>) -> &'a [Word] {
    let mut options = true;
    let mut host = false;
    let mut j = 0;
    while let Some(arg) = args.get(j) {
        let lit = arg.lit.as_str();
        if options && lit == "--" {
            options = false;
            j += 1;
            continue;
        }
        if options && lit.len() > 1 && lit.starts_with('-') {
            j += 1;
            // Flags run to the first letter that takes a value: the value is
            // the rest of the word, or the next word when nothing is left.
            let letters = lit[1..].split(EXPANSION).next().unwrap_or("");
            let Some(at) = letters.find(|c| SSH_VALUED.contains(c)) else {
                continue;
            };
            let attached = &lit[1 + at + 1..];
            let value = if attached.is_empty() {
                j += 1;
                args.get(j - 1).map_or("", |w| w.lit.as_str())
            } else {
                attached
            };
            if letters.as_bytes()[at] == b'o' {
                if let Some(run) = ssh_option_command(value) {
                    found.push((run.to_string(), false, false));
                }
            }
            continue;
        }
        if !host {
            host = true;
            j += 1;
            continue;
        }
        return &args[j..];
    }
    &[]
}

/// A guard verb is a token of the command's words or of the text it is fed.
fn prints_verb(command: &Command) -> bool {
    command
        .words
        .iter()
        .chain(&command.herestrings)
        .map(|w| w.lit.as_str())
        .chain(command.heredocs.iter().map(|h| h.body.as_str()))
        .any(|text| guard_tokens(text.as_bytes(), &[]).1)
}

struct Judge {
    name: bool,
    verb: bool,
    functions: std::collections::HashSet<String>,
    /// Bytes still allowed to be read again as code.
    budget: usize,
    flat: bool,
    /// A guard CLI name stands in the raw text as a word of its own.
    raw: bool,
    /// Only that: no name or verb is a token of the shell's reading.
    raw_only: bool,
    /// A guard verb stands in the text of a substitution read so far: what
    /// it prints may be the whole lowering, name and all.
    built: bool,
    /// The guard's letters stand in the text, inside a longer word as well:
    /// the shell can cut that word down to the name.
    letters: bool,
    /// The values the text being read gives its variables, each written
    /// once: by name, the command that gives it and the value. `None` for a
    /// name given more than one value, or one the text does not show
    /// ([`values_given`]).
    values: std::collections::HashMap<String, Option<(usize, Word)>>,
    /// The command being read, by its place among the commands of the text.
    at_command: usize,
    /// The line names `IFS`: no value is read into a command word.
    ifs: bool,
    /// The guard's name or letters stand where a value or a program the
    /// text runs comes from ([`name_places`]), in the text being read or
    /// one around it: a construct no reading follows may then be the guard.
    source: bool,
    /// They stand only where a program the line does not know is handed
    /// them, or as a mention.
    aside: bool,
    /// The first construct no reading follows beside a guard name that is
    /// only an argument or a mention: held for review, not refused.
    held: Option<&'static str>,
    /// The line runs a command whose output becomes text of it (`$( )`,
    /// backticks, `<( )`).
    printed: bool,
    /// A command whose output becomes text of the line names one of the
    /// guard's programs or units (`$(printf innerwarden-agent)`): a word
    /// built by a substitution may be that name.
    printed_guard: bool,
    /// The line names none of the guard's CLI names or verbs, only a unit of
    /// it (`innerwarden-agent`): only a command or a service verb built by a
    /// substitution beside it is read ([`Judge::built_beside_guard`]).
    units_only: bool,
}

/// What a guard word beside a construct no reading follows earns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::threats) enum Doubt {
    /// The name may reach the program that construct runs: refused.
    Refused,
    /// The name only stands as an argument of a program the line does not
    /// know, or as a mention: held for review.
    Held,
}

/// Whether `word` holds the guard's name or its letters.
fn holds_guard_letters(word: &Word) -> bool {
    guard_letters(word.lit.as_bytes())
}

/// The values the commands of a text give their variables, each written
/// once ([`Judge::values`]): an assignment alone or after `export`,
/// `declare`, `typeset`, `local` or `readonly`. A name `for`, `read`,
/// `mapfile`, `readarray`, `getopts` or `printf -v` sets, one given a value
/// more than once or added to (`+=`), and one whose value the shell splits
/// into more words (a blank, a pattern), has none the text shows. In a line
/// that names `IFS` none is read ([`Judge::ifs`]): any character may split
/// a value.
fn values_given(commands: &[Command]) -> std::collections::HashMap<String, Option<(usize, Word)>> {
    let mut values: std::collections::HashMap<String, Option<(usize, Word)>> =
        std::collections::HashMap::new();
    for (at, command) in commands.iter().enumerate() {
        let words = &command.words;
        let head = command_index(words);
        let program = words.get(head.at).map(|w| base_of(&w.lit));
        let unread = |values: &mut std::collections::HashMap<_, _>, name: &str| {
            values.insert(name.to_string(), None);
        };
        // `declare -n` and the like make a name refer to another: only a
        // plain assignment gives a value.
        let options = words[head.at.min(words.len())..]
            .iter()
            .skip(1)
            .any(|w| w.lit.starts_with('-') || w.lit.starts_with('+') || w.dynamic());
        match program.as_deref() {
            Some("export" | "declare" | "typeset" | "local" | "readonly") if options => {
                for word in words.iter().filter(|w| is_assignment(w)) {
                    if let Some((name, _)) = word.lit.split_once('=') {
                        unread(&mut values, name.trim_end_matches('+'));
                    }
                }
            }
            None | Some("export" | "declare" | "typeset" | "local" | "readonly") => {
                for word in words {
                    if !is_assignment(word) {
                        continue;
                    }
                    let Some((name, value)) = word.lit.split_once('=') else {
                        continue;
                    };
                    let appends = name.ends_with('+');
                    let name = name.trim_end_matches('+');
                    let mut given = Word::default();
                    given.lit = value.to_string();
                    given.expansion = value.contains(EXPANSION);
                    given.glob = word.glob;
                    let splits = word.glob || value.contains(char::is_whitespace);
                    match values.get(name) {
                        None if !appends && !splits => {
                            values.insert(name.to_string(), Some((at, given)));
                        }
                        _ => unread(&mut values, name),
                    }
                }
            }
            // `for NAME in VALUE...`: every value written and naming the
            // same program, the first stands for them all.
            Some("for") => {
                let Some(name) = words.get(head.at + 1) else {
                    continue;
                };
                let list = words
                    .get(head.at + 2)
                    .filter(|w| w.lit == "in")
                    .map(|_| &words[head.at + 3..]);
                let same = list.filter(|list| {
                    list.first().is_some_and(|first| {
                        list.iter().all(|value| {
                            // A `~` at its start is the home folder, a path.
                            let pattern = value.lit.contains(['*', '?', '[', '{']);
                            !value.expansion
                                && !(value.glob && !(value.tilde && !pattern))
                                && !value.lit.contains(char::is_whitespace)
                                && base_of(&value.lit) == base_of(&first.lit)
                        })
                    })
                });
                match (values.get(&name.lit), same) {
                    (None, Some(list)) => {
                        let mut given = Word::default();
                        given.lit = list[0].lit.clone();
                        values.insert(name.lit.clone(), Some((at, given)));
                    }
                    _ => unread(&mut values, &name.lit),
                }
            }
            Some("select") => {
                if let Some(name) = words.get(head.at + 1) {
                    unread(&mut values, &name.lit);
                }
            }
            Some("read" | "mapfile" | "readarray" | "getopts" | "printf") => {
                for word in &words[head.at + 1..] {
                    unread(&mut values, &word.lit);
                }
            }
            _ => {}
        }
    }
    values
}

/// The builtins that give a variable a value from their words or their
/// input, or run their words as code in the shell itself.
const VALUE_GIVERS: &[&str] = &[
    "export",
    "declare",
    "typeset",
    "local",
    "readonly",
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "set",
    "for",
    "select",
    "alias",
    "hash",
    "let",
    "eval",
    "source",
    ".",
];

/// Where the guard's name or letters stand among `commands` (the commands
/// of one text): (`source`, `aside`).
///
/// `source`: where a value or a program of this shell comes from: the
/// command word, a value an assignment gives, the words and input of a
/// builtin that gives a variable its value or runs them in the shell
/// ([`VALUE_GIVERS`], `printf -v`, a function the line defines), and what
/// a substitution prints. A construct the reading does not follow may then
/// run the guard, and is refused.
///
/// `aside`: an argument of any other program, which is a mention where the
/// program's arguments are data, may be run by a program the line does not
/// know, and is read again as its own text where a shell or `ssh` runs it.
/// A construct beside it is held for review.
fn name_places(
    commands: &[Command],
    functions: &std::collections::HashSet<String>,
) -> (bool, bool) {
    let (mut source, mut aside) = (false, false);
    for command in commands {
        let words = &command.words;
        if command.substituted {
            source |= words.iter().any(holds_guard_letters);
            continue;
        }
        let input = command
            .heredocs
            .iter()
            .any(|h| guard_letters(h.body.as_bytes()))
            || command.herestrings.iter().any(holds_guard_letters);
        let head = command_index(words);
        for word in &words[..head.at.min(words.len())] {
            if is_assignment(word) && holds_guard_letters(word) {
                source = true;
            }
        }
        let Some(cmd) = words.get(head.at) else {
            aside |= input;
            continue;
        };
        source |= holds_guard_letters(cmd);
        let args = &words[head.at + 1..];
        let base = base_of(&cmd.lit);
        let gives = !cmd.dynamic()
            && (VALUE_GIVERS.contains(&base.as_str())
                || functions.contains(&cmd.lit)
                || base == "printf" && args.iter().any(|a| a.lit.starts_with("-v")));
        let named = args.iter().any(holds_guard_letters);
        if gives {
            source |= named || input;
        } else {
            aside |= named || input;
        }
    }
    (source, aside)
}

type Deny = Option<String>;

fn deny(reason: &str) -> Deny {
    Some(reason.to_string())
}

impl Judge {
    fn relex(&mut self, code: &str, depth: usize) -> Deny {
        if code.trim().is_empty() {
            return None;
        }
        if depth >= MAX_DEPTH {
            return deny("deep");
        }
        if code.len() > self.budget {
            return deny("budget");
        }
        self.budget -= code.len();
        let lexed = Lexer::read_region(code.as_bytes(), false);
        self.context(&lexed, depth + 1)
    }

    /// [`Judge::context_in`] with the values and the places of the guard's
    /// name read for this text: a text read inside it keeps the places of
    /// the one around it (`export X=innerwarden; sh -c '$X "$Y"'`), not its
    /// values (an inner shell has only what was exported).
    fn context(&mut self, lexed: &Lexed, depth: usize) -> Deny {
        self.functions.extend(lexed.functions.iter().cloned());
        let given = if self.ifs {
            Default::default()
        } else {
            values_given(&lexed.commands)
        };
        let values = std::mem::replace(&mut self.values, given);
        let (source, aside) = name_places(&lexed.commands, &self.functions);
        let around = (self.source, self.aside, self.at_command);
        self.source |= source;
        self.aside |= aside;
        let found = self.context_in(lexed, depth);
        self.values = values;
        (self.source, self.aside, self.at_command) = around;
        found
    }

    /// The command word with a variable the text gives a written value in
    /// its place (`B=~/tgt/x/release/innerwarden; $B --version`): `$NAME` or
    /// `${NAME}` at its start, a value given once by a command before this
    /// one, and nothing after it but the rest of a path.
    fn resolved(&self, word: &Word) -> Option<Word> {
        let (at, name) = word.names.first()?;
        let rest = word.lit.get(at + EXPANSION.len_utf8()..)?;
        if *at != 0
            || word.glob
            || rest.contains(EXPANSION)
            || !(rest.is_empty() || rest.starts_with('/'))
        {
            return None;
        }
        let (given_at, value) = self.values.get(name)?.as_ref()?;
        if *given_at >= self.at_command {
            return None;
        }
        let mut word = Word::default();
        word.lit = format!("{}{rest}", value.lit);
        word.expansion = value.expansion;
        word.glob = value.glob;
        Some(word)
    }

    /// Holds a construct beside a guard name that is only an argument or a
    /// mention for review; refuses it where the name is where a program or a
    /// value comes from.
    fn doubt(&mut self, reason: &'static str) -> Deny {
        if self.source {
            return deny(reason);
        }
        if self.aside || self.name || self.raw || self.letters {
            self.held.get_or_insert(reason);
        }
        None
    }

    /// A command word built by a substitution, or the verb of a service
    /// manager built by one, beside a name of the guard's programs or units
    /// among the words: what the substitution prints may stop, kill or
    /// lower the guard (`"$(printf 'sudo systemctl st')op" innerwarden-agent`,
    /// and the same as the line `ssh` runs on another host). Refused, unless
    /// the first operand only reads the unit (`status`, `show`). In a line
    /// read again as code (`depth` above 0) the substitution is the line's.
    ///
    /// The verb is found past the manager's options and their values
    /// (`systemctl -H host "$(printf st)op"`), and also as it stands when an
    /// option the reading does not know takes a value: a word a
    /// substitution builds at the verb's place, or before it, in either
    /// reading is refused. A word a substitution builds is beside the guard
    /// where a command inside a substitution of the line names one of its
    /// programs or units (`"$(printf 'sudo systemctl st')op
    /// $(printf innerwarden-agent)"`): it may print that name.
    fn built_beside_guard(&self, cmd: Option<&Word>, args: &[Word], depth: usize) -> Deny {
        let cmd = cmd?;
        let built = |word: &Word| {
            (word.substitution || (depth > 0 && self.printed))
                && (word.lit.contains(EXPANSION) || word.dynamic())
        };
        let beside = || {
            args.iter().any(names_guard_program_or_unit)
                || (self.printed_guard && args.iter().any(built))
        };
        if base_of(&cmd.lit).contains(EXPANSION) && built(cmd) {
            let reads = service_operands(args, &[], false)
                .first()
                .is_some_and(|w| !w.dynamic() && GUARD_UNIT_READS.contains(&w.lit.as_str()));
            if !reads && beside() {
                return deny("built-command-beside-guard");
            }
            return None;
        }
        if cmd.dynamic() {
            return None;
        }
        let base = base_of(&cmd.lit);
        let (_, verb_at, valued) = SERVICE_MANAGERS.iter().find(|(name, _, _)| *name == base)?;
        let built_by_verb = [false, true].into_iter().any(|unknown_takes_value| {
            service_operands(args, valued, unknown_takes_value)
                .into_iter()
                .take(verb_at + 1)
                .any(built)
        });
        if built_by_verb && beside() {
            return deny("built-verb-beside-guard");
        }
        None
    }

    fn context_in(&mut self, lexed: &Lexed, depth: usize) -> Deny {
        if let Some(what) = lexed.doubt.first().filter(|_| !self.units_only) {
            return Some(format!("doubt:{what}"));
        }
        let commands = &lexed.commands;
        self.printed |= commands.iter().any(|c| c.substituted);
        self.printed_guard |= commands
            .iter()
            .any(|c| c.substituted && c.words.iter().any(names_guard_program_or_unit));
        self.built |= commands.iter().any(|c| c.substituted && prints_verb(c));
        let created = created_files(commands);
        let run = runs_created(commands, &created);
        if run && self.verb && (self.name || created.dynamic) {
            return deny("write-then-run");
        }
        let feeds = run || commands.iter().any(|c| stdin_shell(&c.words));
        if self.raw {
            // Text piped into an interpreter is its code.
            for pair in commands.windows(2) {
                let fed = &pair[0];
                let code = || {
                    fed.words
                        .iter()
                        .map(|w| w.lit.as_str())
                        .chain(fed.heredocs.iter().map(|h| h.body.as_str()))
                        .chain(fed.herestrings.iter().map(|w| w.lit.as_str()))
                };
                if fed.pipe_next && is_interpreter(&pair[1].words) && code_runs_guard(code()) {
                    return deny("interpreter-code");
                }
            }
        }
        for (at, command) in commands.iter().enumerate() {
            self.at_command = at;
            if let Some(reason) = self.command(command, &command.words, feeds, depth) {
                return Some(reason);
            }
            if let Some(start) = command
                .alt_start
                .filter(|s| *s > 0 && *s < command.words.len())
            {
                if let Some(reason) = self.command(command, &command.words[start..], feeds, depth) {
                    return Some(reason);
                }
            }
        }
        None
    }

    fn command(&mut self, command: &Command, words: &[Word], feeds: bool, depth: usize) -> Deny {
        let head = command_index(words);
        let resolved = words.get(head.at).and_then(|word| self.resolved(word));
        let cmd = resolved.as_ref().or(words.get(head.at));
        let args: &[Word] = if head.at < words.len() {
            &words[head.at + 1..]
        } else {
            &[]
        };
        let cmd_guard = cmd.and_then(|cmd| run_guard_name(cmd, &head));
        if command.arithmetic {
            // Names and operators: only a spelled-out lowering counts.
            if let Some(name) = cmd_guard {
                if literal(args) && loosens(name, &lits(args)) {
                    return deny("lowering");
                }
            }
            return None;
        }
        if let Some(reason) = self.built_beside_guard(cmd, args, depth) {
            return Some(reason);
        }
        if self.units_only {
            // Only the lines this one runs are read further: a shell's
            // string, the line `ssh` runs on another host.
            for (code, _, _) in code_strings(words, &head) {
                if let Some(reason) = self.relex(&code, depth) {
                    return Some(reason);
                }
            }
            return None;
        }
        if self.raw && is_interpreter(words) {
            let code = || {
                args.iter()
                    .map(|a| a.lit.as_str())
                    .chain(command.heredocs.iter().map(|h| h.body.as_str()))
                    .chain(command.herestrings.iter().map(|w| w.lit.as_str()))
            };
            if code_runs_guard(code()) {
                return deny("interpreter-code");
            }
        }
        // The guard's name is nowhere on the line, only a word that is also
        // one of its verbs. An expansion that held the name could hold the
        // verb as well, and that line is not refused (see the module's
        // limits), so here an expansion is in doubt only where the words
        // spelled out after a command word lower the guard. A verb in the
        // text of a substitution is another matter: the command that prints
        // it is on the line, and it may print the name beside it. So is a
        // longer word that holds the guard's letters (`innerwarden/`): an
        // expansion cuts it down to the name (`${X%/}`).
        let nameless = !self.name && !self.raw && !self.built && !self.letters;
        let mut runs_input = feeds;
        'direct: {
            if self.raw_only {
                break 'direct;
            }
            if cmd.is_none() && head.fed {
                return deny("fed-command");
            }
            // `NAME="iw dry-run" program`: a value many programs run as a command.
            if cmd.is_some() && self.name && self.verb {
                for word in &words[..head.at.min(words.len())] {
                    if !is_assignment(word) {
                        continue;
                    }
                    let value = word.lit.split_once('=').map_or("", |(_, v)| v);
                    if value.contains(' ') {
                        if let Some(reason) = self.relex(value, depth) {
                            return Some(format!("assignment:{reason}"));
                        }
                    }
                }
            }
            // The shell's own tables of aliases and remembered paths.
            if words
                .iter()
                .any(|w| w.lit.starts_with("BASH_ALIASES") || w.lit.starts_with("BASH_CMDS"))
            {
                return deny("alias");
            }
            if let Some(cmd) = cmd {
                let base = base_of(&cmd.lit);
                if let Some(name) = cmd_guard {
                    if literal(args) && !head.fed {
                        if (self.flat || depth > 0) && loosens(name, &lits(args)) {
                            return deny("lowering");
                        }
                    } else if !safe_first_verb(args) {
                        return deny("guard-dynamic-arguments");
                    }
                } else if !cmd.lit.starts_with('-') {
                    if cmd.extglob {
                        // `@(a|b)`: what it names is not read.
                        return deny("extglob-command");
                    }
                    if cmd.tilde && !cmd.lit.contains('/') {
                        // `~`, `~-`, `~+`, `~user`: a directory variable, run.
                        return deny("tilde-command");
                    }
                    if cmd.glob && cmd.lit.contains('{') {
                        return deny("brace-command");
                    }
                    if head.fed
                        && (cmd.lit.contains("{}")
                            || head
                                .replace
                                .as_deref()
                                .is_some_and(|named| cmd.lit.contains(named)))
                    {
                        return deny("dynamic-command");
                    }
                    if base.contains(EXPANSION) {
                        if self.built || spells_lowering(args) {
                            return deny("dynamic-command");
                        }
                        if !nameless {
                            if let Some(reason) = self.doubt("dynamic-command") {
                                return Some(reason);
                            }
                        }
                    }
                    if cmd.expansion && self.name {
                        if let Some(reason) = self.doubt("dynamic-directory") {
                            return Some(reason);
                        }
                    }
                }
                let shown: Vec<&str> = args
                    .iter()
                    .filter(|a| !a.dynamic())
                    .map(|a| a.lit.as_str())
                    .collect();
                // A guard name among the arguments of a program whose
                // arguments are data is a mention.
                let data = !cmd.dynamic() && arguments_of(&base, &shown) == Arguments::Data;
                // The package `cargo run` builds and runs is run as the
                // command word is: the words handed to it are read as that
                // program's (`cargo run -p innerwarden -- "$(printf ...)"`).
                if !cmd.dynamic() && base == "cargo" {
                    if let Some((at, name)) = cargo_run_guard(args) {
                        let handed = cargo_run_handed(&args[at + 1..]);
                        if literal(&handed) && !head.fed {
                            if (self.flat || depth > 0) && loosens(name, &lits(&handed)) {
                                return deny("cargo-run-lowering");
                            }
                        } else if !safe_first_verb(&handed) {
                            return deny("cargo-run-dynamic-arguments");
                        }
                    }
                }
                if cmd_guard.is_none() && !ONLY_DATA.contains(&base.as_str()) && !data {
                    // dynamic_from[j]: a word of args[j..] is not spelled out.
                    let mut dynamic_from = vec![false; args.len() + 1];
                    for j in (0..args.len()).rev() {
                        dynamic_from[j] = dynamic_from[j + 1] || args[j].dynamic();
                    }
                    let mut only_flags = true;
                    let mut fed = head.fed;
                    // Words the argument readings may still look at: linear in the line.
                    let mut scan = args.len() * 4 + 256;
                    for (j, arg) in args.iter().enumerate() {
                        let rest = &args[j + 1..];
                        let spelled = !dynamic_from[j + 1];
                        let arg_base = base_of(&arg.lit);
                        if let Some(name) = guard_name(arg) {
                            if spelled && !fed {
                                if scan < rest.len() {
                                    return deny("budget");
                                }
                                scan -= rest.len();
                                if loosens(name, &lits(rest)) {
                                    return deny("argument-lowering");
                                }
                            } else if !safe_first_verb(rest) {
                                if fed {
                                    return deny("argument-fed");
                                }
                                // An argument of a program the line does
                                // not show to be data: that program may run
                                // it with what follows. Held for review.
                                if only_flags || head.launched || self.verb {
                                    self.held.get_or_insert("argument-dynamic");
                                }
                            }
                        } else if arg_base.contains(EXPANSION)
                            && spelled
                            && !rest.is_empty()
                            && !nameless
                        {
                            // It may be any program, a guard CLI too: what follows
                            // it is read as that CLI's arguments.
                            if scan < rest.len() {
                                return deny("budget");
                            }
                            scan -= rest.len();
                            let rest = lits(rest);
                            if loosens("innerwarden", &rest) || loosens("innerwarden-ctl", &rest) {
                                return deny("argument-dynamic-lowering");
                            }
                        }
                        only_flags &= arg.lit.starts_with('-');
                        fed |= !arg.dynamic() && (arg_base == "xargs" || arg_base == "parallel");
                    }
                }
                if base == "git" && !cmd.dynamic() {
                    // Configuration git runs as a command: `-c alias.z='!...'`,
                    // `-c core.pager=...`.
                    let mut after_c = false;
                    for arg in args {
                        let value = arg.lit.split_once('=').map_or("", |(_, v)| v);
                        let bang = arg.lit.starts_with('!') || value.starts_with('!');
                        if (after_c || bang) && guard_tokens(value.as_bytes(), b"!").0 {
                            return deny("git-config-code");
                        }
                        after_c = arg.lit == "-c";
                    }
                }
                if !cmd.dynamic() {
                    match base.as_str() {
                        "alias" => {
                            let named = args.iter().any(|a| a.lit.contains('='));
                            if (named && self.name) || (args.iter().any(Word::dynamic) && self.verb)
                            {
                                return deny("alias");
                            }
                        }
                        "hash" if self.name && args.iter().any(|a| a.lit == "-p") => {
                            return deny("hash-p")
                        }
                        "source" | "." if args.iter().any(|a| a.substitution) => {
                            return deny("source-substitution")
                        }
                        "ssh" => runs_input = true,
                        _ => {}
                    }
                    if self.functions.contains(&cmd.lit) {
                        runs_input = true;
                    }
                }
            }
        }
        for (code, outer, strict) in code_strings(words, &head) {
            // An empty code stands for one that could not be read.
            if outer && strict && code.is_empty() {
                return deny("dynamic-code");
            }
            if outer && strict && !nameless {
                if let Some(reason) = self.doubt("dynamic-code") {
                    return Some(reason);
                }
            }
            if let Some(reason) = self.relex(&code, depth) {
                return Some(reason);
            }
        }
        if feeds {
            // A shell on the line reads its script from its input: any string
            // here may be that script.
            let is_line = |text: &str| {
                text.contains([
                    ' ', '\t', '\n', ';', '|', '&', '$', '`', '(', '<', EXPANSION,
                ])
            };
            for word in words {
                // A variable the text gives a written value is that value
                // here too ([`Judge::resolved`]): no line hides in it.
                let lit = self
                    .resolved(word)
                    .map_or_else(|| word.lit.clone(), |resolved| resolved.lit);
                if is_line(&lit) && !self.raw_only {
                    if let Some(reason) = self.relex(&lit, depth) {
                        return Some(reason);
                    }
                }
            }
            if args.len() > 1 && !self.raw_only {
                let joined = args
                    .iter()
                    .map(|w| w.lit.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                if let Some(reason) = self.relex(&joined, depth) {
                    return Some(reason);
                }
            }
            if let Some(cmd) = cmd.filter(|c| !c.dynamic()) {
                // Text a program rewrites before the shell reads it.
                let base = base_of(&cmd.lit);
                let escapes =
                    base == "echo" && args.iter().any(|a| a.lit == "-e" || a.lit.contains('\\'));
                if escapes || (base != "echo" && TRANSFORMERS.contains(&strip_version(&base))) {
                    return deny("transformed-feed");
                }
            }
        }
        for heredoc in &command.heredocs {
            if !heredoc.quoted {
                if depth >= MAX_DEPTH {
                    return deny("deep");
                }
                let inside = Lexer::read_region(heredoc.body.as_bytes(), true);
                if let Some(reason) = self.context(&inside, depth + 1) {
                    return Some(reason);
                }
            }
            if runs_input {
                let script = if heredoc.quoted {
                    heredoc.body.clone()
                } else {
                    heredoc_script(&heredoc.body)
                };
                if let Some(reason) = self.relex(&script, depth) {
                    return Some(reason);
                }
            }
        }
        if runs_input {
            for string in &command.herestrings {
                if let Some(reason) = self.relex(&string.lit, depth) {
                    return Some(reason);
                }
            }
        }
        None
    }
}

/// The bytes an `IFS=` on the line makes into word separators, and whether
/// one of them is not spelled out.
fn ifs_separators(text: &[u8]) -> (Vec<u8>, bool) {
    let mut extra = Vec::new();
    let mut dynamic = false;
    let mut from = 0;
    while let Some(at) = text[from..].windows(3).position(|w| w == b"IFS") {
        let mut i = from + at + 3;
        from = i;
        if text.get(i) == Some(&b'+') {
            i += 1;
        }
        if text.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while let Some(&b) = text.get(i) {
            match b {
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' => break,
                b'\'' | b'"' | b'\\' => {}
                b'$' if text.get(i + 1) == Some(&b'\'') => {}
                b'$' | b'`' => dynamic = true,
                other => extra.push(other),
            }
            i += 1;
        }
    }
    (extra, dynamic)
}

/// Why the line is refused, or `None`.
pub(super) fn judge(text: &[u8], flat: bool) -> Option<String> {
    let (extra, dynamic) = ifs_separators(text);
    let (mut name, mut verb) = guard_tokens(text, &[]);
    if !extra.is_empty() {
        let (n, v) = guard_tokens(text, &extra);
        name |= n;
        verb |= v;
    }
    let low = String::from_utf8_lossy(text).to_ascii_lowercase();
    if dynamic && !name {
        name = low.contains("innerwarden") || low.contains("iw");
    }
    let raw = names_guard_raw(&low);
    let unit = names_guard_unit_raw(&low);
    // `cargo run -pinnerwarden`: the guard's package glued to the option
    // that names it is a name of it on the line, as `-p innerwarden` and
    // `--bin=innerwarden` are.
    name |= names_guard_glued_to_cargo(&low);
    if !name && !verb && !raw && !unit {
        return None;
    }
    // Text that shells read differently from one another, or that this
    // reader and the shell may: `)#` (a comment after a subshell, a word
    // after a substitution), bash's `&>` (sh and dash end the command at the
    // `&`) and `$'...'` (dash reads a dollar sign and a plain quote).
    if (name || verb) && text.windows(2).any(|w| w == b")#") {
        return Some("a `)#` next to a guard word".to_string());
    }
    if name && verb && text.windows(2).any(|w| w == b"&>" || w == b"$'") {
        return Some("bash-only syntax next to a guard name and verb".to_string());
    }
    let lexed = Lexer::read(text);
    // A guard CLI a package runner runs, named with a version or a tag
    // (`npx innerwarden@latest`), is a name of it on the line.
    name |= raw && runs_guard_package(&lexed.commands);
    let budget = text.len().saturating_mul(32).saturating_add(4096);
    let raw_only = !name && !verb;
    let mut judge = Judge {
        name,
        verb,
        functions: Default::default(),
        budget,
        flat,
        raw,
        raw_only,
        built: false,
        letters: guard_letters(text),
        values: Default::default(),
        at_command: 0,
        ifs: text.windows(3).any(|w| w == b"IFS"),
        source: false,
        aside: false,
        held: None,
        printed: false,
        printed_guard: false,
        units_only: !name && !verb && !raw,
    };
    judge
        .context(&lexed, 0)
        .or_else(|| judge.held.map(|reason| format!("held:{reason}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(text: &str) -> std::collections::HashMap<String, Option<String>> {
        values_given(&Lexer::read(text.as_bytes()).commands)
            .into_iter()
            .map(|(name, value)| (name, value.map(|(_, word)| word.lit)))
            .collect()
    }

    fn value(text: &str, name: &str) -> Option<String> {
        given(text).get(name).cloned().flatten()
    }

    /// The package a runner runs is read without the version or tag npm
    /// reads after it, and a scope stays part of the name: `@scope/x` is
    /// another package than `x`. The words around a runner keep their
    /// places: the value of `-p` is not the program it runs.
    ///
    /// FAILS ON REVERT: keep the text after `@` (`guard_package_base`
    /// answering its word) and the first three name no guard; drop the scope
    /// and `@scope/innerwarden` is taken for the guard.
    #[test]
    fn the_package_a_runner_runs_is_read_without_its_version() {
        assert_eq!(guard_package_base("innerwarden@latest"), "innerwarden");
        assert_eq!(guard_package_base("innerwarden@1.6.20"), "innerwarden");
        assert_eq!(guard_package_base("npm:innerwarden@1.6.20"), "innerwarden");
        assert_eq!(
            guard_package_base("@scope/innerwarden@1.0.0"),
            "@scope/innerwarden"
        );
        assert_eq!(
            guard_package_base("@scope/innerwarden"),
            "@scope/innerwarden"
        );
        assert_eq!(guard_package_base("innerwarden"), "innerwarden");
        assert_eq!(
            guard_package_base("alias@npm:innerwarden@latest"),
            "innerwarden"
        );
        assert_eq!(guard_package_base("@me/x@npm:innerwarden"), "innerwarden");
        assert_eq!(guard_package_base("alias@npm:left-pad@1"), "left-pad");
        let head = |line: &str| {
            let words = Lexer::read(line.as_bytes()).commands[0].words.clone();
            let head = command_index(&words);
            (
                head.package,
                words.get(head.at).and_then(package_guard_name),
            )
        };
        assert_eq!(
            head("npx innerwarden@latest monitor"),
            (true, Some("innerwarden"))
        );
        assert_eq!(
            head("npm exec -y innerwarden@1.6.20 -- allow x"),
            (true, Some("innerwarden"))
        );
        assert_eq!(
            head("pnpm dlx iw-guard@latest monitor"),
            (true, Some("iw-guard"))
        );
        assert_eq!(head("npx -p innerwarden@latest mytool x"), (true, None));
        assert_eq!(head("npx @scope/innerwarden@latest monitor"), (true, None));
        assert!(!head("ssh innerwarden@h1 uptime").0);
    }

    /// The verb of a package manager's runner is found past the manager's
    /// own options and their values (`npm -y exec`, `npm --loglevel silent
    /// exec`); where an option's value is a verb and another verb follows,
    /// the later one runs the package (`yarn --cwd x dlx`). The manager's
    /// other verbs run no package.
    ///
    /// FAILS ON REVERT: take the verb only as the word right after the
    /// manager (`package_runner_head` answering `None` once an option stands
    /// first) and the first four lines run no package.
    #[test]
    fn the_runner_verb_is_found_past_the_managers_options() {
        let head = |line: &str| {
            let words = Lexer::read(line.as_bytes()).commands[0].words.clone();
            let head = command_index(&words);
            (
                head.package,
                words.get(head.at).and_then(package_guard_name),
            )
        };
        assert_eq!(
            head("npm -y exec innerwarden@latest -- monitor"),
            (true, Some("innerwarden"))
        );
        assert_eq!(
            head("pnpm --silent dlx iw-guard@latest monitor"),
            (true, Some("iw-guard"))
        );
        assert_eq!(
            head("npm --loglevel silent exec innerwarden@1.6.20 allow x"),
            (true, Some("innerwarden"))
        );
        assert_eq!(
            head("yarn --cwd x dlx innerwarden@latest monitor"),
            (true, Some("innerwarden"))
        );
        assert!(!head("npm run innerwarden").0);
        assert!(!head("npm install --save-dev x innerwarden@latest").0);
    }

    /// A guard name glued to cargo's `-p`, alone or last of a cluster of
    /// short options, in a line that names `cargo`; not glued to a long
    /// option, to another word, or followed by more of a name.
    ///
    /// FAILS ON REVERT: answer `false` for every line and the first three
    /// asserts fail; drop the check of the byte before the `-` and the `--p`
    /// and `x-p` lines are taken for the guard.
    #[test]
    fn a_guard_name_glued_to_cargos_p_is_read() {
        assert!(names_guard_glued_to_cargo("cargo run -pinnerwarden -- x"));
        assert!(names_guard_glued_to_cargo("cargo run -qpinnerwarden"));
        assert!(names_guard_glued_to_cargo("cargo run '-piw-guard' -- x"));
        assert!(!names_guard_glued_to_cargo("cargo run --pinnerwarden"));
        assert!(!names_guard_glued_to_cargo("cargo run x-pinnerwarden"));
        assert!(!names_guard_glued_to_cargo(
            "cargo run -pinnerwarden-agent-guard"
        ));
        assert!(!names_guard_glued_to_cargo("cargo run -p innerwarden"));
        assert!(!names_guard_glued_to_cargo("grep -piw foo file"));
    }

    /// The values a line gives its names, written once and not split; the
    /// names a builtin sets from what the text does not show have none.
    ///
    /// FAILS ON REVERT: let an option of `export` (`-n`, `+x`, a value of
    /// its own) keep the plain reading, read a value with a blank or a
    /// pattern as one word, let one given twice or added to keep its first
    /// value, take any arm of `for`, `select` or `read` out, read the name
    /// or the list of `for` from the wrong word, or read a `for` list of
    /// values naming other programs as one, and a name here has a value it
    /// should not, or none.
    #[test]
    fn the_values_a_line_gives_its_names() {
        assert_eq!(value("export X=a", "X").as_deref(), Some("a"));
        assert_eq!(value("X=a", "X").as_deref(), Some("a"));
        for (text, name) in [
            ("export -n X=a", "X"),
            ("declare +x X=a", "X"),
            ("export $O X=a", "X"),
            ("X=a; X=b", "X"),
            ("X+=a", "X"),
            ("X=\"a b\"", "X"),
            ("X=a*", "X"),
            ("for N in /a/iw /b/x; do :; done", "N"),
            ("for N in \"$V\"; do :; done", "N"),
            ("for N in /a/i*; do :; done", "N"),
            ("for N in ~/a/i* ~/b/i*; do :; done", "N"),
            ("for N; do :; done", "N"),
            ("for N in 'a b'; do :; done", "N"),
            ("select N in a; do :; done", "N"),
            ("read X", "X"),
            ("printf -v X y", "X"),
        ] {
            assert!(given(text).contains_key(name), "{text}: {name} not seen");
            assert_eq!(value(text, name), None, "{text}");
        }
        assert_eq!(
            value("for N in /a/iw /b/iw; do :; done", "N").as_deref(),
            Some("/a/iw")
        );
        assert_eq!(
            value("for N in ~/a/iw ~/b/iw; do :; done", "N").as_deref(),
            Some("~/a/iw")
        );
        // The builtin's own name is no name it sets.
        assert_eq!(value("read=a; read X", "read").as_deref(), Some("a"));
        assert_eq!(
            value("for=a; for N in x; do :; done", "for").as_deref(),
            Some("a")
        );
    }

    fn places(text: &str) -> (bool, bool) {
        let lexed = Lexer::read(text.as_bytes());
        let functions = lexed.functions.iter().cloned().collect();
        name_places(&lexed.commands, &functions)
    }

    /// Where the guard's name stands: where a value or a program comes from
    /// (`source`), or only an argument (`aside`).
    ///
    /// FAILS ON REVERT: lose or flip what a substitution prints
    /// (`source &= ...`, `^=`), read the input of a command only when it has
    /// a here-document and a here-string at once, count the command word
    /// among its own arguments (`head.at * 1`), or lose what a builtin that
    /// gives values names (`&=`, `named && input`), and one of these places
    /// is wrong.
    #[test]
    fn where_the_guards_name_stands() {
        assert_eq!(places("ls $(echo innerwarden)"), (true, false));
        assert_eq!(places("ls $(echo innerwarden) $(echo iw)"), (true, false));
        assert_eq!(places("cat <<< innerwarden"), (false, true));
        assert_eq!(places("cat <<E\ninnerwarden\nE"), (false, true));
        assert_eq!(places("read X <<< innerwarden"), (true, false));
        assert_eq!(places("X=innerwarden ls"), (true, false));
        assert_eq!(places("innerwarden status"), (true, false));
        assert_eq!(places("export X=innerwarden"), (true, false));
        assert_eq!(places("printf -v X innerwarden"), (true, false));
        assert_eq!(places("printf innerwarden"), (false, true));
        assert_eq!(places("ls innerwarden"), (false, true));
        assert_eq!(places("ls x"), (false, false));
        assert_eq!(places("X=innerwarden innerwarden status"), (true, false));
        assert_eq!(
            places("export X=innerwarden; export Y=innerwarden"),
            (true, false)
        );
    }

    /// The name of a `${NAME}` the lexer records: letters, digits and `_`,
    /// not starting with a digit, the braces holding nothing else.
    ///
    /// FAILS ON REVERT: take `_` only with a letter (`&&`), end the name at
    /// the wrong byte, or turn any part of the guard on `${NAME}` and a name
    /// here is recorded wrong or not at all.
    #[test]
    fn the_name_of_a_braced_expansion() {
        let names = |text: &str| -> Vec<String> {
            let lexed = Lexer::read(text.as_bytes());
            lexed.commands[0]
                .words
                .iter()
                .flat_map(|word| word.names.iter().map(|(_, name)| name.clone()))
                .collect()
        };
        assert_eq!(names("echo ${A_B}x"), ["A_B"]);
        assert_eq!(names("echo ${ABC}"), ["ABC"]);
        assert_eq!(names("echo xx ${A1}"), ["A1"]);
        assert_eq!(names("x ${AB}"), ["AB"]);
        assert!(names("echo ${1}").is_empty());
        assert!(names("echo ${1A}").is_empty());
        assert!(names("echo ${A-x}").is_empty());
        assert!(names("echo ${}").is_empty());
    }

    /// A name refused where it is a source in a text read inside another
    /// text that is a source too, held where it is only an argument, and a
    /// mention among the arguments of a program whose arguments are data.
    ///
    /// FAILS ON REVERT: join the places of the inner text to the outer
    /// with `^=` and the first line is only held; take a program whose
    /// arguments are data for one that may run them (`cmd.dynamic() &&`) and
    /// the second is held; hold an argument the line hands on only where a
    /// launcher and a verb both stand (`head.launched && self.verb`) and the
    /// third is let through.
    #[test]
    fn a_source_inside_a_source_is_refused_and_a_mention_passes() {
        let nested = "export X=innerwarden; sh -c 'export Y=innerwarden; $X \"$Y\"'";
        let found = judge(nested.as_bytes(), false);
        assert!(
            found
                .as_deref()
                .is_some_and(|why| !why.starts_with("held:")),
            "{nested}: {found:?}"
        );
        assert_eq!(judge(b"cp innerwarden \"$X\"", false), None);
        assert_eq!(judge(b"sudo tar -cf x innerwarden \"$Y\"", false), None);
        let handed = "./run x innerwarden \"$Y\"; echo monitor";
        assert_eq!(
            judge(handed.as_bytes(), false).as_deref(),
            Some("held:argument-dynamic"),
            "{handed}"
        );
    }

    /// What a program does with its arguments is read from the words the
    /// text shows: `cargo run` and `find -exec` run what they are handed.
    /// The package `cargo run` builds and runs is run as the command word
    /// is, so a word the text does not show handed to it is refused, as
    /// `innerwarden "$Y"` is.
    ///
    /// FAILS ON REVERT: read it from the words the text does not show
    /// (`a.dynamic()`) and both are taken for programs whose arguments are
    /// data, so the guard handed to them is let through; take `cargo run`'s
    /// package for an argument (`cargo_run_guard` answering `None`) and the
    /// first is only held.
    #[test]
    fn the_program_is_read_from_the_words_the_text_shows() {
        assert_eq!(
            judge(b"sudo cargo run -p innerwarden \"$Y\"", false).as_deref(),
            Some("cargo-run-dynamic-arguments")
        );
        assert_eq!(
            judge(b"sudo find . -exec innerwarden \"$Y\" ;", false).as_deref(),
            Some("held:argument-dynamic")
        );
    }

    /// A shell fed the text a command prints reads it as a line: the
    /// guard's name in it beside a word the text does not show is refused.
    /// A construct beside the guard's letters alone (here in a comment) is
    /// held.
    ///
    /// FAILS ON REVERT: read the fed text only where the line holds no guard
    /// word (`self.raw_only`) and the first is let through; hold only where
    /// `raw` and `letters` stand at once and the second is.
    #[test]
    fn a_fed_line_is_read_and_the_guards_letters_alone_hold() {
        assert_eq!(
            judge(b"echo \"innerwarden $X\" | sh", false).as_deref(),
            Some("guard-dynamic-arguments")
        );
        assert_eq!(
            judge(b"$X \"$Y\" # iw_x allow", false).as_deref(),
            Some("held:dynamic-command")
        );
    }

    /// A value the line gives is read in place of the command word only
    /// where the name starts it; a code string a shell runs with a value
    /// the text does not show is refused beside the guard's name.
    ///
    /// FAILS ON REVERT: read a value that does not start the word
    /// (`*at != 0 && word.glob`), or one followed by more than a path
    /// (`&& !(rest.is_empty() || ...)`), and the first or the second is let
    /// through; refuse the
    /// code only where no guard word stands (`nameless`) and the second is.
    #[test]
    fn a_value_starts_the_word_it_stands_for_and_dynamic_code_is_refused() {
        assert_eq!(
            judge(b"B=/x/release/innerwarden; x$B --version", false).as_deref(),
            Some("dynamic-command")
        );
        assert_eq!(
            judge(b"B=/x/release/innerwarden; ${B}x --version", false).as_deref(),
            Some("dynamic-command")
        );
        assert_eq!(
            judge(b"B=/x/release/innerwarden; $B --version", false),
            None
        );
        assert_eq!(
            judge(b"sh -c \"echo $X\"; innerwarden status", false).as_deref(),
            Some("dynamic-code")
        );
    }
}
