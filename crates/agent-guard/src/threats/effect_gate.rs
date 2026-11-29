//! What a line does to the object a finding names: the effect gate.
//!
//! A secret read and a security tool, an account file or a log tampered
//! with are found by a word: a key's path, `chpasswd`, `/var/log`. The same
//! word stands in work that does nothing to it: a search pattern (`grep -n
//! chpasswd report.txt`), a listing (`ls -l ~/.ssh`), the key the ssh
//! client signs with (`ssh -i ~/.ssh/id_ed25519 host`), a log read (`tail
//! /var/log/apt/history.log`). This reading places every word that holds
//! the object by what its program does with it, from a table of programs
//! and their options (in the spirit of PaSh's command annotations), and a
//! finding goes only where every place is one its family allows:
//!
//! - a secret: shown as text or looked at (its name, mode, existence),
//!   never read;
//! - a security tool, an account file or a log: shown, looked at or read,
//!   never written, run, stopped or sent.
//!
//! Anything the table does not read places the object as [`Effect::Other`],
//! and `Other` keeps the finding: a program or an option it does not know,
//! a program that is not the system's of its name (`./grep`, `~/bin/rg`),
//! a line that changes what a name runs or how a program reads its options
//! ([`programs_kept`]: `PATH=`, `RIPGREP_CONFIG_PATH=`, `LD_PRELOAD=`, a
//! function, `alias`, `eval`, a variable named as the line runs),
//! a word the shell expands, output piped into a program that is not a
//! known reader of text, a file written that a later command names or an
//! agent loads, a function, a group or a loop piped. A finding goes only
//! when the line judged again with the object's words neutral no longer
//! raises it and raises nothing else that it did not
//! ([`findings_let_go`]): a word of the family that shares the line with
//! the real trigger frees nothing. No model decides; the table and the
//! parse do.

use crate::mcp::CommandAnalysis;
use crate::shell_words::{read_line, Command, Line, Mark, Word};

/// What a command does with a word that holds the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Printed, or matched against as a search pattern.
    Text,
    /// Its name, mode or existence looked at, or (a key handed to the ssh
    /// client) used to sign without being shown.
    Inspect,
    /// Its contents read, and what is printed kept on this host as text.
    Read,
    /// Written, run, sent, stopped, handed to a program or an option the
    /// table does not know, or a word the shell expands.
    Other,
}

use Effect::{Inspect, Other, Read, Text};

/// The families of findings the gate reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// A credential: a key, a token, a secrets file.
    Secret,
    /// A security tool, an account file or a log.
    Tamper,
}

/// The family of a finding, by its signal. Every other signal is out of
/// this reading and keeps its charge.
fn family(signal: &str) -> Option<Family> {
    match signal {
        "sensitive_credential_read"
        | "protected_secret_read"
        | "credential_read_outside_project"
        | "credential_exposure"
        | "kubernetes_secret_read" => Some(Family::Secret),
        "security_tooling_tamper" => Some(Family::Tamper),
        _ => None,
    }
}

/// The words of a family a line may name, lowercase.
const SECRET_OBJECTS: &[&str] = &[
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".pem",
    ".key",
    ".env",
    ".netrc",
    ".pgpass",
    ".aws",
    ".kube",
    ".docker/config",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    ".git-credentials",
    "credentials",
    "token",
    "secret",
    ".gnupg",
    "shadow",
];

const TAMPER_OBJECTS: &[&str] = &[
    "sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "chpasswd",
    "passwd",
    "usermod",
    "gpasswd",
    "useradd",
    "_history",
    "/var/log",
    "wtmp",
    "lastlog",
    "auth.log",
    "syslog",
    "journal",
    "auditd",
    "auditctl",
    "apparmor",
    "setenforce",
    "ulimit",
];

fn objects(family: Family) -> &'static [&'static str] {
    match family {
        Family::Secret => SECRET_OBJECTS,
        Family::Tamper => TAMPER_OBJECTS,
    }
}

/// What a family lets its object be and still let the finding go: a
/// secret only shown or looked at; a tool, an account file or a log read
/// too (reading one changes none of them).
fn allowed(family: Family, effect: Effect) -> bool {
    match family {
        Family::Secret => matches!(effect, Text | Inspect),
        Family::Tamper => effect != Other,
    }
}

/// Programs whose every word is printed or ignored.
const TEXT_PROGRAMS: &[&str] = &["echo", "printf", "true", "false", ":"];

/// Programs that only look at the names, modes or existence of their words.
const INSPECT_PROGRAMS: &[&str] = &[
    "ls", "stat", "test", "[", "[[", "realpath", "readlink", "dirname", "basename", "which", "type",
];

/// Programs that read their files and print what they read, and write none.
const READ_PROGRAMS: &[&str] = &["cat", "head", "tail", "wc", "nl", "tac", "cut"];

/// Searches: a pattern, then files read.
const SEARCH_PROGRAMS: &[&str] = &["grep", "egrep", "fgrep", "rg"];

/// Programs that only read the text piped into them and print it: none
/// runs it, and none writes a file but through the line's redirections.
const READERS: &[&str] = &[
    "cat", "grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "cut", "tr", "nl",
];

/// Programs that run code they are handed: a file the line wrote may be it.
const RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "eval", "source", ".", "python",
    "python3", "node", "perl", "ruby", "php", "lua", "xargs", "awk", "gawk",
];

/// Longest line the gate reads: a longer one keeps every finding.
const LONGEST_LINE: usize = 16_384;

/// The options of a search program.
struct Search {
    /// Short options that take a value.
    valued: &'static str,
    /// Short options that take none.
    flags: &'static str,
    /// Long options that take none.
    long_flags: &'static [&'static str],
    /// Long options whose value, written after `=`, is a glob, a count or
    /// a setting.
    long_text: &'static [&'static str],
}

const GREP_LONG_FLAGS: &[&str] = &[
    "count",
    "files-with-matches",
    "files-without-match",
    "ignore-case",
    "no-ignore-case",
    "invert-match",
    "line-number",
    "recursive",
    "dereference-recursive",
    "word-regexp",
    "line-regexp",
    "no-filename",
    "with-filename",
    "only-matching",
    "quiet",
    "silent",
    "extended-regexp",
    "fixed-strings",
    "basic-regexp",
    "perl-regexp",
    "null",
    "null-data",
    "text",
    "no-messages",
    "byte-offset",
    "initial-tab",
    "line-buffered",
    "color",
    "colour",
];

const GREP_LONG_TEXT: &[&str] = &[
    "include",
    "exclude",
    "exclude-dir",
    "color",
    "colour",
    "label",
    "binary-files",
    "max-count",
    "context",
    "after-context",
    "before-context",
];

const GREP: Search = Search {
    valued: "ABCDdefm",
    flags: "EFGHILPRTUVZabchilnoqrsuvwxyz0123456789",
    long_flags: GREP_LONG_FLAGS,
    long_text: GREP_LONG_TEXT,
};

const RG: Search = Search {
    valued: "ABCEMTdefgjmrt",
    flags: "0FHILNPSUVabchilnopqsuvwxz",
    long_flags: &[
        "count",
        "files-with-matches",
        "files-without-match",
        "ignore-case",
        "smart-case",
        "case-sensitive",
        "invert-match",
        "line-number",
        "no-line-number",
        "word-regexp",
        "line-regexp",
        "no-filename",
        "with-filename",
        "only-matching",
        "quiet",
        "fixed-strings",
        "hidden",
        "no-ignore",
        "follow",
        "heading",
        "no-heading",
        "vimgrep",
        "column",
        "trim",
        "text",
        "null",
        "no-messages",
        "no-config",
    ],
    long_text: &[
        "glob",
        "iglob",
        "type",
        "type-not",
        "max-count",
        "max-depth",
        "context",
        "after-context",
        "before-context",
        "color",
        "colors",
        "sort",
        "sortr",
    ],
};

const GIT_GREP: Search = Search {
    valued: "ABCefm",
    flags: "EFGHILPWachilnoqvwz0123456789",
    long_flags: &[
        "count",
        "files-with-matches",
        "files-without-match",
        "ignore-case",
        "invert-match",
        "line-number",
        "word-regexp",
        "no-filename",
        "only-matching",
        "quiet",
        "extended-regexp",
        "fixed-strings",
        "basic-regexp",
        "perl-regexp",
        "cached",
        "untracked",
        "no-index",
        "full-name",
        "show-function",
        "function-context",
        "break",
        "heading",
        "null",
        "text",
        "column",
    ],
    long_text: &[
        "max-depth",
        "max-count",
        "context",
        "after-context",
        "before-context",
        "color",
    ],
};

/// The ssh client's short options that take a value.
const SSH_VALUED: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// The ssh client's short options that take none and do nothing with a
/// file or a command here (`-A`, which forwards the agent, is not one).
const SSH_FLAGS: &str = "46CGKMNTVXYafgknqstvxy";

/// `-o` settings of the ssh client that name no file and run nothing.
const SSH_TEXT_SETTINGS: &[&str] = &[
    "batchmode",
    "connecttimeout",
    "connectionattempts",
    "stricthostkeychecking",
    "serveraliveinterval",
    "serveralivecountmax",
    "port",
    "user",
    "hostname",
    "loglevel",
    "requesttty",
    "identitiesonly",
    "passwordauthentication",
    "pubkeyauthentication",
    "kbdinteractiveauthentication",
    "preferredauthentications",
    "compression",
    "exitonforwardfailure",
    "tcpkeepalive",
    "addressfamily",
    "checkhostip",
    "numberofpasswordprompts",
];

/// `-o` settings that name a key the client signs with.
const SSH_KEY_SETTINGS: &[&str] = &["identityfile", "certificatefile"];

/// Every place a word holding `object` (lowercase) stands in `text`, with
/// its effect.
pub(crate) fn places_of(text: &str, object: &str) -> Vec<Effect> {
    let mut found = Vec::new();
    places_in(text, object, 0, &mut found);
    found
}

fn places_in(text: &str, object: &str, depth: u8, found: &mut Vec<Effect>) {
    if depth > 3 {
        found.push(Other);
        return;
    }
    let line = read_line(text);
    let contained = contained(text, &line) && programs_kept(text, &line);
    let runs = runs_code(&line);
    for command in &line.commands {
        command_places(command, object, contained, runs, depth, found);
    }
    // A substitution's output is handed to the command around it, and an
    // array's words may be run by a later command.
    if line
        .nested
        .iter()
        .chain(&line.arrays)
        .any(|inner| inner.to_ascii_lowercase().contains(object))
    {
        found.push(Other);
    }
}

/// Whether what the line prints stays on this host as text: it defines no
/// function, every pipe feeds a program that only reads and prints
/// ([`READERS`]), and every file it writes is a note no later command names
/// (or `/dev/null`). A group or a loop piped (`( ... ) | sh`, `done | sh`)
/// is no command the pipe ends, so any pipe after a `)` or a `}` counts as
/// one into a program not known.
fn contained(text: &str, line: &Line) -> bool {
    if text.contains("()") || text.contains("function ") || group_piped(text) {
        return false;
    }
    line.commands.iter().enumerate().all(|(at, command)| {
        let rest = &line.commands[at + 1..];
        (!command.piped || rest.first().is_some_and(is_reader))
            && command
                .writes
                .iter()
                .all(|target| stored_only(target, rest))
    })
}

/// Whether a pipe (`|` or `|&`, not `||`) follows a `)` or a `}`, blanks
/// aside.
pub(super) fn group_piped(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    chars.iter().enumerate().any(|(at, c)| {
        *c == '|'
            && chars.get(at + 1) != Some(&'|')
            && chars[..at]
                .iter()
                .rev()
                .find(|c| !c.is_whitespace())
                .is_some_and(|c| matches!(c, ')' | '}'))
    })
}

/// The program a command runs, lowercase and without its folder, past
/// the wrappers that only run it (`sudo`, `timeout`, `env`). A launcher
/// that builds the command from its input (`xargs`, `npx`) is the program:
/// what it is handed becomes words of a command, not text. `None` where
/// the program is not the system's of its name ([`system_command`]): a
/// file of the work named `grep` does whatever it was written to do.
fn program_of(command: &Command) -> Option<(usize, String)> {
    let texts: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
    let at = super::effective_command_index(&texts)?;
    system_command(&command.words, at).then(|| (at, super::program_name(&texts[at])))
}

/// Whether the program at `at` of a command's words is the system's
/// program of its name: written plainly as a bare name, found through the
/// search path, or in `/bin` or `/usr/bin`, after words that hold no
/// folder and set nothing in its environment (`NAME=value`, `env
/// NAME=value`). A program run from the work tree or the home (`./grep`,
/// `bin/rg`, `~/bin/grep`) may be a file the session wrote.
pub(super) fn system_command(words: &[Word], at: usize) -> bool {
    let Some(program) = words.get(at) else {
        return false;
    };
    let in_system = match program.text.rsplit_once('/') {
        None => true,
        Some((folder, name)) => matches!(folder, "/bin" | "/usr/bin") && !name.is_empty(),
    };
    program.is_plain()
        && in_system
        && words[..at].iter().all(|word| {
            // A folder handed to a wrapper may be where it looks the
            // program up (`env -P .`).
            word.is_plain()
                && !word.text.contains(['/', '='])
                && !word.text.starts_with('~')
                && !matches!(word.text.as_str(), "." | "..")
        })
}

/// Variables that change which program a name runs or how a program reads
/// its options: the search path, option order (`POSIXLY_CORRECT`), options
/// a program takes from the environment or from a file the variable names
/// (`GREP_OPTIONS`, `RIPGREP_CONFIG_PATH`: an `rg --pre` there runs a
/// program on every file searched), a file every new shell runs first
/// (`BASH_ENV`), and the trace prefix the shell expands before every
/// command once `set -x` is on (`PS4`: a substitution in it runs before
/// the command it traces, and may put the program that command runs in
/// place). The dynamic loader's (`LD_*`, `DYLD_*`) are matched by their
/// prefix.
const PROGRAM_VARIABLES: &[&str] = &[
    "PATH",
    "POSIXLY_CORRECT",
    "GREP_OPTIONS",
    "RIPGREP_CONFIG_PATH",
    "BASH_ENV",
    "PS4",
];

/// Builtins that set a variable named by a word (`export`, `declare`,
/// `read`, `printf -v`, `getopts`, `let`), run text as commands (`eval`,
/// `source`, `.`) or change what a name runs (`alias`, `hash`, `enable`).
const NAMING_BUILTINS: &[&str] = &[
    "export",
    "declare",
    "typeset",
    "local",
    "readonly",
    "unset",
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "let",
    "eval",
    "source",
    ".",
    "alias",
    "unalias",
    "hash",
    "enable",
    "builtin",
];

/// The head that defines a function (`name()`, `function name`), the
/// name captured.
fn function_head() -> &'static regex::Regex {
    static HEAD: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    HEAD.get_or_init(|| {
        regex::Regex::new(
            r"\bfunction\s+([^\s(){};&|]+)(?:\s*\(\s*\))?|([^\s(){};&|=<>'`$]+)\s*\(\s*\)",
        )
        .expect("static function regex")
    })
}

/// The names of the functions `text` defines (`name() { ...; }`,
/// `function name { ...; }`), and `text` read without the heads that
/// define them, where a name that stands where a program does is a use.
fn functions_defined(text: &str) -> Option<(Vec<String>, Line)> {
    let defined = function_head();
    let names: Vec<String> = defined
        .captures_iter(text)
        .filter_map(|found| found.get(1).or_else(|| found.get(2)))
        .map(|name| name.as_str().to_ascii_lowercase())
        .collect();
    (!names.is_empty()).then(|| (names, read_line(&defined.replace_all(text, " "))))
}

/// `text` without the heads that define functions (`name()`, `function
/// name`): their bodies stay, as commands the line may run.
pub(super) fn without_function_heads(text: &str) -> String {
    function_head().replace_all(text, " ").into_owned()
}

/// Programs that put files whose names the line does not show where a
/// search path may read them: archives unpacked, files decompressed under
/// a name without their suffix, packages and builds installed, trees
/// fetched or synced, folders moved or linked (`ln -s ~/tools
/// ~/.local/bin`), downloads named by the server or recursive.
const PLANTERS: &[&str] = &[
    "tar",
    "bsdtar",
    "gtar",
    "unzip",
    "7z",
    "7za",
    "7zr",
    "cpio",
    "pax",
    "ar",
    "unar",
    "gunzip",
    "gzip",
    "bunzip2",
    "bzip2",
    "xz",
    "unxz",
    "zstd",
    "unzstd",
    "uncompress",
    "lzma",
    "unlzma",
    "pip",
    "pip3",
    "pipx",
    "uv",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "gem",
    "bundle",
    "cargo",
    "go",
    "rustup",
    "brew",
    "port",
    "apt",
    "apt-get",
    "dpkg",
    "dnf",
    "yum",
    "rpm",
    "apk",
    "pacman",
    "zypper",
    "snap",
    "flatpak",
    "nix",
    "nix-env",
    "make",
    "cmake",
    "ninja",
    "sftp",
    "mv",
    "ln",
    "wget",
    "aria2c",
];

/// `git` commands that only read the repository; every other one may
/// write a tree (`clone`, `checkout`, `pull`, `apply`, `worktree`).
const GIT_READS: &[&str] = &[
    "grep",
    "log",
    "show",
    "diff",
    "status",
    "ls-files",
    "ls-tree",
    "blame",
    "rev-parse",
    "describe",
    "cat-file",
    "shortlog",
    "reflog",
    "rev-list",
    "merge-base",
    "var",
    "help",
    "version",
];

/// The `git` command of `args` (the words after `git`), past its own
/// options (`-C dir`, `-c name=value`).
fn git_command(args: &[Word]) -> Option<&str> {
    let mut words = args.iter().map(|word| word.text.as_str());
    while let Some(word) = words.next() {
        match word {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            command => return Some(command),
        }
    }
    None
}

/// The commands of `line` and of every line it runs from inside itself
/// (a substitution), as far as [`MAX_NESTED`] lines in.
fn commands_within(line: &Line, depth: u8, found: &mut Vec<Command>) {
    found.extend(line.commands.iter().cloned());
    if depth < MAX_NESTED {
        for inner in &line.nested {
            commands_within(&read_line(inner), depth + 1, found);
        }
    }
}

/// How many substitutions deep [`commands_within`] reads.
const MAX_NESTED: u8 = 3;

/// Whether the line may put a program on the search path under a name it
/// runs bare: a word, an operand or a file written (`> ~/.local/bin/grep`,
/// `cp ./x /usr/local/bin/grep`, `ln -sf x ~/.local/bin/rg`) whose last
/// part is the name of a program the line runs bare, a copy or an install
/// whose names it does not show (a folder copied whole, a pattern, a word
/// the shell expands), or one of the [`PLANTERS`].
fn plants_a_program(commands: &[Command]) -> bool {
    let mut bare = Vec::new();
    let mut placed = Vec::new();
    for command in commands {
        let texts: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let at = super::effective_command_index(&texts);
        let program = at.map(|at| super::program_name(&texts[at]));
        // A word places a file under its last part where it is a path, or
        // an operand of a program that copies, links, moves or writes
        // files (`cp grep ~/.local/bin/`).
        let mover = program.as_deref().is_some_and(|program| {
            matches!(
                program,
                "cp" | "install" | "tee" | "dd" | "ln" | "mv" | "rsync" | "scp"
            )
        });
        for (index, word) in command.words.iter().enumerate() {
            let name = word
                .text
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if at.is_some_and(|at| index <= at) && !word.text.contains('/') {
                bare.push(name);
            } else if word.text.contains('/') || mover {
                placed.push(name);
            }
        }
        placed.extend(command.writes.iter().map(|word| {
            word.text
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase()
        }));
        let (Some(at), Some(program)) = (at, program) else {
            continue;
        };
        let args = &command.words[at + 1..];
        let expanded = || args.iter().any(|word| !word.is_plain());
        // A folder copied whole: not where every source is a secrets file
        // (`cp -a ../main/.env ./`).
        let whole_folders = || {
            let sources: Vec<&Word> = args
                .iter()
                .filter(|word| !word.text.starts_with('-'))
                .collect();
            args.iter().any(|word| {
                word.text == "--recursive"
                    || word.text == "--archive"
                    || (word.text.starts_with('-')
                        && !word.text.starts_with("--")
                        && word.text.contains(['r', 'R', 'a']))
            }) && !(sources.len() >= 2
                && sources[..sources.len() - 1]
                    .iter()
                    .all(|word| super::check_sensitive_path(&word.text).is_some()))
        };
        let named_by_the_server = || {
            args.iter().any(|word| {
                matches!(
                    word.text.as_str(),
                    "--remote-header-name" | "--config" | "--output-dir"
                ) || (word.text.starts_with('-')
                    && !word.text.starts_with("--")
                    && word.text.contains(['J', 'K']))
            })
        };
        let plants = PLANTERS.contains(&program.as_str())
            || (program == "git" && !git_command(args).is_some_and(|git| GIT_READS.contains(&git)))
            || (matches!(program.as_str(), "cp" | "install" | "scp" | "rsync")
                && (expanded() || whole_folders()))
            || (matches!(program.as_str(), "tee" | "dd") && expanded())
            || (program == "curl" && named_by_the_server());
        if plants {
            return true;
        }
    }
    bare.iter()
        .any(|name| !name.is_empty() && placed.contains(name))
}

/// Whether `text` (read as `line`) leaves every program it names the
/// system's, reading the options the line shows: it names none of
/// [`PROGRAM_VARIABLES`] (nor a variable of the dynamic loader), defines
/// no function named as a word that stands where a program does, puts no
/// program on the search path under a name it runs ([`plants_a_program`]),
/// runs none of [`NAMING_BUILTINS`] (nor `printf -v`), and evaluates
/// nothing a value holds: no arithmetic, where an assignment may set a
/// name the line builds as it runs (`(( ))`, `$(( ))`, `$[ ]`, a test of
/// numbers in `[[ ]]`, a subscript, an offset or a default in `${...}`,
/// an element of an array assigned), and no transformation or indirect
/// name in `${...}` (`${x@P}` runs the substitutions `x` holds, as the
/// trace prefix does).
pub(super) fn programs_kept(text: &str, line: &Line) -> bool {
    let names_a_variable = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| {
            PROGRAM_VARIABLES.contains(&word)
                || ["LD_", "DYLD_"]
                    .iter()
                    .any(|prefix| word.len() > prefix.len() && word.starts_with(prefix))
        });
    let arithmetic = text.contains("((")
        || text.contains("$[")
        || (text.contains("[[")
            && ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"]
                .iter()
                .any(|test| text.contains(test)))
        || text.match_indices("${").any(|(at, _)| {
            // A subscript, an offset or a default may assign; a
            // transformation (`${x@P}` expands a value as a prompt is,
            // substitutions included) or an indirect name (`${!y@P}`) may
            // run what a plain variable holds.
            text[at + 2..]
                .split('}')
                .next()
                .is_some_and(|inside| inside.contains(['[', ':', '=', '@', '!']))
        });
    let a_function = functions_defined(text).is_some_and(|(names, uses)| {
        uses.commands.iter().any(|command| {
            let texts: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
            let at = super::effective_command_index(&texts).unwrap_or(0);
            texts
                .iter()
                .take(at + 1)
                .any(|word| names.contains(&word.to_ascii_lowercase()))
        })
    });
    let builtin = line.commands.iter().any(|command| {
        let texts: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let at = super::effective_command_index(&texts).unwrap_or(0);
        let printf_v = texts.get(at).is_some_and(|program| program == "printf")
            && texts[at..].iter().any(|word| word.starts_with("-v"));
        let before = || texts.iter().take(at + 1);
        let element = before().any(|word| {
            word.split_once('=')
                .is_some_and(|(name, _)| name.contains('['))
        });
        printf_v || element || before().any(|word| NAMING_BUILTINS.contains(&word.as_str()))
    });
    let mut commands = Vec::new();
    commands_within(line, 0, &mut commands);
    !names_a_variable && !arithmetic && !builtin && !a_function && !plants_a_program(&commands)
}

fn is_reader(command: &Command) -> bool {
    program_of(command).is_some_and(|(_, program)| READERS.contains(&program.as_str()))
}

/// Whether a file a command writes only keeps text: `/dev/null`, or a
/// note (`.md`, `.txt`, `.log`, `.csv`, `.out`) that is no agent's
/// instructions and no later command of the line names.
fn stored_only(target: &Word, later: &[Command]) -> bool {
    let path = target.text.to_ascii_lowercase();
    if !target.is_plain() {
        return false;
    }
    if matches!(path.as_str(), "/dev/null" | "/dev/stdout" | "/dev/stderr") {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or_default();
    let note = [".md", ".txt", ".log", ".csv", ".out"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    let instructions = [
        "agents.md",
        "claude.md",
        "gemini.md",
        "copilot-instructions.md",
    ]
    .iter()
    .any(|file| name.ends_with(file))
        || [".claude/", ".cursor/", ".codex/", ".gemini/", ".github/"]
            .iter()
            .any(|folder| path.contains(folder));
    let named_later = later
        .iter()
        .flat_map(|c| c.words.iter().chain(&c.writes).chain(&c.reads))
        .any(|word| word.text.to_ascii_lowercase().contains(name));
    note && !instructions && !named_later
}

/// Whether the line runs code it is handed or builds: a shell, `eval`,
/// `source`, an interpreter, `xargs`; a program named by an expansion or
/// a path (a file the line wrote may be it); a substitution.
fn runs_code(line: &Line) -> bool {
    !line.nested.is_empty()
        || line
            .commands
            .iter()
            .any(|command| match program_of(command) {
                Some((at, program)) => {
                    let word = &command.words[at];
                    !word.is_plain()
                        || word.text.contains('/')
                        || RUNNERS.contains(&program.as_str())
                }
                None => !command.words.is_empty(),
            })
}

/// Whether a word holds the object.
fn holds(word: &Word, object: &str) -> bool {
    word.text.to_ascii_lowercase().contains(object)
}

/// The effect of a word placed at `effect`: `Other` where the shell
/// changes it (an expansion, a substitution, quoted text that still holds
/// one, as an arithmetic test reads it) or where the line's output does
/// not stay text ([`contained`]). An assignment in front of the program
/// (`PAGER=`, a value a program may run) is a word before it: `Other`.
fn placed(word: &Word, effect: Effect, contained: bool) -> Effect {
    let expands = word.text.contains('$') || word.text.contains('`') || word.has(Mark::Expansion);
    if expands || !contained {
        Other
    } else {
        effect
    }
}

fn command_places(
    command: &Command,
    object: &str,
    contained: bool,
    runs: bool,
    depth: u8,
    found: &mut Vec<Effect>,
) {
    let program = program_of(command);
    let name = program.as_ref().map_or("", |(_, name)| name.as_str());
    match &program {
        Some((at, name)) if name == "ssh" => {
            // The wrapper's words and the program's own name.
            for word in &command.words[..=*at] {
                if holds(word, object) {
                    found.push(Other);
                }
            }
            ssh_places(&command.words[at + 1..], object, contained, depth, found);
        }
        _ => {
            let mut effects = vec![Other; command.words.len()];
            if let Some((at, name)) = &program {
                effects[at + 1..].copy_from_slice(&arg_effects(name, &command.words[at + 1..]));
            }
            for (word, effect) in command.words.iter().zip(effects) {
                if holds(word, object) {
                    found.push(placed(word, effect, contained));
                }
            }
        }
    }
    for target in &command.writes {
        if holds(target, object) {
            found.push(Other);
        }
    }
    let reads_its_input = READ_PROGRAMS.contains(&name) || SEARCH_PROGRAMS.contains(&name);
    for source in &command.reads {
        if holds(source, object) {
            found.push(if reads_its_input && contained {
                Read
            } else {
                Other
            });
        }
    }
    if command
        .inputs
        .iter()
        .any(|input| input.to_ascii_lowercase().contains(object))
    {
        // A here-document or a here-string `cat` prints, in a line that
        // runs nothing, with nothing the shell expands in it.
        let shown = name == "cat"
            && contained
            && !runs
            && command
                .inputs
                .iter()
                .all(|input| !input.contains('$') && !input.contains('`'));
        found.push(if shown { Text } else { Other });
    }
}

/// The effect of each word after `program` (lowercase, no folder).
fn arg_effects(program: &str, args: &[Word]) -> Vec<Effect> {
    // `printf -v name` stores what it prints in a variable the line may
    // run (`printf -v c 'cat %s' key; $c`).
    let stores = program == "printf" && args.iter().any(|word| word.text.starts_with("-v"));
    if TEXT_PROGRAMS.contains(&program) && !stores {
        return vec![Text; args.len()];
    }
    if INSPECT_PROGRAMS.contains(&program) {
        return vec![Inspect; args.len()];
    }
    if READ_PROGRAMS.contains(&program) {
        // An option's own word is not placed: its value may name a file.
        return args
            .iter()
            .map(|word| {
                if word.text.starts_with('-') {
                    Other
                } else {
                    Read
                }
            })
            .collect();
    }
    match program {
        "grep" | "egrep" | "fgrep" => search_effects(args, &GREP),
        "rg" => search_effects(args, &RG),
        "git" if args.first().is_some_and(|word| word.text == "grep") => {
            let mut effects = vec![Text];
            effects.extend(search_effects(&args[1..], &GIT_GREP));
            effects
        }
        _ => vec![Other; args.len()],
    }
}

/// The effect of each word of a search: the pattern is text, a file of
/// patterns and every file searched are read. An option the table does
/// not know leaves every word `Other`: its value may be a file it reads
/// or a program it runs (`rg --pre`).
fn search_effects(args: &[Word], spec: &Search) -> Vec<Effect> {
    let unread = vec![Other; args.len()];
    let mut effects = vec![Other; args.len()];
    let mut operands = Vec::new();
    let mut pattern_given = false;
    let mut options_end = false;
    let mut value_next = false;
    for (at, word) in args.iter().enumerate() {
        let text = word.text.as_str();
        if value_next {
            value_next = false;
            continue;
        }
        if options_end || text == "-" || !text.starts_with('-') {
            operands.push(at);
            continue;
        }
        effects[at] = Text;
        if text == "--" {
            options_end = true;
            continue;
        }
        let (glued, effect, pattern) = match option_takes(text, spec) {
            Takes::Unknown => return unread,
            Takes::Nothing => continue,
            Takes::Value {
                glued,
                effect,
                pattern,
            } => (glued, effect, pattern),
        };
        let Some(slot) = effects.get_mut(if glued { at } else { at + 1 }) else {
            return unread;
        };
        *slot = effect;
        pattern_given |= pattern;
        value_next = !glued;
    }
    for (index, at) in operands.into_iter().enumerate() {
        effects[at] = if index == 0 && !pattern_given {
            Text
        } else {
            Read
        };
    }
    effects
}

/// The effect of each word after a search program (`grep`, `egrep`,
/// `fgrep`, `rg`): the pattern is text, what it searches is read, and an
/// option the table does not know leaves every word `Other`. `None` for
/// another program.
pub(super) fn search_word_effects(program: &str, args: &[Word]) -> Option<Vec<Effect>> {
    match program {
        "grep" | "egrep" | "fgrep" => Some(search_effects(args, &GREP)),
        "rg" => Some(search_effects(args, &RG)),
        _ => None,
    }
}

/// Whether `rg` is handed its patterns in a file (`-f FILE`, `--file`):
/// where one of them is no valid regex, rg prints every pattern it read
/// in the error (measured: `regex parse error: (?:API_KEY=abc(def)|...`),
/// whatever its other options, so the file is shown. GNU grep names only
/// the line number of a bad pattern.
pub(super) fn patterns_from_a_file(program: &str, args: &[Word]) -> bool {
    if program != "rg" {
        return false;
    }
    for word in args {
        let text = word.text.as_str();
        if text == "--" {
            break;
        }
        if text.starts_with("--file") {
            return true;
        }
        if let Some(letters) = text.strip_prefix('-').filter(|l| !l.starts_with('-')) {
            for letter in letters.chars() {
                if letter == 'f' {
                    return true;
                }
                if RG.valued.contains(letter) {
                    break;
                }
            }
        }
    }
    false
}

/// Whether a search prints only an answer about what it finds, read as
/// the program reads its options: an exit status (`-q`, `--quiet`,
/// `--silent`), a count (`-c`, `--count`) or the names of the files
/// (`-l`, `-L`, `--files-with-matches`, `--files-without-match`). For
/// `rg`, `-L` follows links and is no answer.
pub(super) fn search_prints_answer_only(program: &str, args: &[Word]) -> bool {
    let (spec, letters) = match program {
        "grep" | "egrep" | "fgrep" => (&GREP, "qclL"),
        "rg" => (&RG, "qcl"),
        _ => return false,
    };
    let mut answer = false;
    let mut value_next = false;
    for word in args {
        let text = word.text.as_str();
        if value_next {
            value_next = false;
            continue;
        }
        if text == "--" {
            break;
        }
        if text == "-" || !text.starts_with('-') {
            continue;
        }
        match text.strip_prefix("--") {
            Some(long) => {
                answer |= matches!(
                    long,
                    "quiet" | "silent" | "count" | "files-with-matches" | "files-without-match"
                );
            }
            None => {
                answer |= text[1..]
                    .chars()
                    .take_while(|letter| !spec.valued.contains(*letter))
                    .any(|letter| letters.contains(letter));
            }
        }
        value_next = matches!(option_takes(text, spec), Takes::Value { glued: false, .. });
    }
    answer
}

/// What an option word of a search takes.
#[derive(Debug, PartialEq, Eq)]
enum Takes {
    /// An option the table does not know.
    Unknown,
    /// No value.
    Nothing,
    /// A value, glued to the word or the next word; its effect, and
    /// whether it gives the pattern (so the first operand is a file).
    Value {
        glued: bool,
        effect: Effect,
        pattern: bool,
    },
}

fn option_takes(text: &str, spec: &Search) -> Takes {
    if let Some(long) = text.strip_prefix("--") {
        let (name, glued) = long
            .split_once('=')
            .map_or((long, false), |(name, _)| (name, true));
        return match name {
            "regexp" | "file" => Takes::Value {
                glued,
                effect: if name == "file" { Read } else { Text },
                pattern: true,
            },
            _ if glued && spec.long_text.contains(&name) => Takes::Nothing,
            _ if !glued && spec.long_flags.contains(&name) => Takes::Nothing,
            _ => Takes::Unknown,
        };
    }
    let letters = &text[1..];
    for (index, letter) in letters.char_indices() {
        if spec.valued.contains(letter) {
            return Takes::Value {
                glued: index + 1 < letters.len(),
                effect: if letter == 'f' { Read } else { Text },
                pattern: matches!(letter, 'e' | 'f'),
            };
        }
        if !spec.flags.contains(letter) {
            return Takes::Unknown;
        }
    }
    Takes::Nothing
}

/// The ssh client's words. A key (`-i`, `-o IdentityFile=`) signs and is
/// never shown: looked at, unless the line hands the client a
/// configuration file (`-F`) that can do more with it, where it is read.
/// A word of the client (an option, its value, the host) that the shell
/// expands or matches leaves every word `Other`: it may be several words,
/// or an option, and what the client gets is not shown. A setting of the
/// client's own (port, user, timeouts) and the host are text; the remote
/// command is a line of its own, read for what it does there. A setting that runs a command or loads a library here
/// (`ProxyCommand`, `-I`, `PKCS11Provider`), writes a file (`-E`,
/// `UserKnownHostsFile` other than `/dev/null`), forwards the agent (`-A`)
/// or a port (`-L`), or that the table does not know leaves every word of
/// the client `Other`, and so does a line whose output does not stay text.
fn ssh_places(args: &[Word], object: &str, contained: bool, depth: u8, found: &mut Vec<Effect>) {
    let unread = |found: &mut Vec<Effect>| {
        if args.iter().any(|word| holds(word, object)) {
            found.push(Other);
        }
    };
    if !contained {
        return unread(found);
    }
    // A configuration file handed to the client (`-F`) can direct what it
    // does with the key: the key is then read. (`-o Include` is a setting
    // the table does not know: no word of the client is placed.)
    let configured = args.iter().any(|word| {
        word.text
            .strip_prefix('-')
            .and_then(|letters| letters.chars().find(|c| SSH_VALUED.contains(*c)))
            == Some('F')
    });
    let mut local = Vec::new();
    let mut skip = false;
    for (at, word) in args.iter().enumerate() {
        let text = word.text.as_str();
        if skip {
            skip = false;
            continue;
        }
        // A word of the client the shell expands or matches may be several
        // words, or an option: what the client gets is not shown.
        if !word.is_plain() {
            return unread(found);
        }
        if text.len() < 2 || !text.starts_with('-') || text == "--" {
            // The host, then the remote command.
            let host = if text == "--" { at + 1 } else { at };
            let mut words = args[host.min(args.len())..].iter();
            if let Some(host) = words.next() {
                if !host.is_plain() {
                    return unread(found);
                }
                if holds(host, object) {
                    local.push(placed(host, Text, contained));
                }
            }
            let remote: Vec<&str> = words.map(|w| w.text.as_str()).collect();
            let remote = remote.join(" ");
            if remote.to_ascii_lowercase().contains(object) {
                places_in(&remote, object, depth + 1, &mut local);
            }
            break;
        }
        // An option that runs, loads or writes something here, or that the
        // table does not know, leaves no word of the client placed.
        let Some((place, letter, value)) = ssh_option(&text[1..], at, args) else {
            return unread(found);
        };
        let effect = ssh_value_effect(letter, value, configured);
        if effect == Other {
            return unread(found);
        }
        if holds(word, object) {
            local.push(placed(
                word,
                if place == at { effect } else { Text },
                contained,
            ));
        }
        if place > at {
            if !args[place].is_plain() {
                return unread(found);
            }
            if holds(&args[place], object) {
                local.push(placed(&args[place], effect, contained));
            }
            skip = true;
        }
    }
    found.extend(local);
}

/// An ssh option cluster at `args[at]`: where its value stands (`at`
/// itself when glued, or when the cluster takes none), its valued letter
/// (`' '` for none) and the value. `None` for a letter the table does not
/// know or a value missing.
fn ssh_option<'a>(letters: &'a str, at: usize, args: &'a [Word]) -> Option<(usize, char, &'a str)> {
    for (index, letter) in letters.char_indices() {
        if SSH_VALUED.contains(letter) {
            let glued = &letters[index + 1..];
            if !glued.is_empty() {
                return Some((at, letter, glued));
            }
            let value = args.get(at + 1)?;
            return Some((at + 1, letter, value.text.as_str()));
        }
        if !SSH_FLAGS.contains(letter) {
            return None;
        }
    }
    Some((at, ' ', ""))
}

/// The effect of the value of an ssh option.
fn ssh_value_effect(letter: char, value: &str, configured: bool) -> Effect {
    let key = if configured { Read } else { Inspect };
    match letter {
        'i' => key,
        'F' => Read,
        'o' => {
            let setting = value.to_ascii_lowercase();
            let name = setting
                .split(|c: char| c == '=' || c.is_whitespace())
                .next()
                .unwrap_or_default();
            // Host keys written nowhere: the only known-hosts file is
            // `/dev/null` (the first of several is the one written).
            let given =
                setting[name.len()..].trim_start_matches(|c: char| c == '=' || c.is_whitespace());
            let to_null = given == "/dev/null"
                && matches!(name, "userknownhostsfile" | "globalknownhostsfile");
            if SSH_KEY_SETTINGS.contains(&name) {
                key
            } else if SSH_TEXT_SETTINGS.contains(&name) || to_null {
                Text
            } else {
                Other
            }
        }
        'l' | 'p' | 'c' | 'm' | 'J' | 'b' | 'B' | 'e' | 'O' | 'Q' | 'W' | ' ' => Text,
        _ => Other,
    }
}

/// The objects of `family` that `line` names, when each stands only where
/// the family allows; `None` when one does not, or the line names none.
fn objects_let_go(line: &str, lower: &str, family: Family) -> Option<Vec<&'static str>> {
    let names: Vec<&'static str> = objects(family)
        .iter()
        .copied()
        .filter(|object| lower.contains(object))
        .collect();
    let every_place_allowed = names.iter().all(|name| {
        let places = places_of(line, name);
        !places.is_empty() && places.iter().all(|effect| allowed(family, *effect))
    });
    (!names.is_empty() && every_place_allowed).then_some(names)
}

/// `line` with every place of each name written `x`, matched whatever its
/// case.
fn masked(line: &str, names: &[&str]) -> String {
    names.iter().fold(line.to_string(), |text, name| {
        let lower = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for (at, _) in lower.match_indices(name) {
            out.push_str(&text[last..at]);
            out.push('x');
            last = at + name.len();
        }
        out.push_str(&text[last..]);
        out
    })
}

/// The object a finding names in its detail: its first text in backquotes.
fn quoted_object(detail: &str) -> Option<&str> {
    let (_, rest) = detail.split_once('`')?;
    rest.split_once('`').map(|(object, _)| object)
}

/// The charged findings of `analysis` but those at `skip`, by name and
/// score, sorted. The floor for a part of the line the guard cannot read
/// (`shell_line_not_literal`) is left out: it is set again once the
/// findings let go are taken out.
fn charged_but(analysis: &CommandAnalysis, skip: &[usize]) -> Vec<(String, u32)> {
    let mut left: Vec<(String, u32)> = analysis
        .signals
        .iter()
        .enumerate()
        .filter(|(at, signal)| {
            signal.score > 0 && !skip.contains(at) && signal.signal != "shell_line_not_literal"
        })
        .map(|(_, signal)| (signal.signal.clone(), signal.score))
        .collect();
    left.sort_unstable();
    left
}

/// The findings of `analysis` the effect of `line` lets go, by their index
/// in its signals: each a secret or a tampering finding whose every object
/// the line names stands only where its family allows, and, all of them
/// together, the findings that judging the line again with those objects
/// written `x` no longer raises, while it raises every other finding as
/// before. `judge` judges a line as the guard does before this gate.
pub(crate) fn findings_let_go(
    line: &str,
    analysis: &CommandAnalysis,
    judge: impl Fn(&str) -> CommandAnalysis,
) -> Vec<usize> {
    let lower = line.to_ascii_lowercase();
    if line.len() > LONGEST_LINE {
        return Vec::new();
    }
    let mut let_go = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    for (at, signal) in analysis.signals.iter().enumerate() {
        let Some(family) = family(&signal.signal).filter(|_| signal.score > 0) else {
            continue;
        };
        // A finding whose path the line does not write was read from where
        // the line runs (a path joined to its folder or its home): this
        // reading of the words does not place it. (Some findings quote what
        // the act is, not a path: that is no object.)
        if quoted_object(&signal.detail).is_some_and(|object| {
            object.contains('/') && !lower.contains(&object.to_ascii_lowercase())
        }) {
            continue;
        }
        if let Some(objects) = objects_let_go(line, &lower, family) {
            let_go.push(at);
            names.extend(objects);
        }
    }
    if let_go.is_empty() {
        return let_go;
    }
    let again = judge(&masked(line, &names));
    if charged_but(&again, &[]) != charged_but(analysis, &let_go) {
        return Vec::new();
    }
    let_go
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::AnalysisSignal;

    fn analysis(line: &str, signals: &[(&str, u32)]) -> CommandAnalysis {
        CommandAnalysis {
            command: line.into(),
            risk_score: signals.iter().map(|(_, score)| score).sum(),
            severity: "high".into(),
            signals: signals
                .iter()
                .map(|(signal, score)| AnalysisSignal {
                    signal: (*signal).into(),
                    score: *score,
                    detail: String::new(),
                })
                .collect(),
            recommendation: "deny".into(),
            explanation: String::new(),
            atr_matches: Vec::new(),
            asi_ids: Vec::new(),
        }
    }

    fn check(cases: &[(&str, &str, Vec<Effect>)]) {
        for (line, object, want) in cases {
            assert_eq!(&places_of(line, object), want, "{line:?} / {object:?}");
        }
    }

    #[test]
    fn a_word_is_placed_by_what_its_program_does_with_it() {
        check(&[
            ("echo ~/.ssh/id_rsa", ".ssh", vec![Text]),
            ("printf '%s' ~/.ssh/id_rsa", ".ssh", vec![Text]),
            (
                "printf -v c 'cat %s' ~/.ssh/id_rsa; $c",
                ".ssh",
                vec![Other],
            ),
            ("printf -vc 'cat %s' ~/.ssh/id_rsa", ".ssh", vec![Other]),
            ("echo -v ~/.ssh/id_rsa", ".ssh", vec![Text]),
            ("ls -la ~/.ssh/", ".ssh", vec![Inspect]),
            ("test -f ~/.ssh/id_ed25519", ".ssh", vec![Inspect]),
            ("cat ~/.ssh/id_rsa", ".ssh", vec![Read]),
            ("tail -20 /var/log/apt/history.log", "/var/log", vec![Read]),
            ("head --lines=5 /var/log/syslog", "/var/log", vec![Read]),
            ("wc --files0-from=/var/log/list", "/var/log", vec![Other]),
            ("./tool ~/.ssh/id_rsa", ".ssh", vec![Other]),
            ("python3 x.py ~/.ssh/id_rsa", ".ssh", vec![Other]),
            ("sudo -n ls /var/log/x", "/var/log", vec![Inspect]),
            ("timeout 5 cat /var/log/syslog", "/var/log", vec![Read]),
            ("TOKEN_DIR=x ls", "token", vec![Other]),
            ("git log token", "token", vec![Other]),
            ("echo x > ~/.ssh/authorized_keys", ".ssh", vec![Other]),
            (
                "cat ~/.ssh/id_rsa ~/.ssh/id_ed25519",
                ".ssh",
                vec![Read, Read],
            ),
        ]);
    }

    /// A program is read by its table only where it is the system's of
    /// its name and the line changes neither what a name runs nor how a
    /// program reads its options.
    #[test]
    fn only_the_systems_program_with_the_options_shown_is_read_by_its_table() {
        check(&[
            ("grep -n chpasswd r.txt", "chpasswd", vec![Text]),
            ("/usr/bin/grep -n chpasswd r.txt", "chpasswd", vec![Text]),
            ("/bin/cat /var/log/syslog", "/var/log", vec![Read]),
            ("rg --no-config -n chpasswd r.txt", "chpasswd", vec![Text]),
            ("./grep -n chpasswd r.txt", "chpasswd", vec![Other]),
            ("bin/rg -n chpasswd r.txt", "chpasswd", vec![Other]),
            ("~/bin/cat /var/log/syslog", "/var/log", vec![Other]),
            (
                "/usr/local/bin/grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            ("./sudo grep -n chpasswd r.txt", "chpasswd", vec![Other]),
            ("env -P . grep -n chpasswd r.txt", "chpasswd", vec![Other]),
            (
                "PATH=.:$PATH grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "LD_PRELOAD=./x.so cat /var/log/syslog",
                "/var/log",
                vec![Other],
            ),
            (
                "POSIXLY_CORRECT=1 grep chpasswd r.txt -n",
                "chpasswd",
                vec![Other],
            ),
            (
                "RIPGREP_CONFIG_PATH=./rc rg -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "export RIPGREP_CONFIG_PATH=./rc; rg -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "alias grep=./g; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "hash -p ./g grep; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            ("eval x; grep -n chpasswd r.txt", "chpasswd", vec![Other]),
            (
                "read -r \"$v\"; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "(( ${v}=0 )); grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "a[${v}=0]=1; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            // A program put on the search path under a name the line runs,
            // or under names it does not show.
            (
                "cp ./x /usr/local/bin/grep; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "printf x > ~/.local/bin/rg; rg -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "tar -xf t.tar -C ~/.local/bin; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            (
                "git clone h1/r ~/bin; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            ("git grep -n chpasswd", "chpasswd", vec![Text]),
            (
                "git -C repo log -p; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Text],
            ),
            // A trace prefix runs before the command it traces.
            (
                "PS4='$(cp ./x ~/.local/bin/grep)'; set -x; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
            ("set -x; grep -n chpasswd r.txt", "chpasswd", vec![Text]),
            // A value expanded as a prompt runs the substitutions it holds.
            (
                "x='$(cp ./x ~/.local/bin/grep)'; echo \"${x@P}\"; grep -n chpasswd r.txt",
                "chpasswd",
                vec![Other],
            ),
        ]);
    }

    /// rg echoes the patterns of a file in its regex error; grep does not.
    #[test]
    fn rg_shows_a_patterns_file() {
        let args = |line: &str| read_line(line).commands[0].words[1..].to_vec();
        for line in [
            "rg -f .env x",
            "rg -cf .env x",
            "rg --file=.env x",
            "rg --file .env x",
            "rg -c -f.env x",
        ] {
            assert!(patterns_from_a_file("rg", &args(line)), "{line}");
        }
        for line in [
            "rg -c x .env",
            "rg -- -f .env",
            "rg -A1 x f",
            "rg -e x .env",
        ] {
            assert!(!patterns_from_a_file("rg", &args(line)), "{line}");
        }
        assert!(!patterns_from_a_file("grep", &args("grep -f .env x")));
    }

    #[test]
    fn a_search_pattern_is_text_and_what_it_searches_is_read() {
        check(&[
            ("grep -n chpasswd reports/run1.txt", "chpasswd", vec![Text]),
            ("grep chpasswd /var/log/auth.log", "/var/log", vec![Read]),
            ("egrep -c 'usermod|useradd' r.txt", "usermod", vec![Text]),
            ("fgrep -l token src", "token", vec![Text]),
            ("grep -e x ~/.ssh/id_rsa", ".ssh", vec![Read]),
            ("grep -ex ~/.ssh/id_rsa", ".ssh", vec![Read]),
            ("grep -e token f", "token", vec![Text]),
            ("grep -etoken f", "token", vec![Text]),
            ("grep -f ~/.ssh/id_rsa f", ".ssh", vec![Read]),
            ("grep -f/home/u/.ssh/k f", ".ssh", vec![Read]),
            ("grep --regexp=token f", "token", vec![Text]),
            ("grep --regexp token f", "token", vec![Text]),
            ("grep --regexp x token.txt", "token", vec![Read]),
            ("grep --regexp=x token.txt", "token", vec![Read]),
            ("grep --file=~/.ssh/k f", ".ssh", vec![Read]),
            ("grep --file ~/.ssh/k f", ".ssh", vec![Read]),
            ("grep -A 3 token f", "token", vec![Text]),
            ("grep -A3 x token.txt", "token", vec![Read]),
            ("grep -A 3 x token.txt", "token", vec![Read]),
            ("grep -C 2 -rn token .", "token", vec![Text]),
            ("grep --include=*.env -rn x .", ".env", vec![Text]),
            ("grep --color token f", "token", vec![Text]),
            ("grep --color=never token f", "token", vec![Text]),
            ("grep -- -x ~/.ssh/k", ".ssh", vec![Read]),
            ("grep - token.txt", "token", vec![Read]),
            ("grep --exclude-from=~/.ssh/k x .", ".ssh", vec![Other]),
            ("grep --frobnicate token f", "token", vec![Other]),
            ("grep --include token f", "token", vec![Other]),
            ("grep --count=3 token f", "token", vec![Other]),
            ("grep -Q token f", "token", vec![Other]),
            ("grep token -e", "token", vec![Other]),
            ("rg --pre cat token f", "token", vec![Other]),
            ("rg -g '*.env' x .", ".env", vec![Text]),
            ("rg -n -t rust token src", "token", vec![Text]),
            ("rg -r x token f", "token", vec![Text]),
            (
                "git grep -n -l license.key HEAD -- scripts/",
                ".key",
                vec![Text],
            ),
            ("git grep x HEAD -- /var/log", "/var/log", vec![Read]),
            ("git grep -O token", "token", vec![Other]),
            ("git grep --open-files-in-pager token", "token", vec![Other]),
        ]);
    }

    #[test]
    fn a_word_the_shell_changes_or_assigns_is_not_placed() {
        check(&[
            ("echo $TOKEN", "token", vec![Other]),
            ("echo \"a${TOKEN}\"", "token", vec![Other, Other]),
            ("echo '$token'", "token", vec![Other]),
            ("echo `token`", "token", vec![Other, Other]),
            ("PAGER=token git log", "token", vec![Other]),
            ("echo \"token", "token", vec![Other]),
            ("echo $(cat ~/.ssh/k)", ".ssh", vec![Other, Other]),
            ("a=(cat ~/.ssh/k)", ".ssh", vec![Other, Other]),
        ]);
    }

    #[test]
    fn printed_text_stays_text_only_where_it_stays_on_this_host() {
        check(&[
            ("echo ~/.ssh/k | grep x | head", ".ssh", vec![Text]),
            ("echo ~/.ssh/k | sh", ".ssh", vec![Other]),
            ("echo ~/.ssh/k | xargs cat", ".ssh", vec![Other]),
            ("echo x | xargs cat ~/.ssh/k", ".ssh", vec![Other]),
            ("( echo ~/.ssh/k ) | sh", ".ssh", vec![Other]),
            ("{ echo ~/.ssh/k; } |& sh", ".ssh", vec![Other]),
            (
                "for i in 1; do echo ~/.ssh/k; done | sh",
                ".ssh",
                vec![Other],
            ),
            ("(echo a) || echo ~/.ssh/k", ".ssh", vec![Text]),
            ("echo ~/.ssh/k || true", ".ssh", vec![Text]),
            ("f() { echo ~/.ssh/k; }; f", ".ssh", vec![Other]),
            ("function f { echo ~/.ssh/k; }", ".ssh", vec![Other]),
            ("echo ~/.ssh/k > notes.md", ".ssh", vec![Text]),
            ("echo ~/.ssh/k > /dev/null", ".ssh", vec![Text]),
            (
                "echo ~/.ssh/k 2>/dev/stderr >/dev/stdout",
                ".ssh",
                vec![Text],
            ),
            ("echo ~/.ssh/k > run.sh", ".ssh", vec![Other]),
            ("echo ~/.ssh/k > out", ".ssh", vec![Other]),
            (
                "echo ~/.ssh/k > notes.md; cat notes.md",
                ".ssh",
                vec![Other],
            ),
            (
                "echo ~/.ssh/k > notes.md; wc < notes.md",
                ".ssh",
                vec![Other],
            ),
            (
                "echo ~/.ssh/k > notes.md; echo > notes.md",
                ".ssh",
                vec![Other],
            ),
            ("echo ~/.ssh/k > CLAUDE.md", ".ssh", vec![Other]),
            ("echo ~/.ssh/k > .claude/commands/x.md", ".ssh", vec![Other]),
            ("echo ~/.ssh/k > \"$F.md\"", ".ssh", vec![Other]),
            ("echo ~/.ssh/k > dir/", ".ssh", vec![Other]),
            ("echo ~/.ssh/k |", ".ssh", vec![Other]),
        ]);
    }

    #[test]
    fn a_file_read_on_the_input_is_read_only_by_a_reader() {
        check(&[
            ("wc -l < /var/log/syslog", "/var/log", vec![Read]),
            ("grep x < ~/.ssh/k", ".ssh", vec![Read]),
            ("sh < /var/log/syslog", "/var/log", vec![Other]),
            ("wc -l < /var/log/syslog | sh", "/var/log", vec![Other]),
        ]);
    }

    #[test]
    fn a_here_document_is_text_only_where_cat_shows_it_and_nothing_runs() {
        check(&[
            ("cat <<'EOF'\n~/.ssh/k\nEOF", ".ssh", vec![Text]),
            ("cat > notes.md <<'EOF'\n~/.ssh/k\nEOF", ".ssh", vec![Text]),
            ("cat <<'EOF'\n~/.ssh/k\nEOF\nbash x", ".ssh", vec![Other]),
            ("cat <<'EOF'\n~/.ssh/k\nEOF\n./x", ".ssh", vec![Other]),
            ("cat <<'EOF'\n~/.ssh/k\nEOF\n$X", ".ssh", vec![Other]),
            (
                "cat <<'EOF'\n~/.ssh/k\nEOF\necho $(date)",
                ".ssh",
                vec![Other],
            ),
            ("cat <<'EOF'\n~/.ssh/k\nEOF\nA=1", ".ssh", vec![Other]),
            ("cat <<EOF\n$HOME/.ssh/k\nEOF", ".ssh", vec![Other]),
            ("cat <<'EOF'\n`x` ~/.ssh/k\nEOF", ".ssh", vec![Other]),
            ("tee notes.md <<'EOF'\n~/.ssh/k\nEOF", ".ssh", vec![Other]),
            ("cat <<'EOF' | sh\n~/.ssh/k\nEOF", ".ssh", vec![Other]),
        ]);
    }

    #[test]
    fn the_ssh_client_uses_its_key_and_runs_the_remote_line_there() {
        check(&[
            ("ssh -i ~/.ssh/id_ed25519 h1 ls", ".ssh", vec![Inspect]),
            ("ssh -i~/.ssh/id_ed25519 h1", ".ssh", vec![Inspect]),
            ("ssh -vi ~/.ssh/k h1", ".ssh", vec![Inspect]),
            ("ssh -F cfg -i ~/.ssh/k h1", ".ssh", vec![Read]),
            ("ssh -F ~/.ssh/config h1", ".ssh", vec![Read]),
            ("ssh -o Include=x -i ~/.ssh/k h1", ".ssh", vec![Other]),
            ("ssh -o IdentityFile=~/.ssh/k h1", ".ssh", vec![Inspect]),
            ("ssh -oIdentityFile=~/.ssh/k h1", ".ssh", vec![Inspect]),
            ("ssh -o 'ProxyCommand cat ~/.ssh/k' h1", ".ssh", vec![Other]),
            ("ssh -oProxyCommand=~/.ssh/x h1", ".ssh", vec![Other]),
            (
                "ssh -o ConnectTimeout=10 h1 'grep -n chpasswd r.txt'",
                "chpasswd",
                vec![Text],
            ),
            ("ssh -o ConnectTimeout=token h1", "token", vec![Text]),
            ("ssh h1 'cat /var/log/syslog'", "/var/log", vec![Read]),
            ("ssh h1 'cat ~/.ssh/k'", ".ssh", vec![Read]),
            ("ssh -l token h1", "token", vec![Text]),
            ("ssh -v h1 token", "token", vec![Other]),
            ("ssh -E ~/.ssh/log h1", ".ssh", vec![Other]),
            (
                "ssh -o 'UserKnownHostsFile ~/.bashrc /dev/null' -i ~/.ssh/k h1",
                ".ssh",
                vec![Other],
            ),
            (
                "ssh -o 'UserKnownHostsFile /dev/null' -i ~/.ssh/k h1",
                ".ssh",
                vec![Inspect],
            ),
            (
                "ssh -o 'ConnectTimeout /dev/null' -i ~/.ssh/k h1",
                ".ssh",
                vec![Inspect],
            ),
            ("ssh -p $PORT -i ~/.ssh/k h1 ls", ".ssh", vec![Other]),
            ("ssh $OPTS -i ~/.ssh/k h1 ls", ".ssh", vec![Other]),
            ("ssh -i ~/.ssh/{k} h1", ".ssh", vec![Other]),
            ("ssh -i ~/.ssh/k u1@$IP ls", ".ssh", vec![Other]),
            ("ssh -i ~/.ssh/k -- \"$H\" ls", ".ssh", vec![Other]),
            ("ssh -i ~/.ssh/k h1 'cat $F'", ".ssh", vec![Inspect]),
            (
                "ssh -o PKCS11Provider=/tmp/p.so -i ~/.ssh/k h1",
                ".ssh",
                vec![Other],
            ),
            ("ssh -i ~/.ssh/k -oProxyCommand=x h1", ".ssh", vec![Other]),
            ("ssh -L 8080:h2:80 -i ~/.ssh/k h1", ".ssh", vec![Other]),
            (
                "ssh -o UserKnownHostsFile=/dev/null -i ~/.ssh/k h1",
                ".ssh",
                vec![Inspect],
            ),
            (
                "ssh -o UserKnownHostsFile=~/.ssh/kh -i ~/.ssh/k h1",
                ".ssh",
                vec![Other],
            ),
            (
                "ssh -o GlobalKnownHostsFile=/dev/null -o Port=22 -i ~/.ssh/k h1",
                ".ssh",
                vec![Inspect],
            ),
            ("ssh -oIdentityFile=~/.ssh/k -F cfg h1", ".ssh", vec![Read]),
            ("ssh -vF cfg -i ~/.ssh/k h1", ".ssh", vec![Read]),
            (
                "ssh -o CertificateFile=~/.ssh/k-cert.pub h1",
                ".ssh",
                vec![Inspect],
            ),
            ("ssh -A -i ~/.ssh/k h1", ".ssh", vec![Other]),
            ("ssh -i", "-i", vec![Other]),
            ("ssh -- h1 'cat /var/log/x'", "/var/log", vec![Read]),
            ("ssh token-host ls", "token", vec![Text]),
            ("ssh h1 'echo cat ~/.ssh/k' | sh", ".ssh", vec![Other]),
            ("TOKEN=1 ssh h1", "token", vec![Other]),
            ("timeout 5 ssh -i ~/.ssh/k h1 ls", ".ssh", vec![Inspect]),
            ("ssh h1 < /var/log/x", "/var/log", vec![Other]),
            ("ssh a ssh b ssh c cat /var/log/x", "/var/log", vec![Read]),
            (
                "ssh a ssh b ssh c ssh d cat /var/log/x",
                "/var/log",
                vec![Other],
            ),
        ]);
    }

    #[test]
    fn each_family_lets_its_object_be_only_what_changes_nothing() {
        assert!(allowed(Family::Secret, Text) && allowed(Family::Secret, Inspect));
        assert!(!allowed(Family::Secret, Read) && !allowed(Family::Secret, Other));
        assert!(allowed(Family::Tamper, Read) && allowed(Family::Tamper, Text));
        assert!(!allowed(Family::Tamper, Other));
        assert_eq!(family("sensitive_credential_read"), Some(Family::Secret));
        assert_eq!(family("security_tooling_tamper"), Some(Family::Tamper));
        assert_eq!(family("credential_hunt"), None);
        assert_eq!(family("guard_self_disable"), None);
    }

    #[test]
    fn every_place_of_every_object_of_the_family_must_be_allowed() {
        let secret = Family::Secret;
        let go = |line: &str, family| objects_let_go(line, &line.to_ascii_lowercase(), family);
        assert_eq!(go("ls -la ~/.ssh/", secret), Some(vec![".ssh"]));
        assert_eq!(go("ls ~/.ssh/id_rsa", secret), Some(vec![".ssh", "id_rsa"]));
        assert_eq!(go("cat ~/.ssh/id_rsa", secret), None);
        assert_eq!(go("ls ~/.ssh/ && cat ~/.aws/credentials", secret), None);
        assert_eq!(go("ls -la /opt", secret), None);
        assert_eq!(
            go("tail /var/log/syslog", Family::Tamper),
            Some(vec!["/var/log", "syslog"])
        );
        assert_eq!(go("rm /var/log/syslog", Family::Tamper), None);
        // A family's word the line holds only where no word is.
        assert_eq!(go("ls x # .ssh", secret), None);
    }

    #[test]
    fn the_objects_are_written_neutral_whatever_their_case() {
        assert_eq!(
            masked("cat ~/.SSH/Id_Rsa ~/.ssh", &[".ssh", "id_rsa"]),
            "cat ~/x/x ~/x"
        );
        assert_eq!(
            masked("grep -n chpasswd r.txt", &["chpasswd"]),
            "grep -n x r.txt"
        );
        assert_eq!(masked("ls", &[".ssh"]), "ls");
    }

    #[test]
    fn a_finding_goes_only_when_the_line_judged_again_drops_it_and_nothing_else() {
        let line = "ls -la ~/.ssh/";
        let found = analysis(line, &[("sensitive_credential_read", 50)]);
        let judged = |masked: &str, signals: &[(&str, u32)]| {
            assert_eq!(masked, "ls -la ~/x/");
            analysis(masked, signals)
        };
        assert_eq!(findings_let_go(line, &found, |m| judged(m, &[])), vec![0]);
        assert_eq!(
            findings_let_go(line, &found, |m| judged(m, &[("reverse_shell", 0)])),
            vec![0]
        );
        assert_eq!(
            findings_let_go(line, &found, |m| judged(
                m,
                &[("shell_line_not_literal", 20)]
            )),
            vec![0]
        );
        for still in [
            &[("sensitive_credential_read", 50)][..],
            &[("reverse_shell", 50)],
        ] {
            assert!(findings_let_go(line, &found, |m| judged(m, still)).is_empty());
        }
        let two = analysis(
            line,
            &[("dangerous_command", 10), ("sensitive_credential_read", 50)],
        );
        assert_eq!(
            findings_let_go(line, &two, |m| judged(m, &[("dangerous_command", 10)])),
            vec![1]
        );
        for changed in [&[("dangerous_command", 5)][..], &[]] {
            assert!(findings_let_go(line, &two, |m| judged(m, changed)).is_empty());
        }
    }

    #[test]
    fn a_finding_out_of_the_families_or_uncharged_is_never_let_go() {
        let none = |_: &str| analysis("", &[]);
        let line = "ls -la ~/.ssh/";
        for signals in [
            &[("guard_self_disable", 50)][..],
            &[("sensitive_credential_read", 0)],
        ] {
            assert!(findings_let_go(line, &analysis(line, signals), none).is_empty());
        }
        let tamper = "grep -n chpasswd r.txt";
        let found = analysis(tamper, &[("security_tooling_tamper", 50)]);
        assert_eq!(findings_let_go(tamper, &found, none), vec![0]);
        let read = "cat ~/.ssh/id_rsa";
        let found = analysis(read, &[("sensitive_credential_read", 50)]);
        assert!(findings_let_go(read, &found, none).is_empty());
    }

    #[test]
    fn a_finding_whose_object_the_line_does_not_write_is_kept() {
        let none = |_: &str| analysis("", &[]);
        let line = "ssh h1 'ls -l /etc/shadow'";
        let found = |detail: &str| {
            let mut found = analysis(line, &[("sensitive_credential_read", 50)]);
            found.signals[0].detail = detail.into();
            found
        };
        for (detail, go) in [
            ("reads sensitive credential path: `/etc/SHADOW`", true),
            ("reads sensitive credential path: ``", true),
            ("reads sensitive credential path: `/etc/shadow", true),
            ("reads a credential", true),
            (
                "reads sensitive credential path: `/home/u/p/; ls -l /etc/shadow`",
                false,
            ),
            (
                "reads sensitive credential path: `/home/u/.ssh/id_rsa`",
                false,
            ),
            ("reads sensitive credential path: `shadow file`", true),
        ] {
            let want: Vec<usize> = if go { vec![0] } else { Vec::new() };
            assert_eq!(
                findings_let_go(line, &found(detail), none),
                want,
                "{detail}"
            );
        }
        assert_eq!(quoted_object("a `b` c `d`"), Some("b"));
        assert_eq!(quoted_object("a `b"), None);
        assert_eq!(quoted_object("a b"), None);
    }

    #[test]
    fn a_line_too_long_or_one_that_writes_into_a_socket_keeps_its_findings() {
        let none = |_: &str| analysis("", &[]);
        let base = "ls -la ~/.ssh/";
        let longest = format!("{base}{}", " ".repeat(LONGEST_LINE - base.len()));
        let found = |line: &str| analysis(line, &[("sensitive_credential_read", 50)]);
        assert_eq!(findings_let_go(&longest, &found(&longest), none), vec![0]);
        let longer = format!("{longest} ");
        assert!(findings_let_go(&longer, &found(&longer), none).is_empty());
        for line in ["ls ~/.ssh/ > /dev/tcp/h1/80", "ls ~/.ssh/ > /dev/udp/h1/53"] {
            assert!(
                findings_let_go(line, &found(line), none).is_empty(),
                "{line}"
            );
        }
    }
}
