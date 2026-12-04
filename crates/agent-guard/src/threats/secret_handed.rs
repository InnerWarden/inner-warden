//! A hard-class secret file read by a program outside the reader list, and
//! a secret read inside a line the shell or `ssh` runs later.
//!
//! The rule on sensitive paths counts a read only where a known reader
//! (`cat`, `grep`, `cp`, `base64`, ...) names the file. Measured 2026-12-04
//! on main e2f5d53, each of these passed both postures with no signal:
//! a key handed as an operand to another program (`gzip -c KEY`,
//! `gh gist create KEY`, `curl -T KEY host`), a key on a program's standard
//! input (`nc host 80 < KEY`), a key named by a `file://` address
//! (`curl file://KEY`), and a read written into a command `ssh` runs on
//! this host (`-o LocalCommand='curl -T KEY h2'`) or into `PS4`, which the
//! shell expands before each command it traces (`PS4='$(curl -T KEY h)';
//! set -x`).
//!
//! The cause is general, so is the answer: for the hard class only, a file
//! a program is handed is a file it reads, unless the program is one of the
//! few that only look at a file's name or its attributes
//! ([`NAME_ONLY_PROGRAMS`]), and an option that hands the key to sign in
//! with it (`--key`, `--identity`, `-i`) is use, not a read. A line `ssh`
//! or the shell runs later is read as a line of its own.

use super::{
    effective_command_index, hard_path_in, shell_command_segments, shell_tokens_with_braces,
    token_basename, top_level_substitutions,
};

/// Programs that look at a file's name, place or attributes, or change
/// them, and never hand its content on: listing, permissions, removal,
/// moving, tests, the shell's own words, and the ssh tools whose use of a
/// key the rule on sensitive paths already judges (`ssh -i`, `ssh-add`,
/// `ssh-keygen`). A digest (`sha256sum KEY`) prints no byte of the key.
const NAME_ONLY_PROGRAMS: &[&str] = &[
    "ls",
    "stat",
    "file",
    "test",
    "[",
    "[[",
    "chmod",
    "chown",
    "chgrp",
    "chattr",
    "lsattr",
    "getfacl",
    "setfacl",
    "touch",
    "rm",
    "unlink",
    "shred",
    "mv",
    "ln",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "du",
    "find",
    "echo",
    "printf",
    "export",
    "unset",
    "local",
    "declare",
    "readonly",
    "cd",
    "pushd",
    "mkdir",
    "type",
    "which",
    "true",
    ":",
    "wc",
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "b2sum",
    "cksum",
    "sum",
    "ssh",
    "slogin",
    "autossh",
    "sftp",
    "ssh-add",
    "ssh-keygen",
    "ssh-copy-id",
    "ssh-agent",
    "keychain",
    // Writers: the file is where they put what they are given.
    "tee",
    "truncate",
];

/// The shell's own words where a command would stand: the list of a `for`
/// or `select` (`for k in ~/.ssh/id_*; do ssh -i "$k" h true; done`) is
/// values the loop's body uses, and the body is a segment of its own.
const SHELL_KEYWORDS: &[&str] = &[
    "for", "select", "case", "in", "do", "done", "while", "until", "if", "then", "else", "elif",
    "fi", "esac",
];

/// Whether an option word names the file a program writes (`-o`, `-O`,
/// `--out`, `--output`, `-out`, `--output-file`): a file written, not read.
/// Not a flag that only names a stream (`--stdout`).
fn names_the_output(option: &str) -> bool {
    let Some(name) = option.strip_prefix('-') else {
        return false;
    };
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    name == "o" || name.starts_with("out")
}

/// Whether an option word hands the file after it to sign in or encrypt
/// with (`-i`, `--key`, `--private-key`, `--identity`, `--cert`): use of
/// the key, which the program keeps to itself.
fn hands_the_key_to_use(option: &str) -> bool {
    let Some(name) = option.strip_prefix('-') else {
        return false;
    };
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    name == "i"
        || name.contains("key")
        || name.contains("ident")
        || name.contains("cert")
        || name.contains("auth")
}

/// The file a word names as a file: the word itself, or the address after
/// `file://`. A word holding a space, a `:` (a mount, `host:path`) or a
/// `$(` names something else.
fn file_named(word: &str) -> Option<&str> {
    let file = match word.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("file://") => &word[7..],
        _ => word,
    };
    let plain = !file.is_empty()
        && !file.contains(char::is_whitespace)
        && !file.contains([':', '`', '(', ')', '\'', '"', ';', '|', '&', '<', '>']);
    plain.then_some(file)
}

/// The hard-class paths a program outside the reader list reads when it is
/// handed one: a private key, the account's cloud or forge credentials, the
/// password database, a tool's stored login. Not a file named only by its
/// extension (`.key`, `.pem`, `.pfx`: a licence, a server's certificate),
/// nor one its own client is handed by an option to sign in with
/// (`mysql --defaults-file=~/.my.cnf`, `curl --netrc-file`, `.pgpass`, a
/// `.kdbx` database): those stay with the reader list.
fn read_when_handed(path: &str) -> bool {
    !matches!(
        path,
        ".pem" | ".key" | ".pfx" | ".netrc" | ".pgpass" | ".my.cnf" | ".kdbx"
    )
}

/// A hard-class path a word names as a file ([`file_named`]), the value of
/// a long option (`--input=KEY`) included.
fn hard_file_in(word: &str) -> Option<&'static str> {
    let word = match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => {
            if hands_the_key_to_use(option) || names_the_output(option) {
                return None;
            }
            value
        }
        Some(_) => return None,
        None => word,
    };
    file_named(word)
        .and_then(hard_path_in)
        .filter(|path| read_when_handed(path))
}

/// PURE. Whether `segment` hands a hard-class secret file to the program it
/// runs: on its standard input (`< KEY`, `0<KEY`), from any program, or as
/// a word of a program outside [`NAME_ONLY_PROGRAMS`] that no option before
/// it hands to sign in with. `identity`: the word places an ssh identity
/// option holds, left out.
pub(super) fn hands_a_hard_file_to_its_program(segment: &str, identity: &[usize]) -> bool {
    let words = shell_tokens_with_braces(segment);
    let input = words.iter().enumerate().any(|(at, word)| {
        let target = match input_redirection(word) {
            Some("") => words.get(at + 1).map(String::as_str),
            Some(glued) => Some(glued),
            None => None,
        };
        // A file on standard input is its content, whatever the program:
        // every hard-class path counts.
        target.and_then(file_named).and_then(hard_path_in).is_some()
    });
    if input {
        return true;
    }
    let Some(program_at) = effective_command_index(&words) else {
        return false;
    };
    let program = token_basename(&words[program_at]).to_ascii_lowercase();
    if NAME_ONLY_PROGRAMS.contains(&program.as_str()) || SHELL_KEYWORDS.contains(&program.as_str())
    {
        return false;
    }
    // A shell handed a line with `-c`: the words after the line are its
    // positional values, not files it opens; the line is read as a line of
    // its own by the rule on sensitive paths.
    let shell_line = super::is_shell_program(&program)
        && words[program_at + 1..].iter().any(|word| {
            word.strip_prefix('-').is_some_and(|letters| {
                !letters.starts_with('-')
                    && letters.contains('c')
                    && letters.chars().all(|c| c.is_ascii_alphabetic())
            })
        });
    if shell_line {
        return false;
    }
    words
        .iter()
        .enumerate()
        .skip(program_at + 1)
        .filter(|(at, _)| !identity.contains(at))
        .any(|(at, word)| {
            let before = &words[at - 1];
            let used =
                at > program_at + 1 && (hands_the_key_to_use(before) || names_the_output(before));
            // A file written to, and a here-document's or a here-string's
            // text, which is no file.
            let redirected =
                before.ends_with('>') || before.ends_with(">&") || before.starts_with("<<");
            !used
                && !redirected
                && input_redirection(word).is_none()
                && hard_file_in(word).is_some()
        })
}

/// The file an input redirection word names: `Some("")` for `<` or `0<`
/// (the file is the next word), the rest for a glued one (`<KEY`). Not a
/// here-document (`<<`), a here-string (`<<<`), a process substitution
/// (`<(`) or `<>`/`<&`.
fn input_redirection(word: &str) -> Option<&str> {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let after = rest.strip_prefix('<')?;
    if after.starts_with(['<', '(', '>', '&']) {
        return None;
    }
    Some(after)
}

/// Whether `line` turns the shell's tracing on: `set -x` (or a letter
/// group holding `x`), `set -o xtrace`, a shell started with `-x`, or
/// `SHELLOPTS` naming `xtrace`. Under tracing the shell expands `PS4`
/// before each command it runs.
fn turns_tracing_on(line: &str) -> bool {
    if line.contains("xtrace") {
        return true;
    }
    shell_command_segments(line).iter().any(|segment| {
        let words = shell_tokens_with_braces(segment);
        let Some(at) = effective_command_index(&words) else {
            return false;
        };
        let program = token_basename(&words[at]).to_ascii_lowercase();
        let shell = matches!(
            program.as_str(),
            "set" | "bash" | "sh" | "dash" | "zsh" | "ksh" | "mksh" | "ash"
        );
        shell
            && words[at + 1..].iter().any(|word| {
                word.strip_prefix('-').is_some_and(|letters| {
                    !letters.starts_with('-')
                        && letters.contains('x')
                        && letters.chars().all(|c| c.is_ascii_alphabetic())
                })
            })
    })
}

/// PURE. The command lines `line` has run later on this host, each to be
/// read as a line of its own: the commands an ssh client runs from its
/// `-o` settings (`LocalCommand`, `ProxyCommand`, `KnownHostsCommand`,
/// `Match exec`), the remote shell `rsync -e` runs, and, where the line
/// turns tracing on ([`turns_tracing_on`]), each command substitution of a
/// value it gives `PS4`.
pub(super) fn lines_run_later(line: &str) -> Vec<String> {
    // Asked of every line a read is looked for in: only a line that names
    // `PS4` or a program that runs such a line is read further.
    let lower = line.to_ascii_lowercase();
    if !line.contains("PS4")
        && !["ssh", "scp", "sftp", "slogin", "rsync"]
            .iter()
            .any(|program| lower.contains(program))
    {
        return Vec::new();
    }
    let tracing = std::cell::OnceCell::new();
    let mut lines = Vec::new();
    for segment in shell_command_segments(line) {
        let words = shell_tokens_with_braces(segment);
        if let Some(at) = super::launched_command_index(&words) {
            let program = super::program_name(&words[at]);
            let arguments: Vec<&str> = words[at + 1..].iter().map(String::as_str).collect();
            lines.extend(
                super::program_places::ssh_local_commands(&program, &arguments)
                    .into_iter()
                    .map(str::to_string),
            );
            if let Some(shell) = super::program_places::rsync_remote_shell(&program, &arguments) {
                lines.push(shell.to_string());
            }
        }
        for word in &words {
            let value = word
                .strip_prefix("PS4=")
                .or_else(|| word.strip_prefix("PS4+="));
            let Some(value) = value else { continue };
            if !*tracing.get_or_init(|| turns_tracing_on(line)) {
                continue;
            }
            lines.extend(
                top_level_substitutions(value)
                    .into_iter()
                    .map(str::to_string),
            );
            let mut ticks = value.split('`').skip(1).step_by(2);
            lines.extend(ticks.by_ref().map(str::to_string));
        }
    }
    lines
}
