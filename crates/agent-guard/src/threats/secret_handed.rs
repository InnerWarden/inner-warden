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

#[cfg(test)]
mod tests {
    use super::*;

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
