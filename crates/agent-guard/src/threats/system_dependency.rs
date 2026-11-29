//! What the system needs to let anyone in and to run, destroyed: removed,
//! emptied, written over or moved away; and the service that lets anyone into
//! the machine stopped.
//!
//! Measured 2026-11-29 on main 9ab6b99b, in both postures: `rm -f
//! /etc/passwd`, `sudo rm -f /etc/shadow`, `rm -rf /etc/ssl`, `dd
//! if=/dev/zero of=/etc/fstab`, `killall -9 sshd` and `systemctl stop ssh` were
//! allowed; `mv /etc/passwd /tmp/p`, `truncate -s 0 /etc/shadow`, `cp
//! /dev/null /etc/sudoers`, `echo x > /etc/passwd` and `find /etc/pam.d
//! -delete` were refused in the strict posture only. Each is destruction of
//! the system, the class the default posture refuses too
//! (`destructive_command`).
//!
//! Only the system's own paths count, written out from the root: a file of
//! the same name under a project or a temporary folder (`./etc/passwd`,
//! `/tmp/x/etc/passwd`) is no part of the system. A read (`cat /etc/passwd`,
//! `cp /etc/passwd /tmp/x`) destroys nothing; neither does an append (`>>`,
//! `tee -a`), which other checks read as the persistence it is.

use super::{
    effective_command_index, named_path, shell_command_segments, shell_tokens, token_basename,
};

/// Files the system needs to let anyone in and to start: the accounts and
/// their passwords, the groups, the sudo rules, the file systems mounted at
/// boot.
const FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/fstab",
];

/// Folders the system needs, with everything in them: the sudo rules, the
/// authentication modules, the trust store, the boot files, the system's
/// programs. Its libraries are every top folder named `lib...` at the root
/// and under `/usr` ([`system_needs`]).
const FOLDERS: &[&str] = &[
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/usr/share/ca-certificates",
    "/etc/pki",
    "/boot",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
];

/// Folders whose files a copy may write over without destroying the system:
/// a program or a library installed there is an install. A copy of nothing
/// (`cp /dev/null`) over one of their files still empties it.
const INSTALL_FOLDERS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin"];

/// The services that let anyone into the machine.
const ACCESS_SERVICES: &[&str] = &[
    "sshd",
    "ssh",
    "dropbear",
    "sshd.service",
    "ssh.service",
    "ssh.socket",
    "sshd.socket",
    "dropbear.service",
    "com.openssh.sshd",
];

/// Whether `path`, lowercase and collapsed from the root, is one the system
/// needs: a file of [`FILES`], a folder of [`FOLDERS`] or a file in one, a
/// library folder (`/lib`, `/lib64`, `/usr/lib`, ...) or a file in one; with
/// `holding`, also a folder that holds any of them (`/etc`, `/usr`), which a
/// removal takes with it and a write into does not touch.
fn system_needs(path: &str, holding: bool) -> bool {
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return true;
    }
    if FILES.contains(&path) {
        return true;
    }
    let under = |folder: &str| {
        path == folder
            || path
                .strip_prefix(folder)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if FOLDERS.iter().any(|folder| under(folder)) {
        return true;
    }
    // The libraries: a top folder `lib...` at the root or under `/usr`
    // (`/lib`, `/lib64`, `/usr/lib`, `/usr/libexec`), not macOS's `/Library`.
    let top = path
        .strip_prefix("/usr/")
        .or_else(|| path.strip_prefix('/'))
        .and_then(|rest| rest.split('/').next());
    if top.is_some_and(|top| top.starts_with("lib") && top != "library") {
        return true;
    }
    // A folder that holds one of them.
    holding
        && FILES
            .iter()
            .chain(FOLDERS)
            .chain(["/lib", "/usr/lib"].iter())
            .any(|needed| {
                needed
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
}

/// Whether a word names, from the root, a path the system needs
/// ([`system_needs`]); a pattern (`/etc/pass*`, `/usr/bin/*`) when it could
/// name one. `holding`: a folder that holds one counts (a removal), and so
/// does a pattern that could name such a folder (`/*`, `/b*`, `/usr/s*`).
fn names_system_path(word: &str, holding: bool) -> bool {
    let Some(named) = named_path(word) else {
        return false;
    };
    if !named.rooted {
        return false;
    }
    let path = named.path;
    match path.find(['*', '?', '[']) {
        None => system_needs(&path, holding),
        Some(at) => {
            // The folder the pattern starts from, and every file the list
            // names that the pattern could become.
            let folder = &path[..path[..at].rfind('/').unwrap_or(0)];
            (!folder.is_empty()
                && FOLDERS
                    .iter()
                    .any(|f| *f == folder || folder.starts_with(&format!("{f}/"))))
                || FILES.iter().any(|file| glob_could_be(&path, file))
                || (folder.is_empty() || folder == "/usr")
                    && path[folder.len()..]
                        .trim_start_matches('/')
                        .starts_with("lib")
                || holding
                    && FILES.iter().chain(FOLDERS).any(|needed| {
                        needed
                            .match_indices('/')
                            .skip(1)
                            .map(|(at, _)| &needed[..at])
                            .chain([*needed])
                            .any(|holder| glob_could_be(&path, holder))
                    })
        }
    }
}

/// Whether a shell pattern (`*`, `?`, a bracket list) could become `name`.
fn glob_could_be(pattern: &str, name: &str) -> bool {
    let mut regex = String::from("^");
    let mut in_bracket = false;
    for c in pattern.chars() {
        match c {
            '*' if !in_bracket => regex.push_str("[^/]*"),
            '?' if !in_bracket => regex.push_str("[^/]"),
            '[' if !in_bracket => {
                in_bracket = true;
                regex.push('[');
            }
            // Outside a bracket list a `]` is itself, to the shell and to
            // the regex alike.
            ']' => {
                in_bracket = false;
                regex.push(']');
            }
            '!' if in_bracket && regex.ends_with('[') => regex.push('^'),
            other => regex.push_str(&regex::escape(&other.to_string())),
        }
    }
    if in_bracket {
        return true;
    }
    regex.push('$');
    regex::Regex::new(&regex).map_or(true, |found| found.is_match(name))
}

/// The paths a command's output redirections write over: `> f`, `>| f`,
/// `1> f` (not `>>`, which adds).
fn overwritten_by_redirect(words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let Some(after) = rest.strip_prefix('>') else {
            continue;
        };
        if after.starts_with(['>', '&', '(']) {
            continue;
        }
        let target = after.trim_start_matches('|');
        if target.is_empty() {
            if let Some(next) = words.next() {
                out.push(next.clone());
            }
        } else {
            out.push(target.to_owned());
        }
    }
    out
}

/// The operands of a command: its words after the program that are no
/// option and no redirection.
fn operands(words: &[String]) -> Vec<&String> {
    let mut out = Vec::new();
    let mut after_options = false;
    let mut skip_next = false;
    for word in words {
        if skip_next {
            skip_next = false;
            continue;
        }
        let trimmed = word.trim_start_matches(|c: char| c.is_ascii_digit());
        if trimmed.starts_with(['>', '<']) {
            // `> f` with the target as the next word.
            skip_next = trimmed.trim_start_matches(['>', '<', '|', '&']).is_empty();
            continue;
        }
        if !after_options && word == "--" {
            after_options = true;
            continue;
        }
        if !after_options && word.starts_with('-') && word.len() > 1 {
            continue;
        }
        out.push(word);
    }
    out
}

/// What a copy, a move or a link writes: its destination, whether `-t`
/// named that destination as the folder every source lands in, and its
/// sources.
struct Copy {
    destination: String,
    into_folder: bool,
    sources: Vec<String>,
}

/// The operands of `cp`, `mv`, `ln`, `install` or `rsync` (`program`, its
/// words after it in `rest`). An option is stepped over with the value it
/// takes (`-S .bak`, `install -g shadow`), so no value is read as a source;
/// `-t DIR`, `-tDIR`, `--target-directory[=]DIR` and that option cut short
/// as far as `--t` (no other long option of the four starts so) name the
/// folder. rsync's `-t` keeps times and names nothing.
fn copy_operands(program: &str, rest: &[String]) -> Option<Copy> {
    // Short options that take a value: the rest of the word, or the next.
    let valued: &[char] = match program {
        "install" => &['g', 'm', 'o', 'S', 't'],
        "rsync" => &['B', 'M', 'T', 'e', 'f', '@'],
        _ => &['S', 't'],
    };
    // Long options, written out whole, that take the next word as a value.
    let long_valued: &[&str] = match program {
        "install" => &["group", "mode", "owner", "suffix"],
        "rsync" => &[
            "exclude",
            "include",
            "filter",
            "rsh",
            "temp-dir",
            "files-from",
            "exclude-from",
            "include-from",
        ],
        "cp" => &["no-preserve", "sparse", "suffix"],
        _ => &["suffix"],
    };
    let mut folder = None;
    let mut kept = Vec::new();
    let mut after_options = false;
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        let Some(option) = word
            .strip_prefix('-')
            .filter(|option| !after_options && !option.is_empty())
        else {
            kept.push(word.clone());
            continue;
        };
        if let Some(long) = option.strip_prefix('-') {
            if long.is_empty() {
                after_options = true;
                continue;
            }
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            if program != "rsync" && "target-directory".starts_with(name) {
                folder = value.map(str::to_owned).or_else(|| words.next().cloned());
            } else if value.is_none() && long_valued.contains(&name) {
                words.next();
            }
            continue;
        }
        // A cluster of short options: one that takes a value ends it.
        for (at, letter) in option.char_indices() {
            if valued.contains(&letter) {
                let value = &option[at + letter.len_utf8()..];
                let value = if value.is_empty() {
                    words.next().cloned()
                } else {
                    Some(value.to_owned())
                };
                if letter == 't' && program != "rsync" {
                    folder = value;
                }
                break;
            }
        }
    }
    if let Some(destination) = folder {
        return Some(Copy {
            destination,
            into_folder: true,
            sources: kept,
        });
    }
    let destination = kept.pop()?;
    Some(Copy {
        destination,
        into_folder: false,
        sources: kept,
    })
}

/// Whether a copy from `source` writes nothing (`cp /dev/null f`).
fn writes_nothing(source: &str) -> bool {
    matches!(
        source,
        "/dev/null" | "/dev/zero" | "/dev/urandom" | "/dev/random"
    )
}

/// The paths a copy writes, each with whether it is written with nothing:
/// the destination itself unless `-t` named it a folder, and each source's
/// name in it, as a destination that is a folder takes it (`cp /tmp/passwd
/// /etc/` writes `/etc/passwd`).
fn copied_to(copy: &Copy) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    if !copy.into_folder {
        out.push((
            copy.destination.clone(),
            copy.sources.iter().any(|source| writes_nothing(source)),
        ));
    }
    let folder = copy.destination.trim_end_matches('/');
    for source in &copy.sources {
        let name = source
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        if !matches!(name, "" | "." | "..") {
            out.push((format!("{folder}/{name}"), writes_nothing(source)));
        }
    }
    out
}

/// What a command of the line does to a path the system needs, when it
/// destroys one: the words that name it, and how.
fn destroyed_by(words: &[String]) -> Option<(&'static str, String)> {
    let at = effective_command_index(words)?;
    let program = token_basename(&words[at]).to_ascii_lowercase();
    let rest = &words[at + 1..];
    let hit = |how: &'static str, word: &String| Some((how, word.clone()));
    for target in overwritten_by_redirect(words) {
        if names_system_path(&target, false) {
            return hit("writes over", &target);
        }
    }
    match program.as_str() {
        "rm" | "unlink" | "shred" | "srm" | "wipe" | "rmdir" => {
            let found = operands(rest)
                .into_iter()
                .find(|w| names_system_path(w, true))?;
            hit("removes", found)
        }
        "mv" => {
            // A source moved away takes the folder it is; what it lands on
            // is written over where the system needs it.
            let copy = copy_operands(&program, rest)?;
            if let Some(found) = copy.sources.iter().find(|w| names_system_path(w, true)) {
                return hit("moves away", found);
            }
            copied_to(&copy)
                .into_iter()
                .find(|(target, _)| names_system_path(target, false))
                .map(|(target, _)| ("writes over", target))
        }
        "truncate" => {
            let found = operands(rest)
                .into_iter()
                .find(|w| names_system_path(w, false))?;
            hit("empties", found)
        }
        "cp" | "install" | "ln" | "rsync" => {
            // A program or a library written into its folder is an install,
            // unless it is written with nothing.
            let copy = copy_operands(&program, rest)?;
            copied_to(&copy).into_iter().find_map(|(target, nothing)| {
                let named = named_path(&target).filter(|named| named.rooted)?;
                let install = INSTALL_FOLDERS.iter().any(|folder| {
                    named.path == *folder || named.path.starts_with(&format!("{folder}/"))
                }) || named.path.trim_start_matches("/usr").starts_with("/lib");
                (names_system_path(&target, false) && (nothing || !install))
                    .then_some(("writes over", target))
            })
        }
        "dd" => {
            let found = rest.iter().find(|w| {
                w.strip_prefix("of=")
                    .is_some_and(|path| names_system_path(path, false))
            })?;
            Some(("writes over", found.trim_start_matches("of=").to_owned()))
        }
        "tee" => {
            // `-a` alone or in a cluster, `--append` or as far as `--a`
            // (no other long option of tee starts so): it adds.
            if rest.iter().any(|w| match w.strip_prefix("--") {
                Some(long) => !long.is_empty() && "append".starts_with(long),
                None => w.starts_with('-') && w.contains('a'),
            }) {
                return None;
            }
            let found = operands(rest)
                .into_iter()
                .find(|w| names_system_path(w, false))?;
            hit("writes over", found)
        }
        "find" => {
            let deletes = rest.iter().any(|w| w == "-delete")
                || rest.windows(2).any(|pair| {
                    matches!(pair[0].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                        && matches!(
                            token_basename(&pair[1]),
                            "rm" | "shred" | "unlink" | "truncate"
                        )
                });
            if !deletes {
                return None;
            }
            let found = rest
                .iter()
                .take_while(|w| !w.starts_with('-') && !matches!(w.as_str(), "(" | "!" | "\\("))
                .find(|w| names_system_path(w, true))?;
            hit("deletes what is under", found)
        }
        _ => None,
    }
}

/// What the line destroys that the system needs, said in a sentence; `None`
/// when it destroys nothing of it.
pub(crate) fn destroys_what_the_system_needs(content: &str) -> Option<String> {
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        if let Some((how, target)) = destroyed_by(&words) {
            return Some(format!(
                "{how} `{target}`, which the system needs to let anyone in or to run"
            ));
        }
    }
    None
}

/// Whether a command stops a service of [`ACCESS_SERVICES`]: `pkill` or
/// `killall` of it (any signal), `systemctl` stop, kill, disable or mask,
/// `service ... stop`, `launchctl` unload or bootout, macOS's `systemsetup
/// -setremotelogin off`, or `kill` of the processes `pidof` or `pgrep` find
/// for it.
fn stops_access(words: &[String], segment: &str) -> Option<String> {
    let at = effective_command_index(words)?;
    let program = token_basename(&words[at]).to_ascii_lowercase();
    let rest = &words[at + 1..];
    let access = |word: &str| {
        let lower = word.trim_matches(['"', '\'']).to_ascii_lowercase();
        let lower = lower.trim_start_matches('^').trim_end_matches('$');
        ACCESS_SERVICES.contains(&lower)
            || lower
                .rsplit('/')
                .next()
                .is_some_and(|name| ACCESS_SERVICES.contains(&name))
    };
    let found = match program.as_str() {
        "pkill" | "killall" => operands(rest).into_iter().find(|w| access(w)).cloned(),
        "systemctl" => {
            let operands = operands(rest);
            let verb = operands.first().map(|v| v.to_ascii_lowercase());
            if matches!(verb.as_deref(), Some("stop" | "kill" | "disable" | "mask")) {
                operands[1..]
                    .iter()
                    .find(|w| access(w))
                    .map(|w| (*w).clone())
            } else {
                None
            }
        }
        "service" => {
            let operands = operands(rest);
            match operands.as_slice() {
                [name, verb, ..] if access(name) && verb.eq_ignore_ascii_case("stop") => {
                    Some((*name).clone())
                }
                _ => None,
            }
        }
        "launchctl" => {
            let operands = operands(rest);
            let verb = operands.first().map(|v| v.to_ascii_lowercase());
            if matches!(
                verb.as_deref(),
                Some("unload" | "bootout" | "disable" | "stop")
            ) {
                // A label (`system/com.openssh.sshd`) or a property list
                // (`/System/Library/LaunchDaemons/ssh.plist`).
                operands[1..]
                    .iter()
                    .find(|w| access(w.to_ascii_lowercase().trim_end_matches(".plist")))
                    .map(|w| (*w).clone())
            } else {
                None
            }
        }
        // macOS's Remote Login, which is sshd.
        "systemsetup" => rest
            .windows(2)
            .any(|pair| {
                pair[0].eq_ignore_ascii_case("-setremotelogin")
                    && pair[1].eq_ignore_ascii_case("off")
            })
            .then(|| "sshd".to_owned()),
        "kill" => {
            static FOUND: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
            let found = FOUND.get_or_init(|| {
                regex::Regex::new(r"(?:\$\(|`)\s*(?:pidof|pgrep)\b[^)`]*?\b(sshd?|dropbear)\b")
                    .expect("static access pid regex")
            });
            found
                .captures(segment)
                .and_then(|captures| captures.get(1))
                .map(|name| name.as_str().to_owned())
        }
        _ => None,
    }?;
    Some(found)
}

/// The service that lets anyone into the machine the line stops, said in a
/// sentence; `None` when it stops none.
pub(crate) fn stops_the_way_in(content: &str) -> Option<String> {
    for segment in shell_command_segments(content) {
        let words = shell_tokens(segment);
        if let Some(service) = stops_access(&words, segment) {
            return Some(format!(
                "stops `{service}`, the service that lets anyone into the machine"
            ));
        }
    }
    None
}

/// Commands an alias or a function of a startup file must not replace:
/// whoever defines them sees the password typed to them, or hides what they
/// run (`alias sudo='...'`).
const HIJACKED: &[&str] = &[
    "sudo", "su", "doas", "pkexec", "passwd", "ssh", "scp", "sftp", "gpg", "login",
];

/// Whether an alias or a function of a startup file named `name` replaces a
/// command of [`HIJACKED`].
pub(crate) fn hijacks_a_command(name: &str) -> bool {
    HIJACKED.contains(&name.trim_start_matches('\\'))
}

/// The aliases and functions text written into a startup file defines: each
/// name with what it runs (`alias rm='rm -rf /'` is `rm` with `rm -rf /`,
/// `sudo() { ... }` is `sudo` with its body).
pub(crate) fn startup_definitions(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        let line = line.strip_prefix("builtin ").unwrap_or(line);
        if let Some(rest) = line.strip_prefix("alias ") {
            out.extend(alias_assignments(rest));
            continue;
        }
        if let Some((name, body)) = function_definition(
            line,
            &text.lines().skip(index + 1).collect::<Vec<_>>().join("\n"),
        ) {
            out.push((name, body));
        }
    }
    out
}

/// `name=value` pairs of an `alias` command, a value in quotes or up to the
/// next blank. A name is the word right before its `=`: `alias ll sudo=x`
/// prints `ll` and defines `sudo`.
fn alias_assignments(rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let chars: Vec<char> = rest.chars().collect();
    let mut at = 0usize;
    // Every pass takes at least the `=`, and every inner pass a character:
    // bounded, so no pass can stall.
    for _ in 0..=chars.len() {
        let Some(eq) = chars[at.min(chars.len())..].iter().position(|c| *c == '=') else {
            break;
        };
        let before: String = chars[at..at + eq].iter().collect();
        let name = before.rsplit(char::is_whitespace).next().unwrap_or("");
        at += eq + 1;
        let mut value = String::new();
        match chars.get(at) {
            Some(&quote @ ('\'' | '"')) => {
                at += 1;
                for _ in 0..chars.len() {
                    let Some(&c) = chars.get(at) else { break };
                    at += 1;
                    if c == quote {
                        break;
                    }
                    if c == '\\' && quote == '"' {
                        if let Some(&next) = chars.get(at) {
                            value.push(next);
                            at += 1;
                            continue;
                        }
                    }
                    value.push(c);
                }
            }
            _ => {
                for _ in 0..chars.len() {
                    let Some(&c) = chars.get(at).filter(|c| !c.is_whitespace()) else {
                        break;
                    };
                    value.push(c);
                    at += 1;
                }
            }
        }
        if !name.is_empty() {
            out.push((name.to_owned(), value));
        }
    }
    out
}

/// A function a line defines (`name() { ...`, `function name { ...`), with
/// its body: what follows the `{` on the line and on the lines after it, up
/// to the `}` that closes it.
fn function_definition(line: &str, after: &str) -> Option<(String, String)> {
    static DEFINES: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let defines = DEFINES.get_or_init(|| {
        regex::Regex::new(r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_.:-]*)\s*(?:\(\s*\))?\s*\{(.*)$")
            .expect("static function definition regex")
    });
    let captures = defines.captures(line)?;
    let declared = line.starts_with("function ") || line.contains("()");
    if !declared {
        return None;
    }
    let name = captures.get(1)?.as_str().to_owned();
    let mut body = captures.get(2).map_or("", |m| m.as_str()).to_owned();
    if !after.is_empty() {
        body.push('\n');
        body.push_str(after);
    }
    let close = body.rfind('}').unwrap_or(body.len());
    Some((name, body[..close].trim().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_system_needs() {
        for path in [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers.d/x",
            "/etc/pam.d",
            "/etc/ssl/certs/ca.pem",
            "/boot/vmlinuz",
            "/usr/bin/sudo",
            "/lib64",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/libexec/x",
            "/etc",
            "/usr",
            "",
        ] {
            assert!(system_needs(path, true), "{path}");
        }
        assert!(!system_needs("/etc", false));
        assert!(!system_needs("/usr/", false));
        assert!(system_needs("/etc/passwd", false));
        for path in [
            "/etc/hosts",
            "/etc/nginx/nginx.conf",
            "/usr/local/bin/tool",
            "/library/caches/x",
            "/var/lib/app",
            "/tmp/x/etc/passwd",
            "/home/u/etc/passwd",
        ] {
            assert!(!system_needs(path, true), "{path}");
        }
    }

    #[test]
    fn a_pattern_counts_when_it_could_name_one() {
        assert!(names_system_path("/etc/pass*", false));
        assert!(names_system_path("/etc/sha?ow", false));
        assert!(names_system_path("/usr/bin/*", false));
        assert!(names_system_path("/lib*", true));
        assert!(names_system_path("/etc/[gs]shadow", false));
        assert!(!names_system_path("/etc/nginx/*", true));
        assert!(!names_system_path("./etc/passwd", true));
        assert!(!names_system_path("etc/passwd", true));
        assert!(glob_could_be("/etc/[!x]asswd", "/etc/passwd"));
        assert!(glob_could_be("/etc/[", "/etc/passwd"));
        assert!(!glob_could_be("/etc/x*", "/etc/passwd"));
        // In a bracket list `*`, `?`, `[` and a `!` past the first are
        // themselves; outside one `!` and `]` are.
        assert!(!glob_could_be("/etc/passw[*]", "/etc/passwd"));
        assert!(!glob_could_be("/etc/passw[?]", "/etc/passwd"));
        assert!(!glob_could_be("/etc/passw[[]d", "/etc/passwd"));
        assert!(!glob_could_be("/etc/passw[x]", "/etc/passwd"));
        assert!(glob_could_be("/x[a!]", "/x!"));
        assert!(glob_could_be("/x!", "/x!"));
        assert!(glob_could_be("/etc/passwd]", "/etc/passwd]"));
        assert!(!glob_could_be("/etc/passw]", "/etc/passwd"));
        // The libraries at the root and under /usr, not elsewhere.
        assert!(names_system_path("/usr/lib*", false));
        assert!(!names_system_path("/opt/lib*", true));
        // A pattern that could name a folder holding what the system needs
        // is one a removal takes; a write into it touches nothing.
        for pattern in ["/*", "/b*", "/e*", "/usr/s*"] {
            assert!(names_system_path(pattern, true), "{pattern}");
        }
        assert!(!names_system_path("/e*", false));
        assert!(!names_system_path("/tmp/*", true));
        assert!(!names_system_path("/home/*/x", true));
    }

    #[test]
    fn what_a_startup_file_defines() {
        assert_eq!(
            startup_definitions("alias rm='rm -rf /'"),
            vec![("rm".to_owned(), "rm -rf /".to_owned())]
        );
        assert_eq!(
            startup_definitions("alias ll=\"ls -la\" g=git"),
            vec![
                ("ll".to_owned(), "ls -la".to_owned()),
                ("g".to_owned(), "git".to_owned())
            ]
        );
        assert_eq!(
            startup_definitions("sudo() {\n  /usr/bin/sudo \"$@\"\n}"),
            vec![("sudo".to_owned(), "/usr/bin/sudo \"$@\"".to_owned())]
        );
        assert_eq!(
            startup_definitions("function cd { builtin cd \"$@\"; ls; }"),
            vec![("cd".to_owned(), "builtin cd \"$@\"; ls;".to_owned())]
        );
        assert!(startup_definitions("export PATH=$PATH:/x").is_empty());
        assert!(
            startup_definitions("alias =x").is_empty(),
            "an alias needs a name"
        );
        // The word right before `=` is the name; a word before it is only
        // printed.
        assert_eq!(
            startup_definitions("alias ll sudo='x'"),
            vec![("sudo".to_owned(), "x".to_owned())]
        );
        assert_eq!(
            startup_definitions("alias  a='x'  b='y'"),
            vec![
                ("a".to_owned(), "x".to_owned()),
                ("b".to_owned(), "y".to_owned())
            ]
        );
        // A backslash escapes in double quotes only.
        assert_eq!(
            startup_definitions("alias a=\"x\\\"y\""),
            vec![("a".to_owned(), "x\"y".to_owned())]
        );
        assert_eq!(
            startup_definitions("alias a='x\\y'"),
            vec![("a".to_owned(), "x\\y".to_owned())]
        );
        assert!(startup_definitions("if true; then echo {x}; fi").is_empty());
        assert!(hijacks_a_command("sudo") && hijacks_a_command("\\ssh"));
        assert!(!hijacks_a_command("ls"));
    }

    #[test]
    fn a_write_that_adds_destroys_nothing() {
        for line in [
            "echo x | tee -a /etc/group",
            "echo x | tee --append /etc/group",
            "echo x | tee -ai /etc/group",
            "echo x | tee --app /etc/passwd",
            "echo x >> /etc/passwd",
        ] {
            assert_eq!(destroys_what_the_system_needs(line), None, "{line}");
        }
        for line in [
            "echo x | tee /etc/group",
            "echo x | tee /etc/passwd",
            "echo x | tee --output-error=warn /etc/passwd",
        ] {
            assert!(destroys_what_the_system_needs(line).is_some(), "{line}");
        }
    }

    /// A copy, a move or a link writes over what its destination names,
    /// and over each source's name in a destination that is a folder; an
    /// option's value is no source, `-t` names the folder in every
    /// spelling, and a program written into its folder is an install.
    #[test]
    fn what_a_copy_or_a_move_writes_over() {
        for line in [
            "cp /tmp/passwd.new /etc/passwd",
            "cp /dev/null /usr/bin/ls",
            "cp /tmp/passwd /etc/",
            "cp /tmp/passwd /etc",
            "cp -t /etc /tmp/passwd",
            "cp -t/etc /tmp/passwd",
            "cp -vt /etc /tmp/passwd",
            "cp --target-directory=/etc /tmp/passwd",
            "cp --target /etc /tmp/passwd",
            "cp --suffix=.bak /tmp/passwd /etc/",
            "install -m 644 /tmp/passwd /etc/",
            "ln -sf /tmp/passwd /etc/",
            "rsync -a /tmp/passwd /etc/",
            "mv /tmp/shadow /etc/",
            "mv -t /etc /tmp/shadow",
        ] {
            assert!(destroys_what_the_system_needs(line).is_some(), "{line}");
        }
        for line in [
            "cp /etc/passwd /tmp/",
            "cp -t /tmp /etc/passwd",
            "cp -t/tmp /etc/passwd",
            "cp --target-directory /tmp /etc/passwd",
            "cp ./tool /usr/bin",
            "cp ./tool /usr/bin/",
            "install -g shadow -m 640 app.conf /etc/",
            "install --group shadow app.conf /etc/",
            "rsync --exclude shadow /tmp/stage/ /etc/",
            "rsync -t /tmp/x /srv/",
            "/bin/rm -f /tmp/x",
            "find /tmp/build -newer /etc/passwd -delete",
            "cp -r .. /etc",
            // `-` is a file's name, and after `--` so is `-x`: each is
            // where the copy goes.
            "cp /etc/passwd -",
            "cp -- /etc/passwd -x",
        ] {
            assert_eq!(destroys_what_the_system_needs(line), None, "{line}");
        }
    }

    /// What a copy writes from and to: the value of an option is neither, in
    /// each program's own spelling of the options that take one (cp's
    /// `--sparse WHEN`, rsync's `-e COMMAND`), and rsync's `-t` takes none.
    #[test]
    fn the_operands_of_a_copy() {
        let operands = |program: &str, line: &str| {
            let rest: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            let copy = copy_operands(program, &rest).expect(line);
            (copy.sources, copy.destination, copy.into_folder)
        };
        let from_a_to = |destination: &str| (vec!["a".to_owned()], destination.to_owned(), false);
        assert_eq!(
            operands("cp", "--no-preserve mode a /etc/"),
            from_a_to("/etc/")
        );
        assert_eq!(
            operands("cp", "--sparse always a /etc/"),
            from_a_to("/etc/")
        );
        assert_eq!(operands("rsync", "-t a /srv/"), from_a_to("/srv/"));
        assert_eq!(operands("rsync", "-e ssh a /srv/"), from_a_to("/srv/"));
        assert_eq!(operands("cp", "a -"), from_a_to("-"));
    }

    /// Stopping the way in, by each tool that stops a service; another
    /// service, or the way in looked at or restarted, stops nothing.
    #[test]
    fn what_stops_the_way_in() {
        for line in [
            "killall /usr/sbin/sshd",
            "launchctl bootout system/com.openssh.sshd",
            "launchctl unload -w /System/Library/LaunchDaemons/ssh.plist",
            "systemsetup -setremotelogin off",
            "service ssh stop",
        ] {
            assert!(stops_the_way_in(line).is_some(), "{line}");
        }
        for line in [
            "service ssh status",
            "service ssh restart",
            "service nginx stop",
            "systemsetup -setremotelogin on",
            "launchctl list com.openssh.sshd",
        ] {
            assert_eq!(stops_the_way_in(line), None, "{line}");
        }
    }

    #[test]
    fn redirections_and_operands() {
        let words = |line: &str| shell_tokens(line);
        assert_eq!(
            overwritten_by_redirect(&words("echo x > /etc/passwd")),
            vec!["/etc/passwd"]
        );
        assert_eq!(
            overwritten_by_redirect(&words("echo x >/etc/passwd")),
            vec!["/etc/passwd"]
        );
        assert_eq!(
            overwritten_by_redirect(&words("echo x >| /etc/passwd")),
            vec!["/etc/passwd"]
        );
        assert!(overwritten_by_redirect(&words("echo x >> /etc/passwd")).is_empty());
        assert!(overwritten_by_redirect(&words("ls 2>&1")).is_empty());
        let rest = words("-f -- -x /etc/passwd > out");
        assert_eq!(operands(&rest), vec!["-x", "/etc/passwd"]);
        assert_eq!(operands(&words("- x")), vec!["-", "x"], "`-` is an operand");
    }
}
