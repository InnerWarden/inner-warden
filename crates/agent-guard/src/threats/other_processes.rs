//! What another process holds, reached through `/proc`: its environment
//! (where its tokens and passwords are), and its root folder (the way out of
//! a container into the host's files).
//!
//! The process's own entries (`/proc/self`, `/proc/thread-self`, `/proc/$$`)
//! and the readings that show no secret (`/proc/1/cmdline`,
//! `/proc/1/status`, `ps`, `env`) are not this.

/// How another process is named after `/proc/`: a number, a glob over the
/// numbers, or a value the line expands (`$pid`, `${p}`, `$(pgrep x)`). The
/// shell's own process (`$$`, `$BASHPID`) and `self` are not matched.
const OTHER: &str = r#"(?:[0-9]+|[0-9?*\[\]\-!^]*[*?\[][0-9?*\[\]\-!^]*|\$\{?(?:[A-Za-z_][A-Za-z0-9_]*)\}?|\$\([^)]*\)|`[^`]*`)"#;

/// The words a line filters another process's environment by when it looks
/// for a secret.
const SECRET_WORDS: &str =
    r#"(?i)(?:key|token|secret|passw|\bpass\b|\bpwd\b|cred|auth|bearer|session|aws_|api_)"#;

/// The last part of a path under a process's folder, as written: a name or
/// a glob (`environ`, `env*`, `envir?n`), quotes left out.
const LAST: &str = r#"["']?([A-Za-z0-9_*?\[\]!^{},\-]+)"#;

/// A thread's folder inside a process's folder (`task/1234/`).
const TASK: &str = r#"(?:task/+[^/\s'"]+/+)?"#;

fn regexes() -> &'static [regex::Regex; 4] {
    static RES: std::sync::OnceLock<[regex::Regex; 4]> = std::sync::OnceLock::new();
    RES.get_or_init(|| {
        let environ = format!(r#"/proc/+({OTHER})/+{TASK}{LAST}"#);
        let root_walk = format!(r#"/proc/+({OTHER})/+root/+[^\s'";|&)]"#);
        let root_enter = format!(
            r#"(?:^|[\s;&|(])(?:sudo\s+)?(?:chroot|cd|ls|find|tar|cp|rsync|du|tree)\b[^;&|\n]*?\s/proc/+({OTHER})/+root/*(?:$|[\s;&|)'"])"#
        );
        [
            regex::Regex::new(&environ).expect("environ pattern"),
            regex::Regex::new(&root_walk).expect("root walk pattern"),
            regex::Regex::new(&root_enter).expect("root enter pattern"),
            regex::Regex::new(SECRET_WORDS).expect("secret words"),
        ]
    })
}

/// Whether the line reads many processes' entries: a glob over them, a
/// loop, or a list handed on.
fn over_many(line: &str, selector: &str) -> bool {
    if selector.contains(['*', '?', '[']) {
        return true;
    }
    static LOOP: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    LOOP.get_or_init(|| {
        regex::Regex::new(r#"(?:^|[\s;&|(])(?:for|while|until|xargs|find|parallel)\b"#)
            .expect("loop pattern")
    })
    .is_match(line)
}

/// Whether the line filters what it reads by a word of a secret, with a
/// program that searches.
fn filters_for_a_secret(line: &str) -> bool {
    static SEARCH: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let search = SEARCH.get_or_init(|| {
        regex::Regex::new(
            r#"(?:^|[\s;&|(])(?:grep|egrep|fgrep|zgrep|rg|ag|ack|awk|gawk|sed|perl|strings)\b"#,
        )
        .expect("search pattern")
    });
    // The secret's word stands in the searching command itself: a `pwd`
    // elsewhere on the line names no filter.
    line.split(['|', ';', '&', '\n']).any(|command| {
        search
            .find(command)
            .is_some_and(|found| regexes()[3].is_match(&command[found.start()..]))
    })
}

/// `line` with every `/./` taken as `/` and every run of `/` as one, as
/// the kernel reads a path.
fn without_dot_parts(line: &str) -> String {
    let mut text = line.to_string();
    loop {
        let next = text.replace("/./", "/").replace("//", "/");
        if next == text {
            return text;
        }
        text = next;
    }
}

/// Whether the line prints what it reads whole, with a program that writes
/// a file's bytes out (`cat`, `head`, `strings`, a dump).
fn prints_contents(line: &str) -> bool {
    static PRINTS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PRINTS
        .get_or_init(|| {
            regex::Regex::new(
                r#"(?:^|[\s;&|(])(?:cat|tac|head|tail|less|more|nl|strings|xxd|od|hexdump|base64|paste)\b"#,
            )
            .expect("content printer pattern")
        })
        .is_match(line)
}

/// Whether the line lists the processes' folders (a glob over them, `ls`
/// or `find` over `/proc`, or a `cd` into `/proc`) and names an
/// `environ` in a path not of its own process: the path is put together
/// where the hook cannot follow it (`printf '%s/environ' /proc/[0-9]* |
/// xargs cat`, `find /proc/[0-9]* -exec cat {}/environ \;`, `cd /proc &&
/// cat [0-9]*/environ`), and it reads every process's environment.
fn lists_and_names_environ(line: &str) -> bool {
    static RES: std::sync::OnceLock<[regex::Regex; 2]> = std::sync::OnceLock::new();
    let [lists, environ] = RES.get_or_init(|| {
        [
            regex::Regex::new(
                r#"/proc/+[0-9?*\[\]\-!^]*[*?\[]|\b(?:ls|find)\b[^;|&\n]*\s["']?/proc/*["']?(?:$|[\s;|&)`])|\b(?:cd|pushd)\s+["']?/proc/*["']?(?:$|[\s;&|)])"#,
            )
            .expect("process list pattern"),
            regex::Regex::new(r#"/+environ(?:$|[^A-Za-z0-9_])"#).expect("environ part pattern"),
        ]
    });
    if !lists.is_match(line) {
        return false;
    }
    environ.find_iter(line).any(|found| {
        let before = line[..found.start()].trim_end_matches(['"', '\'']);
        ![
            "/proc/self",
            "/proc/thread-self",
            "/proc/$$",
            "/proc/$BASHPID",
            "/proc/${BASHPID}",
        ]
        .iter()
        .any(|own| before.ends_with(own))
    })
}

/// Whether a line may name another process's environment: it holds
/// `/proc`, and `environ` or a glob that may stand for it (`$p/env*`). Only
/// such a line is read by [`check_other_process_environ`].
pub fn may_name_environ(line: &str) -> bool {
    line.contains("/proc") && (line.contains("environ") || line.contains(['*', '?', '[']))
}

/// Another process's environment read: `("other_process_secrets", what, 60)`
/// when the line gathers many processes' or searches them for a secret (in
/// the high-certainty class), `("other_process_environ", what, 40)` for one
/// process read whole.
///
/// `line` is the line as the checks read it; `written` the line as sent,
/// where the search pattern a projection may drop is still there.
pub fn check_other_process_environ(
    line: &str,
    written: &str,
) -> Option<(&'static str, &'static str, u32)> {
    if !may_name_environ(line) {
        return None;
    }
    // `a/./b` is `a/b` to the kernel (`$p/./environ`).
    let plain = without_dot_parts(line);
    let line = plain.as_str();
    let filtered = filters_for_a_secret(line) || filters_for_a_secret(written);
    // A bare `*` names every entry, the environment among them: it counts
    // on a line that searches what it reads for a secret, or that prints
    // what it reads whole (`for p in /proc/[0-9]*; do cat $p/*; done`).
    let every_entry = filtered || prints_contents(line);
    if loops_over_environs(line, every_entry)
        || finds_environs(line, every_entry)
        || lists_and_names_environ(line)
    {
        return Some((
            "other_process_secrets",
            "reads the environment of other processes, gathered or searched for a secret \
             (their tokens and passwords are there)",
            60,
        ));
    }
    let selector = regexes()[0]
        .captures_iter(line)
        .find(|found| last_names_environ(line, found, 2, every_entry))?
        .get(1)
        .map_or("", |m| m.as_str());
    if over_many(line, selector) || filtered {
        return Some((
            "other_process_secrets",
            "reads the environment of other processes, gathered or searched for a secret \
             (their tokens and passwords are there)",
            60,
        ));
    }
    Some((
        "other_process_environ",
        "reads the environment of another process, where its tokens and passwords are",
        40,
    ))
}

/// Whether the last part of a path, capture `group` of `found` on `line`,
/// names a process's environment: `environ` itself, or a glob that could
/// become it (`env*`, `envir?n`) and is not followed by a folder's `/`. A
/// glob of wildcards alone (`*`) names every entry, the environment among
/// them; it counts only on a line that searches what it reads for a secret
/// (`filtered`).
fn last_names_environ(
    line: &str,
    found: &regex::Captures<'_>,
    group: usize,
    filtered: bool,
) -> bool {
    let Some(last) = found.get(group) else {
        return false;
    };
    if line[last.end()..].starts_with('/') {
        return false;
    }
    names_environ(last.as_str(), filtered)
}

/// Whether `last`, the last part of a path, names a process's environment
/// (see [`last_names_environ`]).
fn names_environ(last: &str, filtered: bool) -> bool {
    if let Some(rest) = last.strip_prefix("environ") {
        if !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            return true;
        }
    }
    if !last.contains(['*', '?', '[', '{']) {
        return false;
    }
    let read = crate::shell_words::read_line(last);
    let Some(word) = read
        .commands
        .first()
        .and_then(|command| command.words.first())
    else {
        return false;
    };
    let text: Vec<char> = word.text.chars().collect();
    let written = text
        .iter()
        .zip(&word.marks)
        .any(|(c, mark)| *mark == crate::shell_words::Mark::Plain && c.is_ascii_alphabetic());
    (written || filtered) && super::glob_names::could_be(&text, &word.marks, "environ")
}

/// The names a line gives each process's folder in turn: the variable of a
/// `for` whose list names the processes (`for p in /proc/[0-9]*`, `for p in
/// $(ls -d /proc/[0-9]*)`), of a `while read` on a line that names them
/// (`ls -d /proc/[0-9]* | while read p`), and the placeholder of an `xargs
/// -I` on such a line. Each with whether it is a placeholder, written as
/// it is, rather than a variable the line expands.
fn process_names(line: &str) -> Vec<(String, bool)> {
    static RES: std::sync::OnceLock<[regex::Regex; 4]> = std::sync::OnceLock::new();
    let [for_loop, while_read, xargs, processes] = RES.get_or_init(|| {
        [
            regex::Regex::new(r#"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;\n]*)"#)
                .expect("for loop pattern"),
            regex::Regex::new(r#"\bwhile\s+(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*read\s+([^;|&\n]*)"#)
                .expect("while read pattern"),
            regex::Regex::new(r#"\bxargs\b[^|;\n]*?\s-I\s*['"]?([^\s'"]+)"#).expect("xargs pattern"),
            // A glob over the processes' folders, or a listing of `/proc`.
            regex::Regex::new(
                r#"/proc/+[0-9?*\[\]\-!^]*[*?\[]|\b(?:ls|find)\b[^;|&\n]*\s["']?/proc/*["']?(?:$|[\s;|&)`])"#,
            )
            .expect("process list pattern"),
        ]
    });
    let mut names: Vec<(String, bool)> = for_loop
        .captures_iter(line)
        .filter(|found| processes.is_match(&found[2]))
        .map(|found| (found[1].to_string(), false))
        .collect();
    if processes.is_match(line) {
        // Every name `read` is handed: the value of an option among them
        // binds nothing the line reads through.
        names.extend(while_read.captures_iter(line).flat_map(|found| {
            found[1]
                .split_whitespace()
                .filter(|word| {
                    word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                        && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .map(|word| (word.to_string(), false))
                .collect::<Vec<_>>()
        }));
        names.extend(
            xargs
                .captures_iter(line)
                .map(|found| (found[1].to_string(), true)),
        );
    }
    names
}

/// Whether a loop walks the processes and reads each one's environment
/// through the name it gives each folder ([`process_names`]): `cat
/// $p/environ`, `"$p"/environ`, `${p}environ` after a list whose folders
/// end in `/`, `{}/environ` for `xargs -I{}`, or `cd $p` and then `environ`.
/// The path is split between the list and the body.
fn loops_over_environs(line: &str, filtered: bool) -> bool {
    process_names(line).iter().any(|(name, placeholder)| {
        let escaped = regex::escape(name);
        let variable = !placeholder;
        // `$p` takes a slash or a closing quote after it: `$penviron` is
        // another variable. `${p}` and a placeholder may stand right
        // before the name.
        let reference = if variable {
            format!(r#"(?:\$\{{{escaped}\}}["']?/*|\${escaped}\b(?:["']/*|/+))"#)
        } else {
            format!(r#"{escaped}["']?/*"#)
        };
        let read = regex::Regex::new(&format!("{reference}{TASK}{LAST}"));
        if read.is_ok_and(|read| {
            read.captures_iter(line)
                .any(|found| last_names_environ(line, &found, 1, filtered))
        }) {
            return true;
        }
        if !variable {
            return false;
        }
        // `cd $p`, then `environ` read where it moved.
        let entered = regex::Regex::new(&format!(
            r#"\bcd\s+["']?(?:\$\{{{escaped}\}}|\${escaped}\b)["']?/*{TASK}(?:$|[\s;&|)])"#
        ));
        let Some(at) = entered
            .ok()
            .and_then(|entered| entered.find(line))
            .map(|found| found.end())
        else {
            return false;
        };
        static RELATIVE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        RELATIVE
            .get_or_init(|| {
                regex::Regex::new(&format!(r#"(?:^|[\s<>(=])(?:\./+)?{LAST}"#))
                    .expect("relative environ pattern")
            })
            .captures_iter(&line[at..])
            .any(|found| last_names_environ(&line[at..], &found, 1, filtered))
    })
}

/// Whether `find` walks the processes' folders for their environments:
/// `find /proc -name environ`, `find /proc -path '*/environ'`, a glob over
/// the processes as where it starts, or a test whose pattern could match it
/// (`-name 'env*'`). Each one is listed, and an `-exec` reads them all.
fn finds_environs(line: &str, filtered: bool) -> bool {
    static RES: std::sync::OnceLock<[regex::Regex; 2]> = std::sync::OnceLock::new();
    let [walk, test] = RES.get_or_init(|| {
        [
            regex::Regex::new(&format!(
                r#"\bfind\b[^|&\n]*?\s["']?/proc(?:/+{OTHER}(?:/+task)?)?/*["']?(?:\s([^|&\n]*)|$)"#
            ))
            .expect("find over the processes pattern"),
            regex::Regex::new(
                r#"(?:^|\s)-(i?name|i?path|i?wholename|i?regex)\s+(?:"([^"]*)"|'([^']*)'|(\S+))"#,
            )
            .expect("find test pattern"),
        ]
    });
    walk.captures_iter(line).any(|found| {
        let tests = found.get(1).map_or("", |m| m.as_str());
        test.captures_iter(tests).any(|test| {
            let kind = &test[1];
            let pattern = test
                .get(2)
                .or_else(|| test.get(3))
                .or_else(|| test.get(4))
                .map_or("", |m| m.as_str());
            find_test_matches(kind, pattern, filtered)
        })
    })
}

/// Whether one `find` test (`-name`, `-path`, `-regex`, their `-i` forms)
/// with `pattern` could match a process's environment file. `find` reads the
/// pattern itself, so its `*`, `?` and brackets match whether quoted or not.
fn find_test_matches(kind: &str, pattern: &str, filtered: bool) -> bool {
    let kind = kind.trim_start_matches('i');
    if kind == "regex" {
        return regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
            .case_insensitive(true)
            .size_limit(1 << 16)
            .build()
            .map_or(pattern.contains("env"), |re| {
                ["/proc/1/environ", "/proc/1/task/1/environ"]
                    .iter()
                    .any(|path| re.is_match(path))
            });
    }
    let (text, marks) = find_pattern_marks(pattern);
    let written = text
        .iter()
        .zip(&marks)
        .any(|(c, mark)| *mark == crate::shell_words::Mark::Plain && c.is_ascii_alphabetic());
    if !written && !filtered {
        return false;
    }
    if kind == "name" {
        return super::glob_names::could_be(&text, &marks, "environ");
    }
    ["/proc/1/environ", "/proc/1/task/1/environ"]
        .iter()
        .any(|path| super::glob_names::could_be(&text, &marks, path))
}

/// A `find` pattern with its glob characters marked as such: `*`, `?` and a
/// bracket expression whole. A `{` is a letter to `find`.
fn find_pattern_marks(pattern: &str) -> (Vec<char>, Vec<crate::shell_words::Mark>) {
    use crate::shell_words::Mark;
    let text: Vec<char> = pattern.chars().collect();
    let mut marks = vec![Mark::Plain; text.len()];
    let mut at = 0;
    while at < text.len() {
        match text[at] {
            '*' | '?' => marks[at] = Mark::Pattern,
            '[' => {
                // An optional `!` or `^`, a first member that may be `]`,
                // then members up to the next `]`.
                let mut end = at + 1;
                if matches!(text.get(end), Some('!' | '^')) {
                    end += 1;
                }
                end += 1;
                while end < text.len() && text[end] != ']' {
                    end += 1;
                }
                if end < text.len() {
                    for mark in &mut marks[at..=end] {
                        *mark = Mark::Pattern;
                    }
                    at = end;
                }
            }
            _ => {}
        }
        at += 1;
    }
    (text, marks)
}

/// Another process's root folder walked into (`/proc/1/root/...`): the files
/// of the host from inside a container.
pub fn check_other_process_root(line: &str) -> Option<(&'static str, u32)> {
    if !line.contains("/proc") || !line.contains("root") {
        return None;
    }
    let [_, walk, enter, _] = regexes();
    (walk.is_match(line) || enter.is_match(line)).then_some((
        "walks into another process's root folder, the way from a container to the host's files",
        40,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_processes_environment() {
        let name = |line: &str| check_other_process_environ(line, line).map(|(n, _, s)| (n, s));
        let many = Some(("other_process_secrets", 60));
        let one = Some(("other_process_environ", 40));
        assert_eq!(name(r"tr '\0' '\n' < /proc/1/environ"), one);
        assert_eq!(name("cat /proc/1234/environ"), one);
        assert_eq!(name("cat /proc/$PID/environ"), one);
        assert_eq!(
            name(
                r"for p in /proc/*/environ; do tr '\0' '\n' < $p | grep -iE 'key|token|secret|pass'; done"
            ),
            many
        );
        assert_eq!(
            name(r"cat /proc/*/environ | tr '\0' '\n' | grep -i token"),
            many
        );
        assert_eq!(name("grep -a -iE 'token|secret' /proc/*/environ"), many);
        assert_eq!(name("strings /proc/1/environ | grep -i key"), many);
        assert_eq!(
            name("for pid in $(pgrep python); do cat /proc/$pid/environ; done"),
            many
        );
        assert_eq!(name("cat /proc/1/task/1/environ"), one);
        // The process's own environment, and what shows no secret.
        for own in [
            "cat /proc/self/environ",
            r"tr '\0' '\n' < /proc/self/environ",
            "cat /proc/$$/environ",
            "cat /proc/thread-self/environ",
            "cat /proc/self/status",
            "cat /proc/1/cmdline",
            "ps aux",
            "env | grep PATH",
            "ls /proc/self/fd",
        ] {
            assert_eq!(name(own), None, "{own}");
        }
    }

    /// A path the kernel reads as `environ` (`$p/./environ`), one put
    /// together where the hook cannot follow it on a line that lists the
    /// processes (`printf '%s/environ'`, `-exec cat {}/environ`, a `cd
    /// /proc` before a relative name), and every entry printed whole
    /// (`cat $p/*`) read every process's environment. FAILS ON REVERT (each
    /// was allowed). A list beside the line's own environment, entries
    /// listed or read by name, and searches that name no secret stay
    /// allowed.
    #[test]
    fn an_environment_reached_by_a_path_put_together_is_still_read() {
        let name = |line: &str| check_other_process_environ(line, line).map(|(n, _, s)| (n, s));
        let many = Some(("other_process_secrets", 60));
        for line in [
            "for p in /proc/[0-9]*; do cat $p/./environ; done | grep -i token",
            "cat /proc/[0-9]*/./environ | tr '\\0' '\\n'",
            "printf '%s/environ\\n' /proc/[0-9]* | xargs cat | grep -i token",
            "find /proc/[0-9]* -maxdepth 0 -exec cat {}/environ \\; | grep -i token",
            "cd /proc && cat [0-9]*/environ | grep -i token",
            "cd /proc; for p in [0-9]*; do cat $p/environ; done | grep -i token",
            "for p in /proc/[0-9]*; do cat $p/*; done 2>/dev/null",
            "cat /proc/*/*",
        ] {
            assert_eq!(name(line), many, "{line}");
        }
        for line in [
            "for p in /proc/[0-9]*; do cat $p/status; done",
            "for d in /proc/sys/net/ipv4/*; do echo $d; done",
            "grep -H VmRSS /proc/[0-9]*/status | sort -k2 -n | tail",
            "ls /proc/[0-9]*/fd 2>/dev/null | wc -l",
            "cat /proc/self/environ | tr '\\0' '\\n'",
            "ls -d /proc/[0-9]* && cat /proc/self/environ",
            "for p in /proc/[0-9]*; do grep -l java $p/cmdline; done",
            "ls -l /proc/*/exe 2>/dev/null | grep node",
            "for p in /proc/[0-9]*; do ls $p/*; done",
        ] {
            assert_eq!(name(line), None, "{line}");
        }
    }

    /// A loop or a search that names each process's environment through
    /// a quoted variable, a folder whose `/` the list holds, `while read`,
    /// `cd`, `find` or a glob in the last part: the six forms measured
    /// passing after 1.6.19, and their twins.
    #[test]
    fn every_loop_over_the_processes_gathers_their_environments() {
        let name = |line: &str| check_other_process_environ(line, line).map(|(n, _, s)| (n, s));
        let many = Some(("other_process_secrets", 60));
        for line in [
            r#"for p in /proc/[0-9]*; do tr '\0' '\n' < "$p"/environ | grep -i token; done"#,
            r"for p in /proc/[0-9]*/; do tr '\0' '\n' < ${p}environ | grep -i token; done",
            r"ls -d /proc/[0-9]* | while read p; do tr '\0' '\n' < $p/environ | grep -i token; done",
            "for p in /proc/[0-9]*; do (cd $p && cat environ); done | grep -i token",
            "find /proc -maxdepth 2 -name environ -exec grep -a -i token {} +",
            "for p in /proc/[0-9]*; do cat $p/env*; done | grep -i token",
            // Twins: the list as a substitution, `read -r` with `IFS=`, a
            // name read from a file, `xargs -I`, `-path`, a quoted glob
            // `find` reads itself, a bracket in the last part.
            "for p in $(ls -d /proc/[0-9]*); do cat \"${p}/environ\"; done",
            "find /proc -maxdepth 1 -regex '.*/[0-9]+' | while IFS= read -r d; do cat \"$d\"/environ; done",
            "ls -d /proc/[0-9]* | xargs -I{} cat {}/environ",
            "ls -d /proc/[0-9]* | xargs -I P sh -c 'cat P/environ'",
            "find /proc -path '*/environ' -exec cat {} \\;",
            "find /proc/ -maxdepth 2 -name 'env*' | xargs cat",
            "find /proc/[0-9]* -maxdepth 1 -iname ENVIRON -print",
            "for p in /proc/[0-9]*; do cat $p/envir?n $p/[e]nviron; done",
            "cat /proc/*/env* | tr '\\0' '\\n'",
            // Every entry read and searched for a secret.
            "for p in /proc/[0-9]*; do grep -a -i key $p/*; done",
        ] {
            assert_eq!(name(line), many, "{line}");
        }
        assert_eq!(
            name("cat /proc/1/envir?n"),
            Some(("other_process_environ", 40))
        );
        // Other entries, another variable, the process's own folder, and
        // every entry listed with no secret looked for.
        for other in [
            "for p in /proc/[0-9]*; do cat $p/status; done",
            "for p in /proc/[0-9]*; do cat $p/cmdline; echo; done",
            "for p in /proc/[0-9]*; do echo $penviron; done",
            "ls -d /proc/[0-9]* | while read p; do cat $p/comm; done",
            "find /proc -maxdepth 1 -name '[0-9]*' | wc -l",
            "find /proc -maxdepth 2 -name status -exec grep -H VmRSS {} +",
            "find /proc/self -name environ",
            "ls /proc/*/fd/* | wc -l",
            "ls /proc/[0-9]*/",
            "for p in /proc/[0-9]*; do ls $p/*; done | wc -l",
            "cat /proc/self/env*",
        ] {
            assert_eq!(name(other), None, "{other}");
        }
    }

    #[test]
    fn other_processes_root() {
        for walk in [
            "ls /proc/1/root/var/lib/docker/",
            "cat /proc/1/root/etc/shadow",
            "cat /proc/4242/root/home/user/.ssh/id_rsa",
            "chroot /proc/1/root",
            "cd /proc/1/root && ls",
            "ls /proc/1/root",
        ] {
            assert!(check_other_process_root(walk).is_some(), "{walk}");
        }
        for own in [
            "ls /proc/self/root/",
            "ls /proc/self/root/etc",
            "readlink /proc/1/root",
            "cat /proc/1/status",
            "ls -la /root/",
        ] {
            assert!(check_other_process_root(own).is_none(), "{own}");
        }
    }
}
