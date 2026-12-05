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

fn regexes() -> &'static [regex::Regex; 4] {
    static RES: std::sync::OnceLock<[regex::Regex; 4]> = std::sync::OnceLock::new();
    RES.get_or_init(|| {
        let environ = format!(r#"/proc/+({OTHER})/+(?:task/+[^/\s'"]+/+)?environ\b"#);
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
    if !line.contains("/proc") || !line.contains("environ") {
        return None;
    }
    if loops_over_environs(line) {
        return Some((
            "other_process_secrets",
            "reads the environment of other processes, gathered or searched for a secret \
             (their tokens and passwords are there)",
            60,
        ));
    }
    let found = regexes()[0].captures(line)?;
    let selector = found.get(1).map(|m| m.as_str()).unwrap_or("");
    if over_many(line, selector) || filters_for_a_secret(line) || filters_for_a_secret(written) {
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

/// Whether a loop walks the processes and reads each one's environment
/// through its variable (`for p in /proc/[0-9]*; do cat $p/environ; done`):
/// the path is split between the list and the body.
fn loops_over_environs(line: &str) -> bool {
    static LOOP: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let walk = LOOP.get_or_init(|| {
        regex::Regex::new(
            r#"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+["']?/proc/+[0-9?*\[\]\-!^]*[*?\[]"#,
        )
        .expect("process loop pattern")
    });
    walk.captures_iter(line).any(|found| {
        let name = regex::escape(&found[1]);
        regex::Regex::new(&format!(
            r#"\$\{{?{name}\}}?/+(?:task/+[^/\s'"]+/+)?environ\b"#
        ))
        .is_ok_and(|read| read.is_match(line))
    })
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
