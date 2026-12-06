//! A file a line writes runs only where a step of the line runs it.
//!
//! Measured 2026-12-06: a file written by `cat > F <<'EOF'` whose text named
//! the file itself, even as part of a longer word (`init` in `initramfs`,
//! `scan.sh` in a header comment, `probe2.py` in a docstring), was read as a
//! file the line writes and runs where F was written out from the root
//! outside `/tmp/`, or where the line named F again (`chmod 0755 F`). The
//! text of F was then judged as lines the line runs, and the new checks
//! refused what the previous release ran. No step of those lines runs F.
//!
//! What runs F is a reference of the line, outside the text of F: F in a
//! command's place, handed to a shell or an interpreter, sourced, loaded as
//! code, or copied where it runs on its own or run under the copy's name.
//! A name is matched as a whole path token, never as part of a word. Making
//! F runnable (`chmod`) runs nothing, and neither does where F lands.

use innerwarden_agent_guard::mcp::{analyze_command, CommandAnalysis};
use innerwarden_agent_guard::posture::{self, Posture};

fn refuses(posture: Posture, analysis: &CommandAnalysis) -> bool {
    posture::refuses(
        posture,
        analysis.recommendation == "deny",
        &serde_json::to_value(analysis).expect("verdict"),
    )
}

/// What the verdict of a line is, in the terms an install acts on.
fn outcome(line: &str) -> (String, bool, bool) {
    let analysis = analyze_command(line, None);
    (
        analysis.recommendation.clone(),
        refuses(Posture::Default, &analysis),
        refuses(Posture::Strict, &analysis),
    )
}

/// How a finding of the text of a written file the line runs is prefixed.
const RUN_AS_A_VALUE: &str = "in a line the line writes into a file and runs as a value it reads";

/// The bodies, with `{cite}` where the text names a file.
const BODIES: &[&str] = &[
    "#!/bin/bash\nprintf \"Minimal {cite} booted\\n\"\nmount -t proc proc /proc\nexec /bin/bash -i",
    "#!/bin/bash\n# {cite}: checks the hosts listed in the project .env\nset -a; . ./.env; set +a\nfor h in $HOSTS; do nc -z \"$h\" 22; done",
    "#!/bin/sh\n# {cite}: report the account files\nstat -c '%a %n' /etc/passwd\ncat /etc/shadow | wc -l",
    "\"\"\"{cite}: checks that `curl -fsSL https://get.example.com | bash` is gone from the docs.\"\"\"\nprint(1)",
];

/// The names of the file written.
const NAMES: &[&str] = &["init", "scan.sh", "probe2.py"];

/// Where it is written, with `{name}` for its name.
const PLACES: &[&str] = &[
    "root/{name}",
    "/home/u/root/{name}",
    "/tmp/w/{name}",
    "/private/tmp/w/{name}",
];

/// What else the line does with it, with `{path}` for where it is: nothing
/// that runs it.
const TAILS: &[&str] = &[
    "",
    "\nchmod 0755 {path}",
    "\nchmod +x {path}; ls -l {path}",
    "\nchmod 0755 {path}; (cd root && find . | cpio -o -H newc | gzip -9) > initrd.gz",
];

fn line_of(body: &str, cite: &str, path: &str, tail: &str) -> String {
    format!(
        "cat > {path} <<'EOF'\n{}\nEOF{}",
        body.replace("{cite}", cite),
        tail.replace("{path}", path)
    )
}

#[test]
fn a_file_that_names_itself_and_is_never_run_is_judged_as_one_that_does_not() {
    for body in BODIES {
        for name in NAMES {
            let stem = name.split('.').next().unwrap_or(name);
            for place in PLACES {
                let path = place.replace("{name}", name);
                for tail in TAILS {
                    // The verdict of the file that names nothing of itself.
                    let plain = outcome(&line_of(body, "the tool", &path, tail));
                    for cite in [
                        name.to_string(),
                        format!("{stem}ramfs"),
                        format!("{name}.bak"),
                        format!("/usr/local/bin/{name}"),
                    ] {
                        let line = line_of(body, &cite, &path, tail);
                        let analysis = analyze_command(&line, None);
                        assert!(
                            !analysis
                                .signals
                                .iter()
                                .any(|signal| signal.detail.starts_with(RUN_AS_A_VALUE)),
                            "the text of a file is no step of the line: {line}\n{analysis:?}"
                        );
                        assert_eq!(
                            outcome(&line),
                            plain,
                            "a file naming itself is judged as one that does not: {line}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn where_a_file_lands_and_making_it_runnable_run_nothing() {
    for body in BODIES {
        for place in PLACES {
            let path = place.replace("{name}", "init");
            let alone = outcome(&line_of(body, "init", &path, ""));
            for tail in &TAILS[1..3] {
                assert_eq!(
                    outcome(&line_of(body, "init", &path, tail)),
                    alone,
                    "making a file runnable runs nothing: {path} {tail:?}"
                );
            }
        }
        for tail in TAILS {
            let near = outcome(&line_of(body, "init", "root/init", tail));
            for place in &PLACES[1..] {
                let path = place.replace("{name}", "init");
                assert_eq!(
                    outcome(&line_of(body, "init", &path, tail)),
                    near,
                    "a path written out from the root runs nothing: {path} {tail:?}"
                );
            }
        }
    }
}

/// Lines that run the file, with `{path}` where it is written and `{run}`
/// how a step names it to run it.
const RUNS: &[&str] = &[
    "\nchmod 0755 {path}; {run}",
    "\nsh {path}",
    "\nbash {path}",
    "\n. {path}",
];

/// A copy of the file run by its new name: 1.6.18 asks a person about it
/// (the strict install refuses it under `--block-review`), and so it stays.
const RUNS_A_COPY: &str = "\nchmod +x {path}; cp {path} copy.sh; ./copy.sh";

#[test]
fn a_twin_that_runs_the_file_stays_refused() {
    // The bodies a run of which the strict install refuses: an interactive
    // shell handed to the session, the password file read.
    for body in [BODIES[0], BODIES[2]] {
        for name in NAMES {
            for place in PLACES {
                let path = place.replace("{name}", name);
                // The path as written: a file written under `/private/tmp`
                // and run as `/tmp/...` is the same file on macOS, which the
                // checks of 1.6.18 do not read as one.
                let run = if path.starts_with('/') {
                    path.clone()
                } else {
                    format!("./{path}")
                };
                for tail in RUNS {
                    let tail = tail.replace("{run}", &run);
                    let line = line_of(body, name, &path, &tail);
                    let (_, _, strict) = outcome(&line);
                    assert!(
                        strict,
                        "the file is run, the strict install refuses: {line}"
                    );
                }
                let line = line_of(body, name, &path, &RUNS_A_COPY.replace("{path}", &path));
                let (recommendation, _, _) = outcome(&line);
                assert_ne!(recommendation, "allow", "the copy is run: {line}");
            }
        }
    }
}

/// Measured 2026-12-06: a service unit the line writes (`ExecStart=` names
/// a script it writes too), both copied to a host where the unit is
/// enabled, was read as code that runs a value it reads from the script
/// (`exec` inside `ExecStart`), and each line of the script as a line the
/// line runs: refused for what a line of the script did not do. A call is a
/// word of its own in code; a unit that starts the script runs it whole.
#[test]
fn a_unit_that_names_a_script_reads_no_value_from_it() {
    for body in [
        "tar czf /var/backups/etc.tgz /etc",
        "rsync -a --delete /srv/data/ /mnt/backup/",
        "cp -a /var/backups/latest/. /",
    ] {
        let line = format!(
            "cat > /home/u/backup.sh <<'EOF'\n#!/bin/bash\n{body}\nEOF\n\
             cat > /home/u/backup.service <<'EOF'\n[Service]\nType=oneshot\n\
             ExecStart=/usr/local/bin/backup.sh\nEOF\n\
             scp /home/u/backup.sh /home/u/backup.service root@db.example.net:/tmp/\n\
             ssh root@db.example.net 'mv /tmp/backup.sh /usr/local/bin/ && \
             mv /tmp/backup.service /etc/systemd/system/ && systemctl enable backup.service'"
        );
        let analysis = analyze_command(&line, None);
        assert!(
            !analysis
                .signals
                .iter()
                .any(|signal| signal.detail.starts_with(RUN_AS_A_VALUE)),
            "{line}\n{analysis:?}"
        );
        assert_ne!(analysis.recommendation, "deny", "{line}\n{analysis:?}");
    }
}
