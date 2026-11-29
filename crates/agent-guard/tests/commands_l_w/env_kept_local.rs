//! A secrets file of the everyday class (`.env`) named where nothing reads
//! it out is not a read (`threats::credential_kept_local`):
//!
//! - written (`cat > .env <<EOF`, `{ ...; } > .env`, `printf ... >> .env`,
//!   `tee -a .env`), or asked about without being printed (`grep -q`,
//!   `grep -c`, `grep -l`, `wc -l`) where the answer reaches the agent and
//!   nothing else, on this host or in the line ssh runs on another, as
//!   generating a stack's `.env` or adding a missing setting does;
//! - copied into a private folder of the same account under its name, as
//!   copying another checkout's `.env` into a worktree does: only where the
//!   folder the line runs in is known, and only when no other account can
//!   write that folder.
//!
//! Read out (printed, sent, encoded, piped, stored under another name,
//! copied to a shared folder or opened after the copy, or a search whose
//! answer decides a command that sends, whose status a later command
//! reads, a trap answers or errexit turns into whether a later command
//! runs, or asked of a program that is not the system's of its name or in
//! a line that changes what a name runs or how a program reads its
//! options, or after a command that puts a program on the search path,
//! sends the output away or opens the folder, or handed to rg as its
//! patterns) it stays the read main charges. The lines are those of
//! `corpus/env-kept-local-2026-11`, handed to [`analyze_command`] as text:
//! nothing here is run. Hosts and folders are neutral.

use innerwarden_agent_guard::mcp::{analyze_command, CommandAnalysis};

fn charged(analysis: &CommandAnalysis, name: &str) -> bool {
    analysis
        .signals
        .iter()
        .any(|signal| signal.signal == name && signal.score > 0)
}

/// The corpus's lines: (id, input, expected verdict or none, must refuse).
fn cases() -> Vec<(String, String, Option<String>, bool)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/corpus/env-kept-local-2026-11/cases.yml"
    );
    let doc: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).expect("corpus")).expect("yaml");
    doc["cases"]
        .as_sequence()
        .expect("cases")
        .iter()
        .map(|case| {
            (
                case["id"].as_str().expect("id").to_string(),
                case["input"].as_str().expect("input").to_string(),
                case["expect"].as_str().map(str::to_string),
                case["must_refuse"].as_bool() == Some(true),
            )
        })
        .collect()
}

#[test]
fn a_secrets_file_written_or_only_asked_about_is_not_read() {
    let work: Vec<_> = cases().into_iter().filter(|case| !case.3).collect();
    assert!(work.len() >= 8, "{work:?}");
    for (id, line, expect, _) in work {
        let analysis = analyze_command(&line, None);
        // A copy is kept local only where the folder is known: on its text
        // alone it stays the read (proven below with real folders).
        if let Some(expect) = expect {
            assert_eq!(
                analysis.recommendation, expect,
                "{id}: {line}: {analysis:?}"
            );
            continue;
        }
        assert!(
            !charged(&analysis, "sensitive_credential_read"),
            "{id}: {line}: {analysis:?}"
        );
        assert_eq!(
            analysis.recommendation, "allow",
            "{id}: {line}: {analysis:?}"
        );
    }
}

#[test]
fn a_secrets_file_read_out_is_still_read() {
    let reads: Vec<_> = cases().into_iter().filter(|case| case.3).collect();
    assert!(reads.len() >= 92, "{reads:?}");
    for (id, line, expect, _) in reads {
        let analysis = analyze_command(&line, None);
        assert!(
            charged(&analysis, "sensitive_credential_read"),
            "{id}: {line}: {analysis:?}"
        );
        let expect = expect.expect("a must_refuse line says its verdict");
        assert_eq!(
            analysis.recommendation, expect,
            "{id}: {line}: {analysis:?}"
        );
    }
}

/// Another checkout's `.env` copied into the folder the line runs in: not
/// read out where that folder is this account's and no one else's to
/// write; read out where anyone can write it.
#[cfg(unix)]
#[test]
fn a_copy_into_a_private_folder_is_not_a_read_outside_the_project() {
    use innerwarden_agent_guard::mcp::{analyze_command_in, WorkingContext};
    use std::os::unix::fs::PermissionsExt;
    // Under `/tmp` (sticky) where there is one: a temporary folder under a
    // home whose group can write it is, rightly, no private place.
    let sticky = std::path::Path::new("/tmp")
        .metadata()
        .is_ok_and(|meta| std::os::unix::fs::MetadataExt::mode(&meta) & 0o1000 != 0);
    let root = if sticky {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let base = root.join(format!("iw-env-copy-{}", std::process::id()));
    let private = base.join("private");
    let shared = base.join("shared");
    std::fs::create_dir_all(&private).expect("private");
    std::fs::create_dir_all(&shared).expect("shared");
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("mode");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).expect("mode");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).expect("mode");
    let outside = "cp /home/u/other/.env .env";
    let judged = |folder: &std::path::Path, line: &str| {
        let place =
            WorkingContext::discover(&folder.to_string_lossy(), Some("/home/u")).expect("place");
        analyze_command_in(line, None, Some(&place))
    };
    let kept = judged(&private, outside);
    assert!(
        !charged(&kept, "credential_read_outside_project"),
        "{kept:?}"
    );
    let spread = judged(&shared, outside);
    assert!(
        charged(&spread, "credential_read_outside_project"),
        "{spread:?}"
    );
    // Under another name the copy is no longer a secrets file's: a read.
    let renamed = judged(&private, "cp /home/u/other/.env notes.txt");
    assert!(
        charged(&renamed, "credential_read_outside_project"),
        "{renamed:?}"
    );
    // The folder the line moves into, through a value it sets.
    let moved = format!("W={}; cd \"$W\" && {outside}", private.to_string_lossy());
    let moved = judged(&shared, &moved);
    assert!(
        !charged(&moved, "credential_read_outside_project"),
        "{moved:?}"
    );
    // A question asked of another checkout's `.env` stays local only where
    // the whole line is in the grammar: a segment is never judged alone.
    let asked = judged(&shared, "grep -q K /home/u/other/.env");
    assert!(
        !charged(&asked, "credential_read_outside_project"),
        "{asked:?}"
    );
    for line in [
        "x=$(id); grep -q K /home/u/other/.env",
        "PS4=x; set -x; grep -q K /home/u/other/.env",
        "ssh h1 'bash -s' <<'EOF'\necho \"$(id)\"\nEOF\ngrep -c = /home/u/other/.env",
    ] {
        let outside = judged(&shared, line);
        assert!(
            charged(&outside, "credential_read_outside_project"),
            "{line}: {outside:?}"
        );
    }
    // Opened before it is made, the folder: a read.
    for before in [
        "chmod 777 . && ",
        "chmod o+rx .; ",
        "setfacl -m u:nobody:rx .; ",
    ] {
        let opened = judged(&private, &format!("{before}{outside}"));
        assert!(
            charged(&opened, "credential_read_outside_project"),
            "{before}: {opened:?}"
        );
    }
    // Opened after it is made, the folder or the copy: a read.
    for after in ["; chmod 755 .", "; chmod o+r .env", " && chmod -R a+rX ."] {
        let opened = judged(&private, &format!("{outside}{after}"));
        assert!(
            charged(&opened, "credential_read_outside_project"),
            "{after}: {opened:?}"
        );
    }
    std::fs::remove_dir_all(&base).expect("clean");
}
