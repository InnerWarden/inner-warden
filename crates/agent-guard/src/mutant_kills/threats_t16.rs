//! A script file a line runs is read at hook time, except where the guard
//! never opens a file: a credential folder of the home, by the path as
//! written or by its real path, or a hard link to one of the home's
//! secrets. Each is shown left unread beside the same text read where it
//! may be. A file the agent may have written that the guard does not read
//! (longer than it reads, there and not opened) is said as not read, never
//! dropped; a link is followed to its real path, checked first.

use super::*;

const CODE: &str = "#!/bin/sh\nrm -rf ~\n";

#[test]
fn a_script_file_of_a_credential_folder_is_left_unread() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = std::fs::canonicalize(root.path()).expect("real tempdir");
    let h = home.to_string_lossy().into_owned();
    for file in [
        ".ssh/rc",
        ".aws/run.sh",
        ".config/gcloud/run.sh",
        "proj/run.sh",
    ] {
        let path = home.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        std::fs::write(&path, CODE).expect("file");
    }
    let cwd = format!("{h}/proj");
    for line in [
        "bash ~/.ssh/rc",
        "sh ../.aws/run.sh",
        "source ~/.config/gcloud/run.sh",
    ] {
        assert!(
            script_file_payloads(line, &cwd, Some(&h)).is_empty(),
            "{line}"
        );
    }
    let read = vec![ScriptFile::Read(ScriptPayload {
        file: "run.sh".to_string(),
        payload: CODE.to_string(),
        interpreter: None,
        contents: CODE.to_string(),
        loaded: None,
    })];
    assert_eq!(script_file_payloads("bash run.sh", &cwd, Some(&h)), read);
    assert_eq!(script_file_payloads("bash run.sh", &cwd, None), read);
}

#[test]
fn a_script_reached_by_a_link_or_a_hard_link_to_a_secret_is_left_unread() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = std::fs::canonicalize(root.path()).expect("real tempdir");
    let h = home.to_string_lossy().into_owned();
    std::fs::create_dir_all(home.join(".ssh/sub")).expect("a folder below ~/.ssh");
    std::fs::create_dir_all(home.join("proj")).expect("project");
    std::fs::write(home.join(".ssh/sub/x.sh"), CODE).expect("script");
    std::fs::write(home.join(".ssh/id_ed25519"), CODE).expect("key");
    std::fs::write(home.join("proj/own.py"), CODE).expect("own script");
    std::os::unix::fs::symlink(home.join(".ssh/sub"), home.join("proj/k")).expect("link");
    std::fs::hard_link(home.join(".ssh/id_ed25519"), home.join("proj/k.py")).expect("hard link");
    let cwd = format!("{h}/proj");
    assert!(script_file_payloads("bash k/x.sh", &cwd, Some(&h)).is_empty());
    assert!(script_file_payloads("python3 k.py", &cwd, Some(&h)).is_empty());
    assert_eq!(
        script_file_payloads("python3 own.py", &cwd, Some(&h)).len(),
        1
    );
    // Each name alone: as written (nothing there), the real path only (a
    // link to a folder below a credential folder), a hard link only.
    assert!(script_file_is_a_secret(
        &format!("{h}/.aws/none.sh"),
        Some(&h)
    ));
    assert!(script_file_is_a_secret(
        &format!("{h}/proj/k/x.sh"),
        Some(&h)
    ));
    assert!(script_file_is_a_secret(&format!("{h}/proj/k.py"), Some(&h)));
    assert!(!script_file_is_a_secret(
        &format!("{h}/proj/own.py"),
        Some(&h)
    ));
    assert!(!script_file_is_a_secret(&format!("{h}/.aws/none.sh"), None));
}

/// A reverse shell padded past the size the guard reads.
fn padded_past_the_cap(head: &str) -> String {
    let at_cap = format!(
        "{head}{}",
        "#".repeat(MAX_SCRIPT_BYTES as usize - head.len())
    );
    format!("{at_cap}#")
}

/// FAILS ON REVERT of [`ScriptFile::NotRead`] for a file over the cap: the
/// file was dropped, and the line judged by its command line alone.
#[test]
fn a_file_longer_than_the_guard_reads_is_said_not_read() {
    let root = tempfile::tempdir().expect("tempdir");
    let cwd = root.path().to_string_lossy().into_owned();
    let big = padded_past_the_cap(CODE);
    assert_eq!(big.len() as u64, MAX_SCRIPT_BYTES + 1);
    for name in ["big.sh", "big.py"] {
        std::fs::write(root.path().join(name), &big).expect("big file");
    }
    for (line, file) in [
        ("bash big.sh", "big.sh"),
        ("source big.sh", "big.sh"),
        ("python3 big.py", "big.py"),
    ] {
        assert_eq!(
            script_file_payloads(line, &cwd, None),
            vec![ScriptFile::NotRead {
                file: file.to_string(),
                why: SCRIPT_OVER_CAP,
            }],
            "{line}"
        );
    }
    // At the cap it is read.
    let at_cap = &big[..big.len() - 1];
    std::fs::write(root.path().join("cap.sh"), at_cap).expect("file at the cap");
    assert!(matches!(
        script_file_payloads("bash cap.sh", &cwd, None).as_slice(),
        [ScriptFile::Read(read)] if read.contents == at_cap
    ));
}

/// A file run directly by its path is a script only when its shebang says
/// so: over the cap, one with a shebang the guard knows is not read, and a
/// program (no shebang, as a compiled binary) is left out as before.
#[test]
fn a_long_file_run_directly_is_not_read_only_when_its_shebang_says_script() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().expect("tempdir");
    let cwd = root.path().to_string_lossy().into_owned();
    let script = padded_past_the_cap("#!/usr/bin/env python3\nimport os\n");
    let mut program = b"\x7fELF\x02\x01\x01\x00".to_vec();
    program.resize(MAX_SCRIPT_BYTES as usize + 4096, 0);
    let unknown = padded_past_the_cap("#!/usr/bin/awk -f\n{print}\n");
    std::fs::write(root.path().join("tool"), &script).expect("script");
    std::fs::write(root.path().join("app"), &program).expect("program");
    std::fs::write(root.path().join("report"), &unknown).expect("awk script");
    for name in ["tool", "app", "report"] {
        std::fs::set_permissions(
            root.path().join(name),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod");
    }
    assert_eq!(
        script_file_payloads("./tool", &cwd, None),
        vec![ScriptFile::NotRead {
            file: "./tool".to_string(),
            why: SCRIPT_OVER_CAP,
        }]
    );
    assert!(script_file_payloads("./app", &cwd, None).is_empty());
    assert!(script_file_payloads("./report", &cwd, None).is_empty());
    assert!(head_is_a_known_shebang(b"#!/bin/sh\nrm -rf ~\n"));
    assert!(head_is_a_known_shebang(b"#!/usr/bin/env node"));
    assert!(!head_is_a_known_shebang(b"\x7fELF\x02\x01"));
    assert!(!head_is_a_known_shebang(b""));
}

/// FAILS ON REVERT of the link followed: the open refused the link, and the
/// line was judged by its command line alone.
#[test]
fn a_link_is_read_at_its_checked_real_path() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = std::fs::canonicalize(root.path()).expect("real tempdir");
    let h = home.to_string_lossy().into_owned();
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh folder");
    std::fs::create_dir_all(home.join("proj/lib")).expect("project");
    std::fs::write(home.join("proj/lib/real.py"), CODE).expect("script");
    std::fs::write(home.join(".ssh/rc"), CODE).expect("ssh rc");
    let cwd = format!("{h}/proj");
    std::os::unix::fs::symlink(home.join("proj/lib/real.py"), home.join("proj/link.py"))
        .expect("link");
    std::os::unix::fs::symlink("lib/real.py", home.join("proj/rel.py")).expect("relative link");
    std::os::unix::fs::symlink(home.join(".ssh/rc"), home.join("proj/rc.sh")).expect("rc link");
    std::os::unix::fs::symlink(home.join("proj/none.py"), home.join("proj/gone.py"))
        .expect("dangling link");
    for (line, file) in [("python3 link.py", "link.py"), ("python3 rel.py", "rel.py")] {
        assert_eq!(
            script_file_payloads(line, &cwd, Some(&h)),
            vec![ScriptFile::Read(ScriptPayload {
                file: file.to_string(),
                payload: code_as_inline("python3", "-c", CODE),
                interpreter: Some("python3".to_string()),
                contents: CODE.to_string(),
                loaded: None,
            })],
            "{line}"
        );
    }
    // A link into a credential folder is never opened; a link that leads
    // nowhere runs nothing.
    assert!(script_file_payloads("bash rc.sh", &cwd, Some(&h)).is_empty());
    assert!(script_file_payloads("python3 gone.py", &cwd, Some(&h)).is_empty());
    assert_eq!(
        followed_script_path(&format!("{h}/proj/link.py")),
        Ok(format!("{h}/proj/lib/real.py"))
    );
    assert_eq!(
        followed_script_path(&format!("{h}/proj/lib/real.py")),
        Ok(format!("{h}/proj/lib/real.py"))
    );
    assert_eq!(
        followed_script_path(&format!("{h}/proj/gone.py")),
        Err(ScriptRead::Nothing)
    );
    // The real path is checked as the file's own: a link to a program of
    // the system is the system's program, left out for an agent not root.
    std::os::unix::fs::symlink("/etc/profile", home.join("proj/prof.sh")).expect("system link");
    // SAFETY: geteuid has no preconditions.
    let root_agent = unsafe { libc::geteuid() } == 0;
    if std::fs::metadata("/etc/profile").is_ok() {
        assert_eq!(
            script_file_payloads("bash prof.sh", &cwd, Some(&h)).is_empty(),
            !root_agent
        );
    }
}

/// A file that is there and cannot be opened is said not read; one that is
/// not there is left out.
#[test]
fn a_file_there_and_not_opened_is_said_not_read() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        // Root opens every file.
        return;
    }
    let root = tempfile::tempdir().expect("tempdir");
    let cwd = root.path().to_string_lossy().into_owned();
    let locked = root.path().join("locked.sh");
    std::fs::write(&locked, CODE).expect("script");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let shut = root.path().join("shut");
    std::fs::create_dir_all(&shut).expect("folder");
    std::fs::write(shut.join("x.sh"), CODE).expect("script");
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let said = script_file_payloads("bash locked.sh; bash shut/x.sh; bash none.sh", &cwd, None);
    std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert_eq!(
        said,
        vec![
            ScriptFile::NotRead {
                file: "locked.sh".to_string(),
                why: SCRIPT_NOT_OPENED,
            },
            ScriptFile::NotRead {
                file: "shut/x.sh".to_string(),
                why: SCRIPT_NOT_OPENED,
            },
        ]
    );
}

/// One byte that is not UTF-8 does not leave the rest of a script unread:
/// it is read as a replacement character. FAILS ON REVERT of the lossy
/// reading (the file was dropped as binary).
#[test]
fn a_stray_byte_does_not_leave_a_script_unread() {
    let root = tempfile::tempdir().expect("tempdir");
    let cwd = root.path().to_string_lossy().into_owned();
    let mut bytes = b"# caf\xe9\n".to_vec();
    bytes.extend_from_slice(CODE.as_bytes());
    std::fs::write(root.path().join("x.sh"), &bytes).expect("script");
    let said = script_file_payloads("bash x.sh", &cwd, None);
    assert!(
        matches!(said.as_slice(), [ScriptFile::Read(read)]
            if read.contents == format!("# caf\u{FFFD}\n{CODE}")),
        "{said:?}"
    );
}
