//! A script file a line runs is read at hook time, except where the guard
//! never opens a file: a credential folder of the home, by the path as
//! written or by its real path, or a hard link to one of the home's
//! secrets. Each is shown left unread beside the same text read where it
//! may be.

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
    let read = vec![ScriptPayload {
        file: "run.sh".to_string(),
        payload: CODE.to_string(),
        interpreter: None,
        contents: CODE.to_string(),
    }];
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
