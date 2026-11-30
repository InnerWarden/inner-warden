//! The guard never opens a folder a tool keeps credentials in. Each home
//! below locks its credential folders the way a host that guards secrets
//! does: they may be passed through (`stat` of a file in them works) but
//! not listed (mode 0300, no read). A listing would fail there, so what
//! these tests find is found by name and metadata alone.

use super::*;
use std::os::unix::fs::PermissionsExt;

/// A home under a new folder, its `~/.ssh` holding `files` (name, mode),
/// locked against listing. Returns the folder (kept alive), the home and
/// the place the work happens in.
fn locked_home(files: &[(&str, u32)]) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().expect("tempdir");
    let root_path = std::fs::canonicalize(root.path()).expect("real tempdir");
    let home = root_path.join("home");
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(&ssh).expect("ssh");
    for (name, mode) in files {
        let file = ssh.join(name);
        std::fs::write(&file, "a stand-in\n").expect("file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(*mode)).expect("mode");
    }
    std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o300)).expect("lock");
    assert!(
        std::fs::read_dir(&ssh).is_err(),
        "{} is still listed (as root a mode refuses nothing: run the tests as a user)",
        ssh.display()
    );
    let work = root_path.join("work");
    std::fs::create_dir_all(&work).expect("work");
    (root, home, work)
}

/// Unlock `~/.ssh` so the folder can be removed.
fn unlock(home: &Path) {
    let _ = std::fs::set_permissions(home.join(".ssh"), std::fs::Permissions::from_mode(0o700));
}

#[test]
fn a_hard_link_to_a_key_is_found_without_listing_its_folder() {
    let (root, home, work) = locked_home(&[
        ("id_ed25519", 0o600),
        ("deploy_key", 0o600),
        ("config", 0o644),
    ]);
    let ssh = home.join(".ssh");
    let link = |name: &str, to: &Path| {
        let at = work.join(name);
        std::fs::hard_link(to, &at).expect("hard link");
        at
    };
    // A key by its own name: the name says which.
    let named = link("a", &ssh.join("id_ed25519"));
    assert_eq!(
        same_secrets(&named, Some(&home)),
        vec![ssh.join("id_ed25519")]
    );
    // A key by a name no rule knows: the folder it may be in.
    let unnamed = link("b", &ssh.join("deploy_key"));
    assert_eq!(same_secrets(&unnamed, Some(&home)), vec![ssh.clone()]);
    // A file others may read is no private key `ssh` would use.
    let config = link("c", &ssh.join("config"));
    assert_eq!(same_secrets(&config, Some(&home)), Vec::<PathBuf>::new());
    // One name only: no hard link to anything.
    let lone = work.join("lone");
    std::fs::write(&lone, "x\n").expect("lone");
    std::fs::set_permissions(&lone, std::fs::Permissions::from_mode(0o600)).expect("mode");
    assert_eq!(same_secrets(&lone, Some(&home)), Vec::<PathBuf>::new());
    // Two names, owner only, but a home with no `~/.ssh` holds no key.
    let bare = home.parent().expect("root").join("bare");
    std::fs::create_dir_all(&bare).expect("bare home");
    assert_eq!(same_secrets(&unnamed, Some(&bare)), Vec::<PathBuf>::new());
    // A file with a second name that its group may read (a `cp -al`
    // backup, a package store) is no private key either.
    let shared = work.join("shared");
    std::fs::write(&shared, "x\n").expect("shared");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o640)).expect("mode");
    std::fs::hard_link(&shared, work.join("shared2")).expect("second name");
    assert_eq!(same_secrets(&shared, Some(&home)), Vec::<PathBuf>::new());
    unlock(&home);
    root.close().expect("an unlocked home comes off");
}

#[test]
fn a_file_of_the_ssh_folder_by_another_spelling_is_that_file() {
    let (root, home, work) = locked_home(&[("deploy_key", 0o644)]);
    let ssh = home.join(".ssh");
    let folder_link = work.join("s");
    std::os::unix::fs::symlink(&ssh, &folder_link).expect("folder link");
    assert_eq!(
        same_secrets(&folder_link.join("deploy_key"), Some(&home)),
        vec![ssh.join("deploy_key")]
    );
    // The names a read tool says for it.
    let other = other_names_of(
        &folder_link.join("deploy_key").to_string_lossy(),
        &WriteContext {
            cwd: Some(&work),
            home: Some(&home),
            guard_program: None,
        },
    );
    assert!(
        other.contains(&ssh.join("deploy_key").to_string_lossy().into_owned()),
        "{other:?}"
    );
    unlock(&home);
    root.close().expect("an unlocked home comes off");
}

#[test]
fn a_credential_folder_is_known_by_name_in_any_case_or_by_identity() {
    let (root, home, work) = locked_home(&[]);
    let aws = home.join(".aws");
    std::fs::create_dir_all(&aws).expect("aws");
    for name in [
        ".ssh",
        ".SSH",
        ".aws",
        ".config/gcloud",
        ".docker",
        ".gnupg",
        ".kube",
    ] {
        assert!(is_credential_folder(&home.join(name), &home), "{name}");
    }
    for name in [".sshx", ".config", ".cache", "ssh", ".config/gh"] {
        assert!(!is_credential_folder(&home.join(name), &home), "{name}");
    }
    let link = work.join("k");
    std::os::unix::fs::symlink(&aws, &link).expect("link");
    assert!(is_credential_folder(&link, &home));
    assert!(!is_credential_folder(&work, &home));
    assert!(!same_folder_as_a_credential_folder(
        &work.join("none"),
        &home
    ));
    unlock(&home);
    root.close().expect("an unlocked home comes off");
}
