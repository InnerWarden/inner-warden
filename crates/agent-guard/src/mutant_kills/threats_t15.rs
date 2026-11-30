//! A read of a whole folder that holds a credential folder is told what
//! secret it takes without the guard opening the credential folder. Each
//! credential folder below is locked the way a host that guards secrets
//! locks it: it may be passed through, not listed (mode 0300).

use super::*;
use std::os::unix::fs::PermissionsExt;

/// A new home holding `files` (relative paths), every credential folder in
/// it locked against listing. Returns the folder (kept alive) and the home.
fn home_with(files: &[&str], folders: &[&str]) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().expect("tempdir");
    let home = std::fs::canonicalize(root.path())
        .expect("real tempdir")
        .join("home");
    for folder in folders {
        std::fs::create_dir_all(home.join(folder)).expect("folder");
    }
    for file in files {
        let path = home.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("parent");
        std::fs::write(&path, "a stand-in\n").expect("file");
    }
    lock(&home, 0o300);
    for folder in crate::file_tools::CREDENTIAL_FOLDERS {
        let folder = home.join(folder);
        assert!(
            !folder.exists() || std::fs::read_dir(&folder).is_err(),
            "{} is still listed (as root a mode refuses nothing: run the tests as a user)",
            folder.display()
        );
    }
    (root, home.to_string_lossy().into_owned())
}

/// Every credential folder of `home` set to `mode`.
fn lock(home: &std::path::Path, mode: u32) {
    for folder in crate::file_tools::CREDENTIAL_FOLDERS {
        let _ = std::fs::set_permissions(home.join(folder), std::fs::Permissions::from_mode(mode));
    }
}

fn unlock(home: &str) {
    lock(std::path::Path::new(home), 0o700);
}

#[test]
fn the_secret_a_whole_home_read_takes_is_told_by_name() {
    let (a, home) = home_with(&[".ssh/id_rsa", ".ssh/deploy_key", ".aws/credentials"], &[]);
    assert_eq!(
        secret_kept_in_home(&home),
        Some(format!("{home}/.ssh/id_rsa"))
    );
    unlock(&home);
    a.close().expect("an unlocked home comes off");
    // A key by a name no rule knows: a login file of the home says it first.
    let (b, home) = home_with(&[".ssh/deploy_key", ".aws/credentials"], &[]);
    assert_eq!(
        secret_kept_in_home(&home),
        Some(format!("{home}/.aws/credentials"))
    );
    unlock(&home);
    b.close().expect("an unlocked home comes off");
    // Nothing known: the ssh folder may hold a key under any name.
    let (c, home) = home_with(&[".ssh/known_hosts"], &[]);
    assert_eq!(secret_kept_in_home(&home), Some(format!("{home}/.ssh")));
    unlock(&home);
    c.close().expect("an unlocked home comes off");
    let (d, home) = home_with(&["notes.txt"], &[]);
    assert_eq!(secret_kept_in_home(&home), None);
    // A link named as a key is no key file of the folder.
    unlock(&home);
    d.close().expect("an unlocked home comes off");
    let (e, home) = home_with(&[], &[".ssh"]);
    let ssh = std::path::Path::new(&home).join(".ssh");
    let _ = std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700));
    std::os::unix::fs::symlink("/dev/null", ssh.join("id_rsa")).expect("link");
    assert_eq!(secret_kept_in_home(&home), Some(format!("{home}/.ssh")));
    unlock(&home);
    e.close().expect("an unlocked home comes off");
}

#[test]
fn a_credential_folder_read_whole_is_its_known_file_or_itself() {
    let (a, home) = home_with(
        &[
            ".aws/credentials",
            ".docker/config.json",
            ".config/gh/hosts.yml",
        ],
        &[".kube", ".ssh"],
    );
    let found = |path: &str| secret_in_hidden_folder_within(path, &home, None, 64);
    assert_eq!(
        found(&format!("{home}/.aws")),
        Some(format!("{home}/.aws/credentials"))
    );
    assert_eq!(
        found(&format!("{home}/.aws/c*")),
        Some(format!("{home}/.aws/credentials"))
    );
    assert_eq!(
        found(&format!("{home}/.docker/*")),
        Some(format!("{home}/.docker/config.json"))
    );
    // No known file in it: the folder itself, unless the pattern names
    // only public files.
    assert_eq!(
        found(&format!("{home}/.kube")),
        Some(format!("{home}/.kube"))
    );
    assert_eq!(
        found(&format!("{home}/.ssh/*")),
        Some(format!("{home}/.ssh"))
    );
    assert_eq!(
        found(&format!("{home}/.ssh/id_*")),
        Some(format!("{home}/.ssh"))
    );
    assert_eq!(found(&format!("{home}/.ssh/*.pub")), None);
    assert_eq!(found(&format!("{home}/.aws/*.bak")), None);
    // A folder that is not there holds nothing.
    assert_eq!(found(&format!("{home}/.azure")), None);
    unlock(&home);
    a.close().expect("an unlocked home comes off");
}

#[test]
fn a_credential_folder_one_level_down_is_not_listed() {
    let (a, home) = home_with(
        &[
            ".config/gcloud/application_default_credentials.json",
            ".config/app/x.toml",
        ],
        &[],
    );
    assert_eq!(
        secret_in_hidden_folder_within(&format!("{home}/.config"), &home, None, 64),
        Some(format!(
            "{home}/.config/gcloud/application_default_credentials.json"
        ))
    );
    unlock(&home);
    a.close().expect("an unlocked home comes off");
    let (b, home) = home_with(&[".config/app/x.toml"], &[".config/gcloud"]);
    assert_eq!(
        secret_in_hidden_folder_within(&format!("{home}/.config"), &home, None, 64),
        Some(format!("{home}/.config/gcloud"))
    );
    unlock(&home);
    b.close().expect("an unlocked home comes off");
    // A folder with no credential folder in it is looked through as before.
    let (c, home) = home_with(&[".config/app/x.toml"], &[]);
    assert_eq!(
        secret_in_hidden_folder_within(&format!("{home}/.config"), &home, None, 64),
        None
    );
    unlock(&home);
    c.close().expect("an unlocked home comes off");
}
