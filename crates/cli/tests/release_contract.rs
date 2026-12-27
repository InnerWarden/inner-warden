//! The release pipeline's promises, checked against the pipeline.
//!
//! A release cannot be exercised from a test: cutting one publishes binaries to
//! real users. So the next best thing is to read the workflow and assert the
//! properties a customer depends on, which is enough to catch the failure this
//! file exists for.
//!
//! That failure, found in the 2026-08-22 technical due-diligence audit (S3): the
//! rolling `iw-guard` release body advertised `IW_GUARD_TAG=guard-vX.Y.Z`, and
//! the live installer really does honour that variable
//! (`RELEASE_TAG="${IW_GUARD_TAG:-iw-guard}"`), but no `guard-vX.Y.Z` release
//! was ever created. `gh release view guard-v1.3.7` returned "release not
//! found". A documented capability did nothing; reproducible installs were
//! impossible; and because the rolling tag's binaries are replaced on every cut,
//! undoing a bad release meant re-running the whole pipeline from an older
//! commit, since the previous binaries no longer existed anywhere.

const WORKFLOW: &str = include_str!("../../../.github/workflows/release-guard.yml");

/// Every cut must publish an immutable per-version tag.
///
/// FAILS ON REVERT: delete the versioned publish step and the pin the release
/// body advertises has nothing to resolve to again.
#[test]
fn a_release_publishes_an_immutable_versioned_tag() {
    assert!(
        WORKFLOW.contains("tag_name: guard-v${{ steps.version.outputs.guard_version }}"),
        "no step publishes a guard-vX.Y.Z release, so IW_GUARD_TAG has nothing \
         to pin to and there is no artefact to roll back to"
    );
}

/// And the rolling tag must survive, because that is what the install command
/// on the website resolves to.
#[test]
fn the_rolling_tag_is_still_published() {
    assert!(
        WORKFLOW.contains("tag_name: iw-guard"),
        "the documented one-line install pulls from the rolling tag; removing it \
         breaks every default install"
    );
}

/// Both releases must carry the SAME bytes.
///
/// A versioned release built or signed separately would be a different artefact
/// wearing the same version number, which is worse than not having one: a
/// rollback would restore something nobody tested.
#[test]
fn both_releases_ship_the_same_signed_artefacts() {
    let uploads: Vec<&str> = WORKFLOW
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("files:"))
        .collect();

    assert!(
        uploads.len() >= 2,
        "expected an upload for the versioned release and one for the rolling \
         release, found {}: {uploads:?}",
        uploads.len()
    );
    assert!(
        uploads.iter().all(|f| *f == "files: dist/*"),
        "every release must upload the same staged, signed directory: {uploads:?}"
    );
}

/// A published version is never overwritten.
///
/// This is the property that makes rollback real. Without it, re-running the
/// pipeline on an old tag would replace the bytes a customer pinned to, and the
/// thing they pinned to in order to be safe would move under them.
///
/// FAILS ON REVERT: remove the guard step and a re-run silently republishes.
#[test]
fn a_published_version_cannot_be_republished() {
    assert!(
        WORKFLOW.contains("Refuse to overwrite a published version"),
        "nothing stops a second publish onto an existing guard-vX.Y.Z tag"
    );

    let guard_at = WORKFLOW
        .find("Refuse to overwrite a published version")
        .expect("guard step present");
    let publish_at = WORKFLOW
        .find("Publish immutable guard-vX.Y.Z release")
        .expect("versioned publish step present");
    assert!(
        guard_at < publish_at,
        "the overwrite check has to run BEFORE the publish, or it is checking a \
         tag the step above it just created"
    );
}

/// The version in the tag comes from the binary, not from the tag or a manifest.
///
/// The workflow already refuses a tag that disagrees with the built binary. The
/// versioned release has to use that same measured value, or `guard-v1.3.7`
/// could end up containing a binary that reports something else, which is
/// exactly the class of defect the existing check was written for.
#[test]
fn the_published_version_is_measured_from_the_binary() {
    assert!(
        WORKFLOW.contains("ver=\"$(./dist/innerwarden-linux-x86_64 --version"),
        "the version must be read from the built binary"
    );
    assert!(
        WORKFLOW.contains("echo \"guard_version=$ver\" >> \"$GITHUB_OUTPUT\""),
        "and the versioned release must reuse that measured value rather than \
         deriving its own"
    );
}

/// A published cut must be traceable to the commit it was built from.
///
/// 1.5.2 shipped binaries, npm and deb/rpm from d98eabd by `workflow_dispatch`
/// and the `guard-v1.5.2` source tag was never pushed; nothing in the run
/// noticed. The publish job now checks this repository for the tag at the
/// built commit and ends red without it.
///
/// FAILS ON REVERT: remove the step and nothing compares the source tag with
/// the built commit again.
#[test]
fn a_release_checks_its_source_tag_names_the_built_commit() {
    let step = WORKFLOW
        .split("- name: ")
        .find(|s| s.starts_with("The source carries guard-vX.Y.Z at the commit that was built"))
        .expect("no step checks the source tag of the published cut");
    for needed in [
        "git ls-remote",
        "refs/tags/${tag}",
        "refs/tags/${tag}^{}",
        "github.sha",
        "exit 1",
    ] {
        assert!(
            step.contains(needed),
            "the tag check lost `{needed}`:\n{step}"
        );
    }
    let publish = WORKFLOW
        .find("- name: Publish rolling iw-guard release")
        .expect("rolling publish");
    let check = WORKFLOW
        .find("- name: The source carries guard-vX.Y.Z")
        .expect("tag check");
    assert!(check > publish, "the check runs once the cut is published");
}

const NFPM: &str = include_str!("../../../packaging/nfpm.yaml");

/// The `.deb`/`.rpm` install `/usr/bin/innerwarden` and no shortcut.
///
/// `iw` is the name of the Linux wireless configuration tool (`/usr/sbin/iw`,
/// package `iw`); a system package that put an `iw` of ours on PATH would
/// shadow it, or collide with the distro's package outright. The shell
/// installer's `iw`/`iw-guard` links and npm's `iw` live in the user's own
/// directories; the system packages stay out of that name. The site once
/// promised both shortcuts for every install method.
///
/// FAILS ON REVERT: add a `dst: /usr/bin/iw` entry and this names it.
#[test]
fn the_system_packages_install_innerwarden_and_no_iw() {
    let dsts: Vec<&str> = NFPM
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("dst:"))
        .map(str::trim)
        .collect();
    assert!(
        dsts.contains(&"/usr/bin/innerwarden"),
        "the packages must install the CLI: {dsts:?}"
    );
    for dst in &dsts {
        let name = dst.rsplit('/').next().unwrap_or(dst);
        assert!(
            name != "iw" && name != "iw-guard",
            "{dst}: a system package must not install a shortcut on PATH"
        );
    }
}

/// Every channel that hands out the binary hands out the notice of the MIT
/// rules inside it (`rules/atr`), which that licence asks of every copy.
///
/// FAILS ON REVERT: take either file out of the Linux packages, the npm
/// platform packages or the release assets and this names the channel.
#[test]
fn every_channel_ships_the_notice_of_the_rules_it_embeds() {
    const NPM: &str = include_str!("../../../npm/scripts/build.mjs");
    const PACKAGES: &str = include_str!("../../../packaging/build-linux-packages.sh");
    const NOTICE: &str = include_str!("../../../NOTICE");
    const ATR: &str = include_str!("../../../LICENSES/ATR-MIT.txt");
    assert!(ATR.contains("Permission is hereby granted, free of charge"));
    assert!(NOTICE.contains("Agent Threat Rules"));
    for (channel, text, needed) in [
        ("nfpm.yaml", NFPM, "dst: /usr/share/doc/innerwarden/NOTICE"),
        (
            "nfpm.yaml",
            NFPM,
            "dst: /usr/share/doc/innerwarden/ATR-MIT.txt",
        ),
        ("the packages script", PACKAGES, "$ROOT/NOTICE|g"),
        (
            "the packages script",
            PACKAGES,
            "$ROOT/LICENSES/ATR-MIT.txt|g",
        ),
        (
            "npm",
            NPM,
            r#"files: ["bin", "LICENSE", "NOTICE", "ATR-MIT.txt"]"#,
        ),
        ("npm", NPM, r#"join(pkgDir, "NOTICE")"#),
        ("npm", NPM, r#"join(pkgDir, "ATR-MIT.txt")"#),
        (
            "the release assets",
            WORKFLOW,
            "cp source/NOTICE dist/NOTICE",
        ),
        (
            "the release assets",
            WORKFLOW,
            "cp source/LICENSES/ATR-MIT.txt dist/ATR-MIT.txt",
        ),
        (
            "the asset check",
            WORKFLOW,
            "for name in NOTICE ATR-MIT.txt; do",
        ),
    ] {
        assert!(text.contains(needed), "{channel} does not ship {needed}");
    }
    // The job that gathers the assets has no checkout of its own at the root.
    let source = WORKFLOW.find("path: source").expect("the source checkout");
    assert!(source < WORKFLOW.find("cp source/NOTICE").unwrap());
}

/// The installers are signed like the binaries, and after the pinned key is
/// stamped into them.
///
/// The key pinned inside `iw-guard-install.sh` lets it refuse a swapped binary,
/// but nothing vouched for the installer itself: it shipped with no checksum
/// and no signature, so a person could not check the script before piping it
/// to a shell. Signing it BEFORE the stamp would sign bytes nobody downloads.
///
/// FAILS ON REVERT: drop the signing loop, move it above the stamp, or drop the
/// installers from the manifest check.
#[test]
fn the_installers_ship_signed_sidecars_of_the_stamped_bytes() {
    let stamp = WORKFLOW
        .find("sed -i \"s|\\${IW_GUARD_PUBKEY:-")
        .expect("the step that stamps the pinned key into the installer is gone");
    let sign = WORKFLOW
        .find("for installer in dist/iw-guard-install.sh dist/install.ps1; do")
        .expect("no step signs the installers");
    assert!(
        sign > stamp,
        "the installers are signed before the key is stamped in, so the \
         published sidecars cover bytes nobody downloads"
    );
    let loop_body = &WORKFLOW[sign..];
    let loop_body = &loop_body[..loop_body.find("done").expect("unterminated loop")];
    for sidecar in ["\"${installer}.sha256\"", "\"${installer}.sig\""] {
        assert!(
            loop_body.contains(sidecar),
            "the installer loop does not write {sidecar}"
        );
    }
    let manifest = WORKFLOW
        .find("for name in iw-guard-install.sh install.ps1; do")
        .expect("the asset manifest no longer requires the installers");
    let manifest_body = &WORKFLOW[manifest..];
    let manifest_body = &manifest_body[..manifest_body.find("done").expect("unterminated loop")];
    for sidecar in ["${name}.sha256", "${name}.sig"] {
        assert!(
            manifest_body.contains(sidecar),
            "a release missing an installer's {sidecar} would still publish"
        );
    }
}

/// The installer creates `~/.local/bin` and the binary with the caller's
/// umask; under a 0002 login umask they came out group-writable and the CLI
/// refused its own binary. A release whose installer does not set `umask 022`
/// is stopped, before the installer is stamped and signed.
///
/// FAILS ON REVERT: drop the step, or move it after the stamp, and an
/// installer without the umask publishes.
#[test]
fn a_release_stops_an_installer_that_does_not_set_its_umask() {
    let step = WORKFLOW
        .find("- name: Installer sets its own umask")
        .expect("no step checks that the installer sets its own umask");
    let stamp = WORKFLOW
        .find("sed -i \"s|\\${IW_GUARD_PUBKEY:-")
        .expect("the step that stamps the pinned key into the installer is gone");
    assert!(
        step < stamp,
        "the umask is checked after the installer is stamped"
    );
    let body = &WORKFLOW[step..];
    let end = body[1..].find("- name:").map_or(body.len(), |at| at + 1);
    let body = &body[..end];
    assert!(
        body.contains("dist/iw-guard-install.sh") && body.contains("exit 1"),
        "the umask step does not fail the release: {body}"
    );
}

/// The pattern the umask step greps for matches the ways the installer may
/// write the line, and not a comment or another umask.
#[cfg(unix)]
#[test]
fn the_umask_pattern_matches_the_installer_line() {
    let start = WORKFLOW
        .find("grep -Eq '")
        .expect("the umask step greps the installer")
        + "grep -Eq '".len();
    let pattern = &WORKFLOW[start..start + WORKFLOW[start..].find('\'').unwrap()];
    assert!(pattern.contains("umask"), "{pattern}");
    let matches = |line: &str| {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("install.sh");
        std::fs::write(&file, format!("#!/bin/sh\nset -eu\n{line}\necho done\n")).unwrap();
        std::process::Command::new("grep")
            .arg("-Eq")
            .arg(pattern)
            .arg(&file)
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    for line in [
        "umask 022",
        "umask 0022",
        "  umask 022",
        "umask 022 # every path 0755",
    ] {
        assert!(matches(line), "{line:?} must pass the release step");
    }
    for line in ["# umask 022", "umask 002", "umask 0027", "echo umask 022"] {
        assert!(!matches(line), "{line:?} must not pass the release step");
    }
}

/// A build folder never reaches the public repository. A cross build put
/// into `target-linux` (its `CARGO_TARGET_DIR`) was committed once: 2880
/// files, about 840 MiB, with the builder's local paths in them. Only
/// `target` was ignored.
///
/// FAILS ON REVERT: drop `/target-*/` from `.gitignore`.
#[test]
fn every_build_folder_is_kept_out_of_the_repository() {
    let ignore = include_str!("../../../.gitignore");
    assert!(
        ignore.lines().any(|line| line.trim() == "/target-*/"),
        "a build folder named target-<something> is not ignored"
    );
}
