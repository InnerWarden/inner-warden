//! `innerwarden upgrade` - update the Community binary in place to the latest
//! signed release.
//!
//! # Why it no longer runs the installer (audit SEC-01)
//!
//! This used to fetch `https://innerwarden.com/free` and pipe it to `sh`, on the
//! reasoning that reusing the official installer was a stronger trust path than
//! reimplementing verification. The reasoning had a hole: the Ed25519 pin the
//! installer checks against lives INSIDE the installer. The trust anchor
//! travelled with the artifact it was meant to authenticate, so whoever could
//! serve the script could serve its key too, and the check passed either way.
//!
//! The already-installed binary is the better anchor: it is on disk because a
//! human put it there, and it can carry the key. So the update now downloads the
//! release asset and its two sidecars and verifies them against the key compiled
//! into THIS binary. Nothing downloaded is executed in order to decide whether
//! what was downloaded can be trusted.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::release_verify;
use crate::upgrade_plan;

/// Cap on a downloaded artifact. Generous against the real binaries (single
/// digit MB) and bounded so a hostile or broken endpoint cannot stream until the
/// machine runs out of memory.
const MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;

/// What an invocation of `upgrade` was asked to do.
///
/// Extracted from `cmd` so the refusal is a value a test can hold, rather than a
/// side effect a test can only infer. The previous test for this asserted the
/// ORDER OF SUBSTRINGS IN THIS FILE'S OWN SOURCE ("unknown option" appears
/// before "fetching {asset}"), which is true of a file that never runs and says
/// nothing about what an unknown flag does.
///
/// That mattered here more than most places: `upgrade --check` performed a real
/// upgrade on a live host on 2026-08-21. The least-tested critical path had
/// already shipped the defect its tests were supposed to prevent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Refuse: the flag was not understood. Carries the offending argument.
    ///
    /// A mutating command must not silently ignore what it was asked. The
    /// failure mode of guessing wrong on THIS command is replacing the running
    /// binary.
    Refuse(String),
    /// Report whether an upgrade exists and change nothing.
    Check,
    /// Download, verify, and replace.
    ///
    /// `forced` carries `--yes`/`-y`, which until now was accepted and did
    /// nothing at all. It is the acknowledgement that overrides the refusal of
    /// a copy npm, apt or dnf installed, and nothing else: it does not skip
    /// verification, and it cannot turn a `--check` into an install.
    Upgrade { forced: bool },
}

/// Usage for `innerwarden upgrade`, named as it was invoked (`update` and
/// `self-update` reach the same code). Printed by `help::for_invocation` before
/// dispatch, so this command never has to recognise a help flag itself.
pub(crate) fn help_text(verb: &str) -> String {
    let p = crate::prog();
    format!(
        "{p} {verb} [--check] [--yes]\n  \
         Update the InnerWarden Community binary in place to the latest signed\n  \
         release. It downloads the release asset and verifies its SHA-256 and its\n  \
         Ed25519 signature against the key compiled into this binary before replacing\n  \
         anything. The `iw` and `iw-guard` copies the installer laid beside it are\n  \
         replaced too. The new binary then rewires Claude Code's InnerWarden hook\n  \
         if it has one, adding a half this version screens and the old one did not\n  \
         (in the strictest mode its lines have). It does not add or rewire the hooks of\n  \
         Codex CLI, Gemini CLI or Hermes Agent: run `innerwarden agents connect\n  \
         <agent>` for those. Config is left untouched.\n\
         \n  \
         --check   report which version is published, and change nothing\n  \
         --yes     replace a copy npm, apt or dnf installed anyway (see the refusal\n  \
         \x20         for why not)"
    )
}

/// What `upgrade` does once its arguments are understood, before any byte of
/// the binary is fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// `--check`: report the published version and change nothing.
    Report,
    /// npm, apt or dnf installed this copy and `--yes` was not given.
    RefuseManaged,
    /// The probe could not write beside the binary. Carries the error.
    CannotReplace(String),
    /// Download, verify, replace.
    Proceed,
}

/// Pure: decide from the invocation, who manages the copy, and a probe that is
/// only run when the answer depends on it.
///
/// `--check` is decided FIRST and never probes. It used to come after the
/// replace probe, so on a binary the user cannot write (`/usr/bin/innerwarden`
/// from the `.deb` or `.rpm`, any root-owned copy) `innerwarden upgrade --check`
/// failed with "Permission denied" before it reported anything, and the probe
/// itself is a write beside the binary, which a read-only command must not make.
/// A managed copy is refused before the probe for the same reason: nothing is
/// written beside a file that belongs to a package manager.
pub fn gate(
    check_only: bool,
    forced: bool,
    managed: &upgrade_plan::Managed,
    probe: impl FnOnce() -> std::io::Result<()>,
) -> Gate {
    if check_only {
        return Gate::Report;
    }
    if upgrade_plan::managed_refusal_applies(managed, check_only, forced) {
        return Gate::RefuseManaged;
    }
    match probe() {
        Ok(()) => Gate::Proceed,
        Err(e) => Gate::CannotReplace(e.to_string()),
    }
}

/// The file this process runs from, every link resolved.
///
/// macOS reports the path the program was started by, so `iw upgrade` saw the
/// `iw` link rather than the binary: it renamed a regular file over the link
/// and left `innerwarden` on the old build, and `iw uninstall` unlinked the
/// link and left the binary. Linux already reports the resolved file. Windows
/// keeps the reported path: its installer lays copies, not links, and a
/// canonical Windows path carries a `\\?\` prefix the messages would print.
pub(crate) fn installed_binary() -> std::io::Result<PathBuf> {
    resolve_installed(&std::env::current_exe()?)
}

#[cfg(unix)]
fn resolve_installed(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

#[cfg(not(unix))]
fn resolve_installed(path: &Path) -> std::io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// The facts `upgrade_plan::managed_by` decides from: which system package, if
/// any, records `target`.
///
/// Asks the package database rather than guessing from the path, because
/// `/usr/bin/innerwarden` is also where `sudo IW_GUARD_DIR=/usr/bin` puts the
/// installer's copy. The tools are named by absolute path so the answer cannot
/// come from whatever a PATH entry calls itself. A tool that is missing, fails,
/// or names no owner yields no owner, which is how every install was treated
/// before. Linux only: nothing else ships the `.deb` or `.rpm`.
pub(crate) fn package_owner(target: &Path) -> Option<upgrade_plan::PackageOwner> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let path = target.as_os_str();
    if let Some(out) = query_package_db("/usr/bin/dpkg-query", &["-S".as_ref(), path]) {
        if let Some(package) = upgrade_plan::dpkg_owner(&out, target) {
            return Some(upgrade_plan::PackageOwner::Dpkg { package });
        }
    }
    let out = query_package_db(
        "/usr/bin/rpm",
        &[
            "-qf".as_ref(),
            "--queryformat".as_ref(),
            "%{NAME}\n".as_ref(),
            path,
        ],
    )?;
    upgrade_plan::rpm_owner(&out).map(|package| upgrade_plan::PackageOwner::Rpm { package })
}

/// Run a package database query and return its stdout, or nothing when the
/// tool is absent or does not answer with success.
fn query_package_db(program: &str, args: &[&std::ffi::OsStr]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Pure: what the arguments ask for.
///
/// There is no `Help` here: usage is answered in `main` before dispatch (see
/// `help::for_invocation`), so a help flag cannot arrive. If one ever did it
/// would be refused as the unknown option it is, which downloads nothing and
/// leaves the running binary alone.
pub fn plan_invocation(rest: &[String]) -> Invocation {
    if let Some(bad) = rest
        .iter()
        .find(|a| a.starts_with('-') && *a != "--check" && *a != "--yes" && *a != "-y")
    {
        return Invocation::Refuse(bad.clone());
    }
    if rest.iter().any(|a| a == "--check") {
        return Invocation::Check;
    }
    Invocation::Upgrade {
        forced: rest.iter().any(|a| a == "--yes" || a == "-y"),
    }
}

pub fn cmd(rest: &[String]) -> ExitCode {
    let invocation = plan_invocation(rest);

    // A mutating command must not silently ignore what it was asked to do.
    //
    // Only `--help` was recognised; every other flag fell through and the
    // binary was replaced anyway. `innerwarden upgrade --check` is the obvious
    // thing to type, it is exactly the flag the PAID CLI supports
    // (`innerwarden-ctl upgrade --check` reports and exits), and here it
    // performed the upgrade. Found on a live host 2026-08-21 while trying to
    // check whether an upgrade was available: it upgraded.
    //
    // Unknown flags are now refused rather than ignored, because the failure
    // mode of guessing wrong on THIS command is replacing the running binary.
    if let Invocation::Refuse(bad) = &invocation {
        eprintln!("innerwarden upgrade: unknown option {bad}.");
        eprintln!("  Nothing was downloaded. The installed binary is untouched.");
        eprintln!("  Try: innerwarden upgrade [--check]");
        return ExitCode::from(2);
    }
    let check_only = invocation == Invocation::Check;
    let forced = invocation == Invocation::Upgrade { forced: true };

    let current = env!("CARGO_PKG_VERSION");
    let Some(asset) = upgrade_plan::asset_for_this_host() else {
        eprintln!(
            "innerwarden upgrade: no published build for {}/{}.",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return ExitCode::from(1);
    };
    let Ok(target) = installed_binary() else {
        eprintln!("innerwarden upgrade: could not locate the running binary.");
        return ExitCode::from(1);
    };
    let managed = upgrade_plan::managed_by(&target, package_owner(&target).as_ref());
    let arch = std::env::consts::ARCH;

    // A managed copy must not be replaced by hand, and that has to be said
    // BEFORE the download rather than after a failure.
    //
    // `upgrade_plan` already documented this hazard and `managed_by` already
    // detected it, but both callers were on the FAILURE path: the warning only
    // ever appeared when the replace had ALSO failed, which happens when npm's
    // prefix is root-owned. Under `npm config set prefix ~/.npm-global`, which
    // is exactly what the install page recommends, the prefix is user-owned, so
    // the replace SUCCEEDS. The user is told "Upgrade complete", npm goes on
    // believing it ships the old version, and the next `npm install -g` silently
    // puts the old binary back. The only case the advice existed for was the one
    // case it was never shown in. The `.deb` and `.rpm` are refused the same way.
    //
    // Then prove we can replace the binary BEFORE downloading it. The check
    // used to happen implicitly, at the rename, after the download and both
    // signature checks had already run, so someone whose CLI came from
    // `npm install -g` waited through the whole verified download to be told
    // "Permission denied". Fail in the first second instead, and say which
    // command to run. `--check` is decided before either: see `gate`.
    match gate(check_only, forced, &managed, || can_replace(&target)) {
        Gate::Report => {}
        Gate::RefuseManaged => {
            for line in upgrade_plan::managed_refusal_lines(
                &target,
                &managed,
                running_as_root(),
                std::env::consts::OS,
                arch,
            ) {
                eprintln!("{line}");
            }
            return ExitCode::from(2);
        }
        Gate::CannotReplace(e) => {
            eprintln!("innerwarden upgrade: cannot replace the installed binary ({e}).");
            eprintln!("  Nothing was downloaded. The installed binary is untouched.");
            eprintln!();
            for line in upgrade_plan::cannot_replace_advice(&target, &managed, running_as_root()) {
                eprintln!("{line}");
            }
            return ExitCode::from(1);
        }
        Gate::Proceed => {
            // A parked image from the previous Windows upgrade (see
            // install_verified). Only on the path that replaces: `--check`
            // changes nothing.
            let _ = std::fs::remove_file(upgrade_plan::parked_path(&target));
        }
    }

    if check_only {
        // Report, change nothing.
        //
        // This used to fetch the small `.sha256` sidecar, DISCARD it, and print
        // "Run `innerwarden upgrade` to install it" on any HTTP success. It said
        // that on 1.3.7 while 1.3.7 was the published release, because a
        // reachable sidecar says only that a release exists, never which one. So
        // it answered "yes, upgrade" to every host that could reach GitHub, and
        // a check that cannot say "no" answers nothing.
        //
        // The published version is named in the manifest the release workflow
        // generates from the built binary's own `--version` and uploads beside
        // the binaries, so compare against that. Still small, still no binary
        // download.
        let manifest_url = upgrade_plan::manifest_url_from(upgrade_plan::RELEASE_BASE);
        let manifest = match fetch_text(&manifest_url) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("innerwarden upgrade --check: could not reach the release ({e}).");
                eprintln!("  Nothing was downloaded. The installed binary is untouched.");
                return ExitCode::from(1);
            }
        };
        let outcome = upgrade_plan::check_outcome(current, &manifest);
        for line in upgrade_plan::check_lines(&outcome, &asset, &managed, arch) {
            println!("{line}");
        }
        // "Could not tell" is not success. Exiting 0 there would let a script
        // treat an unanswerable check as a clean bill of health.
        return match outcome {
            upgrade_plan::CheckOutcome::Undetermined => ExitCode::from(1),
            _ => ExitCode::SUCCESS,
        };
    }

    // Already on the published build: say so and stop. This fetched and
    // replaced identical bytes and reported "Upgrade complete" every time it
    // was run on an up-to-date host (measured 2026-09-08, same sha before and
    // after). `--yes` still replaces, for a host whose file is suspect. A
    // manifest that cannot be read does not block the upgrade path below.
    if !forced {
        let manifest_url = upgrade_plan::manifest_url_from(upgrade_plan::RELEASE_BASE);
        if let Ok(manifest) = fetch_text(&manifest_url) {
            let outcome = upgrade_plan::check_outcome(current, &manifest);
            if upgrade_plan::nothing_to_do(&outcome) {
                for line in upgrade_plan::check_lines(&outcome, &asset, &managed, arch) {
                    println!("{line}");
                }
                return ExitCode::SUCCESS;
            }
        }
    }
    println!("InnerWarden Community {current}: fetching {asset}...");

    // One implementation, shared with the tests. Before this the download,
    // verification and install lived inline here, so the only way to test them
    // was to assert the order of substrings in this file, and that is how
    // `upgrade --check` shipped performing a real upgrade.
    match fetch_verify_install(upgrade_plan::RELEASE_BASE, &asset, &target) {
        FetchOutcome::Installed => {
            println!("Signature verified against this build's pinned release key.");
            println!();
            println!("Upgrade complete. Confirm with:  innerwarden --version");
            for line in rewire_agents_after_upgrade(&target) {
                println!("{line}");
            }
            for line in closing_advice(
                &still_running(crate::dashboard::DEFAULT_BIND, crate::SERVE_BIND),
                crate::dashboard::DEFAULT_BIND,
                crate::SERVE_BIND,
            ) {
                println!("{line}");
            }
            for line in refresh_openclaw_files(&target) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        FetchOutcome::DownloadFailed(what) => fail(&format!("could not download the {what}")),
        FetchOutcome::VerificationFailed(why) => {
            eprintln!("innerwarden upgrade: REFUSED, {why}.");
            eprintln!("  Nothing was changed. The installed binary is untouched.");
            ExitCode::from(1)
        }
        FetchOutcome::InstallFailed(e) => {
            eprintln!("innerwarden upgrade: verified, but could not replace the binary: {e}");
            eprintln!();
            for line in upgrade_plan::cannot_replace_advice(&target, &managed, running_as_root()) {
                eprintln!("{line}");
            }
            ExitCode::from(1)
        }
    }
}

/// Can the binary actually be replaced, right now, by this user?
///
/// Writing and removing the real staging file is the honest test: it exercises
/// the same directory, the same filename, and the same permissions the upgrade
/// will use. Inspecting the mode bits instead would guess, and would guess
/// wrong under a read-only mount, an immutable flag, or a full disk.
fn can_replace(target: &Path) -> std::io::Result<()> {
    let staged = upgrade_plan::staging_path(target);
    write_executable(&staged, b"")?;
    std::fs::remove_file(&staged)
}

#[cfg(unix)]
fn running_as_root() -> bool {
    // getuid takes no arguments, touches no memory, and cannot fail.
    unsafe { libc::getuid() == 0 }
}

#[cfg(not(unix))]
fn running_as_root() -> bool {
    false
}

/// What of this product was found still running after the replace, each
/// recognised by what it says about itself, never by its port alone.
///
/// The old probe asked `127.0.0.1:8787/api/guard/meta` and called whatever
/// answered "the dashboard". But the Community dashboard listens on 8788
/// (`dashboard::DEFAULT_BIND`); 8787 is `serve` (`SERVE_BIND`) and the paid
/// agent's port. So a running Community dashboard was never named, the paid
/// agent was misnamed as "the dashboard", and a `serve` left on the deleted
/// binary was never named at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StillRunning {
    /// The Community dashboard answered on its default bind; the version it
    /// reports (empty when it named none).
    dashboard: Option<String>,
    /// The Community `serve` answered on its default bind.
    serve: bool,
}

/// PURE. The version a `/api/guard/meta` body reports, when the body is the
/// Community dashboard's (`edition: "community"`). Anything else, including
/// the paid agent's own meta, is not ours to restart.
fn community_dashboard_version(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if v.get("edition")?.as_str()? != "community" {
        return None;
    }
    Some(
        v.get("version")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string(),
    )
}

/// PURE. Are these two answers from the serve address the Community `serve`?
/// It answers an empty check with `400 {"error":"missing command"}` and any
/// other path with `404 not found`, over plain HTTP. Both are required: a
/// stranger on 8787 that happens to answer one of them is not named.
fn is_community_serve(
    empty_check: Option<&(u16, String)>,
    other_path: Option<&(u16, String)>,
) -> bool {
    let check_ok = empty_check.is_some_and(|(status, body)| {
        *status == 400
            && serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .as_deref()
                == Some("missing command")
    });
    let other_ok =
        other_path.is_some_and(|(status, body)| *status == 404 && body.trim() == "not found");
    check_ok && other_ok
}

/// I/O. One plain-HTTP request to a loopback address; the status and body of
/// whatever answered, `None` when nothing did. Short timeout: a failed probe
/// must never turn a successful upgrade into a scary ending.
fn probe(method: &str, url: &str, body: Option<&str>) -> Option<(u16, String)> {
    // Straight to the address, never through a proxy the environment names.
    let agent = crate::http_io::loopback_agent(std::time::Duration::from_millis(400), false, false);
    let response = match (method, body) {
        ("POST", Some(b)) => agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(b.as_bytes()),
        _ => agent.get(url).call(),
    };
    let mut response = response.ok()?;
    let status = response.status().as_u16();
    let text = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .unwrap_or_default();
    Some((status, text))
}

/// I/O. Ask the dashboard's and serve's default addresses who they are.
fn still_running(dashboard_bind: &str, serve_bind: &str) -> StillRunning {
    let dashboard = probe(
        "GET",
        &format!("http://{dashboard_bind}/api/guard/meta"),
        None,
    )
    .filter(|(status, _)| *status == 200)
    .and_then(|(_, body)| community_dashboard_version(&body));
    let empty_check = probe(
        "POST",
        &format!("http://{serve_bind}/api/agent/check-command"),
        Some(r#"{"command":""}"#),
    );
    let other = empty_check
        .as_ref()
        .and_then(|_| probe("GET", &format!("http://{serve_bind}/api/guard/meta"), None));
    StillRunning {
        dashboard,
        serve: is_community_serve(empty_check.as_ref(), other.as_ref()),
    }
}

/// Re-wire every connected agent after the binary is replaced.
///
/// Replacing a binary does not change a `settings.json` that was written by the
/// previous one, and an upgrade that only swaps the file leaves the wiring at
/// whatever the last INSTALL produced. That is not hypothetical here: this
/// release adds a `PostToolUse` hook, which is the half that carries tool
/// results in and makes the two-step attack visible. Without this, every
/// existing customer would upgrade into a build that HAS the defence and a
/// configuration that never invokes it, forever, and nothing would say so.
///
/// It is the same shape the installer's own comment already warns about:
/// "anything that only reaches fresh installs leaves every existing customer on
/// the broken seam forever."
///
/// The rewiring is done by the NEW binary (`agents rewire`), never by this
/// process. This process is the previous version and only knows its own
/// wiring: 1.6.12 rewired after installing 1.6.13 and wrote 1.6.12's, so Read,
/// Grep and Glob stayed unscreened
/// (NEW-20261116-upgrade-leaves-read-tools-unwired). It also waited for
/// auto-connect, which is off by default, so most hosts were not rewired at all.
///
/// Rewiring is idempotent, so on a host that needs nothing this is silent.
/// Failure is reported and never fails the upgrade: the new binary is already
/// on disk and refusing here would leave the operator believing the upgrade
/// did not happen.
fn rewire_agents_after_upgrade(target: &Path) -> Vec<String> {
    // Run it by the path the hooks name when that is this same file: on macOS
    // `target` is the file every link resolves to, and the new binary rewires
    // to the path it was started by, so a hook that names the link the person
    // uses would come out naming the file behind it.
    let program = innerwarden_agent_guard::hook::home_dir()
        .ok()
        .map(|home| crate::agent_policy::wired_name_of(&home, &target.display().to_string()))
        .map(PathBuf::from)
        .unwrap_or_else(|| target.to_path_buf());
    let ran = std::process::Command::new(&program)
        .args(["agents", "rewire"])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .map(|out| RefreshRun {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    rewire_report(ran.as_ref())
}

/// What the upgrade prints for the rewiring. PURE. Its own words when it ran;
/// when it could not run, or failed, the step by hand, because a hook left at
/// the previous version's wiring says nothing on its own.
fn rewire_report(ran: Option<&RefreshRun>) -> Vec<String> {
    match ran {
        Some(run) if run.code == Some(0) => {
            let mut lines: Vec<String> = run.stdout.lines().map(str::to_string).collect();
            if !lines.is_empty() {
                lines.insert(0, String::new());
            }
            lines
        }
        _ => {
            let mut lines = vec![String::new()];
            if let Some(run) = ran {
                lines.extend(
                    run.stdout
                        .lines()
                        .chain(run.stderr.lines())
                        .map(str::to_string),
                );
            }
            lines.extend([
                "The hooks were not rewired: the connected agents keep the previous wiring.".into(),
                "To bring them up to this version:  innerwarden agents rewire".into(),
                "then restart them. `innerwarden status` says what each one screens.".into(),
            ]);
            lines
        }
    }
}

/// What to print after a successful replace.
///
/// `innerwarden --version` reads the file on disk, so it reports the NEW
/// version the moment the rename lands. A dashboard that was already running
/// keeps the inode it started with and goes on serving the OLD one. On a real
/// machine those two surfaces disagreed for nine days, and the closing line
/// above sent the operator to the surface that agrees. A `serve` left running
/// is the same, and worse: it goes on screening commands with the old rules.
///
/// So name each one found running, where it is, and how to restart it. Text
/// only: nothing here restarts anything. Pure, because the wording is the
/// part worth pinning.
fn closing_advice(seen: &StillRunning, dashboard_bind: &str, serve_bind: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(version) = &seen.dashboard {
        let reports = if version.is_empty() {
            String::new()
        } else {
            format!(" (it reports {version})")
        };
        lines.extend([
            String::new(),
            format!("The dashboard on {dashboard_bind} is still executing the previous binary{reports}:"),
            "replacing a file does not change a process already running it.".into(),
            "Restart it to serve this version: stop it, then run  innerwarden dashboard".into(),
            "  (Its page will say so too, until you do.)".into(),
        ]);
    }
    if seen.serve {
        lines.extend([
            String::new(),
            format!("innerwarden serve on {serve_bind} is still executing the previous binary,"),
            "so it screens commands with the previous version's rules.".into(),
            "Restart it to screen with this version: stop it, then run  innerwarden serve".into(),
        ]);
    }
    lines
}

/// Bring what `observe install` wrote into OpenClaw (the message hook and the
/// reply plugin) up to the new version's, after a successful replace.
///
/// `observe install` writes those files once, and replacing the binary does
/// not touch them, so the gateway kept running whatever the previous version
/// wrote until the operator installed them again. This process IS the
/// previous version and cannot know what the new one ships, so it runs the
/// new binary's `observe refresh`, which replaces a file only where it is
/// exactly what some release wrote, names one somebody changed instead of
/// overwriting it, installs nothing that was not installed, and never
/// restarts the gateway. Nothing installed: nothing to say.
fn refresh_openclaw_files(target: &Path) -> Vec<String> {
    if !crate::observe_io::openclaw_files_present() {
        return Vec::new();
    }
    let ran = std::process::Command::new(target)
        .args(["observe", "refresh"])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .map(|out| RefreshRun {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    refresh_report(ran.as_ref())
}

/// What the new binary's `observe refresh` did, as the upgrade saw it.
struct RefreshRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// What the upgrade prints for the refresh. PURE.
///
/// The refresh's own words when it ran, set off by a blank line. When it
/// could not run at all, or answered as a binary that does not know the
/// command (exit 2), the step by hand: the hook stays whatever the previous
/// version wrote until somebody installs it again, and saying nothing is how
/// that went unnoticed.
fn refresh_report(ran: Option<&RefreshRun>) -> Vec<String> {
    match ran {
        Some(run) if run.code.is_some() && run.code != Some(2) => {
            let mut lines: Vec<String> = run
                .stdout
                .lines()
                .chain(run.stderr.lines())
                .map(str::to_string)
                .collect();
            if !lines.is_empty() {
                lines.insert(0, String::new());
            }
            lines
        }
        _ => vec![
            String::new(),
            "OpenClaw's message hook is still the one the previous version installed.".into(),
            "To run this version's:  innerwarden observe install".into(),
            "then restart the OpenClaw gateway. `innerwarden observe status` says".into(),
            "whether the installed hook is current.".into(),
        ],
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("innerwarden upgrade: {message}");
    ExitCode::from(1)
}

/// Write the verified bytes beside the target and rename over it.
///
/// The rename is the last step and is atomic on the same filesystem, so an
/// interrupted upgrade leaves either the old binary or the new one, never a
/// half-written file that still has the execute bit.
/// What a download-and-install attempt did.
///
/// Returned rather than printed so a test can assert on the OUTCOME. The
/// previous tests for this path asserted the order of substrings in this file's
/// own source, which is how `upgrade --check` shipped performing a real upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    /// Bytes arrived, verified against the pinned key, and replaced the target.
    Installed,
    /// Something could not be downloaded. Nothing was written.
    DownloadFailed(String),
    /// Bytes arrived and did not verify. Nothing was written.
    VerificationFailed(String),
    /// Verified, but the replacement itself failed. The previous binary is
    /// still in place, because the staged file is renamed over the target and
    /// a failed rename removes the staging file rather than the target.
    InstallFailed(String),
}

/// Download an asset from `base`, verify it, and replace `target`.
///
/// `base` is a parameter so the whole path can be driven against a local
/// server. Production passes the release base and nothing else does.
///
/// Verification uses the production `release_verify::verify_release`, so a test
/// that feeds this corrupted bytes or a foreign signature is exercising the code
/// compiled into the shipped binary rather than a copy of it.
pub fn fetch_verify_install(base: &str, asset: &str, target: &Path) -> FetchOutcome {
    let (bin_url, sha_url, sig_url) = upgrade_plan::urls_from(base, asset);

    let bytes = match fetch_bytes(&bin_url) {
        Ok(b) => b,
        Err(e) => return FetchOutcome::DownloadFailed(format!("release: {e}")),
    };
    let sha = match fetch_text(&sha_url) {
        Ok(t) => t,
        Err(e) => return FetchOutcome::DownloadFailed(format!("sha256 sidecar: {e}")),
    };
    let sig = match fetch_text(&sig_url) {
        Ok(t) => t,
        Err(e) => return FetchOutcome::DownloadFailed(format!("signature: {e}")),
    };

    if let Err(e) = release_verify::verify_release(&bytes, &sha, &sig) {
        return FetchOutcome::VerificationFailed(format!("{e:?}"));
    }
    match install_verified(target, &bytes) {
        Ok(()) => FetchOutcome::Installed,
        Err(e) => FetchOutcome::InstallFailed(e.to_string()),
    }
}

fn install_verified(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // Which of the names beside the binary are the installer's copies of it,
    // read BEFORE it is replaced: afterwards "the same bytes" means the new
    // ones. Windows refreshes its copies inside `land`.
    #[cfg(not(windows))]
    let copies = upgrade_plan::copies_to_refresh(&alias_facts(target), target);
    let staged = upgrade_plan::staging_path(target);
    write_executable(&staged, bytes)?;
    land(&staged, target)?;
    #[cfg(not(windows))]
    for copy in copies {
        if let Err(e) = refresh_copy(&copy, bytes) {
            eprintln!(
                "innerwarden upgrade: {} was not refreshed ({e}); re-run the installer to update it",
                copy.display()
            );
        }
    }
    Ok(())
}

/// Create `path` afresh and write `bytes` into it, executable.
///
/// Every staging name sits in the binary's directory, and that directory can
/// be writable by an account other than the one upgrading: `sudo innerwarden
/// upgrade` on a user's own install, whose agent runs as that user. A plain
/// write follows a link planted under the staging name, so root wrote the
/// release (or, for the probe, nothing: a truncation) over whatever the link
/// pointed at, and the rename then put the link itself where the binary was.
/// So whatever is at the name is removed first, which removes a link and not
/// what it points at, and `create_new` refuses a link or a file planted in
/// between. The mode is set on the open file, never through the path.
fn write_executable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Replace one of the installer's copies with the verified bytes, the same
/// way the binary itself is replaced: staged beside it, then one rename.
///
/// The shell installer copies the binary to `iw` and `iw-guard` where it
/// cannot make a link, and an upgrade used to replace only the binary, so
/// both went on running the build first installed. Best effort and reported,
/// never fatal: the binary itself is already the new one.
#[cfg(not(windows))]
fn refresh_copy(copy: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let staged = upgrade_plan::staging_path(copy);
    let landed = write_executable(&staged, bytes).and_then(|()| std::fs::rename(&staged, copy));
    if landed.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    landed
}

/// Bound on a file `alias_facts` reads whole. Far above any build: a release
/// is single digit MB, and an unoptimised Linux build with debug information
/// is about 135 MB, beyond the download cap above.
const MAX_BUILD_BYTES: u64 = 512 * 1024 * 1024;

/// What is at each installed name beside `exe` (`iw`, `iw-guard`, and
/// `innerwarden` when run as one of those). Names that are not there are left
/// out; a name that cannot be inspected is `Unreadable`, never "not there".
///
/// Shared by `uninstall` (which shortcuts go with the binary, and whether the
/// binary is the installer's at all) and `upgrade` (which copies follow it).
pub(crate) fn alias_facts(exe: &Path) -> Vec<upgrade_plan::AliasFact> {
    use upgrade_plan::{AliasEntry, AliasFact};
    // Read once, and only when a regular file beside it needs comparing.
    let mut exe_bytes: Option<Option<Vec<u8>>> = None;
    upgrade_plan::siblings_named(exe, std::env::consts::EXE_SUFFIX)
        .into_iter()
        .filter_map(|path| {
            let entry = match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Err(_) => AliasEntry::Unreadable,
                Ok(meta) if meta.file_type().is_symlink() => AliasEntry::Link {
                    resolves_to: std::fs::canonicalize(&path).ok(),
                },
                // Larger than any build could be: not one, and not worth reading.
                Ok(meta) if meta.is_file() && meta.len() > MAX_BUILD_BYTES => AliasEntry::File {
                    same_bytes: false,
                    innerwarden_build: false,
                },
                Ok(meta) if meta.is_file() => match std::fs::read(&path) {
                    Ok(bytes) => {
                        let ours = exe_bytes.get_or_insert_with(|| std::fs::read(exe).ok());
                        AliasEntry::File {
                            same_bytes: ours.as_deref() == Some(bytes.as_slice()),
                            innerwarden_build: upgrade_plan::is_innerwarden_build(
                                &bytes,
                                release_verify::RELEASE_PUBLIC_KEY_B64.as_bytes(),
                            ),
                        }
                    }
                    Err(_) => AliasEntry::Unreadable,
                },
                Ok(_) => AliasEntry::Unreadable,
            };
            Some(AliasFact { path, entry })
        })
        .collect()
}

/// Land the staged file on the target: one atomic rename, same directory.
#[cfg(not(windows))]
fn land(staged: &Path, target: &Path) -> std::io::Result<()> {
    match std::fs::rename(staged, target) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(staged);
            Err(e)
        }
    }
}

/// Land the staged file on the target on Windows. A running Windows image
/// cannot be replaced by a rename over it, but it can itself be renamed:
/// park it beside itself, land the staged file where it was, then try to
/// drop the parked one; while it still executes that removal fails and the
/// next `upgrade` clears it. Measured on a stock Windows Server 2022 on
/// 2026-09-08: the plain rename failed and the operator was told to run
/// `sudo`. The installer's copies beside the target must follow it, or
/// `iw --version` stays on the old build: best effort, reported, not fatal.
/// (Elsewhere `install_verified` refreshes them, after this lands.)
#[cfg(windows)]
fn land(staged: &Path, target: &Path) -> std::io::Result<()> {
    let parked = upgrade_plan::parked_path(target);
    let _ = std::fs::remove_file(&parked);
    if target.exists() {
        if let Err(e) = std::fs::rename(target, &parked) {
            let _ = std::fs::remove_file(staged);
            return Err(e);
        }
    }
    if let Err(e) = std::fs::rename(staged, target) {
        let _ = std::fs::rename(&parked, target);
        let _ = std::fs::remove_file(staged);
        return Err(e);
    }
    let _ = std::fs::remove_file(&parked);
    for sibling in upgrade_plan::sibling_copies(target) {
        if !sibling.exists() {
            continue;
        }
        let sib_parked = upgrade_plan::parked_path(&sibling);
        let _ = std::fs::remove_file(&sib_parked);
        let ok = std::fs::rename(&sibling, &sib_parked).is_ok()
            && std::fs::copy(target, &sibling).is_ok();
        if ok {
            let _ = std::fs::remove_file(&sib_parked);
        } else {
            let _ = std::fs::rename(&sib_parked, &sibling);
            eprintln!(
                "innerwarden upgrade: {} was not refreshed; re-run the installer to update it",
                sibling.display()
            );
        }
    }
    Ok(())
}

fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    let mut resp = crate::http_io::default_agent()
        .get(url)
        .call()
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(MAX_ARTIFACT_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.is_empty() {
        return Err("empty response".into());
    }
    Ok(buf)
}

/// Fetch a small text sidecar over HTTPS.
fn fetch_text(url: &str) -> Result<String, String> {
    crate::http_io::default_agent()
        .get(url)
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help says what the upgrade does to hooks: it rewires Claude
    /// Code's (`rewire_agents_after_upgrade`, `agents rewire`) and does not
    /// add Codex CLI's, Gemini CLI's or Hermes Agent's. It used to say hooks
    /// were left untouched.
    ///
    /// FAILS ON REVERT of the hook sentences in `help_text`.
    #[test]
    fn the_help_says_what_the_upgrade_does_to_hooks() {
        let help = help_text("upgrade").replace("\n  ", " ");
        assert!(
            !help.contains("Hooks and config are left untouched"),
            "{help}"
        );
        assert!(
            help.contains("rewires Claude Code's InnerWarden hook"),
            "{help}"
        );
        assert!(
            help.contains("Codex CLI, Gemini CLI or Hermes Agent"),
            "{help}"
        );
        assert!(
            help.contains("innerwarden agents connect <agent>"),
            "{help}"
        );
    }

    /// REGRESSION ANCHOR for SEC-01. The updater must not fetch a script and run
    /// it: that is what put the trust anchor inside the artifact. This asserts
    /// against the module source, so reintroducing the pattern fails here.
    #[test]
    fn the_updater_never_downloads_and_executes_a_script() {
        let src = include_str!("upgrade.rs");
        // Scan CODE only. The module header deliberately names the old URL to
        // explain why it is gone, and a prose mention is not a code path.
        let body: String = src
            .split("mod tests")
            .next()
            .unwrap_or(src)
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !t.starts_with("//!") && !t.starts_with("///") && !t.starts_with("//")
            })
            .collect::<Vec<_>>()
            .join("\n");
        for banned in [
            "ExecutionPolicy",
            "Command::new(\"sh\")",
            "innerwarden.com/free",
        ] {
            assert!(
                !body.contains(banned),
                "the updater must not reintroduce `{banned}`: verification would move back into the downloaded artifact"
            );
        }
        assert!(
            body.contains("release_verify::verify_release"),
            "the updater must verify against the compiled-in key"
        );
    }

    /// The verified bytes are written to a staging path and renamed; the target
    /// is never opened for writing before verification.
    #[test]
    fn the_target_is_replaced_by_an_atomic_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("innerwarden");
        std::fs::write(&target, b"old binary").expect("seed");

        install_verified(&target, b"new binary").expect("install");

        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        assert!(
            !upgrade_plan::staging_path(&target).exists(),
            "the staging file must not survive a successful upgrade"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "the replacement must be executable");
        }
    }

    /// A failed replace must not leave a stray staging file behind that a later
    /// run, or a curious operator, could mistake for a binary.
    #[test]
    fn a_failed_replace_cleans_up_after_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A directory as the target makes the rename fail without needing a
        // permission trick that differs between CI and a developer machine.
        let target = dir.path().join("innerwarden");
        std::fs::create_dir(&target).expect("target as a directory");

        let result = install_verified(&target, b"new binary");
        assert!(result.is_err(), "renaming onto a directory must fail");
        assert!(
            !upgrade_plan::staging_path(&target).exists(),
            "the staging file must be removed when the rename fails"
        );
    }

    /// What an older release looks like to the upgrade: an executable that
    /// carries the release key, with bytes other than the binary being
    /// replaced.
    #[cfg(unix)]
    fn an_older_build() -> Vec<u8> {
        let mut bytes = b"\x7fELF older build ".to_vec();
        bytes.extend_from_slice(release_verify::RELEASE_PUBLIC_KEY_B64.as_bytes());
        bytes
    }

    /// REGRESSION ANCHOR. Where the shell installer could not make a link it
    /// copied the binary to `iw` and `iw-guard`, and `upgrade` replaced only
    /// the binary: both copies went on running the build first installed, and
    /// `uninstall` later kept them as "a different file". The copies follow
    /// the binary now, including one an earlier upgrade already left behind,
    /// and the installer's link stays a link.
    ///
    /// FAILS ON REVERT: drop the refresh from `install_verified` and `iw`
    /// still reads "old binary".
    #[cfg(unix)]
    #[test]
    fn the_installers_copies_follow_the_binary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("innerwarden");
        std::fs::write(&target, b"old binary").expect("seed");
        std::fs::write(dir.path().join("iw"), b"old binary").expect("a copy of it");
        std::fs::write(dir.path().join("iw-guard"), an_older_build()).expect("an older copy");

        install_verified(&target, b"new binary").expect("install");

        assert_eq!(std::fs::read(&target).unwrap(), b"new binary");
        for name in ["iw", "iw-guard"] {
            let copy = dir.path().join(name);
            assert_eq!(
                std::fs::read(&copy).unwrap(),
                b"new binary",
                "{name} must follow the binary"
            );
            assert!(
                !upgrade_plan::staging_path(&copy).exists(),
                "{name}'s staging file must not survive"
            );
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{name} must stay executable");
        }
    }

    /// A link planted under a staging name is never written through. The
    /// binary's directory can be writable by an account other than the one
    /// upgrading (`sudo innerwarden upgrade` on a user's install), and a plain
    /// write followed the link: the release landed on whatever it pointed at,
    /// and the probe truncated it.
    ///
    /// FAILS ON REVERT: write the staging names with `std::fs::write` and the
    /// victim holds "new binary" (or nothing, after the probe).
    #[cfg(unix)]
    #[test]
    fn a_link_planted_under_a_staging_name_is_not_written_through() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elsewhere = tempfile::tempdir().expect("another directory");
        let victim = elsewhere.path().join("victim");
        std::fs::write(&victim, b"precious").expect("victim");
        let target = dir.path().join("innerwarden");
        std::fs::write(&target, b"old binary").expect("seed");
        std::fs::write(dir.path().join("iw"), b"old binary").expect("a copy of it");
        for name in ["innerwarden", "iw"] {
            let staged = upgrade_plan::staging_path(&dir.path().join(name));
            std::os::unix::fs::symlink(&victim, staged).expect("plant a link");
        }

        can_replace(&target).expect("the probe");
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"precious",
            "the probe wrote through the link"
        );
        std::os::unix::fs::symlink(&victim, upgrade_plan::staging_path(&target))
            .expect("plant it again");
        install_verified(&target, b"new binary").expect("install");

        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        for name in ["innerwarden", "iw"] {
            let path = dir.path().join(name);
            assert!(
                std::fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_file(),
                "{name} must be a regular file, not the planted link"
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"new binary", "{name}");
        }
    }

    /// A link already follows the binary and stays a link; a file under one of
    /// the names that is not a build of this program is somebody else's and is
    /// not overwritten.
    ///
    /// FAILS ON REVERT: refresh every regular file beside the binary and the
    /// other tool's `iw-guard` is replaced by InnerWarden.
    #[cfg(unix)]
    #[test]
    fn a_name_beside_the_binary_that_is_not_its_copy_is_not_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("innerwarden");
        std::fs::write(&target, b"old binary").expect("seed");
        std::os::unix::fs::symlink("innerwarden", dir.path().join("iw")).expect("link");
        let other = b"\x7fELF another program called iw-guard".to_vec();
        std::fs::write(dir.path().join("iw-guard"), &other).expect("another tool");

        install_verified(&target, b"new binary").expect("install");

        let iw = dir.path().join("iw");
        assert!(
            std::fs::symlink_metadata(&iw)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link must stay a link"
        );
        assert_eq!(std::fs::read(&iw).unwrap(), b"new binary");
        assert_eq!(
            std::fs::read(dir.path().join("iw-guard")).unwrap(),
            other,
            "another program's file must be left exactly as it was"
        );
    }
    /// An unknown flag refuses, and refuses BEFORE anything is fetched.
    ///
    /// The previous version of this test asserted the order of substrings in
    /// this file's own source: that "unknown option" appeared before
    /// "fetching {asset}". That is true of a file that never runs. It passed on
    /// every tree this repo has ever had, including the tree where
    /// `upgrade --check` performed a real upgrade on a live host on 2026-08-21.
    ///
    /// FAILS ON REVERT: let an unrecognised flag fall through to `Upgrade`.
    #[test]
    fn an_unknown_flag_refuses_instead_of_upgrading() {
        for bad in ["--force", "--dry-run", "-x", "--checkk"] {
            assert_eq!(
                plan_invocation(&[bad.to_string()]),
                Invocation::Refuse(bad.to_string()),
                "{bad} must be refused, not ignored: the failure mode of guessing \
                 wrong here is replacing the running binary"
            );
        }
    }

    /// `--check` reports and never upgrades.
    ///
    /// This is the defect that shipped. It is now a value, so it cannot be
    /// mistaken for the upgrade path by anything downstream.
    #[test]
    fn check_is_never_an_upgrade() {
        assert_eq!(plan_invocation(&["--check".to_string()]), Invocation::Check);
        assert_eq!(
            plan_invocation(&["--check".to_string(), "--yes".to_string()]),
            Invocation::Check,
            "--yes must not turn a report into an install"
        );
    }

    /// The recognised set, so a flag is not accidentally dropped from it.
    #[test]
    fn the_recognised_flags_behave_as_documented() {
        assert_eq!(plan_invocation(&[]), Invocation::Upgrade { forced: false });
        assert_eq!(
            plan_invocation(&["--yes".to_string()]),
            Invocation::Upgrade { forced: true },
            "--yes is the acknowledgement that overrides the npm refusal"
        );
        assert_eq!(
            plan_invocation(&["-y".to_string()]),
            Invocation::Upgrade { forced: true }
        );
    }

    /// Help wins over a bad flag: `upgrade --help --nonsense` should explain,
    /// not scold. Asking for help is never the dangerous path.
    ///
    /// That decision now lives in `help::for_invocation`, which answers before
    /// dispatch, so this asserts it there and asserts that the flag reaching
    /// this parser anyway would still download nothing.
    #[test]
    fn help_is_answered_before_this_parser_and_refused_if_it_ever_arrived() {
        for verb in ["upgrade", "update", "self-update"] {
            assert!(crate::help::for_invocation(
                verb,
                &["--help".to_string(), "--nonsense".to_string()]
            )
            .is_some());
            assert!(crate::help::for_invocation(verb, &["-h".to_string()]).is_some());
        }
        assert_eq!(
            plan_invocation(&["--help".to_string()]),
            Invocation::Refuse("--help".to_string()),
            "an unrecognised flag on the command that replaces the running binary \
             must be refused, never ignored"
        );
    }

    /// `--check` never reaches the code that replaces the binary.
    ///
    /// This was "structural": it asserted that the substring `if check_only {`
    /// appeared before `fetching {asset}` in this file's own source. It broke
    /// the moment a COMMENT mentioned the second string, which is a fair summary
    /// of what such a test measures. It also passed on the tree where
    /// `upgrade --check` performed a real upgrade on a live host.
    ///
    /// The property is now held by the type: the check path and the upgrade path
    /// are different values, and only one of them reaches
    /// `fetch_verify_install`.
    ///
    /// FAILS ON REVERT: make `plan_invocation` return `Upgrade` for `--check`.
    #[test]
    fn check_only_returns_before_the_binary_is_fetched() {
        let plan = plan_invocation(&["--check".to_string()]);
        assert_eq!(plan, Invocation::Check);
        assert_ne!(
            plan,
            Invocation::Upgrade { forced: false },
            "the only thing between --check and a replaced binary is this \
             distinction, and on 2026-08-21 it did not exist"
        );
    }
}

#[cfg(test)]
mod gate_tests {
    use super::{gate, Gate};
    use crate::upgrade_plan::{Managed, PackageOwner};

    fn denied() -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    fn deb() -> Managed {
        Managed::System(PackageOwner::Dpkg {
            package: "innerwarden".into(),
        })
    }

    /// REGRESSION ANCHOR (todo P23). `innerwarden upgrade --check` on a binary
    /// the user cannot write failed with "Permission denied" before reporting
    /// anything: the replace probe ran first. `--check` reports, whatever the
    /// probe would say, and never runs it, because the probe writes beside the
    /// binary and a check changes nothing.
    ///
    /// FAILS ON REVERT: probe before deciding `--check`, and this returns
    /// `CannotReplace` (or panics on the probe that must not run).
    #[test]
    fn check_reports_on_a_binary_it_cannot_write() {
        for managed in [Managed::Direct, Managed::Npm, deb()] {
            assert_eq!(
                gate(true, false, &managed, denied),
                Gate::Report,
                "{managed:?}"
            );
            assert_eq!(
                gate(true, true, &managed, || panic!(
                    "--check must not write beside the binary"
                )),
                Gate::Report,
                "{managed:?}"
            );
        }
    }

    /// A packaged copy is refused before the probe writes anything beside a
    /// file that belongs to the package manager, and `--yes` lets it through
    /// to the probe like npm's.
    #[test]
    fn a_packaged_copy_is_refused_before_the_probe_and_yes_reaches_it() {
        assert_eq!(
            gate(false, false, &deb(), || panic!(
                "nothing is written beside a package's file"
            )),
            Gate::RefuseManaged
        );
        assert_eq!(gate(false, true, &deb(), || Ok(())), Gate::Proceed);
    }

    /// The upgrade path still fails in the first second when the binary cannot
    /// be replaced, with the reason, and proceeds when it can.
    #[test]
    fn an_upgrade_probes_and_names_why_it_cannot_replace() {
        match gate(false, false, &Managed::Direct, denied) {
            Gate::CannotReplace(why) => {
                assert!(why.to_lowercase().contains("permission denied"), "{why}")
            }
            other => panic!("expected CannotReplace, got {other:?}"),
        }
        assert_eq!(
            gate(false, false, &Managed::Direct, || Ok(())),
            Gate::Proceed
        );
    }
}

#[cfg(all(test, unix))]
mod installed_binary_tests {
    /// `iw upgrade` on macOS reported the `iw` link as the running binary and
    /// renamed a new file over the link, leaving `innerwarden` on the old
    /// build. The path the upgrade replaces is the file the link leads to.
    ///
    /// FAILS ON REVERT: return the path unresolved and this is the link.
    #[test]
    fn a_shortcut_resolves_to_the_binary_it_links_to() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("innerwarden");
        std::fs::write(&real, b"binary").expect("seed");
        let link = dir.path().join("iw");
        std::os::unix::fs::symlink("innerwarden", &link).expect("link");

        let resolved = super::resolve_installed(&link).expect("resolve");
        assert_eq!(resolved, std::fs::canonicalize(&real).unwrap());
        assert_ne!(
            resolved.file_name(),
            link.file_name(),
            "the link is not the binary"
        );
    }
}

#[cfg(test)]
mod closing_advice_tests {
    use super::{
        closing_advice, community_dashboard_version, is_community_serve, refresh_report,
        rewire_report, RefreshRun, StillRunning,
    };

    fn ran(code: i32, stdout: &str, stderr: &str) -> RefreshRun {
        RefreshRun {
            code: Some(code),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// An upgrade left OpenClaw's message hook as the previous version wrote
    /// it, and only said so. It now runs the NEW binary's `observe refresh`,
    /// and prints what that did, set off from the lines above.
    ///
    /// FAILS ON REVERT: print the fixed advice again and the refresh's own
    /// words never reach the operator.
    #[test]
    fn the_new_binarys_refresh_is_what_the_upgrade_prints() {
        let updated = ran(
            0,
            "Updated OpenClaw's message hook to this version's.\nRestart the OpenClaw gateway to load it: nothing here restarts it.\n",
            "",
        );
        assert_eq!(
            refresh_report(Some(&updated)),
            vec![
                String::new(),
                "Updated OpenClaw's message hook to this version's.".to_string(),
                "Restart the OpenClaw gateway to load it: nothing here restarts it.".to_string(),
            ]
        );
        // Current, or nothing installed: the refresh says nothing, and so
        // does the upgrade.
        assert!(refresh_report(Some(&ran(0, "", ""))).is_empty());
        // A refresh that failed says why on its own lines, stderr included.
        let failed = refresh_report(Some(&ran(
            1,
            "OpenClaw's message hook could not be updated (x).\n",
            "",
        )));
        assert_eq!(
            failed[1],
            "OpenClaw's message hook could not be updated (x)."
        );
    }

    /// NEW-20261116-upgrade-leaves-read-tools-unwired: the rewiring is the
    /// NEW binary's `agents rewire`, and the upgrade prints what it said. One
    /// that could not run, or failed, gives the step by hand.
    #[test]
    fn the_new_binarys_rewire_is_what_the_upgrade_prints() {
        let rewired = ran(
            0,
            "  claude-code - connected (PreToolUse hook, enforce)\nRe-wired 1 connected agent(s) so this version's hooks are the ones they run.\n",
            "",
        );
        let lines = rewire_report(Some(&rewired));
        assert_eq!(lines[0], "");
        assert_eq!(
            lines[1],
            "  claude-code - connected (PreToolUse hook, enforce)"
        );
        assert!(rewire_report(Some(&ran(0, "", ""))).is_empty());
        for run in [None, Some(ran(1, "", "lock busy")), Some(ran(2, "", ""))] {
            let lines = rewire_report(run.as_ref());
            assert!(
                lines
                    .iter()
                    .any(|l| l.contains("innerwarden agents rewire")),
                "{lines:?}"
            );
        }
        assert!(rewire_report(Some(&ran(1, "", "lock busy")))
            .iter()
            .any(|l| l == "lock busy"));
        // A refused rewire (exit 3) changed nothing: the upgrade says so, with
        // the refusal and the step by hand, instead of ending silently.
        let refused = rewire_report(Some(&ran(
            3,
            "Not rewired: the hooks run /a/innerwarden, not /b/innerwarden.\n",
            "",
        )));
        assert!(
            refused.iter().any(|l| l.starts_with("Not rewired")),
            "{refused:?}"
        );
        assert!(
            refused.iter().any(|l| l.contains("previous wiring")),
            "{refused:?}"
        );
        assert!(
            refused
                .iter()
                .any(|l| l.contains("innerwarden agents rewire")),
            "{refused:?}"
        );
    }

    /// A new binary that could not be run, or does not know the command
    /// (exit 2), refreshed nothing: the hook is still the previous version's,
    /// and the upgrade gives the step by hand rather than saying nothing.
    ///
    /// FAILS ON REVERT: print the refresh's (empty) output whatever its exit
    /// code and an unknown command ends the upgrade in silence.
    #[test]
    fn a_refresh_that_could_not_run_gives_the_step_by_hand() {
        for run in [
            None,
            Some(ran(2, "", "unknown subcommand `refresh`")),
            Some(RefreshRun {
                code: None,
                stdout: String::new(),
                stderr: String::new(),
            }),
        ] {
            let advice = refresh_report(run.as_ref()).join("\n");
            assert!(
                advice.contains("still the one the previous version installed"),
                "{advice}"
            );
            assert!(advice.contains("innerwarden observe install"), "{advice}");
            assert!(advice.contains("restart the OpenClaw gateway"), "{advice}");
        }
    }

    /// Nothing listening: the upgrade ends exactly as it always did. A notice
    /// about a dashboard that is not running would be noise, and noise in a
    /// success path is how people learn to skim past the line that matters.
    #[test]
    fn a_quiet_host_gets_no_extra_words() {
        assert!(
            closing_advice(&StillRunning::default(), "127.0.0.1:8788", "127.0.0.1:8787").is_empty()
        );
    }

    /// The production case: a dashboard was left running for nine days, an
    /// upgrade renamed a new binary over the old one, and the page went on
    /// serving 1.3.0 while `--version` said 1.3.3. The upgrade's own closing
    /// line pointed at the surface that agreed.
    #[test]
    fn a_running_dashboard_is_named_with_what_to_do_about_it() {
        let seen = StillRunning {
            dashboard: Some("1.3.0".into()),
            serve: false,
        };
        let advice = closing_advice(&seen, "127.0.0.1:8788", "127.0.0.1:8787").join("\n");
        assert!(
            advice.contains("dashboard on 127.0.0.1:8788"),
            "name where it is, so the operator does not have to hunt: {advice}"
        );
        assert!(
            !advice.contains("8787"),
            "the serve port is not the dashboard: {advice}"
        );
        assert!(advice.contains("1.3.0"), "{advice}");
        assert!(
            advice.to_lowercase().contains("restart"),
            "say what to do, not merely that something is stale"
        );
        assert!(
            advice.to_lowercase().contains("previous binary"),
            "say WHY, or it reads as a superstition about restarting things"
        );
    }

    /// A `serve` left running is named with its own restart, and only it.
    #[test]
    fn a_running_serve_is_named_on_its_own_port() {
        let seen = StillRunning {
            dashboard: None,
            serve: true,
        };
        let advice = closing_advice(&seen, "127.0.0.1:8788", "127.0.0.1:8787").join("\n");
        assert!(
            advice.contains("innerwarden serve on 127.0.0.1:8787"),
            "{advice}"
        );
        assert!(advice.contains("run  innerwarden serve"), "{advice}");
        assert!(!advice.contains("dashboard"), "{advice}");
    }

    /// Only the Community dashboard's own meta is ours: the paid agent's meta,
    /// or any JSON without the edition, is never named as "the dashboard".
    #[test]
    fn only_the_community_meta_is_the_dashboard() {
        assert_eq!(
            community_dashboard_version(r#"{"version":"1.5.2","edition":"community"}"#),
            Some("1.5.2".into())
        );
        assert_eq!(
            community_dashboard_version(r#"{"version":"0.16.72"}"#),
            None
        );
        assert_eq!(
            community_dashboard_version(r#"{"version":"0.16.72","edition":"enterprise"}"#),
            None
        );
        assert_eq!(community_dashboard_version("<html>"), None);
    }

    /// `serve` is recognised by both of its answers, never by one alone.
    #[test]
    fn serve_is_recognised_by_both_of_its_answers() {
        let missing = (400, r#"{"error":"missing command"}"#.to_string());
        let not_found = (404, "not found".to_string());
        assert!(is_community_serve(Some(&missing), Some(&not_found)));
        assert!(!is_community_serve(Some(&missing), None));
        assert!(!is_community_serve(None, Some(&not_found)));
        assert!(!is_community_serve(
            Some(&(200, "ok".into())),
            Some(&(200, "ok".into()))
        ));
        assert!(!is_community_serve(
            Some(&(400, r#"{"error":"bad"}"#.into())),
            Some(&not_found)
        ));
    }
}

/// The probes against real loopback listeners: what answers where, and what
/// the closing advice then says.
#[cfg(test)]
mod still_running_e2e {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    /// A listener that answers `respond(method, path)` to every request until
    /// dropped. Its Drop wakes the accept loop so the thread ends: a blocked
    /// thread left behind is fatal under coverage instrumentation (see
    /// `e2e::FakeRelease`).
    struct Listener {
        addr: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = TcpStream::connect(&self.addr);
        }
    }

    fn listen(respond: fn(&str, &str) -> (u16, &'static str)) -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stopped.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let _ = answer(stream, respond);
            }
        });
        Listener { addr, stop }
    }

    fn answer(
        mut stream: TcpStream,
        respond: fn(&str, &str) -> (u16, &'static str),
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut length = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; length];
        reader.read_exact(&mut body)?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");
        let (status, text) = respond(method, path);
        write!(
            stream,
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        )?;
        stream.flush()
    }

    /// A port nothing listens on.
    fn closed() -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").to_string()
    }

    fn community_dashboard(_: &str, path: &str) -> (u16, &'static str) {
        if path == "/api/guard/meta" {
            (200, r#"{"version":"1.5.1","edition":"community"}"#)
        } else {
            (404, "not found")
        }
    }

    fn community_serve(method: &str, path: &str) -> (u16, &'static str) {
        if method == "POST" && path == "/api/agent/check-command" {
            (400, r#"{"error":"missing command"}"#)
        } else {
            (404, "not found")
        }
    }

    fn stranger(_: &str, _: &str) -> (u16, &'static str) {
        (200, "hello")
    }

    /// FAILS ON REVERT (the 8787 probe): the dashboard on its own port is
    /// found and named there, and the serve port is not called a dashboard.
    #[test]
    fn a_dashboard_on_its_own_port_is_named_there() {
        let dash_listener = listen(community_dashboard);
        let dash = dash_listener.addr.clone();
        let serve = closed();
        let seen = still_running(&dash, &serve);
        assert_eq!(seen.dashboard.as_deref(), Some("1.5.1"));
        assert!(!seen.serve);
        let advice = closing_advice(&seen, &dash, &serve).join("\n");
        assert!(advice.contains(&format!("dashboard on {dash}")), "{advice}");
    }

    #[test]
    fn a_running_serve_is_named() {
        let dash = closed();
        let serve_listener = listen(community_serve);
        let seen = still_running(&dash, &serve_listener.addr);
        assert_eq!(seen.dashboard, None);
        assert!(seen.serve);
    }

    /// Something else on both ports (the paid agent, or anything at all) is
    /// not ours: nothing is said about it.
    #[test]
    fn a_stranger_on_the_ports_gets_no_words() {
        let dash = listen(stranger);
        let serve = listen(stranger);
        let seen = still_running(&dash.addr, &serve.addr);
        assert_eq!(seen, StillRunning::default());
        assert!(closing_advice(&seen, &dash.addr, &serve.addr).is_empty());
    }
}

#[cfg(test)]
mod e2e {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::thread;

    /// A release server that answers exactly what it was given and 404s the rest.
    struct FakeRelease {
        base: String,
        port: u16,
        _stop: mpsc::Sender<()>,
    }

    impl Drop for FakeRelease {
        /// Wake the accept loop so its thread can see the closed channel and
        /// return.
        ///
        /// Without this the thread blocks in `incoming()` forever: the stop
        /// channel is only checked after a connection arrives, and none ever
        /// does once the test finishes. A leaked blocked thread per test is
        /// invisible under `cargo test`, which exits the process regardless, and
        /// fatal under coverage instrumentation, which waits for the binary to
        /// come down cleanly and reports `Test failed during run` when it does
        /// not. That is exactly how this first failed in CI.
        fn drop(&mut self) {
            let _ = TcpStream::connect(("127.0.0.1", self.port));
        }
    }

    impl FakeRelease {
        /// Serve `routes` (path without leading slash -> body) until dropped.
        fn serve(routes: HashMap<String, Vec<u8>>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
            let port = listener.local_addr().expect("addr").port();
            let (stop_tx, stop_rx) = mpsc::channel::<()>();

            thread::spawn(move || {
                for incoming in listener.incoming() {
                    // Disconnected means the FakeRelease was dropped: its Drop
                    // opens one connection purely to get us here.
                    if matches!(
                        stop_rx.try_recv(),
                        Ok(()) | Err(mpsc::TryRecvError::Disconnected)
                    ) {
                        return;
                    }
                    let Ok(stream) = incoming else { continue };
                    let _ = answer(stream, &routes);
                }
            });

            Self {
                base: format!("http://127.0.0.1:{port}"),
                port,
                _stop: stop_tx,
            }
        }
    }

    fn answer(mut stream: TcpStream, routes: &HashMap<String, Vec<u8>>) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        // Drain headers so the client is not left waiting on a half-read request.
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                break;
            }
        }

        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .trim_start_matches('/')
            .to_string();

        match routes.get(&path) {
            Some(body) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes())?;
                stream.write_all(body)?;
            }
            None => {
                let body = b"not found";
                let head = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes())?;
                stream.write_all(body)?;
            }
        }
        stream.flush()
    }

    // ── release fixtures ────────────────────────────────────────────────────────

    const ASSET: &str = "innerwarden-linux-x86_64";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A release signed by the key the shipped binary actually pins.
    ///
    /// There is no such key available to a test, which is the point: the production
    /// verifier trusts one key and a test cannot forge it. So the "genuine" case
    /// here is asserted through the verifier's own unit tests, and these end-to-end
    /// tests assert the REFUSALS, which is the half that protects a user.
    fn routes_with(bin: &[u8], sha: &str, sig: &str) -> HashMap<String, Vec<u8>> {
        let mut r = HashMap::new();
        r.insert(ASSET.to_string(), bin.to_vec());
        r.insert(format!("{ASSET}.sha256"), sha.as_bytes().to_vec());
        r.insert(format!("{ASSET}.sig"), sig.as_bytes().to_vec());
        r
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("iw-updater-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("tempdir");
        p
    }

    /// An installed binary the upgrade would replace.
    fn existing_binary(dir: &std::path::Path) -> std::path::PathBuf {
        let target = dir.join("innerwarden");
        std::fs::write(&target, b"THE WORKING BINARY").expect("seed the installed binary");
        target
    }

    fn still_intact(target: &std::path::Path) -> bool {
        std::fs::read(target).is_ok_and(|b| b == b"THE WORKING BINARY")
    }

    // ── the tests ───────────────────────────────────────────────────────────────

    /// A binary whose bytes do not match the published digest is refused, and the
    /// installed binary is untouched.
    ///
    /// This is a truncated or tampered download: the sidecar is honest, the payload
    /// is not.
    #[test]
    fn a_corrupted_download_is_refused_and_nothing_is_replaced() {
        let dir = tmpdir("corrupt");
        let target = existing_binary(&dir);

        let honest = b"the real release bytes";
        let digest = sha256(honest);
        let sha = format!("{}  {ASSET}", hex(&digest));

        // Same sidecar, different payload.
        let server = FakeRelease::serve(routes_with(
            b"tampered release bytes",
            &sha,
            "AAAA", // never reached: the digest check runs first
        ));

        let outcome = fetch_verify_install(&server.base, ASSET, &target);
        assert!(
            matches!(outcome, FetchOutcome::VerificationFailed(ref w) if w.contains("DigestMismatch")),
            "expected a digest refusal, got {outcome:?}"
        );
        assert!(
            still_intact(&target),
            "a refused upgrade must leave the working binary in place"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A release signed by somebody else is refused even though its digest is
    /// correct and its signature is well formed.
    #[test]
    fn a_release_signed_by_the_wrong_key_is_refused() {
        use ed25519_dalek::{Signer, SigningKey};

        let dir = tmpdir("wrongkey");
        let target = existing_binary(&dir);

        let bin = b"a release built by somebody else";
        let digest = sha256(bin);
        let sha = format!("{}  {ASSET}", hex(&digest));

        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let sig = base64_encode(&attacker.sign(&digest).to_bytes());

        let server = FakeRelease::serve(routes_with(bin, &sha, &sig));
        let outcome = fetch_verify_install(&server.base, ASSET, &target);

        assert!(
            matches!(outcome, FetchOutcome::VerificationFailed(ref w) if w.contains("BadSignature")),
            "a valid signature under the WRONG key must not install: {outcome:?}"
        );
        assert!(still_intact(&target));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A malformed signature sidecar is refused rather than skipped.
    #[test]
    fn a_malformed_signature_is_refused() {
        let dir = tmpdir("malformed");
        let target = existing_binary(&dir);

        let bin = b"bytes";
        let sha = format!("{}  {ASSET}", hex(&sha256(bin)));
        let server = FakeRelease::serve(routes_with(bin, &sha, "not base64 at all !!!"));

        let outcome = fetch_verify_install(&server.base, ASSET, &target);
        assert!(
            matches!(outcome, FetchOutcome::VerificationFailed(_)),
            "{outcome:?}"
        );
        assert!(still_intact(&target));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A missing sidecar fails the download rather than proceeding unverified.
    ///
    /// The dangerous shape would be treating an absent signature as "unsigned, but
    /// the bytes are fine".
    #[test]
    fn a_missing_signature_sidecar_stops_the_upgrade() {
        let dir = tmpdir("nosig");
        let target = existing_binary(&dir);

        let bin = b"bytes";
        let sha = format!("{}  {ASSET}", hex(&sha256(bin)));
        let mut routes = routes_with(bin, &sha, "");
        routes.remove(&format!("{ASSET}.sig"));

        let server = FakeRelease::serve(routes);
        let outcome = fetch_verify_install(&server.base, ASSET, &target);

        assert!(
            matches!(outcome, FetchOutcome::DownloadFailed(ref w) if w.contains("signature")),
            "an absent signature must stop the upgrade, not be treated as unsigned: {outcome:?}"
        );
        assert!(still_intact(&target));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A release that is not published at all leaves everything alone.
    #[test]
    fn a_missing_release_leaves_the_binary_alone() {
        let dir = tmpdir("missing");
        let target = existing_binary(&dir);

        let server = FakeRelease::serve(HashMap::new());
        let outcome = fetch_verify_install(&server.base, ASSET, &target);

        assert!(
            matches!(outcome, FetchOutcome::DownloadFailed(_)),
            "{outcome:?}"
        );
        assert!(still_intact(&target));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--check` is not an upgrade, asserted on the decision the command makes.
    ///
    /// The source-grep test this replaces claimed the same thing by looking at
    /// where a substring appeared in the file.
    #[test]
    fn check_only_never_reaches_the_install_path() {
        use {plan_invocation, Invocation};

        assert_eq!(plan_invocation(&["--check".to_string()]), Invocation::Check);
        assert_ne!(
            plan_invocation(&["--check".to_string()]),
            Invocation::Upgrade { forced: false },
            "the defect that shipped on 2026-08-21 was exactly this equality"
        );
    }

    // ── small helpers, kept local so this file adds no dependencies ─────────────

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes).into()
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}
