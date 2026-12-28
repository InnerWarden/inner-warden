//! The hook's side of [`innerwarden_agent_guard::installer_path`]: a call
//! that runs a file this session downloaded, on a host where InnerWarden
//! Pro's guardian enforces and holds such a call to the bytes shown.
//!
//! The hook keeps each file a call downloads, or copies one to
//! ([`crate::session_store::note_downloads`]). When a line runs one, it reads
//! the file and tells Pro its path, the hash of what it holds and what the
//! rules said of it, beside the call. Pro has the session: it compares the
//! hash with what the session was shown, and has the call judged.
//!
//! A compiled program started by its own path is no script and is not of the
//! class ([`crate::elf_program`]): nobody is shown its bytes, and it runs as
//! it always did. One handed to an interpreter is.
//!
//! Only the guardian's own refusal of the call stops it ([`ask`]). A file not
//! read whole, one the session was not shown, a call it gave no score for and
//! no answer at all leave the call as it always was: the rules' verdict, and
//! what the guardian says of it as of any other call.
//!
//! Between this reading and the shell's own, another process of this account
//! can change the file. The hook cannot close that.

use innerwarden_agent_guard::installer_path;
use innerwarden_agent_guard::session::DownloadSum;
use serde_json::{json, Value};
use sha2::Digest;
use std::time::{Duration, Instant};

use crate::second_floor_io::{self, Refusal};

/// The marker's field of a Pro that knows the class, and the field of the
/// request.
pub const FIELD: &str = "installer";

/// Who refuses, in Pro's answer, a call no judge refused: the session was not
/// shown all the file holds, or the guardian gave no score.
const NOT_SHOWN: &str = "installer_not_shown";
const NOT_JUDGED: &str = "installer_not_judged";

/// The most of a file read here, the guard's own cap on a script.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// The most findings, and characters of each, told to Pro.
const MAX_FINDINGS: usize = 32;
const MAX_FINDING_CHARS: usize = 200;

/// A call that runs files this session downloaded: what Pro is told.
#[derive(Debug, Clone, PartialEq)]
pub struct Runs {
    facts: Value,
}

/// Whether the marker's `text` is of a Pro that enforces and knows the class.
/// PURE.
pub fn held_by_pro(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .is_ok_and(|marker| marker["mode"] == "enforce" && marker[FIELD] == true)
}

/// Whether Pro holds the class on this host.
fn held() -> bool {
    matches!(second_floor_io::floor(), second_floor_io::Floor::Asks { marker, .. } if held_by_pro(&marker))
        && crate::upsell_io::active_defence_installed()
}

/// Keep what the files `line` downloaded hold now that it ran.
pub fn saved(session: Option<&str>, line: &str, cwd: Option<&str>, home: Option<&str>) {
    let (Some(session), Some(cwd)) = (session, cwd) else {
        return;
    };
    let files = installer_path::left_by(line, cwd, home);
    if files.is_empty() || !held() {
        return;
    }
    let sums = files.iter().filter_map(|file| {
        let real = std::fs::canonicalize(file).ok()?;
        let bytes = std::fs::metadata(&real).ok()?.len();
        // What holds nothing is every empty file.
        (bytes > 0).then_some(())?;
        let sha256 = crate::official_io::hash_of(&real)?;
        Some(DownloadSum { bytes, sha256 })
    });
    crate::session_store::note_download_sums(session, sums.collect());
}

/// Whether `path` holds what one of `sums` says. Only a file as long as one
/// is read.
fn holds_one(path: &std::path::Path, sums: &[DownloadSum]) -> bool {
    let Ok(real) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = std::fs::metadata(&real) else {
        return false;
    };
    let long: Vec<_> = sums.iter().filter(|sum| sum.bytes == meta.len()).collect();
    !long.is_empty()
        && crate::official_io::hash_of(&real)
            .is_some_and(|hash| long.iter().any(|sum| sum.sha256 == hash))
}

/// The most time [`look`] takes. A file not found in it is not told to Pro:
/// the call goes on with what the rules said of it, as any other.
const LOOK_LIMIT: Duration = Duration::from_millis(500);

/// [`LOOK_LIMIT`], or in a debug build the milliseconds a test names.
fn look_limit() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("IW_TEST_LOOK_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    LOOK_LIMIT
}

/// The stack of the reading of [`within`]: that of the guard's own reading of a
/// script file, whose rules it runs.
const LOOK_STACK: usize = 16 * 1024 * 1024;

/// What [`look_at`] finds.
enum Seen {
    /// The files a line leaves downloaded, or copies one to.
    Left(Vec<String>),
    /// A kept file a line runs: its path, and what it holds now.
    Ran(String, Value),
}

/// What `work` finds in `limit`. What it finds later is let go, and it ends
/// with the hook.
fn within<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce(&mut dyn FnMut(T)) + Send + 'static,
) -> Vec<T> {
    let (tell, told) = std::sync::mpsc::channel();
    let until = Instant::now() + limit;
    let started = std::thread::Builder::new()
        .name("downloads".into())
        .stack_size(LOOK_STACK)
        .spawn(move || {
            work(&mut |one| {
                let _ = tell.send(one);
            })
        });
    let mut out = Vec::new();
    if started.is_ok() {
        while let Ok(one) = told.recv_timeout(until.saturating_duration_since(Instant::now())) {
            out.push(one);
        }
    }
    out
}

/// What `lines` leave downloaded, and which of the files `kept` they run.
fn look_at(
    lines: &[String],
    cwd: &str,
    home: Option<&str>,
    kept: &[String],
    sums: &[DownloadSum],
    found: &mut dyn FnMut(Seen),
) {
    for line in lines {
        let mut held = installer_path::downloads_of(line, cwd, home);
        found(Seen::Left(held.clone()));
        held.extend(kept.iter().cloned());
        found(Seen::Left(installer_path::moved_to(line, cwd, home, &held)));
    }
    if kept.is_empty() {
        return;
    }
    let mut told = std::collections::HashSet::new();
    for line in lines {
        installer_path::ran(
            line,
            cwd,
            home,
            kept,
            &|path| holds_one(path, sums),
            &mut |one| {
                if (one.handed || !crate::elf_program::is_one(std::path::Path::new(&one.file)))
                    && told.insert(one.file.clone())
                {
                    let facts = file_facts(&one.file);
                    found(Seen::Ran(one.file, facts));
                }
            },
        );
    }
}

/// Keep what the lines of a call download, and say whether they run a file
/// kept before. `None` where Pro does not hold the class.
pub fn look(
    session: Option<&str>,
    lines: &[String],
    cwd: Option<&str>,
    home: Option<&str>,
    verdict: &Value,
) -> Option<Runs> {
    if !held() {
        return None;
    }
    let (session, cwd) = (session?, cwd?);
    let kept = crate::session_store::downloads(session);
    let seen = {
        let (lines, cwd, home) = (
            lines.to_vec(),
            cwd.to_string(),
            home.map(ToString::to_string),
        );
        let (kept, sums) = (kept.clone(), crate::session_store::download_sums(session));
        within(look_limit(), move |found| {
            look_at(&lines, &cwd, home.as_deref(), &kept, &sums, found);
        })
    };
    let mut fresh: Vec<String> = Vec::new();
    let mut ran = std::collections::BTreeMap::new();
    for one in seen {
        match one {
            Seen::Left(files) => fresh.extend(files),
            Seen::Ran(file, facts) => {
                ran.insert(file, facts);
            }
        }
    }
    fresh.retain(|file| !kept.contains(file));
    if !fresh.is_empty() {
        crate::session_store::note_downloads(session, fresh);
    }
    (!ran.is_empty()).then(|| Runs {
        facts: json!({
            "files": ran.into_values().collect::<Vec<_>>(),
            "findings": findings(verdict),
        }),
    })
}

/// What `path` holds now: the hash of all of it, or `whole: false` for one
/// that is not a regular file, cannot be read or is past the cap.
fn file_facts(path: &str) -> Value {
    use std::io::Read;
    let read = || -> Option<Vec<u8>> {
        // Asked before the open: opening a pipe would wait.
        if !std::fs::metadata(path).ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() as u64 <= MAX_FILE_BYTES).then_some(bytes)
    };
    match read() {
        Some(bytes) => {
            let hash = sha2::Sha256::digest(&bytes);
            json!({
                "path": path,
                "whole": true,
                "bytes": bytes.len(),
                "sha256": hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            })
        }
        None => json!({"path": path, "whole": false}),
    }
}

/// The findings of `verdict`, one scored 0 too, cut to what is told.
fn findings(verdict: &Value) -> Vec<Value> {
    verdict["signals"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_FINDINGS)
        .map(|s| {
            let detail = s["detail"].as_str().unwrap_or_default();
            json!({
                "signal": s["signal"],
                "score": s["score"],
                "detail": detail.chars().take(MAX_FINDING_CHARS).collect::<String>(),
            })
        })
        .collect()
}

/// Ask Pro about the call. `Some`: its guardian refuses it. A file the
/// session was not shown is asked about as any other call, and a call with no
/// score or no answer runs on the rules' verdict.
pub fn ask(buf: &str, agent: Option<&str>, rules: &str, runs: &Runs) -> Option<Refusal> {
    let answer = second_floor_io::ask_installer(buf, agent, rules, &runs.facts);
    let refusal = answer.as_ref().and_then(second_floor_io::read_answer)?;
    match refusal.by.as_str() {
        NOT_SHOWN => second_floor_io::ask(buf, agent, rules),
        NOT_JUDGED => None,
        _ => Some(refusal),
    }
}

/// PURE. The words the agent reads for a refusal of the class.
pub fn refusal_line(tool: &str, refusal: &Refusal) -> String {
    format!(
        "InnerWarden refused this {tool} call: {} (second check on this host: {}). Nothing was \
         run.\n{}",
        refusal.reason,
        refusal.by,
        installer_path::JUDGED_MESSAGE
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_pro_that_enforces_and_knows_the_class_holds_it() {
        assert!(held_by_pro(r#"{"mode":"enforce","installer":true}"#));
        for text in [
            r#"{"mode":"shadow","installer":true}"#,
            r#"{"mode":"enforce"}"#,
            r#"{"mode":"enforce","installer":"yes"}"#,
            "",
            "[]",
        ] {
            assert!(!held_by_pro(text), "{text}");
        }
    }

    /// FAILS ON REVERT of the limit in [`within`]: what was found by then is
    /// told, and what comes later is not waited for.
    #[test]
    fn a_reading_past_its_time_is_let_go_with_what_it_found() {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let begun = Instant::now();
        let got = within(Duration::from_millis(200), move |found| {
            found(1);
            let _ = wait.recv_timeout(Duration::from_secs(20));
            found(2);
        });
        assert_eq!(got, [1]);
        assert!(begun.elapsed() < Duration::from_secs(10));
        drop(go);
        assert_eq!(within(Duration::from_secs(20), |found| found(3)), [3]);
    }

    #[test]
    fn a_file_is_told_by_the_hash_of_all_it_holds() {
        let place = tempfile::tempdir().unwrap();
        let at = |name: &str| place.path().join(name).display().to_string();
        std::fs::write(at("a"), b"abc").unwrap();
        std::fs::write(at("cap"), vec![b'x'; MAX_FILE_BYTES as usize]).unwrap();
        std::fs::write(at("over"), vec![b'x'; MAX_FILE_BYTES as usize + 1]).unwrap();
        let told = file_facts(&at("a"));
        assert_eq!(told["bytes"], 3);
        assert_eq!(
            told["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(file_facts(&at("cap"))["whole"], true);
        for name in ["over", "none", "."] {
            assert_eq!(file_facts(&at(name))["whole"], false, "{name}");
        }
    }
}
