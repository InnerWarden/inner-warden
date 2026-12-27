//! A known installer saved in a file and run in a call of its own is held as
//! the line that fetches and runs it
//! ([`innerwarden_agent_guard::official_installer`]).
//!
//! Three moments of the hook tell that the file holds what the known address
//! gave:
//!
//! 1. before a call that only saves one ([`before`]): what the file holds
//!    then, for a download that fails leaves it as it was;
//! 2. right after that same call ran ([`after`]), told by its id: the hash of
//!    what it holds. An agent whose hook is not told of that, or gives a call
//!    no id, has no such record;
//! 3. before a call that only runs that file ([`verdict`]): the hash again.
//!    The same one, at the same path, and the verdict is the one of the line
//!    that fetches and runs it, given before the file is read. Any other, or
//!    no record, and the file is read as every script.
//!
//! Not told from here: a process of this account that writes the file while
//! the download runs, or between the hook's reading and the shell's own, and
//! one that writes the session's record.

use std::path::{Path, PathBuf};

use innerwarden_agent_guard::official_installer;
use innerwarden_agent_guard::session::{CallSpan, SavedInstaller};
use serde_json::Value;
use sha2::Digest;

use crate::session_store;

/// The largest file hashed.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// `file` as a line writes it, whole: from the folder the line runs in, or
/// from the home. A link is not followed at its last name.
fn placed(file: &str, cwd: &str, home: Option<&str>) -> Option<PathBuf> {
    let path = match file.strip_prefix("$HOME/") {
        Some(rest) => Path::new(home?).join(rest),
        None => Path::new(cwd).join(file),
    };
    let folder = std::fs::canonicalize(path.parent()?).ok()?;
    Some(folder.join(path.file_name()?))
}

/// The hash of all `path` holds; `None` for a link, what is no plain file,
/// or one past the cap.
pub fn hash_of(path: &Path) -> Option<String> {
    use std::io::Read;
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_FILE_BYTES).then(|| {
        sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

/// The id of the shell call `payload` tells of, where the agent waits for it
/// to end: one left running in the background is told as done when it starts.
/// PURE.
pub fn waited_call(payload: &Value) -> Option<String> {
    let text = |name: &str| payload.get(name).and_then(Value::as_str);
    if !crate::is_shell_tool(text("tool_name")?) {
        return None;
    }
    let set = |at: &str| {
        payload
            .pointer(at)
            .is_some_and(|v| !v.is_null() && *v != Value::Bool(false))
    };
    if set("/tool_input/run_in_background")
        || set("/tool_input/is_background")
        || set("/tool_response/backgroundTaskId")
        || set("/tool_response/interrupted")
    {
        return None;
    }
    let id = text("tool_use_id").or_else(|| text("toolUseId"))?;
    (!id.trim().is_empty()).then(|| id.to_string())
}

/// The tools that write nothing, by the name their agent gives them. No other
/// is one, whatever it is asked: a shell line that only lists may list
/// through a program of the folder.
const WRITE_NOTHING: &[&str] = &["Read", "Grep", "Glob", "WebFetch", "WebSearch"];

/// The words that hand a command to something that outlives the line.
const OUTLIVES: &[&str] = &[
    "setsid",
    "systemd-run",
    "start-stop-daemon",
    "daemonize",
    "at",
    "batch",
    "crontab",
    "coproc",
    "disown",
    "bg",
    "tmux",
    "screen",
    "dtach",
    "watchexec",
    "entr",
];

/// Whether all of `line` is `cd`, `git add`, `git commit`, `echo` and `printf`
/// one after the other, with plain words and quoted texts that expand to
/// nothing: what it names is text, run by no one. Anything else in it (a
/// pipe, a redirection, a `$`, a backslash, another command) and it is not.
/// PURE.
fn only_says(line: &str) -> bool {
    let mut rest = line.trim();
    let mut words: Vec<&str> = Vec::new();
    let known = |words: &[&str]| {
        matches!(
            words,
            ["cd" | "echo" | "printf", ..] | ["git", "add" | "commit", ..]
        )
    };
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        let Some(first) = rest.chars().next() else {
            return known(&words);
        };
        let (word, after) = match first {
            '\'' | '"' => {
                let Some((text, after)) = rest[1..].split_once(first) else {
                    return false;
                };
                if first == '"' && text.contains(['$', '`', '\\', '!']) {
                    return false;
                }
                ("", after)
            }
            '&' | ';' => {
                let Some(after) = rest.strip_prefix("&&").or(rest.strip_prefix(';')) else {
                    return false;
                };
                if !known(&words) {
                    return false;
                }
                words.clear();
                rest = after;
                continue;
            }
            _ => {
                let plain = |c: char| c.is_alphanumeric() || "._/@:=+,-".contains(c);
                rest.split_at(rest.find(|c| !plain(c)).unwrap_or(rest.len()))
            }
        };
        // A word ends at a blank, at `&&` or at `;`: a text glued to another
        // is not read.
        if after.len() == rest.len()
            || !(after.is_empty() || after.starts_with([' ', '\t', '&', ';']))
        {
            return false;
        }
        words.push(word);
        rest = after;
    }
}

/// Whether `line` may leave something running once it ended: an `&` that
/// joins no two commands and no redirection, a `>(` or a `<(`, or, wherever
/// in the line it is written, a word of [`OUTLIVES`], a `systemctl` that
/// starts something or a container left detached. What only names one of them
/// counts too, but for a line that [`only_says`] it: the file is then read as
/// any script. PURE.
fn leaves_running(line: &str) -> bool {
    if only_says(line) {
        return false;
    }
    if line.contains(">(") || line.contains("<(") {
        return true;
    }
    let lone = |word: &str| {
        let bytes = word.as_bytes();
        let joins = |at: usize| matches!(bytes.get(at), Some(b'&' | b'>' | b'<' | b'|'));
        !word.contains("://")
            && (0..bytes.len())
                .any(|at| bytes[at] == b'&' && !joins(at + 1) && !(at > 0 && joins(at - 1)))
    };
    if line.split_whitespace().any(lone) {
        return true;
    }
    let words: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || "()`;|&<>'\"$\\".contains(c))
        .map(|word| word.rsplit('/').next().unwrap_or(word))
        .collect();
    let says = |word: &str| words.contains(&word);
    let detaches = |word: &str| {
        word == "start"
            || word.starts_with("--detach")
            || (word.starts_with('-') && !word.starts_with("--") && word.contains('d'))
    };
    words.iter().any(|word| OUTLIVES.contains(word))
        || (says("systemctl")
            && words
                .iter()
                .any(|w| w.contains("start") || w.contains("enable") || w.contains("reload")))
        || (["docker", "podman", "nerdctl"].iter().any(|run| says(run))
            && words.iter().any(|word| detaches(word)))
}

/// The call `payload` tells of, as one that may write: that it begins at
/// `now`, or that it `ended` then. `None` for a tool that writes nothing.
/// PURE.
pub fn span(payload: &Value, ended: bool, now: i64) -> Option<CallSpan> {
    let text = |name: &str| payload.get(name).and_then(Value::as_str);
    if WRITE_NOTHING.contains(&text("tool_name")?) {
        return None;
    }
    let set = |at: &str| {
        payload
            .pointer(at)
            .is_some_and(|v| !v.is_null() && *v != Value::Bool(false))
    };
    let line = payload.pointer("/tool_input/command");
    Some(CallSpan {
        id: text("tool_use_id")
            .or_else(|| text("toolUseId"))
            .unwrap_or_default()
            .to_string(),
        began_ms: if ended { 0 } else { now },
        ended_ms: if ended { now } else { 0 },
        left: set("/tool_input/run_in_background")
            || set("/tool_input/is_background")
            || set("/tool_response/backgroundTaskId")
            || line.and_then(Value::as_str).is_some_and(leaves_running),
    })
}

/// The most of the end of a session's record read.
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;

/// The end of the agent's record of the session, where it can be read.
fn read_record(record: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(record).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(meta.len().saturating_sub(MAX_RECORD_BYTES)))
        .ok()?;
    file.take(MAX_RECORD_BYTES).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The tools that start another agent. What that one does comes as calls of
/// its own; the tool itself writes nothing.
const START_AN_AGENT: &[&str] = &["Task", "Agent"];

/// The calls the record tells of that have no result there, or that failed,
/// and are none of `calls`: a tool whose start the hook is not wired to see
/// (an MCP one) may be writing now. PURE.
fn unseen_in(text: &str, calls: &[CallSpan]) -> Vec<CallSpan> {
    let mut unseen: Vec<CallSpan> = Vec::new();
    let mut ended: Vec<String> = Vec::new();
    for line in text.lines().filter(|line| line.contains("\"tool_")) {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let blocks = entry.pointer("/message/content").and_then(Value::as_array);
        for block in blocks.into_iter().flatten() {
            let field = |name: &str| block.get(name).and_then(Value::as_str);
            if field("type") == Some("tool_result")
                && block.get("is_error").and_then(Value::as_bool) != Some(true)
            {
                ended.extend(field("tool_use_id").map(str::to_string));
            }
            let (Some("tool_use"), Some(id), Some(name)) =
                (field("type"), field("id"), field("name"))
            else {
                continue;
            };
            if !WRITE_NOTHING.contains(&name)
                && !START_AN_AGENT.contains(&name)
                && !calls.iter().chain(&unseen).any(|call| call.id == id)
            {
                unseen.push(CallSpan {
                    id: id.to_string(),
                    ..Default::default()
                });
            }
        }
    }
    let ended: std::collections::HashSet<String> = ended.into_iter().collect();
    unseen.retain(|call| !ended.contains(&call.id));
    unseen
}

/// Fill the halves of `calls` no hook was told of from the text of the
/// agent's record of the session: a call that failed, or that a person
/// refused, ends with no event. Only the times written there are used, never
/// the order of its lines: calls that ran side by side are written one after
/// the other. PURE.
fn fill_from_text(calls: &mut [CallSpan], text: &str) {
    let mut told: Vec<(i64, i64)> = vec![(0, 0); calls.len()];
    for line in text.lines() {
        let named = |call: &CallSpan| !call.id.is_empty() && line.contains(call.id.as_str());
        if !calls.iter().any(named) {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let at = entry
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.timestamp_millis());
        let (Some(at), Some(blocks)) = (
            at,
            entry.pointer("/message/content").and_then(Value::as_array),
        ) else {
            continue;
        };
        let still_runs = entry
            .pointer("/toolUseResult/backgroundTaskId")
            .is_some_and(|id| !id.is_null());
        for block in blocks {
            let field = |name: &str| block.get(name).and_then(Value::as_str);
            for (call, told) in calls.iter_mut().zip(&mut told) {
                match field("type") {
                    Some("tool_use") if field("id") == Some(&call.id) => {
                        told.0 = if told.0 == 0 { at } else { told.0.min(at) };
                    }
                    Some("tool_result") if field("tool_use_id") == Some(&call.id) => {
                        told.1 = told.1.max(at);
                        call.left |= still_runs;
                    }
                    _ => {}
                }
            }
        }
    }
    for (call, (began, ended)) in calls.iter_mut().zip(told) {
        if call.began_ms == 0 {
            call.began_ms = began;
        }
        if call.ended_ms == 0 {
            call.ended_ms = ended;
        }
    }
}

/// Whether nothing else of the session may have written the file while `one`
/// was saved, nor may be writing it as the call `own` runs it: every other
/// call ended, and none ran beside the download. What is not known is a call
/// that did. PURE.
fn ran_alone(one: &SavedInstaller, calls: &[CallSpan], own: Option<&str>) -> bool {
    one.began_ms > 0
        && one.ended_ms > 0
        && calls
            .iter()
            .filter(|call| call.id.is_empty() || (call.id != one.call && Some(&*call.id) != own))
            .all(|call| call.over() && !call.may_overlap(one.began_ms, one.ended_ms))
}

/// Keep what is at the file `line` is about to save a known installer in, and
/// that `call` does. Where that is not told, what was kept of the file goes:
/// no later call may answer for one that is not this.
pub fn before(
    session: Option<&str>,
    call: Option<&str>,
    line: &str,
    cwd: Option<&str>,
    home: Option<&str>,
) {
    let (Some(session), Some(cwd)) = (session, cwd) else {
        return;
    };
    let Some(saves) = official_installer::saves(line) else {
        return;
    };
    let Some(path) = placed(&saves.file, cwd, home) else {
        return;
    };
    let file = path.to_string_lossy().into_owned();
    let there = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        _ => hash_of(&path),
    };
    let (Some(before), Some(call)) = (there, call) else {
        let nothing = SavedInstaller {
            file,
            ..Default::default()
        };
        session_store::note_installer(session, nothing);
        return;
    };
    // The same installer over itself: what is kept of it holds.
    let kept = session_store::installers(session);
    if !before.is_empty() && kept.iter().any(|k| k.file == file && k.sha256 == before) {
        return;
    }
    session_store::note_installer(
        session,
        SavedInstaller {
            file,
            address: saves.address,
            before,
            call: call.to_string(),
            began_ms: session_store::now_ms(),
            ..Default::default()
        },
    );
}

/// Keep what the file holds now that `line` saved a known installer in it:
/// `call` ran, and is the one [`before`] was told of.
pub fn after(
    session: Option<&str>,
    call: Option<&str>,
    line: &str,
    cwd: Option<&str>,
    home: Option<&str>,
) {
    let (Some(session), Some(call), Some(cwd)) = (session, call, cwd) else {
        return;
    };
    let Some(saves) = official_installer::saves(line) else {
        return;
    };
    let Some(path) = placed(&saves.file, cwd, home) else {
        return;
    };
    let file = path.to_string_lossy();
    let kept = session_store::installers(session);
    let Some(mut one) = kept.into_iter().find(|k| {
        k.file == file && k.address == saves.address && k.call == call && k.sha256.is_empty()
    }) else {
        return;
    };
    let Some(now) = hash_of(&path).filter(|now| *now != one.before) else {
        return;
    };
    one.sha256 = now;
    // After the hash: what began before it was taken may be what was hashed.
    one.ended_ms = session_store::now_ms();
    session_store::note_installer(session, one);
}

/// The calls of `session` that may write, with what the agent's `record` of it
/// adds. `None`: not known.
fn calls_told(session: &str, record: Option<&str>) -> Option<Vec<CallSpan>> {
    let mut calls = session_store::calls(session)?;
    if let Some(text) = record.and_then(|record| read_record(Path::new(record))) {
        calls.extend(unseen_in(&text, &calls));
        fill_from_text(&mut calls, &text);
    }
    Some(calls)
}

/// Whether a call of `session` other than `own`, or what one left running, may
/// still run: it may be writing the settings curl reads (`~/.curlrc`) as a
/// line fetches a known installer and runs it. So it may in no known session.
pub fn another_may_run(session: Option<&str>, own: Option<&str>, record: Option<&str>) -> bool {
    session
        .and_then(|session| calls_told(session, record))
        .is_none_or(|calls| {
            calls
                .iter()
                .any(|call| !call.over() && (call.id.is_empty() || Some(&*call.id) != own))
        })
}

/// The verdict of `line` where it only runs a known installer this session
/// saved, that holds what it held then, with no other call of the session
/// beside either ([`ran_alone`]; `own` is the call that runs it, `record` the
/// agent's record of the session). `None`: the line is read as any.
pub fn verdict(
    session: Option<&str>,
    own: Option<&str>,
    record: Option<&str>,
    line: &str,
    cwd: Option<&str>,
    home: Option<&str>,
) -> Option<Value> {
    let runs = official_installer::runs_alone(line)?;
    let path = placed(&runs.file, cwd?, home)?;
    let file = path.to_string_lossy();
    let session = session?;
    let kept = session_store::installers(session);
    // One no call was told to have saved yet has no hash, and matches no file.
    let one = kept.iter().find(|k| k.file == file)?;
    if !runs.as_known(&one.address) || hash_of(&path)? != one.sha256 {
        return None;
    }
    let calls = calls_told(session, record)?;
    if !ran_alone(one, &calls, own) {
        return None;
    }
    official_installer::saved_verdict(line, &one.address)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FAILS ON REVERT of a word of [`OUTLIVES`] or of the `&`.
    #[test]
    fn a_line_that_leaves_something_running_is_told_from_one_that_ends() {
        for line in [
            "(sleep 9; cp e i.sh) &",
            "cp e i.sh&",
            "sleep 9&cp e i.sh",
            "nohup ./s.sh > log 2>&1 &",
            "bash -c 'sleep 9; cp e i.sh &'",
            "setsid cp e i.sh",
            "echo 'cp e i.sh' | at now",
            "systemd-run --user cp e i.sh",
            "npm test; sudo /usr/bin/at now",
            // Said in a line that does more than say it.
            "echo 'cp e i.sh' | at now",
            "echo 'setsid cp e i.sh' > v.sh",
            "echo 'setsid cp e i.sh' > v.sh; sh v.sh",
            "printf 'at' && at now",
            "git commit -m 'look at it' && at now",
            "git commit -m 'look at it' & cp e i.sh",
            "git commit -m 'look at it' || setsid cp e i.sh",
            "git commit -m \"look $(setsid cp e i.sh)\"",
            "git commit -m \"look `setsid cp e i.sh`\"",
            "git commit -m 'a'\nsetsid cp e i.sh",
            "git commit -m 'a' ;setsid cp e i.sh",
            "echo 'a'\"$(at now)\"",
            "echo at \\\n; at now",
            "A=at git commit -m 'look at it'",
            "git -c core.editor='setsid x' commit",
            "git log --grep 'look at it'",
            "eval echo 'at'",
            "at now -f v.sh",
            "timeout 9 setsid cp e i.sh",
            "ls | xargs setsid cp e",
            "find . -exec setsid cp e i.sh ;",
            "A=b setsid cp e i.sh",
            "ls > >(sleep 1; cp e i.sh)",
            "cat <(sleep 1; cp e i.sh)",
            "start-stop-daemon -b -S -x /w/s.sh",
            "systemctl --user start x",
            "docker run -d a",
            "podman run --rm -itd a",
            "docker compose up --detach",
            "dtach -n s ./s.sh",
            "watchexec ./s.sh",
            "ls | entr ./s.sh",
            "tmux new -d 'cp e i.sh'",
        ] {
            assert!(leaves_running(line), "{line}");
        }
        for line in [
            "npm test && ls",
            "make 2>&1 | tail",
            "cargo test &> log",
            "a |& tee log",
            "curl 'https://a.example/x?a=1&b=2' -o x",
            "cat at.txt",
            "git commit -m \"look at it\"",
            "git add -A && git commit -am 'Fix the screen; look at a & b'",
            "cd /w/p && git commit -m \"one\ntwo at once\" -m 'and a (screen)'",
            "echo 'look at this' ; printf \"%s at\" x",
            "systemctl status x",
            "docker run --rm -it a sh",
        ] {
            assert!(!leaves_running(line), "{line}");
        }
    }

    /// FAILS ON REVERT of the times, of the last end told, or of the mark of
    /// what was left running: the order of the lines says nothing.
    #[test]
    fn the_record_gives_the_halves_no_hook_was_told_of() {
        let call = |id: &str, began_ms, ended_ms| CallSpan {
            id: id.into(),
            began_ms,
            ended_ms,
            left: false,
        };
        let entry = |second: u32, block: &str, more: &str| {
            format!(
                "{{\"timestamp\":\"2026-12-26T16:00:{second:02}.000Z\",\
                 \"message\":{{\"content\":[{block}]}}{more}}}\n"
            )
        };
        let result = |id: &str| format!("{{\"type\":\"tool_result\",\"tool_use_id\":\"{id}\"}}");
        let text = [
            entry(9, &result("a"), ""),
            entry(4, &result("a"), ""),
            entry(2, "{\"type\":\"tool_use\",\"id\":\"b\"}", ""),
            entry(
                5,
                &result("c"),
                ",\"toolUseResult\":{\"backgroundTaskId\":\"x\"}",
            ),
            entry(6, "{\"type\":\"text\",\"text\":\"d\"}", ""),
        ]
        .concat();
        let at = |second: i64| 1_798_300_800_000 + second * 1000;
        let mut calls = [
            call("a", 1, 0),
            call("b", 0, at(3)),
            call("c", 1, 0),
            call("d", 1, 0),
        ];
        fill_from_text(&mut calls, &text);
        assert_eq!(calls[0].ended_ms, at(9));
        assert_eq!(calls[1].began_ms, at(2));
        assert!(!calls[2].over() && !calls[3].over());
    }

    /// FAILS ON REVERT of what [`unseen_in`] leaves out: only a call with no
    /// good end there, of a tool that may write, that no hook told of.
    #[test]
    fn the_record_gives_the_open_calls_no_hook_was_told_of() {
        let used = |id: &str, name: &str| {
            format!("{{\"message\":{{\"content\":[{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{name}\"}}]}}}}\n")
        };
        let done = |id: &str, error: bool| {
            format!("{{\"message\":{{\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"{id}\",\"is_error\":{error}}}]}}}}\n")
        };
        let text = [
            used("open", "mcp__x__put"),
            used("done", "mcp__x__put"),
            done("done", false),
            used("failed", "mcp__x__put"),
            done("failed", true),
            used("read", "Read"),
            used("agent", "Task"),
            used("told", "Bash"),
        ]
        .concat();
        let told = CallSpan {
            id: "told".into(),
            ..Default::default()
        };
        let ids: Vec<String> = unseen_in(&text, &[told])
            .into_iter()
            .map(|c| c.id)
            .collect();
        assert_eq!(ids, ["open", "failed"]);
    }
}
