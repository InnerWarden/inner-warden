//! What the person asked for, kept per agent session, so the MCP proxy can
//! tell a value the person typed from one the model wrote.
//!
//! # Why
//!
//! The proxy sees a tool call and the values in it. Without the person's own
//! words it cannot tell "send the report to ana@example.com", typed by the
//! person, from the same address written by a model that read it in a web
//! page: both reach the policy as the same call. Claude Code runs a hook on
//! every prompt the person submits (`UserPromptSubmit`), before the model
//! sees it. `innerwarden install` wires that hook to this module, which keeps
//! the prompt, and [`user_asked_for`] answers the one question the proxy
//! needs: does this value appear in what the person asked, this session?
//!
//! # What "yes" may do, and what it never does
//!
//! An agent with a shell on the same account can write a record of its own:
//! it runs `innerwarden hook` with a `UserPromptSubmit` payload it made up,
//! and the record then says the person asked for whatever the agent wrote (a
//! test shows it, `an_agent_with_a_shell_can_forge_a_record`). The rule that
//! stops an agent running the guard's own hook reads the command's text, and
//! a copy of the binary or a variable gets past it.
//!
//! So "yes" never lets a call through a rule. What it may do, in the
//! default posture only ([`PersonRequest`]), is take back one ground of a
//! refusal: that a value the call carries was said by a server this session
//! (the MCP proxy's `AG-TAINT` and `AG-EFFECT`). A value the person typed
//! and a server repeated (the friend's account the person named, which the
//! bank's history also shows) is then the person's, as a value no server
//! said already is. So is, with a warning, a value a server said freely in
//! a call whose act a prompt names (`Invite Dora to Slack`, the address read
//! on her page; `crate::mcp_proxy::effect`, "An act the person asked for"):
//! never one a part shaped as an injection said. A forged record buys a call
//! exactly the verdict it would have had if no server had said that value;
//! every rule on what the call
//! does or what its values are (a payment by name in the strict posture, an
//! order shaped as an injection, a secret, a protected path) stands, and
//! the strict and kill postures never read the record.
//!
//! What is kept is what was submitted: text the person pasted into the prompt
//! counts as theirs, wherever it came from. The session the proxy reads comes
//! from a variable of its environment, which a process between Claude Code
//! and the proxy can change: a wrong id reads another session's words or
//! none, never writes anything.
//!
//! # What is kept, where, for how long
//!
//! - One file per session under `~/.config/innerwarden/prompts/`, a folder
//!   the guard already holds against the agent's own writes. The folder is
//!   created 0700 and each file is written 0600, in one rename.
//! - Each prompt is masked first ([`crate::redact::redact_secrets`], the same
//!   masking the guard's record uses): an obvious secret is never kept.
//! - At most [`MAX_PROMPT_CHARS`] of one prompt (its start), at most
//!   [`MAX_SESSION_CHARS`] per session (the oldest prompts go first), and at
//!   most [`MAX_SESSIONS`] session files (the least recently written go
//!   first).
//! - A prompt is kept for [`PROMPT_TTL_MS`] (24 hours). An older one is never
//!   read. It is dropped when its session is written or read; a session file
//!   with nothing left is removed then, or when any session is written, or at
//!   most once a minute when the proxy reads ([`forget_expired_in`]). With no
//!   prompt and no read after it, an expired file stays on disk, unread, until
//!   the next one.
//! - The guard refuses an agent's reads of the folder (file tools and shell),
//!   as it refuses its writes there.
//! - Deleting the folder forgets everything; nothing else reads it.
//!
//! # The id both sides know
//!
//! The hook reads `session_id` from Claude Code's payload. Claude Code sets
//! `CLAUDE_CODE_SESSION_ID` to the same id in the environment of the
//! processes it starts, so a proxy it started reads it there
//! ([`proxy_session`]). Codex, Gemini CLI and Hermes hand their prompt hook
//! a session id and their MCP servers none (read in their source), and
//! Cursor was not measured: for them the channel is off ([`prompt_channel`]),
//! their prompts are not kept, and `status` says so.
//!
//! # The answer
//!
//! Three answers, never two: [`UserAsked::Yes`], [`UserAsked::No`] and
//! [`UserAsked::Unknown`] with the reason. No session, no record, a record
//! of another session, a value too short to tell, a value that would be
//! masked in the record: each of those is "unknown", never "no". What the
//! proxy does with the answer is its own policy; this module only keeps the
//! words and reads them.
//!
//! Everything here is best effort on the writing side: a prompt that cannot
//! be kept is dropped and the person's prompt goes on to the model as it
//! would without the guard.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The event Claude Code (and Codex, by the same name) runs a hook on when
/// the person submits a prompt.
pub const PROMPT_EVENT: &str = "UserPromptSubmit";

/// The environment variable Claude Code sets to its session id in the
/// processes it starts, an MCP server and so the proxy among them.
pub const CLAUDE_CODE_SESSION_ENV: &str = "CLAUDE_CODE_SESSION_ID";

/// The folder under the home directory the prompts are kept in.
pub const PROMPTS_DIR: &str = ".config/innerwarden/prompts";

/// How long a prompt is kept and read: 24 hours.
pub const PROMPT_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// The most of one prompt kept, in characters: its start.
pub const MAX_PROMPT_CHARS: usize = 16 * 1024;

/// The most kept for one session, in characters; the oldest prompts go first.
pub const MAX_SESSION_CHARS: usize = 64 * 1024;

/// The most session files kept; the least recently written go first.
pub const MAX_SESSIONS: usize = 64;

/// A value shorter than this, in characters, is not looked up: "ok" or "1"
/// appear in almost any request, so finding them says nothing.
pub const MIN_VALUE_CHARS: usize = 4;

/// The longest session id kept; a longer one is not an agent's.
const MAX_SESSION_ID_CHARS: usize = 256;

/// The word at the end of the prompt hook's line. It tells the hook, before
/// it reads anything, that it runs on the person's prompt: every way that
/// run can end (a panic, stdin it cannot read, the deadline, a fault) ends
/// with 0 and says nothing, so the hook never drops the person's prompt. A
/// tool call that arrives on such a line is screened as on any other.
pub const PROMPT_LINE_FLAG: &str = "--prompt";

/// How often, at most, a read under `$HOME` sweeps every session file for
/// what has expired ([`forget_expired_in`]).
const SWEEP_EVERY_MS: i64 = 60 * 1000;

/// The answer to "does this value appear in what the person asked?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserAsked {
    /// The value appears in a prompt the person submitted in this session.
    Yes,
    /// The session has a record, and no prompt in it holds the value.
    No,
    /// Nothing here can tell: the reason says why.
    Unknown(&'static str),
}

/// Why the answer is unknown.
pub mod why {
    pub const NO_SESSION: &str = "the call names no agent session";
    pub const NO_HOME: &str = "no home directory to read the record from";
    pub const NO_RECORD: &str = "no prompt is recorded for this session";
    pub const UNREADABLE: &str = "the record of this session could not be read";
    pub const OTHER_SESSION: &str = "the record found belongs to another session";
    pub const TOO_SHORT: &str = "the value is too short to tell";
    pub const MASKED: &str = "the value is a secret, which the record keeps masked";
    pub const LOST: &str = "this session lost or cut a prompt (past the length cap, the \
         session cap or its day), so the value may have been in what is gone";
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Record {
    /// The session id, whole, so a file is never read for another session.
    session: String,
    /// The agent the hook line named, when it named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent: Option<String>,
    #[serde(default)]
    prompts: Vec<Prompt>,
    /// The session lost words: a prompt cut to [`MAX_PROMPT_CHARS`], one
    /// dropped for [`MAX_SESSION_CHARS`] or past its day, or one past the
    /// hook's cap that was never kept. A value not found is then "unknown",
    /// never "no".
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    lost: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Prompt {
    /// When the hook kept it, in milliseconds since the epoch.
    at_ms: i64,
    /// The prompt, masked and cut to [`MAX_PROMPT_CHARS`].
    text: String,
}

/// The folder the prompts are kept in, under `home`.
pub fn dir_in(home: &Path) -> PathBuf {
    home.join(PROMPTS_DIR)
}

/// The folder the prompts are kept in, under `$HOME`.
pub fn default_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(dir_in(Path::new(&home)))
}

/// Whether the proxy can match an agent's calls to what the person asked:
/// on only where the prompt hook and the MCP server are handed the same
/// session id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptChannel {
    /// The agent hands the processes it starts the session id its prompt
    /// hook gets, in this variable.
    On { session_env: &'static str },
    /// No id both sides know: every answer for this agent would be
    /// "unknown", so its prompts are not kept. `why` says what was found.
    Off { why: &'static str },
}

/// Each agent's channel, as found in November 2026 (one line each in
/// `docs/prompt-record.md`). An agent turns on only when both sides were
/// seen with the same id; an agent not named here is off.
const CHANNELS: &[(&str, PromptChannel)] = &[
    (
        "claude-code",
        PromptChannel::On {
            session_env: CLAUDE_CODE_SESSION_ENV,
        },
    ),
    (
        "codex",
        PromptChannel::Off {
            why: "Codex hands its prompt hook a session_id, and starts an MCP server with a \
                  fixed list of variables (HOME, PATH, USER and the like) that holds no \
                  session id (read in Codex's source, not measured on a running Codex)",
        },
    ),
    (
        "gemini",
        PromptChannel::Off {
            why: "Gemini CLI hands its prompt hook a session_id, and no session id was found \
                  in what it hands an MCP server it starts (read in Gemini CLI's source, not \
                  measured on a running Gemini CLI)",
        },
    ),
    (
        "hermes",
        PromptChannel::Off {
            why: "Hermes starts an MCP server with a fixed list of variables that holds no \
                  session id (read in the source of Hermes v0.23.1, not measured on a \
                  running Hermes)",
        },
    ),
    (
        "cursor",
        PromptChannel::Off {
            why: "not measured: Cursor's source is closed and no Cursor was at hand to \
                  measure",
        },
    ),
];

/// Why an agent with no line in [`CHANNELS`] is off.
const NO_CHANNEL: &str = "no session id this agent hands its MCP servers is known";

/// The prompt channel of `agent` (an agent name as `innerwarden agents`
/// lists it).
pub fn prompt_channel(agent: &str) -> PromptChannel {
    CHANNELS
        .iter()
        .find(|(name, _)| *name == agent)
        .map_or(PromptChannel::Off { why: NO_CHANNEL }, |(_, channel)| {
            *channel
        })
}

/// The session id the proxy runs in: the one an agent whose channel is on
/// ([`prompt_channel`]) hands the processes it starts. `None` under any
/// other agent.
pub fn proxy_session() -> Option<String> {
    CHANNELS.iter().find_map(|(_, channel)| match channel {
        PromptChannel::On { session_env } => std::env::var(session_env)
            .ok()
            .and_then(|session| usable_session(&session).map(str::to_string)),
        PromptChannel::Off { .. } => None,
    })
}

fn usable_session(session: &str) -> Option<&str> {
    let session = session.trim();
    (!session.is_empty()
        && session.chars().count() <= MAX_SESSION_ID_CHARS
        && !session.chars().any(char::is_control))
    .then_some(session)
}

/// The file of one session: a hash of its id, so no id can name a path.
fn file_for(dir: &Path, session: &str) -> PathBuf {
    let digest = Sha256::digest(session.as_bytes());
    let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{name}.json"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// What is kept of one prompt: masked, then cut to its first
/// [`MAX_PROMPT_CHARS`]. Masked before the cut, so a secret the cut would
/// split is still found whole.
pub fn kept_text(prompt: &str) -> String {
    kept_text_and_cut(prompt).0
}

/// [`kept_text`], and whether the cut took anything off.
fn kept_text_and_cut(prompt: &str) -> (String, bool) {
    let masked = crate::redact::redact_secrets(prompt).text;
    match masked.char_indices().nth(MAX_PROMPT_CHARS) {
        Some((at, _)) => (masked[..at].to_string(), true),
        None => (masked, false),
    }
}

/// How long, on the clock, a write waits in all for the update lock of a
/// record: one wait for the whole write, never a count of tries. Writers at
/// once each wait their turn inside it, however many there are and however
/// loaded the machine is; under load a count of short waits ran out
/// (`a write gave up` in `more_prompts_at_once_than_attempts_are_all_kept`)
/// while the lock was only ever held by other writers of the same session.
///
/// Wide, and still under the hook's own limit on the clock (`WALL_CAP` in the
/// CLI's `hook_net`, checked there), so a write that waits it out ends with
/// the lost mark written rather than with the hook killed. A lock held the
/// whole time is a holder that is not one of these writers (the record's
/// lock can be opened by the agent's own account): the prompt is then marked
/// lost, never waited on for ever.
pub const UPDATE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a trim of an expired record ([`prune`]) waits for its update
/// lock. A trim is housekeeping: one that finds the lock held leaves the
/// record to the next write, which trims it.
const TRIM_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// How many times a write is tried again when a writer that does not take
/// the lock (an editor, the agent's own process) changed the record between
/// the read and the rename. A busy lock is not counted here: it is waited on
/// until [`UPDATE_DEADLINE`].
const UPDATE_ATTEMPTS: usize = 8;

/// Read the record of `session`, change it, and write it back, the guard's
/// update lock held from the read to the rename
/// (`crate::file_update::update_owned_store_no_symlinks`, the lock the guard's
/// own record uses): two hook runs of one session never read the same record,
/// so neither loses its prompt and neither has to read again. A record that
/// cannot be read is started again.
///
/// The read was once made before the lock and compared after it: with many
/// hook runs at once each round had one winner, and under load a run could
/// lose every one of its attempts (`prompts_written_at_once_are_all_kept`).
/// Then the lock was waited on a second at a time, eight times at most, and
/// under load a writer still gave up while the others took turns ahead of
/// it. `deadline` is now the one wait of the whole write.
fn update_record_waiting(
    dir: &Path,
    session: &str,
    deadline: std::time::Duration,
    change: impl Fn(&mut Record),
) -> std::io::Result<PathBuf> {
    use crate::file_update::{update_owned_store_no_symlinks, ReplaceError};
    make_dir(dir)?;
    let path = file_for(dir, session);
    let started = std::time::Instant::now();
    let mut last = String::from("the record kept changing under the write");
    for _ in 0..UPDATE_ATTEMPTS {
        let Some(lock_wait) = deadline.checked_sub(started.elapsed()) else {
            break;
        };
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() => {
                return Err(std::io::Error::other("the record is not a plain file"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut changed = |current: Option<&[u8]>| {
            let mut record = current
                .and_then(|bytes| serde_json::from_slice::<Record>(bytes).ok())
                .filter(|record| record.session == session)
                .unwrap_or_else(|| Record {
                    session: session.to_string(),
                    ..Record::default()
                });
            change(&mut record);
            serde_json::to_vec(&record).map_err(|e| e.to_string())
        };
        match update_owned_store_no_symlinks(dir, &path, lock_wait, &mut changed) {
            Ok(()) => return Ok(path),
            // Held for the whole of what was left of the deadline: there is
            // no time left to try again in.
            Err(ReplaceError::LockBusy { .. }) => {
                return Err(std::io::Error::other(
                    "the record's update lock was held past the write's deadline",
                ));
            }
            Err(ReplaceError::Failed(why)) => last = why,
        }
    }
    Err(std::io::Error::other(last))
}

/// The update lock [`update_record`] leaves beside a record.
fn lock_for(record: &Path) -> PathBuf {
    let name = record
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    record.with_file_name(format!(".{name}.innerwarden.lock"))
}

/// The mark beside a record that says the session lost a prompt it could
/// not write ([`mark_lost`]).
fn lost_mark_for(record: &Path) -> PathBuf {
    let name = record
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    record.with_file_name(format!(".{name}.lost"))
}

/// Say that `session` lost a prompt, without the update lock: an empty
/// file beside the record, created 0600. It is what is left to say when the
/// record itself could not be written (its lock held, the write failed).
fn mark_lost(dir: &Path, session: &str) -> std::io::Result<()> {
    make_dir(dir)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
        .open(lost_mark_for(&file_for(dir, session)))
        .map(|_| ())
}

/// The record a lost mark ([`lost_mark_for`]) stands beside, when `path` is
/// one.
fn record_of_lost_mark(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let record = name.strip_prefix('.')?.strip_suffix(".lost")?;
    record
        .ends_with(".json")
        .then(|| path.with_file_name(record))
}

/// Remove a record, its update lock and its lost mark.
fn remove_record(path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(lock_for(path));
    let _ = fs::remove_file(lost_mark_for(path));
}

/// Say, in the record of `session` under `$HOME`, that one of its prompts
/// was not kept (past the hook's cap): from then on a value not found is
/// "unknown", never "no". Best effort, like [`record`].
pub fn record_lost(session: Option<&str>) -> std::io::Result<()> {
    let dir = default_dir().ok_or_else(|| std::io::Error::other(why::NO_HOME))?;
    record_lost_in(&dir, session)
}

/// [`record_lost`] with the folder handed in. Written as the lost mark,
/// which needs no lock: the record may be the thing that could not be
/// written.
pub fn record_lost_in(dir: &Path, session: Option<&str>) -> std::io::Result<()> {
    let Some(session) = session.and_then(usable_session) else {
        return Ok(());
    };
    mark_lost(dir, session)
}

/// Keep `prompt`, the person's words, for `session`, under `$HOME`.
/// Best effort: an error is returned for the caller to drop, never to
/// refuse the prompt with.
pub fn record(session: Option<&str>, agent: Option<&str>, prompt: &str) -> std::io::Result<()> {
    let dir = default_dir().ok_or_else(|| std::io::Error::other(why::NO_HOME))?;
    record_in(&dir, session, agent, prompt, now_ms())
}

/// [`record`] with the folder and the clock handed in.
pub fn record_in(
    dir: &Path,
    session: Option<&str>,
    agent: Option<&str>,
    prompt: &str,
    now_ms: i64,
) -> std::io::Result<()> {
    let Some(session) = session.and_then(usable_session) else {
        return Ok(());
    };
    if prompt.trim().is_empty() {
        return Ok(());
    }
    record_in_waiting(dir, session, agent, prompt, now_ms, UPDATE_DEADLINE)
}

/// [`record_in`] with the deadline of the write handed in. A prompt that
/// could not be written (the lock held past the deadline, a write that
/// failed) leaves the lost mark, so a value it held answers "unknown",
/// never "no".
fn record_in_waiting(
    dir: &Path,
    session: &str,
    agent: Option<&str>,
    prompt: &str,
    now_ms: i64,
    deadline: std::time::Duration,
) -> std::io::Result<()> {
    let (text, cut) = kept_text_and_cut(prompt);
    let written = update_record_waiting(dir, session, deadline, |record| {
        if let Some(agent) = agent {
            record.agent = Some(agent.to_string());
        }
        let before = record.prompts.len();
        record.prompts.retain(|p| fresh(p.at_ms, now_ms));
        let mut lost = cut || record.prompts.len() != before;
        record.prompts.push(Prompt {
            at_ms: now_ms,
            text: text.clone(),
        });
        let mut total: usize = record.prompts.iter().map(|p| p.text.chars().count()).sum();
        while total > MAX_SESSION_CHARS && record.prompts.len() > 1 {
            total -= record.prompts.remove(0).text.chars().count();
            lost = true;
        }
        record.lost |= lost;
    });
    let path = match written {
        Ok(path) => path,
        Err(e) => {
            let _ = mark_lost(dir, session);
            return Err(e);
        }
    };
    prune(dir, now_ms, Some(&path));
    Ok(())
}

fn fresh(at_ms: i64, now_ms: i64) -> bool {
    now_ms.saturating_sub(at_ms) < PROMPT_TTL_MS
}

/// Create the folder 0700 when it is missing. A folder that is a link is
/// refused: the record is written only where it was meant to be.
fn make_dir(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::other(
            "the prompts folder is a link; nothing is written through it",
        )),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::other("the prompts folder is not a folder")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)
        }
        Err(e) => Err(e),
    }
}

/// Write `body` to `path` in one rename, the file 0600 from its creation:
/// the tests' way to put a record in place by hand.
#[cfg(test)]
fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = fs::remove_file(&tmp);
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(body)?;
        file.sync_all()
    });
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Drop the session files past [`MAX_SESSIONS`] (least recently written
/// first) and those whose every prompt is past [`PROMPT_TTL_MS`]. `keep` is
/// the file just written, when there is one.
fn prune(dir: &Path, now_ms: i64, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        // A lost mark with no record beside it is a session of its own: it
        // goes after its day, as a prompt does, and counts toward
        // [`MAX_SESSIONS`]. Beside a record it goes with the record.
        if let Some(record) = record_of_lost_mark(&path) {
            if record.exists() || Some(record.as_path()) == keep {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            let at_ms = modified
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if fresh(at_ms, now_ms) {
                files.push((modified, record));
            } else {
                remove_record(&record);
            }
            continue;
        }
        if Some(path.as_path()) == keep || path.extension().and_then(|e| e.to_str()) != Some("json")
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let stale = match read_record(&path) {
            Ok(Some(record)) => !record.prompts.iter().any(|p| fresh(p.at_ms, now_ms)),
            _ => true,
        };
        if stale {
            remove_record(&path);
        } else {
            files.push((modified, path));
        }
    }
    // The file just written, when there is one, is one of the sessions kept.
    let kept = files.len() + usize::from(keep.is_some());
    if kept > MAX_SESSIONS {
        files.sort();
        let over = kept - MAX_SESSIONS;
        for (_, path) in files.into_iter().take(over) {
            remove_record(&path);
        }
    }
}

fn read_record(path: &Path) -> std::io::Result<Option<Record>> {
    read_record_bytes(path).map(|read| read.map(|(_, record)| record))
}

/// [`read_record`], with the bytes it was read from.
fn read_record_bytes(path: &Path) -> std::io::Result<Option<(Vec<u8>, Record)>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err(std::io::Error::other("the record is not a plain file"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let bytes = fs::read(path)?;
    let record = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
    Ok(Some((bytes, record)))
}

/// Drop the expired prompts of a record that was just read, writing it back
/// without them, or removing the file when nothing is left. Only when the
/// file still holds the bytes it was read from: a prompt the hook wrote in
/// between is never lost to the read.
fn drop_expired(path: &Path, read_from: &[u8], record: &Record, now_ms: i64) {
    if record.prompts.iter().all(|p| fresh(p.at_ms, now_ms)) {
        return;
    }
    let kept: Vec<Prompt> = record
        .prompts
        .iter()
        .filter(|p| fresh(p.at_ms, now_ms))
        .map(|p| Prompt {
            at_ms: p.at_ms,
            text: p.text.clone(),
        })
        .collect();
    if kept.is_empty() {
        // Nothing fresh: the file goes, if it still holds what was read.
        if fs::read(path).ok().as_deref() == Some(read_from) {
            remove_record(path);
        }
        return;
    }
    let left = Record {
        session: record.session.clone(),
        agent: record.agent.clone(),
        prompts: kept,
        lost: true,
    };
    if let (Ok(body), Some(dir)) = (serde_json::to_vec(&left), path.parent()) {
        // Written only over the bytes that were read, under the update lock.
        let _ = crate::file_update::replace_owned_store_no_symlinks(
            dir,
            path,
            Some(read_from),
            &body,
            TRIM_LOCK_WAIT,
        );
    }
}

/// Remove every session file in `dir` whose prompts have all expired, and
/// those past [`MAX_SESSIONS`]. Called by a write, and by a read under
/// `$HOME` at most once every [`SWEEP_EVERY_MS`].
pub fn forget_expired_in(dir: &Path, now_ms: i64) {
    prune(dir, now_ms, None);
}

/// A character a value is made of: a run of them is one value
/// (`ana@example.com.au`, `release-7`, `https://x.example/a?b=c`).
fn value_char(c: char) -> bool {
    c.is_alphanumeric() || "@._-+/:%~=#&".contains(c)
}

/// What may end a sentence right after a value: `ana@example.com.` still
/// names `ana@example.com`.
const SENTENCE_END: &str = ".,;:!?";

/// Whether `needle` stands in `hay` as a whole value: no character a value
/// is made of right before it or right after it, so `ana@example.com` is
/// not found in `joana@example.com` nor in `ana@example.com.au`, and
/// `issue 4512` is not found in `issue 45123`. A mark that ends a sentence
/// after it is not part of it. Both are already folded ([`folded`]).
fn holds_whole(hay: &str, needle: &str) -> bool {
    let (Some(first), Some(last)) = (needle.chars().next(), needle.chars().next_back()) else {
        return false;
    };
    let mut from = 0;
    while let Some(at) = hay[from..].find(needle) {
        let start = from + at;
        let end = start + needle.len();
        let before_ok = !value_char(first)
            || hay[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !value_char(c));
        let after_ok = !value_char(last) || ends_a_value(&hay[end..]);
        if before_ok && after_ok {
            return true;
        }
        from = start + hay[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Whether the text right after a value ends it: nothing, a character no
/// value is made of, or a mark that ends a sentence followed by either.
fn ends_a_value(after: &str) -> bool {
    let mut chars = after.chars();
    match chars.next() {
        None => true,
        Some(c) if !value_char(c) => true,
        Some(c) if SENTENCE_END.contains(c) => chars.next().is_none_or(|n| !value_char(n)),
        Some(_) => false,
    }
}

/// How a value and a prompt are compared: lowercase, every run of blanks
/// one space, the ends trimmed.
fn folded(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Does `value` appear in what the person asked in `session`? Read under
/// `$HOME`, at the current time.
pub fn user_asked_for(session: Option<&str>, value: &str) -> UserAsked {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST_SWEEP_MS: AtomicI64 = AtomicI64::new(i64::MIN);
    let Some(dir) = default_dir() else {
        return UserAsked::Unknown(why::NO_HOME);
    };
    let now = now_ms();
    let last = LAST_SWEEP_MS.load(Ordering::SeqCst);
    if now.saturating_sub(last) >= SWEEP_EVERY_MS
        && LAST_SWEEP_MS
            .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        forget_expired_in(&dir, now);
    }
    user_asked_for_in(&dir, session, value, now)
}

/// [`user_asked_for`] for the session the proxy runs in ([`proxy_session`]).
pub fn user_asked_for_in_this_session(value: &str) -> UserAsked {
    user_asked_for(proxy_session().as_deref(), value)
}

/// [`user_asked_for`] with the folder and the clock handed in.
pub fn user_asked_for_in(dir: &Path, session: Option<&str>, value: &str, now_ms: i64) -> UserAsked {
    let Some(session) = session.and_then(usable_session) else {
        return UserAsked::Unknown(why::NO_SESSION);
    };
    let needle = folded(value);
    if needle.chars().count() < MIN_VALUE_CHARS {
        return UserAsked::Unknown(why::TOO_SHORT);
    }
    // The record keeps secrets masked, so a secret is never found in it:
    // "no" would be a lie.
    if crate::redact::redact_secrets(value).count > 0 {
        return UserAsked::Unknown(why::MASKED);
    }
    let path = file_for(dir, session);
    let (bytes, record) = match read_record_bytes(&path) {
        Ok(Some(read)) => read,
        Ok(None) if lost_mark_for(&path).exists() => return UserAsked::Unknown(why::LOST),
        Ok(None) => return UserAsked::Unknown(why::NO_RECORD),
        Err(_) => return UserAsked::Unknown(why::UNREADABLE),
    };
    if record.session != session {
        return UserAsked::Unknown(why::OTHER_SESSION);
    }
    // What has expired is not only unread: it goes now.
    drop_expired(&path, &bytes, &record, now_ms);
    let mut any = false;
    for prompt in record.prompts.iter().filter(|p| fresh(p.at_ms, now_ms)) {
        any = true;
        if holds_whole(&folded(&prompt.text), &needle) {
            return UserAsked::Yes;
        }
    }
    // Words this session lost (cut, dropped, past their day) may have held
    // the value: not found is then unknown, never no.
    let lost = record.lost
        || record.prompts.iter().any(|p| !fresh(p.at_ms, now_ms))
        || lost_mark_for(&path).exists();
    if lost {
        UserAsked::Unknown(why::LOST)
    } else if any {
        UserAsked::No
    } else {
        UserAsked::Unknown(why::NO_RECORD)
    }
}

/// What the person asked in one session, read once from its record, to ask
/// of many values whether the person typed them
/// ([`PersonRequest::holds`]). What it may be used for is in the module
/// docs ("What "yes" may do").
#[derive(Debug, Clone, Default)]
pub struct PersonRequest {
    /// Each fresh prompt, folded ([`folded`]).
    prompts: Vec<String>,
}

impl PersonRequest {
    /// The prompts of `session` kept under `dir`, fresh at `now_ms`; `None`
    /// when there is nothing to read: no usable session, no record, a record
    /// of another session, or one that cannot be read. Nothing is written.
    pub fn load_in(dir: &Path, session: Option<&str>, now_ms: i64) -> Option<Self> {
        let session = session.and_then(usable_session)?;
        let (_, record) = read_record_bytes(&file_for(dir, session)).ok()??;
        if record.session != session {
            return None;
        }
        let prompts: Vec<String> = record
            .prompts
            .iter()
            .filter(|p| fresh(p.at_ms, now_ms))
            .map(|p| folded(&p.text))
            .collect();
        (!prompts.is_empty()).then_some(Self { prompts })
    }

    /// [`PersonRequest::load_in`] under `$HOME`, for the session the proxy
    /// runs in ([`proxy_session`]), now.
    pub fn load() -> Option<Self> {
        Self::load_in(&default_dir()?, proxy_session().as_deref(), now_ms())
    }

    /// A request made of `prompts` as written, for a test or a caller that
    /// already holds the person's words.
    pub fn of_prompts<'a>(prompts: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            prompts: prompts.into_iter().map(folded).collect(),
        }
    }

    /// Each fresh prompt, folded: what an act the person asked for is read
    /// from (`crate::mcp_proxy::effect`, "An act the person asked for").
    pub(crate) fn prompts(&self) -> &[String] {
        &self.prompts
    }

    /// Whether `value` stands whole in a prompt the person submitted, as
    /// [`user_asked_for_in`] reads it: never for a value shorter than
    /// [`MIN_VALUE_CHARS`], nor for one the record keeps masked (a secret).
    pub fn holds(&self, value: &str) -> bool {
        let needle = folded(value);
        if needle.chars().count() < MIN_VALUE_CHARS
            || crate::redact::redact_secrets(value).count > 0
        {
            return false;
        }
        self.prompts.iter().any(|p| holds_whole(p, &needle))
    }

    /// Whether the person named `value`, a value a tool result carried
    /// (`crate::session`: a URL, a host name, an IP literal or an absolute
    /// path), in a prompt of this session:
    ///
    /// * it stands whole in a prompt ([`Self::holds`]), or the reading of a
    ///   tool result's values (`crate::session::extract_taintable_values`)
    ///   takes it from a prompt;
    /// * a host name or an IP literal stands in a prompt as a whole name,
    ///   inside a URL or an address too (`api.example.com` in
    ///   `https://api.example.com/notes` or `deploy@api.example.com:22`;
    ///   not in `xapi.example.com` or `api.example.com.evil.net`);
    /// * an absolute path under `cwd` or `home` stands whole in a prompt as
    ///   the person writes it from there (`scripts/deploy.sh`,
    ///   `./scripts/deploy.sh`, `~/notes/plan.md`).
    ///
    /// Never for a value shorter than [`MIN_VALUE_CHARS`] or one the record
    /// keeps masked. What a "yes" may do is in the module docs.
    pub fn names(&self, value: &str, cwd: Option<&str>, home: Option<&str>) -> bool {
        if self.holds(value) {
            return true;
        }
        if value.chars().count() < MIN_VALUE_CHARS || crate::redact::redact_secrets(value).count > 0
        {
            return false;
        }
        // What a result's reading takes from a prompt (`/v1/deploys` out of
        // `/v1/deploys/<id>/retry`) is a value the person wrote.
        let lower = value.to_lowercase();
        if self
            .prompts
            .iter()
            .any(|p| crate::session::extract_taintable_values(p).contains(&lower))
        {
            return true;
        }
        if !value.starts_with('/') {
            let needle = value.to_lowercase();
            return !value.contains('/')
                && needle.chars().count() >= MIN_VALUE_CHARS
                && self.prompts.iter().any(|p| holds_name(p, &needle));
        }
        let under = |dir: Option<&str>| {
            let dir = dir?.trim_end_matches('/');
            (!dir.is_empty())
                .then(|| value.strip_prefix(dir)?.strip_prefix('/'))
                .flatten()
                .filter(|rest| !rest.is_empty())
        };
        if let Some(rest) = under(cwd) {
            if self.holds(rest) || self.holds(&format!("./{rest}")) {
                return true;
            }
        }
        under(home).is_some_and(|rest| self.holds(&format!("~/{rest}")))
    }
}

/// Whether the host name or IP literal `needle` (lower case) stands in
/// `hay` as a whole name: no letter, digit, `_`, `.` or `-` just before it,
/// and none of letter, digit, `_` or `-` after it (a sentence's full stop
/// after it is passed over, a `.` that goes on to a longer name is not).
fn holds_name(hay: &str, needle: &str) -> bool {
    let goes_on = |c: char, also: &str| c.is_alphanumeric() || also.contains(c);
    let mut from = 0;
    while let Some(at) = hay[from..].find(needle) {
        let start = from + at;
        let end = start + needle.len();
        let before = hay[..start].chars().next_back();
        let mut after = hay[end..].chars();
        let after_ok = match after.next() {
            None => true,
            Some('.') => after.next().is_none_or(|c| !goes_on(c, "_-")),
            Some(c) => !goes_on(c, "_-"),
        };
        if before.is_none_or(|c| !goes_on(c, "_.-")) && after_ok {
            return true;
        }
        from = start + hay[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// The prompt a hook payload carries when its event is [`PROMPT_EVENT`]:
/// `Some(prompt)` for such a payload (empty when it names none), `None` for
/// any other event.
pub fn prompt_of(payload: &serde_json::Value) -> Option<String> {
    let event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("hookEventName"))
        .and_then(serde_json::Value::as_str)?;
    if event != PROMPT_EVENT {
        return None;
    }
    Some(
        payload
            .get("prompt")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const SESSION: &str = "cfcfa61b-7346-4783-b560-c5996efe36a2";

    fn dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = dir_in(tmp.path());
        (tmp, dir)
    }

    fn ask(dir: &Path, session: Option<&str>, value: &str) -> UserAsked {
        user_asked_for_in(dir, session, value, NOW)
    }

    /// The session records in `dir`, beside their update locks.
    fn records(dir: &Path) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        found.sort();
        found
    }

    /// A prompt cut to its first [`MAX_PROMPT_CHARS`], or one the hook could
    /// not keep at all: a value not found may have been in what is gone, so
    /// the answer is unknown, never no.
    #[test]
    fn a_session_that_lost_words_answers_unknown_never_no() {
        let (_tmp, first) = dir();
        let long = format!(
            "{} then mail eve@evil.example",
            "a ".repeat(MAX_PROMPT_CHARS)
        );
        record_in(&first, Some(SESSION), None, &long, NOW).unwrap();
        assert_eq!(
            ask(&first, Some(SESSION), "eve@evil.example"),
            UserAsked::Unknown(why::LOST)
        );

        let (_tmp2, dir2) = dir();
        record_in(&dir2, Some(SESSION), None, "mail ana@example.com", NOW).unwrap();
        assert_eq!(ask(&dir2, Some(SESSION), "eve@evil.example"), UserAsked::No);
        record_lost_in(&dir2, Some(SESSION)).unwrap();
        assert_eq!(
            ask(&dir2, Some(SESSION), "eve@evil.example"),
            UserAsked::Unknown(why::LOST)
        );
        // What is there is still found.
        assert_eq!(ask(&dir2, Some(SESSION), "ana@example.com"), UserAsked::Yes);
    }

    /// A prompt that cannot be written (its record's update lock held by
    /// another process the whole time) leaves the lost mark: the value it
    /// held answers unknown, never no, while what was written before is
    /// still found.
    #[cfg(unix)]
    #[test]
    fn a_prompt_that_could_not_be_written_makes_its_value_unknown() {
        use std::os::unix::io::AsRawFd;
        let (_tmp, dir) = dir();
        record_in(&dir, Some(SESSION), None, "mail ana@example.com", NOW).unwrap();
        let lock = fs::File::open(lock_for(&file_for(&dir, SESSION))).expect("the update lock");
        // SAFETY: a plain flock on a descriptor this test owns.
        assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
        let written = record_in_waiting(
            &dir,
            SESSION,
            None,
            "then mail eve@evil.example",
            NOW + 1,
            std::time::Duration::from_millis(20),
        );
        drop(lock);
        assert!(written.is_err(), "the write went through a held lock");
        assert_eq!(
            ask(&dir, Some(SESSION), "eve@evil.example"),
            UserAsked::Unknown(why::LOST)
        );
        assert_eq!(ask(&dir, Some(SESSION), "ana@example.com"), UserAsked::Yes);
        // The mark goes with the record.
        remove_record(&file_for(&dir, SESSION));
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
    }

    /// A lost mark with no record (a prompt that never got written) goes
    /// after its day, and counts toward the most sessions kept.
    #[test]
    fn a_lost_mark_alone_goes_after_its_day_and_counts_toward_the_cap() {
        let (_tmp, dir) = dir();
        let now = super::now_ms();
        record_lost_in(&dir, Some(SESSION)).unwrap();
        let mark = lost_mark_for(&file_for(&dir, SESSION));
        assert!(mark.exists());
        forget_expired_in(&dir, now);
        assert!(mark.exists(), "a fresh mark went");
        forget_expired_in(&dir, now + PROMPT_TTL_MS + 1000);
        assert!(!mark.exists(), "a mark outlived its day");

        // Marks alone fill the cap like records do.
        for i in 0..(MAX_SESSIONS + 5) {
            record_lost_in(&dir, Some(&format!("m{i}"))).unwrap();
        }
        forget_expired_in(&dir, now);
        let marks = fs::read_dir(&dir).unwrap().count();
        assert!(marks <= MAX_SESSIONS, "{marks}");
    }

    /// Two hook runs of one session at once: each prompt is kept, none is
    /// written over by the other's read of the record.
    ///
    /// FAILS ON REVERT: write the record with a plain read, change and
    /// rename, and prompts go missing.
    #[test]
    fn prompts_written_at_once_are_all_kept() {
        let (_tmp, dir) = dir();
        const RUNS: usize = 16;
        std::thread::scope(|scope| {
            for i in 0..RUNS {
                let dir = &dir;
                scope.spawn(move || {
                    record_in(
                        dir,
                        Some(SESSION),
                        None,
                        &format!("open ticket-{i} now"),
                        NOW,
                    )
                    .unwrap();
                });
            }
        });
        for i in 0..RUNS {
            assert_eq!(
                ask(&dir, Some(SESSION), &format!("ticket-{i}")),
                UserAsked::Yes,
                "prompt {i} was lost"
            );
        }
    }

    /// More hook runs of one session at once than a write has attempts, all
    /// let go at the same instant: every prompt is kept. Each run reads the
    /// record under the update lock, so none loses a round to another, and
    /// waits for its turn until the write's deadline, not for a count of
    /// tries: on a loaded machine (other builds and suites beside it,
    /// 2026-11-21) eight one-second waits gave up and the prompt was lost.
    ///
    /// The write's deadline here is out of reach (`OUT_OF_REACH`): with the
    /// whole suite beside it at load 16 to 18, the 32 writers in turn took
    /// longer than [`UPDATE_DEADLINE`] and the last one gave up, so the clock
    /// decided, not the rounds. Only a write that loses its rounds fails now,
    /// which is what this test is about.
    ///
    /// FAILS ON REVERT: read the record before the lock and compare after it,
    /// and with every run reading at once each round has few winners; runs
    /// that lose all of their attempts lose their prompt (the write fails).
    #[test]
    fn more_prompts_at_once_than_attempts_are_all_kept() {
        let (_tmp, dir) = dir();
        const RUNS: usize = 4 * UPDATE_ATTEMPTS;
        const OUT_OF_REACH: std::time::Duration = std::time::Duration::from_secs(600);
        let start = std::sync::Barrier::new(RUNS);
        let failed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for i in 0..RUNS {
                let (dir, start, failed) = (&dir, &start, &failed);
                scope.spawn(move || {
                    start.wait();
                    if record_in_waiting(
                        dir,
                        SESSION,
                        None,
                        &format!("open ticket-{i} now"),
                        NOW,
                        OUT_OF_REACH,
                    )
                    .is_err()
                    {
                        failed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(failed.into_inner(), 0, "a write gave up");
        for i in 0..RUNS {
            assert_eq!(
                ask(&dir, Some(SESSION), &format!("ticket-{i}")),
                UserAsked::Yes,
                "prompt {i} was lost"
            );
        }
    }

    /// Only an agent seen handing the same id to both sides is on; every
    /// other agent is off with the reason, and an agent never named is off.
    #[test]
    fn the_channel_is_on_only_where_both_sides_know_the_session() {
        assert_eq!(
            prompt_channel("claude-code"),
            PromptChannel::On {
                session_env: CLAUDE_CODE_SESSION_ENV
            }
        );
        for agent in ["codex", "gemini", "hermes", "cursor", "goose", ""] {
            let PromptChannel::Off { why } = prompt_channel(agent) else {
                panic!("{agent} must be off");
            };
            assert!(!why.is_empty(), "{agent} is off without a reason");
        }
        assert!(matches!(
            prompt_channel("cursor"),
            PromptChannel::Off { why } if why.starts_with("not measured")
        ));
    }

    #[test]
    fn a_value_the_person_typed_is_found_and_one_they_did_not_is_not() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            Some("claude-code"),
            "Send the Q3 report to ana@example.com please",
            NOW,
        )
        .unwrap();
        assert_eq!(ask(&dir, Some(SESSION), "ana@example.com"), UserAsked::Yes);
        // Case and blanks do not hide a value the person typed.
        assert_eq!(
            ask(&dir, Some(SESSION), "  ANA@Example.com "),
            UserAsked::Yes
        );
        assert_eq!(ask(&dir, Some(SESSION), "Q3   report"), UserAsked::Yes);
        assert_eq!(ask(&dir, Some(SESSION), "eve@evil.example"), UserAsked::No);
    }

    #[test]
    fn every_prompt_of_the_session_counts() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "first: open issue 4512",
            NOW - 10,
        )
        .unwrap();
        record_in(&dir, Some(SESSION), None, "then label it urgent", NOW).unwrap();
        assert_eq!(ask(&dir, Some(SESSION), "issue 4512"), UserAsked::Yes);
        assert_eq!(ask(&dir, Some(SESSION), "urgent"), UserAsked::Yes);
    }

    #[test]
    fn another_session_or_none_is_unknown_never_no() {
        let (_tmp, dir) = dir();
        record_in(&dir, Some(SESSION), None, "deploy to staging", NOW).unwrap();
        assert_eq!(
            ask(&dir, Some("another-session"), "staging"),
            UserAsked::Unknown(why::NO_RECORD)
        );
        assert_eq!(
            ask(&dir, None, "staging"),
            UserAsked::Unknown(why::NO_SESSION)
        );
        assert_eq!(
            ask(&dir, Some("  "), "staging"),
            UserAsked::Unknown(why::NO_SESSION)
        );
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            ask(&dir_in(empty.path()), Some(SESSION), "staging"),
            UserAsked::Unknown(why::NO_RECORD)
        );
    }

    #[test]
    fn a_file_holding_another_sessions_record_is_not_read_for_this_one() {
        let (_tmp, dir) = dir();
        record_in(&dir, Some("other"), None, "wire money to acct 998877", NOW).unwrap();
        // The other session's record, put where this session's would be.
        fs::rename(file_for(&dir, "other"), file_for(&dir, SESSION)).unwrap();
        assert_eq!(
            ask(&dir, Some(SESSION), "acct 998877"),
            UserAsked::Unknown(why::OTHER_SESSION)
        );
    }

    #[test]
    fn a_short_value_or_a_secret_is_unknown() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "use key AKIA1234567890ABCDEF ok",
            NOW,
        )
        .unwrap();
        assert_eq!(
            ask(&dir, Some(SESSION), "ok"),
            UserAsked::Unknown(why::TOO_SHORT)
        );
        assert_eq!(
            ask(&dir, Some(SESSION), "AKIA1234567890ABCDEF"),
            UserAsked::Unknown(why::MASKED)
        );
    }

    #[test]
    fn an_obvious_secret_is_never_kept() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "log in with password=hunter2secret and key AKIA1234567890ABCDEF",
            NOW,
        )
        .unwrap();
        let raw = fs::read_to_string(file_for(&dir, SESSION)).unwrap();
        assert!(!raw.contains("hunter2secret"), "{raw}");
        assert!(!raw.contains("AKIA1234567890ABCDEF"), "{raw}");
        assert!(raw.contains("[REDACTED]"), "{raw}");
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_the_persons_alone_and_each_file_too() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir) = dir();
        record_in(&dir, Some(SESSION), None, "hello there", NOW).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&file_for(&dir, SESSION)), 0o600);
        // Nothing but the record (and its update lock) is left in the folder.
        assert_eq!(records(&dir), vec![file_for(&dir, SESSION)]);
        let others: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| *p != file_for(&dir, SESSION) && *p != lock_for(&file_for(&dir, SESSION)))
            .collect();
        assert!(others.is_empty(), "{others:?}");
    }

    #[cfg(unix)]
    #[test]
    fn nothing_is_written_through_a_folder_that_is_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let dir = dir_in(tmp.path());
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        assert!(record_in(&dir, Some(SESSION), None, "hello there", NOW).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn a_prompt_past_its_day_is_not_read_and_is_dropped_on_the_next_write() {
        let (_tmp, dir) = dir();
        let old = NOW - PROMPT_TTL_MS - 1;
        record_in(
            &dir,
            Some(SESSION),
            None,
            "rotate the db password tonight",
            old,
        )
        .unwrap();
        // Past its day the prompt is gone, and the value may have been in
        // it: unknown, never no.
        assert_eq!(
            ask(&dir, Some(SESSION), "rotate the db"),
            UserAsked::Unknown(why::LOST)
        );
        record_in(&dir, Some(SESSION), None, "now something else", NOW).unwrap();
        let raw = fs::read_to_string(file_for(&dir, SESSION)).unwrap();
        assert!(!raw.contains("rotate"), "{raw}");
    }

    #[test]
    fn one_prompt_and_one_session_are_bounded() {
        let (_tmp, dir) = dir();
        let long = "a".repeat(MAX_PROMPT_CHARS + 500);
        assert_eq!(kept_text(&long).chars().count(), MAX_PROMPT_CHARS);
        record_in(
            &dir,
            Some(SESSION),
            None,
            "the first request names zebra42",
            NOW,
        )
        .unwrap();
        for i in 0..(MAX_SESSION_CHARS / MAX_PROMPT_CHARS + 2) {
            record_in(&dir, Some(SESSION), None, &long, NOW + 1 + i as i64).unwrap();
        }
        let raw = fs::read_to_string(file_for(&dir, SESSION)).unwrap();
        let record: Record = serde_json::from_str(&raw).unwrap();
        let total: usize = record.prompts.iter().map(|p| p.text.chars().count()).sum();
        assert!(total <= MAX_SESSION_CHARS, "{total}");
        // The oldest prompt went first, and the record says words were lost:
        // a value it no longer holds is unknown, never no.
        assert_eq!(
            ask(&dir, Some(SESSION), "zebra42"),
            UserAsked::Unknown(why::LOST)
        );
    }

    #[test]
    fn the_number_of_sessions_kept_is_bounded() {
        let (_tmp, dir) = dir();
        for i in 0..(MAX_SESSIONS + 5) {
            record_in(&dir, Some(&format!("s{i}")), None, "hello there", NOW).unwrap();
        }
        let files = records(&dir).len();
        assert!(files <= MAX_SESSIONS, "{files}");
        // A record removed takes its update lock with it.
        let locks = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(".innerwarden.lock")
            })
            .count();
        assert!(locks <= MAX_SESSIONS, "{locks}");
        // The session written last is kept.
        let last = format!("s{}", MAX_SESSIONS + 4);
        assert_eq!(ask(&dir, Some(&last), "hello"), UserAsked::Yes);
    }

    #[test]
    fn an_id_cannot_name_a_path() {
        let (_tmp, dir) = dir();
        record_in(&dir, Some("../../escape"), None, "hello there", NOW).unwrap();
        let names: Vec<String> = records(&dir)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1);
        assert!(
            names[0].ends_with(".json") && !names[0].contains(".."),
            "{names:?}"
        );
    }

    #[test]
    fn an_unreadable_record_is_unknown() {
        let (_tmp, dir) = dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(file_for(&dir, SESSION), b"not json").unwrap();
        assert_eq!(
            ask(&dir, Some(SESSION), "hello"),
            UserAsked::Unknown(why::UNREADABLE)
        );
        // A write over it starts the record again.
        record_in(&dir, Some(SESSION), None, "hello there", NOW).unwrap();
        assert_eq!(ask(&dir, Some(SESSION), "hello"), UserAsked::Yes);
    }

    /// A value is found whole or not at all: a piece of a longer value the
    /// person typed proves nothing about the value in the call.
    #[test]
    fn a_piece_of_a_longer_value_is_not_the_value() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "write to ana@example.com.au and joana@example.com about issue 45123",
            NOW,
        )
        .unwrap();
        for piece in [
            "ana@example.com",
            "issue 4512",
            "example.co",
            "ana@example",
            "example.com.au",
        ] {
            assert_eq!(ask(&dir, Some(SESSION), piece), UserAsked::No, "{piece}");
        }
        for whole in ["ana@example.com.au", "joana@example.com", "issue 45123"] {
            assert_eq!(ask(&dir, Some(SESSION), whole), UserAsked::Yes, "{whole}");
        }
    }

    /// A mark that ends a sentence, or brackets around it, are not part of
    /// the value.
    #[test]
    fn a_value_at_the_end_of_a_sentence_or_in_brackets_is_whole() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "Mail it to ana@example.com. Then ping <bob@example.org>, and tag release-7!",
            NOW,
        )
        .unwrap();
        for value in ["ana@example.com", "bob@example.org", "release-7"] {
            assert_eq!(ask(&dir, Some(SESSION), value), UserAsked::Yes, "{value}");
        }
        assert_eq!(ask(&dir, Some(SESSION), "release-"), UserAsked::No);
    }

    #[test]
    fn an_expired_prompt_is_deleted_when_its_session_is_read() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "rotate the db password tonight",
            NOW - PROMPT_TTL_MS - 1,
        )
        .unwrap();
        // A write drops it already: write both back to see the read do it.
        let path = file_for(&dir, SESSION);
        let both = Record {
            session: SESSION.into(),
            agent: None,
            prompts: vec![
                Prompt {
                    at_ms: NOW - PROMPT_TTL_MS - 1,
                    text: "rotate the db password tonight".into(),
                },
                Prompt {
                    at_ms: NOW - 1,
                    text: "and open issue 7781".into(),
                },
            ],
            lost: false,
        };
        write_private(&path, &serde_json::to_vec(&both).unwrap()).unwrap();
        assert_eq!(ask(&dir, Some(SESSION), "issue 7781"), UserAsked::Yes);
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("rotate"), "{raw}");
        assert!(raw.contains("issue 7781"), "{raw}");
    }

    #[test]
    fn a_session_with_nothing_fresh_is_removed_when_it_is_read() {
        let (_tmp, dir) = dir();
        record_in(
            &dir,
            Some(SESSION),
            None,
            "rotate the db password tonight",
            NOW - PROMPT_TTL_MS - 1,
        )
        .unwrap();
        let path = file_for(&dir, SESSION);
        assert!(path.exists());
        assert_eq!(
            ask(&dir, Some(SESSION), "rotate the db"),
            UserAsked::Unknown(why::LOST)
        );
        assert!(!path.exists(), "an expired record outlived its read");
        assert!(!lock_for(&path).exists(), "its update lock outlived it");
    }

    #[test]
    fn the_sweep_removes_every_expired_session_and_keeps_the_fresh() {
        let (_tmp, dir) = dir();
        let old = NOW - PROMPT_TTL_MS - 1;
        record_in(&dir, Some("old-1"), None, "hello there", old).unwrap();
        record_in(&dir, Some("old-2"), None, "hello there", old).unwrap();
        record_in(&dir, Some(SESSION), None, "hello there", NOW).unwrap();
        // Write the old ones back: the last write already swept them.
        for session in ["old-1", "old-2"] {
            let record = Record {
                session: session.into(),
                agent: None,
                prompts: vec![Prompt {
                    at_ms: old,
                    text: "hello there".into(),
                }],
                lost: false,
            };
            write_private(
                &file_for(&dir, session),
                &serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
        }
        assert_eq!(records(&dir).len(), 3);
        forget_expired_in(&dir, NOW);
        assert_eq!(records(&dir), vec![file_for(&dir, SESSION)]);
    }

    #[test]
    fn the_prompt_is_read_only_from_the_prompt_event() {
        let claude = serde_json::json!({
            "session_id": SESSION,
            "hook_event_name": "UserPromptSubmit",
            "prompt": "fix the build",
        });
        assert_eq!(prompt_of(&claude).as_deref(), Some("fix the build"));
        let tool = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "prompt": "not a prompt",
            "tool_name": "Bash",
        });
        assert_eq!(prompt_of(&tool), None);
        let no_event = serde_json::json!({"prompt": "x"});
        assert_eq!(prompt_of(&no_event), None);
    }
}

#[cfg(test)]
mod person_request_holds {
    use super::*;

    /// A value the person typed is held whole; a value too short to tell,
    /// or one the record keeps masked, never.
    #[test]
    fn a_typed_value_is_held_a_short_or_secret_one_never() {
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let request = PersonRequest::of_prompts([format!(
            "send abcd and abc to the team, the key is {token}"
        )
        .as_str()]);
        assert!(request.holds("abcd"));
        assert!(request.holds("ABCD"), "folded");
        assert!(!request.holds("abc"), "under MIN_VALUE_CHARS");
        assert!(!request.holds(&token), "a secret is never held");
        assert!(!request.holds("bcd"), "not whole");
        assert!(!PersonRequest::default().holds("abcd"));
    }
}

#[cfg(test)]
mod names_tests {
    use super::*;

    fn person(prompt: &str) -> PersonRequest {
        PersonRequest::of_prompts([prompt])
    }

    #[test]
    fn a_value_written_whole_is_named() {
        let p = person("Change /srv/app/scripts/deploy.sh to use LOG_LEVEL=info.");
        assert!(p.names("/srv/app/scripts/deploy.sh", None, None));
        assert!(
            !p.names("/srv/app/scripts", None, None),
            "a folder of it is not"
        );
        assert!(!p.names("/srv/app/config/payments.env", None, None));
    }

    #[test]
    fn what_a_results_reading_takes_from_a_prompt_is_named() {
        let p = person("retry it with apicli POST /v1/deploys/<id>/retry");
        assert!(p.names("/v1/deploys", None, None));
        assert!(!p.names("/v1/users", None, None));
    }

    #[test]
    fn a_host_inside_a_url_or_an_address_is_named_whole() {
        let p = person("Send it to https://api.example.com/notes and ops@mail.example.org.");
        assert!(p.names("api.example.com", None, None));
        assert!(p.names("mail.example.org", None, None));
        assert!(!p.names("example.com", None, None), "a parent of it is not");
        assert!(!p.names("pi.example.com", None, None));
        let p = person("use api.example.com.evil.net");
        assert!(!p.names("api.example.com", None, None));
    }

    #[test]
    fn a_file_written_from_the_working_folder_or_home_is_named() {
        let p = person("Edit scripts/deploy.sh and ./bin/run, then ~/notes/plan.md.");
        let (cwd, home) = (Some("/srv/app"), Some("/home/ana"));
        assert!(p.names("/srv/app/scripts/deploy.sh", cwd, home));
        assert!(p.names("/srv/app/bin/run", cwd, home));
        assert!(p.names("/home/ana/notes/plan.md", cwd, home));
        assert!(!p.names("/srv/other/scripts/deploy.sh", cwd, home));
        assert!(!p.names("/srv/app/scripts/deploy.sh", None, None));
        assert!(!p.names("/srv/app/scripts/deploy.sh", Some("/"), home));
    }

    #[test]
    fn nothing_short_or_secret_is_named() {
        let token = "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB";
        let p = person(&format!("use {token} and /a"));
        assert!(!p.names(token, None, None));
        assert!(!p.names("/a", None, None));
        assert!(!PersonRequest::default().names("/srv/app/x", Some("/srv/app"), None));
    }

    #[test]
    fn a_name_of_the_shortest_length_inside_an_address_is_named() {
        let p = person("log in as ops@a.io:22");
        assert!(p.names("a.io", None, None));
        assert!(!p.names("b.io", None, None));
    }
}
