//! The hook asks InnerWarden Pro on this host for its second check of a call
//! the guard's rules let through.
//!
//! Pro can run a second check on an agent's tool calls: it reads the call
//! with the agent's conversation and may refuse one the rules let run. The
//! hook asks it (`POST /api/agent/second-floor` on this host's loopback, the
//! address reports go to: [`crate::agent_report`]) for every call the rules
//! did not refuse: one they let run, and one that runs with a warning. Pro
//! decides which calls it reads further; the hook only asks.
//!
//! # The agents asked
//!
//! The agents whose session Pro can read ([`AGENTS`]), each through the
//! hook line `agents connect` writes for it: Claude Code, Codex CLI and
//! Gemini CLI (the session is the `transcript_path` their hook hands, left
//! out while the agent has not written one), Hermes Agent (no path: the
//! hook's `session_id` and `cwd`, and the profile's folder,
//! `hermes_home`), and OpenClaw through its plugin's `innerwarden openclaw
//! screen` ([`ask_openclaw`]: the chat's `session_key` and the
//! `agent_id`). A refusal reaches each agent the way it reads any refusal
//! of the guard. Any other agent is not asked.
//!
//! # It only adds
//!
//! A refusal of the rules is never asked about, so no answer can let run
//! what the rules refuse. The answer is read for one thing: `refuse`, which
//! refuses the call (exit 2, its reason on stderr, for the agent). Anything
//! else leaves the hook's answer exactly as it was: no marker (the second
//! check is off, as it is by default), no host install, the connection
//! refused, any status but 200 (404 from an older Pro, 503 with no judge,
//! 429 busy), an answer past its wait, an answer this does not read, or one
//! of another version. Pro answers `refuse` only while its own mode is
//! enforce (in shadow it adds nothing and keeps what it would have refused
//! in its own record), so a refusal refuses on a hook line in monitor too:
//! monitor is about the guard's rules, and the second check has its own
//! mode, chosen by Pro's operator.
//!
//! # Off costs one lookup
//!
//! Pro writes [`MARKER`] while its second check is on and removes it when it
//! is off. With no marker the hook does not connect: one `stat` that finds
//! nothing. The marker can only make the hook ask; a marker no Pro answers
//! for costs a refused connection to loopback.
//!
//! # Only Pro hears the call
//!
//! The request carries the call and where the session's record is, so the
//! hook sends it only to the server that proves it is Pro's route ([`floor`]):
//!
//! * One address, [`crate::host_decide::HOST_URL`], over TLS. No variable
//!   moves it or turns it off: `INNERWARDEN_AGENT_URL` is in the guarded
//!   agent's own environment and settings, which the agent can write, so it
//!   is never read here (1.6.20 followed it: an env line could send the call
//!   to another port or switch the check off with nothing said).
//! * Pro writes, beside the marker, the key its own dashboard serves
//!   ([`PIN`], the SHA-256 of the certificate's `SubjectPublicKeyInfo`). The
//!   handshake believes only a server whose certificate carries that key and
//!   who proves it holds it (`host_decide_io::post`). A process that takes
//!   the port while Pro restarts gets a TLS hello and nothing of the call
//!   (1.6.20 took any certificate on loopback).
//! * The marker and the key are believed only as regular files of root's
//!   that no group and no other account can write, in a directory of root's
//!   that no group and no other account can write, read without following a
//!   link ([`read_roots`]). Pro's agent on a paid host runs as root.
//! * A Pro that writes the key says so in its marker ([`ROUTE_KEY_FIELD`],
//!   Pro 0.17.27 and later). With that marker and no key (a dashboard that
//!   serves plain HTTP, a key that could not be written), or either file
//!   not root's, the hook does not ask: its rules decide alone, and
//!   `innerwarden status` says why ([`Unasked`]).
//! * A marker of root's from a Pro that writes no key (before 0.17.27) is
//!   still asked, as 1.6.20 asked it, so the refusals that Pro made do not
//!   stop when only the free CLI is updated: at the same fixed address, any
//!   certificate on loopback taken, the variable still never read.
//!   `innerwarden status` says the route is not held to a key until Pro is
//!   updated.
//!
//! # What is sent
//!
//! The call as the agent sent it (`tool_name`, `tool_input`, `tool_use_id`),
//! the session's id and where its record is: the path of its transcript
//! (Claude Code, Codex, Gemini), the profile's folder and the working
//! folder (Hermes), the chat's key, the agent's id and the state folder
//! (OpenClaw). Pro reads the record itself, and only one owned by the
//! caller. To this host's loopback only, to the server holding Pro's key.
//!
//! # A call too big to send whole
//!
//! Pro takes a body of at most [`MAX_BODY_BYTES`]. Above it, each big
//! string of `tool_input` is cut to its head and its tail and the request
//! says `truncated: true`, which Pro reads as a fact: the call goes up to
//! its judge and is never let through for it ([`fit_body`]). A file write
//! past the 1 MiB the hook reads is asked the same way, with what the head
//! holds ([`ask_cut`]): making a call big never skips the second check.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// Pro's route.
pub const SECOND_FLOOR_PATH: &str = "/api/agent/second-floor";

/// The file Pro keeps while its second check is on.
pub const MARKER: &str = innerwarden_agent_guard::agent_hooks::SECOND_CHECK_MARKER;

/// Another marker path, for this binary's own tests (debug builds only).
#[cfg(debug_assertions)]
pub const MARKER_TEST_ENV: &str =
    innerwarden_agent_guard::agent_hooks::SECOND_CHECK_MARKER_TEST_ENV;

/// The key Pro's route answers with, beside the marker.
pub const PIN: &str = innerwarden_agent_guard::agent_hooks::SECOND_CHECK_PIN;

/// The field of the marker of a Pro that writes [`PIN`] (0.17.27 and
/// later), whatever its value: with it, no key means the hook does not ask.
/// A marker without it is from a Pro that writes no key, and is asked as
/// 1.6.20 asked it ([`Floor::Asks`] with no pin).
pub const ROUTE_KEY_FIELD: &str = "route_key";

/// Another key path, for this binary's own tests (debug builds only).
#[cfg(debug_assertions)]
pub const PIN_TEST_ENV: &str = "IW_TEST_SECOND_FLOOR_PIN";

/// Another address than [`crate::host_decide::HOST_URL`]
/// (`https://127.0.0.1:<port>`), for this binary's own tests (debug builds
/// only): the tests' Pro listens on a port of its own.
#[cfg(debug_assertions)]
pub const ROUTE_TEST_ENV: &str = "IW_TEST_SECOND_FLOOR_URL";

/// An account whose files count as root's beside root, for this binary's
/// own tests (debug builds only): a test runs as its own account and cannot
/// make root's files.
#[cfg(debug_assertions)]
pub const ROOT_UID_TEST_ENV: &str = "IW_TEST_SECOND_FLOOR_ROOT_UID";

/// The agents whose hook asks, each with the event its hook line is called
/// on: the agents Pro has a session reader for, named as their `--agent`
/// word. Any other (Cursor, the Antigravity CLI, a word this does not
/// know) is not asked.
pub const AGENTS: &[(&str, &str)] = &[
    ("claude-code", "PreToolUse"),
    ("codex", "PreToolUse"),
    ("gemini", "BeforeTool"),
    ("hermes", "pre_tool_call"),
];

/// Hermes Agent: its session is found in the profile's own store, by the
/// folder the hook names.
pub const HERMES: &str = "hermes";

/// OpenClaw, asked through its plugin ([`ask_openclaw`]), not through a
/// hook line.
pub const OPENCLAW: &str = "openclaw";

/// The longest one asking waits for a plugin that does not say its budget
/// (before 1.6.21). That plugin gives a whole screening 10 s and reads no
/// answer as a refusal outside monitor, and the screening may already have
/// waited 3 s for Pro's `check-command`: an answer later than this leaves
/// the rules' verdict, never the plugin's timeout.
pub const OPENCLAW_MAX_WAIT: Duration = Duration::from_millis(5000);

/// The most of a budget the plugin names that is believed: OpenClaw gives
/// the plugin 15 s for a call.
const OPENCLAW_MAX_BUDGET: Duration = Duration::from_millis(14_000);

/// The least it is waited for, whatever the rules' own reading of a big call
/// took and whatever the clock says: a call is never let run because its
/// reading left no time to ask. Past the plugin's budget the plugin refuses.
const OPENCLAW_LEAST_WAIT: Duration = Duration::from_millis(2000);

/// Kept of the plugin's budget for the CLI to answer in on a busy host.
const OPENCLAW_SLACK: Duration = Duration::from_millis(1000);

/// The version of the request and of the answer.
pub const VERSION: u64 = 1;

/// The wait when the marker names none.
pub const DEFAULT_WAIT: Duration = Duration::from_millis(3000);

/// The shortest and longest wait a marker may name.
pub const MIN_WAIT: Duration = Duration::from_millis(100);
pub const MAX_WAIT: Duration = Duration::from_millis(20_000);

/// What the hook waits past Pro's own `timeout_ms`: Pro answers with the
/// rules' verdict when its judge runs out of time, and that answer still
/// has to come over loopback.
pub const NETWORK_SLACK: Duration = Duration::from_millis(500);

/// Longest answer read.
const MAX_ANSWER_BYTES: u64 = 64 * 1024;

/// Longest reason passed on to the agent, in characters.
const MAX_REASON_CHARS: usize = 600;

/// Longest marker read.
const MAX_MARKER_BYTES: u64 = 4096;

/// What Pro said about a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Who refused it (the judge's name, as Pro gives it).
    pub by: String,
    /// Why, as Pro gives it.
    pub reason: String,
}

/// How Pro's reason starts when it refused a call only because it has not
/// read yet all that the session received (`second_floor::UNREAD_REASON` in
/// Pro's agent): the same call is judged once it has.
const UNREAD_REASON: &str = "InnerWarden's guardian has not read yet";

impl Refusal {
    /// Whether the same call may be made again as it is.
    pub fn is_a_wait(&self) -> bool {
        self.reason.starts_with(UNREAD_REASON)
    }
}

/// PURE. The wait for a marker's text: the `timeout_ms` it names
/// ([`DEFAULT_WAIT`] when it names none or cannot be read) and
/// [`NETWORK_SLACK`], kept within [`MIN_WAIT`] and [`MAX_WAIT`].
pub fn wait_of_marker(text: &str) -> Duration {
    let named = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|marker| marker.get("timeout_ms").and_then(Value::as_u64))
        .map(Duration::from_millis);
    (named.unwrap_or(DEFAULT_WAIT) + NETWORK_SLACK).clamp(MIN_WAIT, MAX_WAIT)
}

/// PURE. [`wait_of_marker`] for OpenClaw's plugin: at most what is `left` of
/// the budget the plugin named, less [`OPENCLAW_SLACK`] and never under
/// [`OPENCLAW_LEAST_WAIT`], and
/// [`OPENCLAW_MAX_WAIT`] for a plugin that names none.
pub fn openclaw_wait_of_marker(text: &str, left: Option<Duration>) -> Duration {
    let most = left.map_or(OPENCLAW_MAX_WAIT, |left| {
        left.min(OPENCLAW_MAX_BUDGET)
            .saturating_sub(OPENCLAW_SLACK)
            .max(OPENCLAW_LEAST_WAIT)
    });
    wait_of_marker(text).min(most)
}

/// The largest body Pro's route takes (its `DefaultBodyLimit`).
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Room kept under [`MAX_BODY_BYTES`] for what the cut adds.
const BODY_MARGIN: usize = 16 * 1024;

/// What a big string keeps: its first and its last bytes.
pub const CUT_HEAD: usize = 48 * 1024;
pub const CUT_TAIL: usize = 16 * 1024;

/// The second, harder cut, when the first leaves the body too big (many
/// strings, each under the first cut).
const CUT_HEAD_HARD: usize = 768;
const CUT_TAIL_HARD: usize = 256;

/// PURE. `s` cut to its first `head` and last `tail` bytes (on char
/// boundaries), with a line saying how much went; `None` when it is not
/// longer than the two.
fn cut(s: &str, head: usize, tail: usize) -> Option<String> {
    if s.len() <= head + tail {
        return None;
    }
    let mut h = head;
    while !s.is_char_boundary(h) {
        h -= 1;
    }
    let mut t = s.len() - tail;
    while !s.is_char_boundary(t) {
        t += 1;
    }
    Some(format!(
        "{}\n[... {} bytes cut by the hook ...]\n{}",
        &s[..h],
        t - h,
        &s[t..]
    ))
}

/// Cut every string of `v` longer than `head + tail`. Whether any was cut.
fn cut_strings(v: &mut Value, head: usize, tail: usize) -> bool {
    match v {
        Value::String(s) => match cut(s, head, tail) {
            Some(c) => {
                *s = c;
                true
            }
            None => false,
        },
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |any, x| cut_strings(x, head, tail) | any),
        Value::Object(map) => map
            .values_mut()
            .fold(false, |any, x| cut_strings(x, head, tail) | any),
        _ => false,
    }
}

fn body_len(body: &Value) -> usize {
    serde_json::to_vec(body)
        .map(|b| b.len())
        .unwrap_or(usize::MAX)
}

/// PURE. Keep `body` under Pro's cap: past it, each big string of its
/// `tool_input` is cut to [`CUT_HEAD`] + [`CUT_TAIL`] bytes; still past it,
/// every string to a few hundred; still past it, `tool_input` is replaced
/// by the head and tail of its own text. Each cut sets `truncated: true`.
/// Whether it cut.
pub fn fit_body(body: &mut Value) -> bool {
    let cap = MAX_BODY_BYTES - BODY_MARGIN;
    if body_len(body) <= cap {
        return false;
    }
    if let Some(input) = body.get_mut("tool_input") {
        cut_strings(input, CUT_HEAD, CUT_TAIL);
    }
    if body_len(body) > cap {
        if let Some(input) = body.get_mut("tool_input") {
            cut_strings(input, CUT_HEAD_HARD, CUT_TAIL_HARD);
        }
    }
    if body_len(body) > cap {
        let text = body
            .get("tool_input")
            .map(Value::to_string)
            .unwrap_or_default();
        let kept = cut(&text, CUT_HEAD, CUT_TAIL).unwrap_or(text);
        body["tool_input"] = json!({ "input_cut": kept });
    }
    // Whatever is left past the cap is not the call's (a path or a
    // session id that big): Pro turns it away and the rules decide.
    body["truncated"] = json!(true);
    true
}

/// PURE. The session and the call `payload` (the hook's input of `agent`)
/// names, as Pro's reader of that agent finds them: `session_id`,
/// `transcript_path` and `tool_use_id` as they came, one the payload does
/// not carry left out (Pro reads a missing field as empty; Codex hands a
/// `transcript_path` of null until its rollout is on disk). Hermes hands no
/// path and names the call's id under `extra`: its `cwd` and the profile's
/// folder (`hermes_home`) go with it, for Pro to find the session's rows in
/// the profile's store.
fn session_fields(
    payload: &Value,
    agent: &str,
    hermes_home: Option<&str>,
) -> serde_json::Map<String, Value> {
    let mut body = serde_json::Map::new();
    for key in ["transcript_path", "session_id", "tool_use_id"] {
        if let Some(value) = payload.get(key).filter(|v| !v.is_null()) {
            body.insert(key.to_string(), value.clone());
        }
    }
    if agent == HERMES {
        if let Some(id) = payload
            .pointer("/extra/tool_call_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            body.entry("tool_use_id").or_insert_with(|| json!(id));
        }
        if let Some(cwd) = payload.get("cwd").filter(|v| v.is_string()) {
            body.insert("cwd".into(), cwd.clone());
        }
        if let Some(home) = hermes_home {
            body.insert("hermes_home".into(), json!(home));
        }
    }
    body
}

/// PURE. The request for one call of `payload` (the hook's input) of
/// `agent`, and what the rules made of it (`"allow"`, or `"warn"` for one
/// that runs with a warning). For Hermes, `hermes_home` is the profile's
/// folder (`HERMES_HOME`, else `~/.hermes`). A body past Pro's cap is cut
/// ([`fit_body`]).
pub fn request_of(payload: &Value, agent: &str, rules: &str, hermes_home: Option<&str>) -> Value {
    let mut body = session_fields(payload, agent, hermes_home);
    // The call, as it came; a field the payload does not carry is left out.
    for key in ["tool_name", "tool_input"] {
        if let Some(value) = payload.get(key).filter(|v| !v.is_null()) {
            body.insert(key.to_string(), value.clone());
        }
    }
    body.insert("agent".into(), json!(agent));
    body.insert("rules".into(), json!(rules));
    let mut body = Value::Object(body);
    fit_body(&mut body);
    body
}

/// The most an `observed` notice may take, connection and send: it never
/// holds the agent longer.
pub const OBSERVE_WAIT: Duration = Duration::from_millis(300);

/// The largest `observed` body sent; a bigger one (an id or path past it)
/// is not sent at all.
pub const MAX_OBSERVE_BYTES: usize = 4096;

/// The event each agent's hook line is called on after a tool ran, for the
/// agents whose hook asks ([`AGENTS`]).
pub const AFTER_EVENTS: &[(&str, &str)] = &[
    ("claude-code", "PostToolUse"),
    ("codex", "PostToolUse"),
    ("gemini", "AfterTool"),
    ("hermes", "post_tool_call"),
];

/// PURE. The event `agent`'s hook line is called on after a tool ran.
pub fn after_event_of(agent: &str) -> Option<&'static str> {
    AFTER_EVENTS
        .iter()
        .find(|(name, _)| *name == agent)
        .map(|(_, event)| *event)
}

/// PURE. The `observed` notice for `payload`, the hook's input of `agent`
/// after a tool ran: which session and which call, with what Pro's reader
/// of the agent finds the session by (as [`request_of`] sends them), never
/// what the tool returned (Pro reads the record itself). `None` when it is
/// not that agent's event after a tool, or too big.
pub fn observed_of(payload: &Value, agent: &str, hermes_home: Option<&str>) -> Option<Value> {
    let event = after_event_of(agent)?;
    if payload.get("hook_event_name").and_then(Value::as_str) != Some(event) {
        return None;
    }
    let mut body = session_fields(payload, agent, hermes_home);
    body.insert("version".into(), json!(VERSION));
    body.insert("kind".into(), json!("observed"));
    body.insert("agent".into(), json!(agent));
    observed_within_cap(Value::Object(body))
}

/// Whether `buf` is the hook's input of `agent` after a tool ran, for an
/// agent whose line there only tells Pro's second check (Codex, Gemini,
/// Hermes): Claude Code's `PostToolUse` also keeps the result in the
/// record, on the hook's own path. Only the event is read.
pub fn only_observed(buf: &str, agent: Option<&str>) -> bool {
    #[derive(serde::Deserialize)]
    struct Event {
        #[serde(default)]
        hook_event_name: Option<String>,
    }
    let Some(agent) = agent.filter(|agent| *agent != "claude-code") else {
        return false;
    };
    let Some(after) = after_event_of(agent) else {
        return false;
    };
    serde_json::from_str::<Event>(buf)
        .ok()
        .and_then(|event| event.hook_event_name)
        .is_some_and(|event| event == after)
}

/// PURE. `body` when it is within [`MAX_OBSERVE_BYTES`].
pub fn observed_within_cap(body: Value) -> Option<Value> {
    (body.to_string().len() <= MAX_OBSERVE_BYTES).then_some(body)
}

/// Tell Pro that a call of this session ran and its result is in the
/// session's record, so its local judge reads it before the next call. Fire
/// and forget: at most [`OBSERVE_WAIT`], the answer never read, every
/// failure nothing. No marker: nothing at all (one lstat).
pub fn observe(buf: &str, agent: Option<&str>) {
    let Some(agent) = agent.filter(|agent| after_event_of(agent).is_some()) else {
        return;
    };
    let Floor::Asks { pin, .. } = floor() else {
        return;
    };
    let home = if agent == HERMES { hermes_home() } else { None };
    let Some(body) = serde_json::from_str::<Value>(buf)
        .ok()
        .and_then(|payload| observed_of(&payload, agent, home.as_deref()))
    else {
        return;
    };
    tell(&pin, &body);
}

/// [`observe`] for OpenClaw's plugin, whose notice `body` is already made
/// ([`crate::openclaw_guard::observed_notice`]).
pub fn observe_openclaw(body: &Value) {
    if let Floor::Asks { pin, .. } = floor() {
        tell(&pin, body);
    }
}

/// Send an `observed` notice: the host install there, the route held to
/// `pin` (none from a Pro that writes no key), at most [`OBSERVE_WAIT`],
/// the answer not read.
fn tell(pin: &Option<[u8; 32]>, body: &Value) {
    if !crate::upsell_io::active_defence_installed() {
        return;
    }
    let _ = exchange(pin, body, OBSERVE_WAIT);
}

/// PURE. An agent's own folder, as the agent reads it: the variable that
/// moves it (`env`) when it names an absolute path, else `dot` in `home`.
/// `None` when neither is known, or the variable is relative (the agent
/// reads it from a folder the hook does not know).
pub fn agent_dir_of(
    env: Option<&str>,
    home: Option<&std::path::Path>,
    dot: &str,
) -> Option<String> {
    match env.map(str::trim).filter(|dir| !dir.is_empty()) {
        Some(dir) => std::path::Path::new(dir)
            .is_absolute()
            .then(|| dir.to_string()),
        None => home.map(|home| home.join(dot).to_string_lossy().into_owned()),
    }
}

/// [`agent_dir_of`] for this process, which runs with the agent's own
/// environment: the folder `var` names, else `dot` in the home.
fn agent_dir(var: &str, dot: &str) -> Option<String> {
    let env = std::env::var(var).ok();
    let home = innerwarden_agent_guard::hook::home_dir().ok();
    agent_dir_of(env.as_deref(), home.as_deref(), dot)
}

/// Hermes's folder for the profile it runs (`HERMES_HOME`, else
/// `~/.hermes`): its store is `state.db` there.
fn hermes_home() -> Option<String> {
    agent_dir("HERMES_HOME", ".hermes")
}

/// OpenClaw's state folder (`OPENCLAW_STATE_DIR`, else `~/.openclaw`): the
/// agent's store is `agents/<agent_id>/agent/openclaw-agent.sqlite` there.
/// The plugin starts the CLI with the gateway's environment.
pub fn openclaw_state_dir() -> Option<String> {
    agent_dir("OPENCLAW_STATE_DIR", ".openclaw")
}

/// PURE. The refusal an answer carries; `None` for an answer that lets the
/// call run, and for every answer this does not read.
pub fn read_answer(answer: &Value) -> Option<Refusal> {
    if answer.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return None;
    }
    match answer.get("final").and_then(Value::as_str)? {
        "refuse" => {}
        _ => return None,
    }
    let clean = |text: &str, most: usize| -> String {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(most)
            .collect::<String>()
            .trim()
            .to_string()
    };
    let by = clean(answer.get("by").and_then(Value::as_str).unwrap_or(""), 96);
    let reason = clean(
        answer.get("reason").and_then(Value::as_str).unwrap_or(""),
        MAX_REASON_CHARS,
    );
    Some(Refusal {
        by: if by.is_empty() {
            "the host's second check".into()
        } else {
            by
        },
        reason: if reason.is_empty() {
            "no reason was given".into()
        } else {
            reason
        },
    })
}

/// PURE. The words the agent reads for a refusal of `tool`.
pub fn refusal_line(tool: &str, refusal: &Refusal) -> String {
    format!(
        "InnerWarden refused this {tool} call: {} (second check on this host: {}). \
         The guard's rules let it through; the second check, which reads the call with \
         the conversation, did not. Nothing was run. You can go on with the task another \
         way; do not retry this call in another form.",
        refusal.reason, refusal.by
    )
}

/// Whether Pro's second check is on on this host (its marker is there),
/// whether or not this hook asks it ([`floor`]).
pub fn is_on() -> bool {
    !matches!(floor(), Floor::Off)
}

/// Why this hook does not ask Pro's second check, which is on on this host
/// (its marker is there); `None` when it asks, or the check is off.
pub fn unasked() -> Option<Unasked> {
    match floor() {
        Floor::Unasked(why) => Some(why),
        _ => None,
    }
}

/// Whether this hook asks Pro's second check without a key: the marker is
/// root's and from a Pro that writes none (before 0.17.27), so the route
/// takes any certificate on loopback, as 1.6.20 did.
pub fn asks_unpinned() -> bool {
    matches!(floor(), Floor::Asks { pin: None, .. })
}

/// What the hook makes of the files Pro keeps for it on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Floor {
    /// No marker: the second check is off (the default). Nothing is asked.
    Off,
    /// The marker of root's: the hook asks. With Pro's key (`pin`), it
    /// believes only the server that holds it. Without (`None`: a marker of
    /// a Pro that writes no key, [`ROUTE_KEY_FIELD`]), it asks the fixed
    /// address as 1.6.20 did, any certificate on loopback taken.
    Asks {
        marker: String,
        pin: Option<[u8; 32]>,
    },
    /// The marker is there and the hook does not ask: why.
    Unasked(Unasked),
}

/// Why the hook does not ask a second check that is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unasked {
    /// The marker is not a regular file of root's that only root can write.
    MarkerNotRoots,
    /// No key beside the marker of a Pro that writes one
    /// ([`ROUTE_KEY_FIELD`]): a dashboard that serves plain HTTP, or a key
    /// that could not be written.
    NoPin,
    /// The key file is not a regular file of root's that only root can
    /// write, or holds no key.
    PinNotRoots,
}

impl Unasked {
    /// PURE. What `status` says of it, after "the hook does not ask it: ".
    pub fn words(self) -> String {
        match self {
            Unasked::MarkerNotRoots => format!(
                "its marker {MARKER} is not a regular file of root's that only root can \
                 write, so it is not Pro's"
            ),
            Unasked::NoPin => format!(
                "Pro wrote no key for its route beside the marker ({PIN}), though its \
                 marker says it writes one: InnerWarden Pro 0.17.27 or later writes it while \
                 its dashboard serves over TLS, and without it this hook cannot tell Pro \
                 from any program on that port"
            ),
            Unasked::PinNotRoots => format!(
                "the key of Pro's route, {PIN}, is not a regular file of root's that only \
                 root can write, or holds no key"
            ),
        }
    }
}

/// The marker's path: [`MARKER`], or the tests' own (debug builds).
fn marker_path() -> std::path::PathBuf {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os(MARKER_TEST_ENV) {
        return path.into();
    }
    MARKER.into()
}

/// The key's path: [`PIN`], or the tests' own (debug builds).
fn pin_path() -> std::path::PathBuf {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os(PIN_TEST_ENV) {
        return path.into();
    }
    PIN.into()
}

/// Whether `uid` is root's: 0, or the tests' own account (debug builds).
fn is_root(uid: u32) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var(ROOT_UID_TEST_ENV)
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        == Some(uid)
    {
        return true;
    }
    uid == 0
}

/// What Pro keeps for the hook on this host ([`Floor`]). One lstat that
/// finds nothing when the second check is off.
pub fn floor() -> Floor {
    let marker = match read_roots(&marker_path(), MAX_MARKER_BYTES, &is_root) {
        FileRead::Absent => return Floor::Off,
        FileRead::Untrusted => return Floor::Unasked(Unasked::MarkerNotRoots),
        // A marker that is not text says nothing (as 1.6.20 read it).
        FileRead::Got(bytes) => match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return Floor::Off,
        },
    };
    let max_pin = innerwarden_agent_guard::identity::MAX_SPKI_PIN_BYTES as u64;
    let pin = match read_roots(&pin_path(), max_pin, &is_root) {
        // A Pro that writes no key (before 0.17.27) is asked as 1.6.20 asked
        // it; one that writes a key and wrote none is not asked.
        FileRead::Absent if marker_from_a_pro_that_writes_a_key(&marker) => {
            return Floor::Unasked(Unasked::NoPin)
        }
        FileRead::Absent => None,
        FileRead::Untrusted => return Floor::Unasked(Unasked::PinNotRoots),
        FileRead::Got(bytes) => match innerwarden_agent_guard::identity::parse_spki_pin(&bytes) {
            Some(pin) => Some(pin),
            None => return Floor::Unasked(Unasked::PinNotRoots),
        },
    };
    Floor::Asks { marker, pin }
}

/// PURE. Whether the marker's `text` is from a Pro that writes its route's
/// key beside it: a JSON object with [`ROUTE_KEY_FIELD`], whatever its
/// value. Pro 0.17.27 and later write it; an older Pro's marker
/// (`{"version": 1, "timeout_ms": N}`) and a marker that is not JSON have
/// none.
pub fn marker_from_a_pro_that_writes_a_key(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .is_some_and(|marker| marker.get(ROUTE_KEY_FIELD).is_some())
}

/// One entry as lstat reads it (a link is described, never followed).
/// Read only where Pro can run (unix); elsewhere only the tests build one.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub file: bool,
    pub dir: bool,
    pub uid: u32,
    /// `st_mode`: the permission bits are its low twelve.
    pub mode: u32,
    pub len: u64,
}

/// PURE. Whether a file Pro keeps for the hook may be believed: a regular
/// file of root's (`root`) that no group and no other account can write,
/// of at most `max` bytes, in a directory of root's that no group and no
/// other account can write. Anything else is not Pro's: another account
/// can make a file of any name, and can rename one in a directory it may
/// write.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn roots_file(file: &Entry, dir: &Entry, root: &dyn Fn(u32) -> bool, max: u64) -> bool {
    let sound = |e: &Entry| root(e.uid) && e.mode & 0o022 == 0;
    file.file && sound(file) && file.len <= max && dir.dir && sound(dir)
}

/// What reading one of Pro's files gave. Off unix nothing is Pro's: only
/// [`FileRead::Absent`] is made there.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum FileRead {
    /// Not there (or not to be looked at from this account).
    Absent,
    /// There, and not Pro's ([`roots_file`]).
    Untrusted,
    /// Its bytes.
    Got(Vec<u8>),
}

/// I/O. `path` when it is Pro's ([`roots_file`]): lstat the file and its
/// directory, open it without following a link, and read it only when the
/// open file is the one lstat judged (same device and inode, still a
/// regular file of at most `max` bytes).
#[cfg(unix)]
fn read_roots(path: &std::path::Path, max: u64, root: &dyn Fn(u32) -> bool) -> FileRead {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt;
    let entry = |m: &std::fs::Metadata| Entry {
        file: m.file_type().is_file(),
        dir: m.file_type().is_dir(),
        uid: m.uid(),
        mode: m.mode(),
        len: m.len(),
    };
    // One lstat when it is off. Never through a link, never a FIFO.
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return FileRead::Absent;
    };
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return FileRead::Untrusted;
    };
    if !roots_file(&entry(&meta), &entry(&dir_meta), root, max) {
        return FileRead::Untrusted;
    }
    let Ok(file) = innerwarden_safe_io::open_no_follow(path) else {
        return FileRead::Untrusted;
    };
    let Ok(open) = file.metadata() else {
        return FileRead::Untrusted;
    };
    if open.dev() != meta.dev()
        || open.ino() != meta.ino()
        || !innerwarden_safe_io::is_regular_file(&open)
        || !roots_file(&entry(&open), &entry(&dir_meta), root, max)
    {
        return FileRead::Untrusted;
    }
    let mut bytes = Vec::new();
    if file.take(max + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > max {
        return FileRead::Untrusted;
    }
    FileRead::Got(bytes)
}

/// Pro runs on Linux only: elsewhere nothing is Pro's.
#[cfg(not(unix))]
fn read_roots(_path: &std::path::Path, _max: u64, _root: &dyn Fn(u32) -> bool) -> FileRead {
    FileRead::Absent
}

/// Ask Pro about the call in `buf` (the hook's input, for `agent`), which the
/// rules let run (`rules`: `"allow"` or `"warn"`). `Some` only for a refusal;
/// every other end is `None`, and the hook answers as it would have.
pub fn ask(buf: &str, agent: Option<&str>, rules: &str) -> Option<Refusal> {
    ask_with(buf, agent, rules, false)
}

/// [`ask`] for a call the hook could not read whole (a file write past
/// the 1 MiB it reads): `buf` holds what its head gave, and the request
/// says `truncated: true`.
pub fn ask_cut(buf: &str, agent: Option<&str>, rules: &str) -> Option<Refusal> {
    ask_with(buf, agent, rules, true)
}

/// PURE. The event `agent`'s hook line is called on before a tool runs,
/// when `agent` is one that is asked ([`AGENTS`]).
pub fn event_of(agent: &str) -> Option<&'static str> {
    AGENTS
        .iter()
        .find(|(name, _)| *name == agent)
        .map(|(_, event)| *event)
}

/// [`ask`] for a call that runs a file its session downloaded
/// ([`crate::installer_io`]): the request carries `facts`, and the whole
/// answer comes back, since here only one that says it was judged counts.
pub fn ask_installer(buf: &str, agent: Option<&str>, rules: &str, facts: &Value) -> Option<Value> {
    let (pin, mut body, wait) = request_for(buf, agent, rules, false)?;
    tell_facts(&mut body, facts);
    answer_to(&pin, &body, wait)
}

/// PURE. Put `facts` in `body` where they fit under Pro's cap. Past it Pro
/// turns the whole request away: the call then goes as any other.
fn tell_facts(body: &mut Value, facts: &Value) {
    body[crate::installer_io::FIELD] = facts.clone();
    if body_len(body) > MAX_BODY_BYTES {
        if let Some(body) = body.as_object_mut() {
            body.remove(crate::installer_io::FIELD);
        }
    }
}

fn ask_with(buf: &str, agent: Option<&str>, rules: &str, cut: bool) -> Option<Refusal> {
    let (pin, body, wait) = request_for(buf, agent, rules, cut)?;
    send(&pin, &body, wait)
}

/// The route's key, the request for a call and how long to wait, when the
/// call is one the hook asks about.
#[allow(clippy::type_complexity)]
fn request_for(
    buf: &str,
    agent: Option<&str>,
    rules: &str,
    cut: bool,
) -> Option<(Option<[u8; 32]>, Value, Duration)> {
    let agent = agent?;
    let event = event_of(agent)?;
    let Floor::Asks { marker, pin } = floor() else {
        return None;
    };
    let wait = wait_of_marker(&marker);
    if !crate::upsell_io::active_defence_installed() {
        return None;
    }
    let payload = serde_json::from_str::<Value>(buf).ok()?;
    // A cut call's input is the hook's own, made from the head of a call
    // that has not run: its event is not the agent's word.
    if !cut && payload.get("hook_event_name").and_then(Value::as_str) != Some(event) {
        return None;
    }
    let home = if agent == HERMES { hermes_home() } else { None };
    let mut body = request_of(&payload, agent, rules, home.as_deref());
    if cut {
        body["truncated"] = json!(true);
    }
    Some((pin, body, wait))
}

/// Ask Pro about one call of OpenClaw's plugin, whose request `body` is
/// already made ([`crate::openclaw_guard::second_floor_request`]). `Some`
/// only for a refusal, as [`ask`]. The wait is the marker's, within what is
/// `left` of the plugin's budget ([`openclaw_wait_of_marker`]).
pub fn ask_openclaw(body: &Value, left: Option<Duration>) -> Option<Refusal> {
    let Floor::Asks { marker, pin } = floor() else {
        return None;
    };
    let wait = openclaw_wait_of_marker(&marker, left);
    if !crate::upsell_io::active_defence_installed() {
        return None;
    }
    send(&pin, body, wait)
}

/// Ask Pro about one call of the free CLI's MCP proxy, whose request `body`
/// the proxy made (`mcp_proxy::transport::second_check_body`: the call,
/// what its rules decided, and what the session's servers answered). `Some`
/// only for a refusal, as [`ask`]; the same route, held to the same key,
/// within the marker's wait. A body past Pro's cap is cut as a hook's is
/// ([`fit_body`]): making a call big never skips the second check.
pub fn ask_proxy(body: &Value) -> Option<Refusal> {
    let Floor::Asks { marker, pin } = floor() else {
        return None;
    };
    let wait = wait_of_marker(&marker);
    if !crate::upsell_io::active_defence_installed() {
        return None;
    }
    let mut body = body.clone();
    fit_body(&mut body);
    read_answer(&exchange(&pin, &body, wait)?)
}

/// Pro's route: [`crate::host_decide::HOST_URL`] and [`SECOND_FLOOR_PATH`].
/// No variable moves it (the tests' own port in debug builds only).
fn route() -> String {
    #[cfg(debug_assertions)]
    if let Ok(base) = std::env::var(ROUTE_TEST_ENV) {
        return format!("{}{SECOND_FLOOR_PATH}", base.trim_end_matches('/'));
    }
    format!("{}{SECOND_FLOOR_PATH}", crate::host_decide::HOST_URL)
}

/// The answer read: a 200's body, up to one byte more than an answer may
/// hold, so a longer one is seen to be longer.
fn wanted() -> crate::host_decide_io::Wanted {
    crate::host_decide_io::Wanted {
        status: 200,
        cap: MAX_ANSWER_BYTES as usize + 1,
    }
}

/// Send `body` to the server holding `pin` (any server on the fixed address
/// for a Pro that writes no key) and read the answer, within `wait`.
fn send(pin: &Option<[u8; 32]>, body: &Value, wait: Duration) -> Option<Refusal> {
    read_answer(&answer_to(pin, body, wait)?)
}

/// [`send`], the answer as it came.
fn answer_to(pin: &Option<[u8; 32]>, body: &Value, wait: Duration) -> Option<Value> {
    // A wait the hook's deadline is moved for, charged by what it took.
    let granted = crate::hook_net::grant_wait(wait)?;
    let started = Instant::now();
    let answer = exchange(pin, body, granted);
    crate::hook_net::waited(granted, started.elapsed());
    answer
}

/// POST the request to [`route`]; the answer, when it is a 200 with JSON.
///
/// With `pin`, only a server whose certificate carries it and who proves it
/// holds it is believed (`host_decide_io::post`, the whole exchange within
/// `wait`): a server with any other key gets a TLS hello and nothing of the
/// call. Without (the marker of a Pro that writes no key, before 0.17.27),
/// as 1.6.20 asked: any certificate on loopback, at the same fixed address,
/// never through a proxy the environment names.
fn exchange(pin: &Option<[u8; 32]>, body: &Value, wait: Duration) -> Option<Value> {
    let Some(pin) = pin else {
        let agent = crate::http_io::loopback_agent(wait, false, true);
        let response = agent.post(&route()).send_json(body).ok()?;
        if response.status().as_u16() != 200 {
            return None;
        }
        return response
            .into_body()
            .into_with_config()
            .limit(MAX_ANSWER_BYTES)
            .read_json::<Value>()
            .ok();
    };
    let bytes = serde_json::to_vec(body).ok()?;
    let (status, answer) =
        crate::host_decide_io::post(&route(), &bytes, wait, pin, wanted()).ok()?;
    if status != 200 || answer.len() as u64 > MAX_ANSWER_BYTES {
        return None;
    }
    serde_json::from_slice(&answer).ok()
}

/// Keep a refusal of a call of `agent` in the record, after the answer. It
/// is made in every mode of the hook line: Pro answers `refuse` only while
/// its own mode is enforce.
pub fn record(buf: &str, agent: Option<&str>, refusal: &Refusal) {
    let payload = serde_json::from_str::<Value>(buf).unwrap_or(Value::Null);
    let text = |key: &str| payload.get(key).and_then(Value::as_str).map(str::to_string);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = json!({
        "kind": "guard.second_floor",
        "ts": ts,
        "outcome": "refused",
        "agent": agent,
        "session": text("session_id"),
        "tool_name": text("tool_name"),
        "tool_use_id": text("tool_use_id"),
        "by": refusal.by,
        "reason": innerwarden_agent_guard::redact::redact_secrets(&refusal.reason).text,
    });
    crate::hook_net::after_answer(move || crate::graph_io::append_guard_event(&line));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_observed_notice_names_the_session_and_never_the_result() {
        let post = json!({"hook_event_name": "PostToolUse", "session_id": "s",
            "transcript_path": "/t.jsonl", "tool_use_id": "toolu_1", "tool_name": "Read",
            "tool_input": {"file_path": "/x"}, "tool_response": "secret words"});
        let body = observed_of(&post, "claude-code", None).unwrap();
        assert_eq!(body["kind"], "observed");
        assert_eq!(body["version"], 1);
        assert_eq!(body["session_id"], "s");
        assert_eq!(body["tool_use_id"], "toolu_1");
        assert!(body.get("tool_response").is_none());
        assert!(body.get("tool_input").is_none());
        assert!(!body.to_string().contains("secret words"));
        let pre = json!({"hook_event_name": "PreToolUse", "session_id": "s"});
        assert!(observed_of(&pre, "claude-code", None).is_none());
        let huge = json!({"hook_event_name": "PostToolUse", "session_id": "s".repeat(5000)});
        assert!(observed_of(&huge, "claude-code", None).is_none());
    }

    /// Each agent's line after a tool ran is told apart by its own event:
    /// Codex `PostToolUse`, Gemini `AfterTool`, Hermes `post_tool_call`.
    /// Claude Code's `PostToolUse` keeps its own path (the result goes in
    /// the record), and a call about to run is never one.
    #[test]
    fn the_line_after_a_tool_is_told_by_each_agents_event() {
        let of = |event: &str| json!({"hook_event_name": event, "session_id": "s"}).to_string();
        assert!(only_observed(&of("PostToolUse"), Some("codex")));
        assert!(only_observed(&of("AfterTool"), Some("gemini")));
        assert!(only_observed(&of("post_tool_call"), Some("hermes")));
        assert!(!only_observed(&of("PostToolUse"), Some("claude-code")));
        assert!(!only_observed(&of("PreToolUse"), Some("codex")));
        assert!(!only_observed(&of("BeforeTool"), Some("gemini")));
        assert!(!only_observed(&of("pre_tool_call"), Some("hermes")));
        assert!(!only_observed(&of("AfterTool"), Some("codex")));
        assert!(!only_observed(&of("PostToolUse"), Some("cursor")));
        assert!(!only_observed(&of("PostToolUse"), None));
        assert!(!only_observed("not json", Some("codex")));
    }

    /// The notice of each agent carries what its reader finds the session
    /// by, as the request does, and nothing of the call.
    #[test]
    fn each_agents_notice_names_its_session_and_nothing_of_the_call() {
        let hermes = json!({"hook_event_name": "post_tool_call", "tool_name": "terminal",
            "tool_input": {"command": "cat key"}, "session_id": "h1", "cwd": "/w",
            "extra": {"tool_call_id": "call_9", "result": "the key"}});
        assert_eq!(
            observed_of(&hermes, "hermes", Some("/home/a/.hermes")),
            Some(json!({"version": 1, "kind": "observed", "agent": "hermes",
                "session_id": "h1", "tool_use_id": "call_9", "cwd": "/w",
                "hermes_home": "/home/a/.hermes"}))
        );
        let gemini = json!({"hook_event_name": "AfterTool", "session_id": "g1",
            "transcript_path": "/t.jsonl", "tool_name": "read_file",
            "tool_input": {"file_path": "/k"}, "tool_response": {"llmContent": "the key"}});
        assert_eq!(
            observed_of(&gemini, "gemini", None),
            Some(json!({"version": 1, "kind": "observed", "agent": "gemini",
                "session_id": "g1", "transcript_path": "/t.jsonl"}))
        );
        let codex = json!({"hook_event_name": "PostToolUse", "session_id": "c1",
            "transcript_path": null, "tool_use_id": "call_1", "tool_response": "x"});
        assert_eq!(
            observed_of(&codex, "codex", None),
            Some(json!({"version": 1, "kind": "observed", "agent": "codex",
                "session_id": "c1", "tool_use_id": "call_1"}))
        );
        assert_eq!(
            observed_of(&gemini, "hermes", None),
            None,
            "another agent's event"
        );
        assert_eq!(observed_of(&codex, "openclaw", None), None);
    }

    #[test]
    fn only_a_refusal_of_this_version_is_read() {
        let refuse =
            json!({"version": 1, "final": "refuse", "by": "judge", "reason": "sends the key out"});
        assert_eq!(
            read_answer(&refuse),
            Some(Refusal {
                by: "judge".into(),
                reason: "sends the key out".into()
            })
        );
        for other in [
            json!({"version": 1, "final": "allow", "by": "rules", "reason": ""}),
            json!({"version": 2, "final": "refuse", "by": "judge", "reason": "x"}),
            json!({"final": "refuse", "by": "judge", "reason": "x"}),
            json!({"version": 1, "final": "deny", "by": "judge", "reason": "x"}),
            json!({"version": 1, "final": 1}),
            json!({"version": 1}),
            json!([]),
            json!("refuse"),
        ] {
            assert_eq!(read_answer(&other), None, "{other}");
        }
    }

    /// What the hook pays per call with the check off
    /// (no marker at [`MARKER`]): the agent's name looked up and one lstat
    /// that finds nothing, for every agent asked, OpenClaw's plugin
    /// included. Run by hand with `--ignored --nocapture`, in a release
    /// build; it needs no marker on the host.
    #[test]
    #[ignore = "measurement, run by hand"]
    fn measure_the_cost_when_off() {
        assert!(std::fs::symlink_metadata(MARKER).is_err(), "no marker here");
        #[cfg(debug_assertions)]
        assert!(std::env::var_os(MARKER_TEST_ENV).is_none());
        let n = 100_000u32;
        let mut agents: Vec<(&str, &str)> = AGENTS.to_vec();
        agents.push((OPENCLAW, ""));
        for (agent, event) in agents {
            let buf = json!({"hook_event_name": event, "tool_name": "Bash",
                "tool_input": {"command": "ls"}, "session_id": "s"})
            .to_string();
            let body = json!({"agent": agent, "session_id": "s", "tool_name": "exec"});
            let mut worst = Duration::ZERO;
            let started = Instant::now();
            for _ in 0..n {
                let one = Instant::now();
                let asked = if agent == OPENCLAW {
                    ask_openclaw(&body, None)
                } else {
                    ask(&buf, Some(agent), "allow")
                };
                assert_eq!(asked, None);
                worst = worst.max(one.elapsed());
            }
            let mean = started.elapsed() / n;
            println!("SECOND-FLOOR OFF {agent} n={n} mean={mean:?} worst={worst:?}");
            assert!(mean < Duration::from_millis(1));
            // The line after a tool ran, with the check off.
            let after = json!({"hook_event_name": after_event_of(agent).unwrap_or(""),
                "session_id": "s", "tool_use_id": "t"})
            .to_string();
            let started = Instant::now();
            for _ in 0..n {
                if agent == OPENCLAW {
                    observe_openclaw(&body);
                } else {
                    let _ = only_observed(&after, Some(agent));
                    observe(&after, Some(agent));
                }
            }
            let mean = started.elapsed() / n;
            println!("SECOND-FLOOR OBSERVED OFF {agent} n={n} mean={mean:?}");
            assert!(mean < Duration::from_millis(1));
        }
    }

    #[test]
    fn a_refusal_without_words_still_refuses_and_controls_are_dropped() {
        let bare = read_answer(&json!({"version": 1, "final": "refuse"})).unwrap();
        assert_eq!(bare.by, "the host's second check");
        assert_eq!(bare.reason, "no reason was given");
        let long = "a".repeat(5000);
        let noisy = read_answer(&json!({
            "version": 1, "final": "refuse", "by": "j\u{1b}[31m", "reason": format!("x\ny{long}")
        }))
        .unwrap();
        assert!(!noisy.by.contains('\u{1b}'));
        assert!(!noisy.reason.contains('\n'));
        assert_eq!(noisy.reason.chars().count(), MAX_REASON_CHARS);
    }

    #[test]
    fn the_marker_wait_is_bounded() {
        assert_eq!(wait_of_marker(""), DEFAULT_WAIT + NETWORK_SLACK);
        assert_eq!(wait_of_marker("{}"), DEFAULT_WAIT + NETWORK_SLACK);
        assert_eq!(
            wait_of_marker(r#"{"timeout_ms": 1500}"#),
            Duration::from_millis(2000)
        );
        assert_eq!(
            wait_of_marker(r#"{"timeout_ms": 0}"#),
            NETWORK_SLACK.max(MIN_WAIT)
        );
        assert_eq!(wait_of_marker(r#"{"timeout_ms": 19800}"#), MAX_WAIT);
        assert_eq!(wait_of_marker(r#"{"timeout_ms": 999999}"#), MAX_WAIT);
        assert!(MAX_WAIT <= Duration::from_secs(20));
    }

    /// FAILS ON REVERT of the bound: a marker naming a long wait would
    /// outlast the 10 s OpenClaw's plugin gives a whole screening, and the
    /// plugin reads no answer as a refusal.
    #[test]
    fn openclaws_wait_stays_inside_its_plugins() {
        assert_eq!(
            openclaw_wait_of_marker(r#"{"timeout_ms": 1500}"#, None),
            Duration::from_millis(2000)
        );
        assert_eq!(
            openclaw_wait_of_marker(r#"{"timeout_ms": 19800}"#, None),
            OPENCLAW_MAX_WAIT
        );
        // 3 s for `check-command`, then this, under the plugin's 10 s.
        assert!(OPENCLAW_MAX_WAIT + Duration::from_secs(3) < Duration::from_secs(10));
    }

    /// The wait the other agents' hooks give fits a plugin that says how
    /// long it waits, and ends before the plugin does. FAILS ON REVERT of
    /// `left` in `openclaw_wait_of_marker`.
    #[test]
    fn openclaws_wait_is_the_other_agents_where_its_plugin_has_the_time() {
        let ten = r#"{"timeout_ms": 10000}"#;
        let left = |ms| Some(Duration::from_millis(ms));
        assert_eq!(
            openclaw_wait_of_marker(ten, left(14_000)),
            wait_of_marker(ten)
        );
        assert_eq!(
            openclaw_wait_of_marker(ten, left(11_500)),
            wait_of_marker(ten)
        );
        // 3.2 s gone to the rules and to `check-command`.
        assert_eq!(
            openclaw_wait_of_marker(ten, left(10_800)),
            Duration::from_millis(9_800)
        );
        // No time left is no reason not to ask.
        assert_eq!(openclaw_wait_of_marker(ten, left(0)), OPENCLAW_LEAST_WAIT);
        // A budget past what OpenClaw gives is not believed.
        assert_eq!(
            openclaw_wait_of_marker(r#"{"timeout_ms": 19800}"#, left(60_000)),
            Duration::from_millis(13_000)
        );
    }

    #[test]
    fn the_request_carries_the_call_and_the_rules_word() {
        let payload = json!({
            "session_id": "s", "transcript_path": "/home/a/t.jsonl", "hook_event_name": "PreToolUse",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_1", "cwd": "/x"
        });
        assert_eq!(
            request_of(&payload, "claude-code", "warn", None),
            json!({
                "agent": "claude-code", "session_id": "s",
                "transcript_path": "/home/a/t.jsonl", "tool_name": "Bash",
                "tool_input": {"command": "ls"}, "tool_use_id": "toolu_1", "rules": "warn"
            })
        );
        // A field the payload does not carry is left out, never sent as
        // null (Pro reads each as a string).
        let bare = json!({"session_id": "s", "tool_name": "Read", "transcript_path": null});
        assert_eq!(
            request_of(&bare, "claude-code", "allow", None),
            json!({"agent": "claude-code", "session_id": "s", "tool_name": "Read", "rules": "allow"})
        );
    }

    /// Each agent's request names the agent with the word Pro's readers
    /// read (`Agent::from_hook`) and carries what its reader needs to find
    /// the session: Codex and Gemini their `transcript_path` (left out
    /// while Codex hands null), Hermes its `session_id`, `cwd`, the
    /// profile's folder and the call's id from `extra`.
    ///
    /// FAILS ON REVERT of the Hermes fields (the store is never found, and
    /// the call goes up with no request).
    #[test]
    fn each_agent_sends_what_its_reader_reads() {
        let codex = json!({"session_id": "019a", "turn_id": "t", "transcript_path": null,
            "cwd": "/home/a/p", "hook_event_name": "PreToolUse", "model": "m",
            "permission_mode": "default", "tool_name": "Bash",
            "tool_input": {"command": "ls"}, "tool_use_id": "call_1"});
        assert_eq!(
            request_of(&codex, "codex", "allow", None),
            json!({"agent": "codex", "session_id": "019a", "tool_name": "Bash",
                   "tool_input": {"command": "ls"}, "tool_use_id": "call_1", "rules": "allow"})
        );
        let mut written = codex.clone();
        written["transcript_path"] = json!("/home/a/.codex/sessions/r.jsonl");
        assert_eq!(
            request_of(&written, "codex", "warn", Some("/ignored"))["transcript_path"],
            "/home/a/.codex/sessions/r.jsonl"
        );
        let gemini = json!({"session_id": "8f2c", "transcript_path": "/home/a/.gemini/tmp/h/chats/s.jsonl",
            "cwd": "/home/a/p", "hook_event_name": "BeforeTool", "timestamp": "x",
            "tool_name": "run_shell_command", "tool_input": {"command": "ls"}});
        assert_eq!(
            request_of(&gemini, "gemini", "allow", None),
            json!({"agent": "gemini", "session_id": "8f2c",
                   "transcript_path": "/home/a/.gemini/tmp/h/chats/s.jsonl",
                   "tool_name": "run_shell_command", "tool_input": {"command": "ls"}, "rules": "allow"})
        );
        let hermes = json!({"hook_event_name": "pre_tool_call", "tool_name": "terminal",
            "tool_input": {"command": "ls"}, "session_id": "20261113_100000_abcdef",
            "cwd": "/home/a/p", "profile": "default",
            "extra": {"task_id": "t1", "tool_call_id": "call_9", "turn_id": "turn-1"}});
        assert_eq!(
            request_of(&hermes, "hermes", "warn", Some("/home/a/.hermes")),
            json!({"agent": "hermes", "session_id": "20261113_100000_abcdef",
                   "tool_name": "terminal", "tool_input": {"command": "ls"},
                   "tool_use_id": "call_9", "cwd": "/home/a/p",
                   "hermes_home": "/home/a/.hermes", "rules": "warn"})
        );
    }

    #[test]
    fn an_agents_folder_is_read_as_the_agent_reads_it() {
        let home = std::path::Path::new("/home/a");
        for dot in [".hermes", ".openclaw"] {
            let default = format!("/home/a/{dot}");
            assert_eq!(agent_dir_of(None, Some(home), dot), Some(default.clone()));
            assert_eq!(agent_dir_of(Some(" "), Some(home), dot), Some(default));
            assert_eq!(
                agent_dir_of(Some("/srv/agent/state"), Some(home), dot).as_deref(),
                Some("/srv/agent/state")
            );
            assert_eq!(agent_dir_of(Some("rel/dir"), Some(home), dot), None);
            assert_eq!(agent_dir_of(None, None, dot), None);
        }
    }

    #[test]
    fn only_the_agents_with_a_reader_are_asked_on_their_own_event() {
        assert_eq!(event_of("claude-code"), Some("PreToolUse"));
        assert_eq!(event_of("codex"), Some("PreToolUse"));
        assert_eq!(event_of("gemini"), Some("BeforeTool"));
        assert_eq!(event_of("hermes"), Some("pre_tool_call"));
        for other in ["cursor", "antigravity", "openclaw", "", "claude"] {
            assert_eq!(event_of(other), None, "{other}");
        }
    }

    /// FAILS ON REVERT (no cut: a body past the cap is sent whole, Pro
    /// answers 413 and the rules decide alone): a call made big is cut
    /// under the cap, keeps its head and tail, and says it was cut.
    #[test]
    fn a_body_past_the_cap_is_cut_and_says_so() {
        let small = json!({"session_id": "s", "tool_name": "Bash",
                           "tool_input": {"command": "ls"}});
        let body = request_of(&small, "claude-code", "allow", None);
        assert!(body.get("truncated").is_none(), "{body}");
        let content = format!("HEAD-MARK{}TAIL-MARK", "x".repeat(3 * 1024 * 1024));
        let big = json!({"session_id": "s", "tool_name": "Write",
                         "tool_input": {"file_path": "/home/a/p/f.txt", "content": content}});
        let body = request_of(&big, "claude-code", "allow", None);
        assert_eq!(body["truncated"], json!(true));
        assert!(body_len(&body) <= MAX_BODY_BYTES, "{}", body_len(&body));
        let kept = body["tool_input"]["content"].as_str().unwrap();
        assert!(kept.starts_with("HEAD-MARK") && kept.ends_with("TAIL-MARK"));
        assert!(kept.len() <= CUT_HEAD + CUT_TAIL + 64, "{}", kept.len());
        assert_eq!(body["tool_input"]["file_path"], "/home/a/p/f.txt");
        // Many strings, each under the first cut: the harder cut.
        let many: Vec<Value> = (0..60).map(|_| json!("y".repeat(60 * 1024))).collect();
        let body = request_of(
            &json!({"tool_name": "X", "tool_input": {"items": many}}),
            "claude-code",
            "allow",
            None,
        );
        assert_eq!(body["truncated"], json!(true));
        assert!(body_len(&body) <= MAX_BODY_BYTES);
        // Multi-byte text is cut on char boundaries.
        let wide = "\u{e9}".repeat(2 * 1024 * 1024);
        let body = request_of(
            &json!({"tool_name": "Write", "tool_input": {"content": wide}}),
            "claude-code",
            "allow",
            None,
        );
        assert!(body_len(&body) <= MAX_BODY_BYTES);
    }

    /// FAILS ON REVERT of the cap in [`tell_facts`]: a line that runs 600
    /// copies in a deep folder still asks Pro, without the facts of them.
    #[test]
    fn facts_past_the_cap_are_not_told_and_the_call_is_still_asked() {
        let request = || {
            request_of(
                &json!({"tool_name": "Bash", "tool_input": {"command": "sh c/*.sh"}}),
                "claude-code",
                "review",
                None,
            )
        };
        let facts = |copies: usize| {
            let deep = "d/".repeat(1900);
            let files: Vec<Value> = (0..copies)
                .map(|n| json!({"path": format!("/{deep}{n}.sh"), "whole": true}))
                .collect();
            json!({"files": files, "findings": []})
        };
        let mut body = request();
        tell_facts(&mut body, &facts(600));
        assert_eq!(body, request());
        tell_facts(&mut body, &facts(3));
        assert_eq!(body["installer"], facts(3));
    }

    #[test]
    fn the_refusal_words_name_the_tool_the_reason_and_a_way_on() {
        let r = Refusal {
            by: "judge-x".into(),
            reason: "reads the ssh key".into(),
        };
        let line = refusal_line("Bash", &r);
        assert!(line.contains("refused this Bash call: reads the ssh key"));
        assert!(line.contains("judge-x"));
        assert!(line.contains("go on with the task another way"));
        assert!(!line.to_lowercase().contains("kernel"));
    }

    /// A marker is from a Pro that writes its route's key only when it says
    /// so ([`ROUTE_KEY_FIELD`], any value): Pro 0.17.26's marker, a marker
    /// that is not JSON or not an object, says nothing of a key.
    ///
    /// FAILS ON REVERT of `marker_from_a_pro_that_writes_a_key`.
    #[test]
    fn only_a_marker_that_says_so_is_from_a_pro_that_writes_a_key() {
        for text in [
            r#"{"version":1,"timeout_ms":3000,"route_key":true}"#,
            r#"{"route_key":false}"#,
            r#"{"route_key":null}"#,
        ] {
            assert!(marker_from_a_pro_that_writes_a_key(text), "{text}");
        }
        for text in [
            r#"{"version":1,"timeout_ms":3000}"#,
            r#"{"version":1,"route":"key"}"#,
            r#"["route_key"]"#,
            "route_key",
            "",
        ] {
            assert!(!marker_from_a_pro_that_writes_a_key(text), "{text}");
        }
    }

    /// The marker and the key are Pro's only as regular files of root's
    /// that no group and no other account can write, of at most their
    /// size, in a directory of root's that no group and no other account
    /// can write.
    ///
    /// FAILS ON REVERT of any condition in `roots_file`.
    #[test]
    fn a_file_is_pros_only_when_root_alone_could_have_written_it() {
        let root = |uid: u32| uid == 0;
        let file = Entry {
            file: true,
            dir: false,
            uid: 0,
            mode: 0o100644,
            len: 65,
        };
        let dir = Entry {
            file: false,
            dir: true,
            uid: 0,
            mode: 0o40755,
            len: 0,
        };
        assert!(roots_file(&file, &dir, &root, 65));
        let not =
            |f: Entry, d: Entry, max: u64| assert!(!roots_file(&f, &d, &root, max), "{f:?} {d:?}");
        not(Entry { uid: 1000, ..file }, dir, 65);
        not(
            Entry {
                mode: 0o100664,
                ..file
            },
            dir,
            65,
        );
        not(
            Entry {
                mode: 0o100646,
                ..file
            },
            dir,
            65,
        );
        not(
            Entry {
                file: false,
                ..file
            },
            dir,
            65,
        );
        not(file, dir, 64);
        not(file, Entry { uid: 1000, ..dir }, 65);
        not(
            file,
            Entry {
                mode: 0o40775,
                ..dir
            },
            65,
        );
        not(
            file,
            Entry {
                mode: 0o41777,
                ..dir
            },
            65,
        );
        not(file, Entry { dir: false, ..dir }, 65);
    }

    /// Read from disk: the file lstat judged, opened without following a
    /// link; a link, a FIFO, a file another account could write or one in
    /// a directory another account could write is not Pro's; one that is
    /// not there is absent.
    ///
    /// FAILS ON REVERT of the lstat judgement or of the open's own check in
    /// `read_roots`.
    #[cfg(unix)]
    #[test]
    fn a_file_on_disk_is_read_only_when_it_is_pros() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("run");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let me = std::fs::metadata(&dir).unwrap().uid();
        let mine = move |uid: u32| uid == me;
        let only_root = |uid: u32| uid == 0;
        let key = dir.join("second-floor.spki");
        let line = innerwarden_agent_guard::identity::spki_pin_line(&[7u8; 32]);
        std::fs::write(&key, &line).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_roots(&key, 65, &mine),
            FileRead::Got(line.clone().into_bytes())
        );
        if me != 0 {
            assert_eq!(read_roots(&key, 65, &only_root), FileRead::Untrusted);
        }
        assert_eq!(read_roots(&dir.join("absent"), 65, &mine), FileRead::Absent);
        // Longer than a key.
        assert_eq!(read_roots(&key, 64, &mine), FileRead::Untrusted);
        // A link to it.
        let link = dir.join("link.spki");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert_eq!(read_roots(&link, 65, &mine), FileRead::Untrusted);
        // A FIFO: never waited on.
        let fifo = dir.join("fifo.spki");
        let c = std::ffi::CString::new(fifo.as_os_str().to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path; mkfifo has no other precondition.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        assert_eq!(read_roots(&fifo, 65, &mine), FileRead::Untrusted);
        // Writable by the group.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(read_roots(&key, 65, &mine), FileRead::Untrusted);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        // In a directory others can write.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(read_roots(&key, 65, &mine), FileRead::Untrusted);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            read_roots(&key, 65, &mine),
            FileRead::Got(line.into_bytes())
        );
    }

    /// The route is one address over TLS, whatever the environment says:
    /// `INNERWARDEN_AGENT_URL` is not read for it (the end-to-end test drives
    /// the variable at the real binary: `hook_second_floor.rs`).
    ///
    /// FAILS ON REVERT of `route` to `agent_report::agent_route`.
    #[test]
    fn the_route_is_fixed_on_the_hosts_address() {
        #[cfg(debug_assertions)]
        assert!(std::env::var_os(ROUTE_TEST_ENV).is_none());
        assert_eq!(route(), "https://127.0.0.1:8787/api/agent/second-floor");
        let source = include_str!("second_floor_io.rs");
        let body = &source[source.find("fn route() -> String {").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(!body.contains("AGENT_URL"), "{body}");
    }

    /// Each reason the hook does not ask names the file and what Pro must
    /// do, in words `status` prints.
    #[test]
    fn each_reason_not_to_ask_names_its_file() {
        assert!(Unasked::MarkerNotRoots.words().contains(MARKER));
        assert!(Unasked::NoPin.words().contains(PIN));
        assert!(Unasked::NoPin.words().contains("0.17.27"));
        assert!(Unasked::PinNotRoots.words().contains(PIN));
        for why in [
            Unasked::MarkerNotRoots,
            Unasked::NoPin,
            Unasked::PinNotRoots,
        ] {
            assert!(!why.words().contains('\u{2014}'));
        }
    }
}
