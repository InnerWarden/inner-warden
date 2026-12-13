//! The hook asks InnerWarden Pro on this host for its second check of a call
//! the guard's rules let through.
//!
//! Pro can run a second check on an agent's tool calls: it reads the call
//! with the agent's conversation and may refuse one the rules let run. The
//! hook of Claude Code asks it (`POST /api/agent/second-floor` on this host's
//! loopback, the address reports go to: [`crate::agent_report`]) for every
//! call the rules did not refuse: one they let run, and one that runs with
//! a warning. Pro decides which calls it reads further; the hook only asks.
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
//! of another version. In monitor nothing is refused: what would have been
//! is said on stderr and kept in the record.
//!
//! # Off costs one lookup
//!
//! Pro writes [`MARKER`] while its second check is on and removes it when it
//! is off. With no marker the hook does not connect: one `stat` that finds
//! nothing. The marker can only make the hook ask; a marker no Pro answers
//! for costs a refused connection to loopback.
//!
//! # What is sent
//!
//! The call as the agent sent it (`tool_name`, `tool_input`, `tool_use_id`),
//! the session's id and the path of its transcript (Pro reads the file
//! itself, and only one owned by the caller), to this host's loopback only.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// Pro's route.
pub const SECOND_FLOOR_PATH: &str = "/api/agent/second-floor";

/// The file Pro keeps while its second check is on.
pub const MARKER: &str = "/run/innerwarden/second-floor.json";

/// Another marker path, for this binary's own tests (debug builds only).
#[cfg(debug_assertions)]
pub const MARKER_TEST_ENV: &str = "IW_TEST_SECOND_FLOOR_MARKER";

/// The only agent whose hook asks: the one whose transcript Pro reads.
pub const AGENT: &str = "claude-code";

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

/// PURE. The request for one call of `payload` (the hook's input), and
/// what the rules made of it (`"allow"`, or `"warn"` for one that runs
/// with a warning).
pub fn request_of(payload: &Value, rules: &str) -> Value {
    let mut body = serde_json::Map::new();
    // The payload's own fields, as they came; one it does not carry is left
    // out (Pro reads a missing field as empty).
    for key in [
        "transcript_path",
        "session_id",
        "tool_name",
        "tool_input",
        "tool_use_id",
    ] {
        if let Some(value) = payload.get(key).filter(|v| !v.is_null()) {
            body.insert(key.to_string(), value.clone());
        }
    }
    body.insert("agent".into(), json!(AGENT));
    body.insert("rules".into(), json!(rules));
    Value::Object(body)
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

/// PURE. The words for a refusal monitor does not make.
pub fn monitor_line(tool: &str, refusal: &Refusal) -> String {
    format!(
        "InnerWarden (monitor): the second check on this host would have refused this \
         {tool} call: {} ({}). It runs, as monitor refuses nothing.",
        refusal.reason, refusal.by
    )
}

/// The marker's text, when the second check is on.
fn marker_text() -> Option<String> {
    #[cfg(debug_assertions)]
    let path = std::env::var_os(MARKER_TEST_ENV)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| MARKER.into());
    #[cfg(not(debug_assertions))]
    let path = std::path::PathBuf::from(MARKER);
    // One lstat when it is off. Never through a link, never a FIFO.
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_MARKER_BYTES {
        return None;
    }
    std::fs::read_to_string(&path).ok()
}

/// Ask Pro about the call in `buf` (the hook's input, for `agent`), which the
/// rules let run (`rules`: `"allow"` or `"warn"`). `Some` only for a refusal;
/// every other end is `None`, and the hook answers as it would have.
pub fn ask(buf: &str, agent: Option<&str>, rules: &str) -> Option<Refusal> {
    if agent != Some(AGENT) {
        return None;
    }
    let wait = wait_of_marker(&marker_text()?);
    if !crate::upsell_io::active_defence_installed() {
        return None;
    }
    let var = std::env::var(crate::agent_report::AGENT_URL_VAR).ok();
    let url = crate::agent_report::agent_route(var.as_deref(), SECOND_FLOOR_PATH)?;
    let payload = serde_json::from_str::<Value>(buf).ok()?;
    if payload.get("hook_event_name").and_then(Value::as_str) != Some("PreToolUse") {
        return None;
    }
    let body = request_of(&payload, rules);
    // A wait the hook's deadline is moved for, charged by what it took.
    let granted = crate::hook_net::grant_wait(wait)?;
    let started = Instant::now();
    let answer = post(&url, &body, granted);
    crate::hook_net::waited(granted, started.elapsed());
    read_answer(&answer?)
}

/// POST the request; the answer, when it is a 200 with JSON.
fn post(url: &str, body: &Value, wait: Duration) -> Option<Value> {
    // Pro's dashboard on loopback answers with a self-signed certificate,
    // as for the reports. A process that took the port could answer: it can
    // only refuse its own agent's calls.
    let agent = crate::http_io::loopback_agent(wait, false, true);
    let response = agent.post(url).send_json(body).ok()?;
    if response.status().as_u16() != 200 {
        return None;
    }
    response
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER_BYTES)
        .read_json::<Value>()
        .ok()
}

/// Keep a refusal (or, in monitor, one that was not made) in the record,
/// after the answer.
pub fn record(buf: &str, refusal: &Refusal, monitor: bool) {
    let payload = serde_json::from_str::<Value>(buf).unwrap_or(Value::Null);
    let text = |key: &str| payload.get(key).and_then(Value::as_str).map(str::to_string);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = json!({
        "kind": "guard.second_floor",
        "ts": ts,
        "outcome": if monitor { "would_refuse" } else { "refused" },
        "agent": AGENT,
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

    /// Item 4 of the card: what the hook pays per call with the check off
    /// (no marker at [`MARKER`]): the agent's name compared and one lstat
    /// that finds nothing. Run by hand with `--ignored --nocapture`, in a
    /// release build; it needs no marker on the host.
    #[test]
    #[ignore = "measurement, run by hand"]
    fn measure_the_cost_when_off() {
        assert!(std::fs::symlink_metadata(MARKER).is_err(), "no marker here");
        #[cfg(debug_assertions)]
        assert!(std::env::var_os(MARKER_TEST_ENV).is_none());
        let buf = json!({"hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "ls"}})
        .to_string();
        let n = 100_000u32;
        let mut worst = Duration::ZERO;
        let started = Instant::now();
        for _ in 0..n {
            let one = Instant::now();
            assert_eq!(ask(&buf, Some(AGENT), "allow"), None);
            worst = worst.max(one.elapsed());
        }
        let mean = started.elapsed() / n;
        println!("SECOND-FLOOR OFF n={n} mean={mean:?} worst={worst:?}");
        assert!(mean < Duration::from_millis(1));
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

    #[test]
    fn the_request_carries_the_call_and_the_rules_word() {
        let payload = json!({
            "session_id": "s", "transcript_path": "/home/a/t.jsonl", "hook_event_name": "PreToolUse",
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_1", "cwd": "/x"
        });
        assert_eq!(
            request_of(&payload, "warn"),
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
            request_of(&bare, "allow"),
            json!({"agent": "claude-code", "session_id": "s", "tool_name": "Read", "rules": "allow"})
        );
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
        assert!(!monitor_line("Bash", &r).to_lowercase().contains("kernel"));
    }
}
