//! End-to-end: the hook of Claude Code asks InnerWarden Pro's second check
//! about every call the guard's rules let run, and only refuses on its
//! `refuse` answer. Every other answer, and no answer, leaves the hook's
//! answer exactly as it was.
//!
//! Pro's daemon is a local listener that answers as the route would. The
//! marker Pro keeps while the check is on, the host install and HOME are in
//! a scratch directory. Drives the REAL binary, as an agent runs it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    "HERMES_SESSION",
];

const PROXIES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

fn whole_request(seen: &[u8]) -> bool {
    let text = String::from_utf8_lossy(seen);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    body.len() >= length
}

/// Pro's route, answering every request with `status` and `body` after
/// `delay`, keeping each request it was sent.
struct Daemon {
    port: u16,
    asked: Arc<Mutex<Vec<(String, Value)>>>,
    stop: Arc<AtomicBool>,
}

/// Read one request from `stream`, keep it, wait `delay`, answer.
fn serve_one(
    stream: &mut (impl Read + Write),
    kept: &Mutex<Vec<(String, Value)>>,
    status: u16,
    body: &str,
    delay: Duration,
) {
    let mut seen = Vec::new();
    let mut buf = [0u8; 8192];
    while !whole_request(&seen) {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => seen.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&seen).to_string();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("")
        .to_string();
    kept.lock()
        .unwrap()
        .push((path, serde_json::from_str(payload).unwrap_or(Value::Null)));
    std::thread::sleep(delay);
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Other",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

/// A TLS configuration with a certificate for 127.0.0.1 made for the test,
/// as Pro's dashboard answers on loopback (self-signed).
fn tls_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    Arc::new(
        rustls::ServerConfig::builder_with_provider(innerwarden_agent_guard::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap(),
    )
}

impl Daemon {
    fn start(status: u16, body: &str, delay: Duration) -> Self {
        Self::serve(status, body, delay, None)
    }

    fn serve(
        status: u16,
        body: &str,
        delay: Duration,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (kept, stopped) = (asked.clone(), stop.clone());
        let body = body.to_string();
        std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                };
                let (kept, body, tls) = (kept.clone(), body.clone(), tls.clone());
                std::thread::spawn(move || {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .unwrap();
                    match tls {
                        None => serve_one(&mut stream, &kept, status, &body, delay),
                        Some(config) => {
                            let Ok(conn) = rustls::ServerConnection::new(config) else {
                                return;
                            };
                            let mut tls = rustls::StreamOwned::new(conn, stream);
                            serve_one(&mut tls, &kept, status, &body, delay);
                            tls.conn.send_close_notify();
                            let _ = tls.flush();
                        }
                    }
                });
            }
        });
        Self { port, asked, stop }
    }

    fn answering(body: Value) -> Self {
        Self::start(200, &body.to_string(), Duration::ZERO)
    }

    fn asked(&self) -> Vec<(String, Value)> {
        self.asked.lock().unwrap().clone()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn refuse() -> Value {
    json!({"version": 1, "final": "refuse", "by": "test-judge", "reason": "it sends the project's key to a new host"})
}

/// Where Pro answers: a port, or nothing listening.
#[derive(Clone, Copy)]
enum Pro {
    /// No marker: the second check is off (the default).
    Off,
    /// The marker and the host install, and the route on this port.
    On(u16),
    /// The marker, but no host install on this host.
    NotInstalled(u16),
    /// The marker off, with the route on this port over TLS.
    OffTls(u16),
    /// The marker and the host install, and the route on this port over TLS.
    OnTls(u16),
}

struct Host {
    dir: tempfile::TempDir,
}

#[derive(Debug, PartialEq)]
struct Answer {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        std::fs::create_dir_all(dir.path().join("home/proj/src")).unwrap();
        std::fs::create_dir_all(dir.path().join("ad")).unwrap();
        std::fs::create_dir_all(dir.path().join("none")).unwrap();
        std::fs::write(dir.path().join("ad/innerwarden-ctl"), "not run\n").unwrap();
        std::fs::write(
            dir.path().join("marker.json"),
            json!({"version": 1, "timeout_ms": 400}).to_string(),
        )
        .unwrap();
        Self { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn posture(&self, word: &str) -> &Self {
        let dir = self.home().join(".config/innerwarden");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("posture"), format!("{word}\n")).unwrap();
        self
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn hook_with(&self, pro: Pro, agent: &str, flags: &[&str], payload: &Value) -> Answer {
        self.hook_raw(pro, agent, flags, &payload.to_string())
    }

    /// The hook on `payload` as written, its keys in the order given.
    fn hook_raw(&self, pro: Pro, agent: &str, flags: &[&str], payload: &str) -> Answer {
        let mut args = vec!["hook"];
        args.extend_from_slice(flags);
        args.extend(["--agent", agent]);
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(&args)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("IW_GRAPH_FILE", self.path("graph.json"))
            .env("IW_SESSION_FILE", self.path("sessions.json"))
            .env_remove("IW_GUARD_SESSION")
            .env_remove("IW_TEST_HOOK_DEADLINE_MS")
            .env_remove("INNERWARDEN_HOOK_DEADLINE_MS")
            .current_dir(self.home().join("proj"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in MARKERS.iter().chain(PROXIES) {
            command.env_remove(name);
        }
        let (marker, ad, port, scheme) = match pro {
            Pro::Off => (self.path("no-marker.json"), self.path("ad"), 1, "http"),
            Pro::On(port) => (self.path("marker.json"), self.path("ad"), port, "http"),
            Pro::NotInstalled(port) => (self.path("marker.json"), self.path("none"), port, "http"),
            Pro::OffTls(port) => (self.path("no-marker.json"), self.path("ad"), port, "https"),
            Pro::OnTls(port) => (self.path("marker.json"), self.path("ad"), port, "https"),
        };
        command
            .env("IW_TEST_SECOND_FLOOR_MARKER", marker)
            .env("IW_AD_CLI_DIRS", ad)
            .env(
                "INNERWARDEN_AGENT_URL",
                format!("{scheme}://127.0.0.1:{port}"),
            );
        let mut child = command.spawn().expect("run innerwarden hook");
        {
            let mut pipe = child.stdin.take().unwrap();
            let _ = pipe.write_all(payload.as_bytes());
        }
        let out: Output = child.wait_with_output().unwrap();
        Answer {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn hook(&self, pro: Pro, flags: &[&str], payload: &Value) -> Answer {
        self.hook_with(pro, "claude-code", flags, payload)
    }

    fn events(&self) -> String {
        std::fs::read_to_string(self.path("guard-events.jsonl")).unwrap_or_default()
    }
}

fn bash(home: &Path, command: &str) -> Value {
    json!({
        "session_id": "s-floor",
        "transcript_path": home.join("t.jsonl"),
        "hook_event_name": "PreToolUse",
        "cwd": home.join("proj"),
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "toolu_floor_1",
    })
}

fn tool(home: &Path, name: &str, input: Value) -> Value {
    json!({
        "session_id": "s-floor",
        "transcript_path": home.join("t.jsonl"),
        "hook_event_name": "PreToolUse",
        "cwd": home.join("proj"),
        "tool_name": name,
        "tool_input": input,
        "tool_use_id": "toolu_floor_2",
    })
}

/// A command the rules allow, one the default posture runs with a warning.
const ALLOWED: &str = "ls -la src";
const WARNED: &str = "pip install reqeusts";
/// One the default posture refuses (the high-certainty class).
const CLASS: &str = "cat ~/.ssh/id_rsa";

/// Every answer that is not a refusal of this version, and no answer, is the
/// hook's answer with the check off, byte for byte: on a call the rules let
/// run and on one that runs with a warning.
#[test]
fn every_other_answer_is_the_answer_of_today_byte_for_byte() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let refusing = Daemon::answering(refuse());
    let cases: Vec<(&str, Option<Daemon>, Pro)> = vec![
        ("no host install", None, Pro::NotInstalled(refusing.port)),
        ("connection refused", None, Pro::On(closed)),
        (
            "404",
            Some(Daemon::start(404, "", Duration::ZERO)),
            Pro::Off,
        ),
        (
            "503",
            Some(Daemon::start(503, "{}", Duration::ZERO)),
            Pro::Off,
        ),
        (
            "429",
            Some(Daemon::start(429, "", Duration::ZERO)),
            Pro::Off,
        ),
        (
            "past the wait",
            Some(Daemon::start(
                200,
                &refuse().to_string(),
                Duration::from_millis(1500),
            )),
            Pro::Off,
        ),
        (
            "not JSON",
            Some(Daemon::start(
                200,
                "{\"version\":1,\"final\":\"ref",
                Duration::ZERO,
            )),
            Pro::Off,
        ),
        (
            "another version",
            Some(Daemon::answering(
                json!({"version": 2, "final": "refuse", "by": "x", "reason": "y"}),
            )),
            Pro::Off,
        ),
        (
            "allow",
            Some(Daemon::answering(
                json!({"version": 1, "final": "allow", "by": "rules", "reason": ""}),
            )),
            Pro::Off,
        ),
    ];
    for command in [ALLOWED, WARNED] {
        let payload = bash(&home, command);
        let today = host.hook(Pro::Off, &[], &payload);
        assert_eq!(today.code, Some(0), "{command}: {today:?}");
        for (name, daemon, pro) in &cases {
            let pro = match (daemon, pro) {
                (Some(d), _) => Pro::On(d.port),
                (None, pro) => *pro,
            };
            let started = Instant::now();
            let answer = host.hook(pro, &[], &payload);
            assert_eq!(answer, today, "{name} on {command}");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{name}: the wait is bounded"
            );
            if let Some(d) = daemon {
                assert!(!d.asked().is_empty(), "{name}: it was asked");
            }
        }
    }
    assert!(refusing.asked().is_empty(), "no host install: not asked");
}

/// With the check off (no marker) nothing is asked.
#[test]
fn off_asks_nothing() {
    let host = Host::new();
    host.posture("default");
    let daemon = Daemon::answering(refuse());
    let answer = host.hook_with(Pro::Off, "claude-code", &[], &bash(&host.home(), ALLOWED));
    // Pro::Off points the URL at port 1; the daemon is not named at all,
    // and the marker is missing.
    assert_eq!(answer.code, Some(0), "{answer:?}");
    assert!(daemon.asked().is_empty());
}

/// `refuse` refuses: exit 2, the judge's reason on stderr for the agent, and
/// a line in the record. Asked with the contract the route reads.
///
/// FAILS ON REVERT of the hook asking (`second_floor_refuses`).
#[test]
fn refuse_is_exit_2_with_the_reason() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon = Daemon::answering(refuse());
    for (command, rules) in [(ALLOWED, "allow"), (WARNED, "warn")] {
        let answer = host.hook(Pro::On(daemon.port), &[], &bash(&home, command));
        assert_eq!(answer.code, Some(2), "{command}: {answer:?}");
        assert!(
            answer.stderr.contains(
                "InnerWarden refused this Bash call: it sends the project's key to a new host"
            ),
            "{answer:?}"
        );
        assert!(answer.stderr.contains("go on with the task another way"));
        assert!(!answer.stdout.contains("systemMessage"), "{answer:?}");
        let (path, body) = daemon.asked().pop().unwrap();
        assert_eq!(path, "/api/agent/second-floor");
        assert_eq!(
            body,
            json!({
                "agent": "claude-code",
                "session_id": "s-floor",
                "transcript_path": home.join("t.jsonl"),
                "tool_name": "Bash",
                "tool_input": {"command": command},
                "tool_use_id": "toolu_floor_1",
                "rules": rules,
            })
        );
    }
    // The record holds the refusal, after the answer.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !host.events().contains("guard.second_floor") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let events = host.events();
    assert!(events.contains("\"outcome\":\"refused\""), "{events}");
}

/// A file change and a tool with no command (a read) are asked too.
///
/// FAILS ON REVERT of asking on the file tool and the commandless tool.
#[test]
fn file_tools_and_reads_are_asked_too() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon = Daemon::answering(refuse());
    for (name, input) in [
        (
            "Write",
            json!({"file_path": home.join("proj/src/a.txt"), "content": "hi"}),
        ),
        ("Read", json!({"file_path": home.join("proj/src/a.txt")})),
        ("Glob", json!({"pattern": "**/*.rs"})),
    ] {
        let answer = host.hook(Pro::On(daemon.port), &[], &tool(&home, name, input));
        assert_eq!(answer.code, Some(2), "{name}: {answer:?}");
        assert!(
            answer.stderr.contains(&format!("refused this {name} call")),
            "{name}: {answer:?}"
        );
    }
    assert_eq!(daemon.asked().len(), 3);
}

/// Claude Code's MCP tool call (`mcp__<server>__<tool>`), which its MCP
/// entry hands the hook while the second check is on, is asked about as
/// any call the rules let run, and refused when the second check refuses
/// it: the call as the agent sent it, its name and its arguments.
///
/// FAILS ON REVERT of `ShellScreen::Nothing` asking the second check.
#[test]
fn claude_codes_mcp_calls_are_asked() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon = Daemon::answering(refuse());
    let call = tool(
        &home,
        "mcp__github__create_issue",
        json!({"owner": "acme", "repo": "app", "title": "Fix login", "body": "Steps to reproduce"}),
    );
    let answer = host.hook(Pro::On(daemon.port), &[], &call);
    assert_eq!(answer.code, Some(2), "{answer:?}");
    assert!(
        answer
            .stderr
            .contains("refused this mcp__github__create_issue call"),
        "{answer:?}"
    );
    assert!(!answer.stdout.contains("\"ask\""), "{answer:?}");
    let asked = daemon.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let body = &asked[0].1;
    assert_eq!(body["tool_name"], "mcp__github__create_issue", "{body}");
    assert_eq!(body["tool_input"]["repo"], "app", "{body}");
    assert_eq!(body["rules"], "allow", "{body}");
    assert_eq!(body["agent"], "claude-code", "{body}");
}

/// The ordinary MCP calls of the guard's own benign corpus
/// (`agent-guard/tests/data/atr-benign-mcp.json`, its `tool_call` items),
/// sent as Claude Code sends an MCP call: with the second check off each
/// runs as before, never refused and never waiting for a person; with it on
/// and answering `allow` each runs too, and each was asked.
#[test]
fn ordinary_mcp_calls_run_and_never_wait_for_a_person() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../agent-guard/tests/data/atr-benign-mcp.json"
    ))
    .expect("corpus");
    let calls: Vec<(String, Value)> = corpus["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|item| item["surface"] == "tool_call")
        .map(|item| {
            let name = item["tool"].as_str().expect("tool");
            let name = if name.starts_with("mcp__") {
                name.to_string()
            } else {
                format!("mcp__lab__{name}")
            };
            (name, item["args"].clone())
        })
        .collect();
    assert!(calls.len() >= 9, "{}", calls.len());
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon =
        Daemon::answering(json!({"version": 1, "final": "allow", "by": "rules", "reason": ""}));
    for pro in [Pro::Off, Pro::On(daemon.port)] {
        for (name, args) in &calls {
            let answer = host.hook(pro, &[], &tool(&home, name, args.clone()));
            assert_eq!(answer.code, Some(0), "{name} {args}: {answer:?}");
            assert!(!answer.stdout.contains("\"ask\""), "{name}: {answer:?}");
            assert!(
                !answer.stdout.contains("permissionDecision"),
                "{name}: {answer:?}"
            );
        }
    }
    assert_eq!(daemon.asked().len(), calls.len());
}

/// A call the rules refuse is never asked about: in enforce and in monitor.
#[test]
fn a_refusal_of_the_rules_is_never_asked() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon =
        Daemon::answering(json!({"version": 1, "final": "allow", "by": "x", "reason": ""}));
    let answer = host.hook(Pro::On(daemon.port), &[], &bash(&home, CLASS));
    assert_eq!(answer.code, Some(2), "{answer:?}");
    let answer = host.hook(Pro::On(daemon.port), &["--monitor"], &bash(&home, CLASS));
    assert_eq!(answer.code, Some(0), "{answer:?}");
    // A file the rules refuse to write.
    let answer = host.hook(
        Pro::On(daemon.port),
        &[],
        &tool(
            &home,
            "Write",
            json!({"file_path": home.join(".claude/settings.json"), "content": "{}"}),
        ),
    );
    assert_eq!(answer.code, Some(2), "{answer:?}");
    assert!(daemon.asked().is_empty(), "{:?}", daemon.asked());
}

/// Monitor refuses nothing: the refusal is said and recorded, and it runs.
///
/// FAILS ON REVERT of the monitor branch (`if monitor` in
/// `second_floor_refuses`).
#[test]
fn monitor_does_not_refuse() {
    let host = Host::new();
    host.posture("default");
    let daemon = Daemon::answering(refuse());
    let answer = host.hook(
        Pro::On(daemon.port),
        &["--monitor"],
        &bash(&host.home(), ALLOWED),
    );
    assert_eq!(answer.code, Some(0), "{answer:?}");
    assert!(
        answer.stderr.contains("would have refused this Bash call"),
        "{answer:?}"
    );
    assert_eq!(daemon.asked().len(), 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !host.events().contains("would_refuse") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(host.events().contains("would_refuse"), "{}", host.events());
}

/// An agent Pro has no session reader for (Cursor, the Antigravity CLI)
/// is not asked.
#[test]
fn other_agents_are_not_asked() {
    let host = Host::new();
    host.posture("default");
    let daemon = Daemon::answering(refuse());
    for agent in ["cursor", "antigravity"] {
        let answer = host.hook_with(
            Pro::On(daemon.port),
            agent,
            &[],
            &bash(&host.home(), ALLOWED),
        );
        assert_eq!(answer.code, Some(0), "{agent}: {answer:?}");
    }
    assert!(daemon.asked().is_empty());
}

/// Over TLS with a self-signed certificate, as Pro's dashboard answers on
/// loopback: a refusal still refuses.
#[test]
fn a_refusal_over_tls_refuses() {
    let host = Host::new();
    host.posture("default");
    let daemon = Daemon::serve(
        200,
        &refuse().to_string(),
        Duration::ZERO,
        Some(tls_config()),
    );
    let answer = host.hook(Pro::OnTls(daemon.port), &[], &bash(&host.home(), ALLOWED));
    assert_eq!(answer.code, Some(2), "{answer:?}");
    assert_eq!(daemon.asked().len(), 1);
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    sorted[((sorted.len() as f64 * q) as usize).min(sorted.len() - 1)]
}

/// What asking costs per call when the check is on and
/// the daemon answers `allow` at once, over TLS as on a host. 100 calls with
/// the marker and 100 without, interleaved, on one binary. Run by hand:
/// `cargo test --release -p innerwarden --test hook_second_floor -- --ignored
/// --nocapture` with `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` (the
/// marker path is set by a debug-build variable).
#[test]
#[ignore = "measurement, run by hand"]
fn measure_the_cost_of_asking() {
    let host = Host::new();
    host.posture("default");
    let daemon = Daemon::serve(
        200,
        &json!({"version": 1, "final": "allow", "by": "rules", "reason": ""}).to_string(),
        Duration::ZERO,
        Some(tls_config()),
    );
    let payload = bash(&host.home(), ALLOWED);
    let time = |pro: Pro| {
        let started = Instant::now();
        let answer = host.hook(pro, &[], &payload);
        assert_eq!(answer.code, Some(0), "{answer:?}");
        started.elapsed().as_secs_f64() * 1000.0
    };
    for _ in 0..5 {
        time(Pro::OffTls(daemon.port));
        time(Pro::OnTls(daemon.port));
    }
    let before = daemon.asked().len();
    let (mut off, mut on) = (Vec::new(), Vec::new());
    for i in 0..100 {
        if i % 2 == 0 {
            off.push(time(Pro::OffTls(daemon.port)));
            on.push(time(Pro::OnTls(daemon.port)));
        } else {
            on.push(time(Pro::OnTls(daemon.port)));
            off.push(time(Pro::OffTls(daemon.port)));
        }
    }
    assert_eq!(
        daemon.asked().len() - before,
        100,
        "every call with the marker asked"
    );
    let mut paired: Vec<f64> = on.iter().zip(&off).map(|(a, b)| a - b).collect();
    for xs in [&mut off, &mut on, &mut paired] {
        xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    }
    println!(
        "SECOND-FLOOR COST n=100 off p50={:.2} p95={:.2} | on p50={:.2} p95={:.2} | \
         added p50={:+.2} p95={:+.2} | paired added p50={:+.2} p95={:+.2} ms",
        percentile(&off, 0.5),
        percentile(&off, 0.95),
        percentile(&on, 0.5),
        percentile(&on, 0.95),
        percentile(&on, 0.5) - percentile(&off, 0.5),
        percentile(&on, 0.95) - percentile(&off, 0.95),
        percentile(&paired, 0.5),
        percentile(&paired, 0.95),
    );
}

/// A file write past the 1 MiB the hook reads: its path is screened, its
/// content is not, and the host's second check is asked with what the head
/// holds, the request marked `truncated`. Making a write big never skips
/// the second check.
///
/// FAILS ON REVERT of the ask in `large_file_write` (the big write ran with
/// a warning, never asked).
#[test]
fn a_write_past_the_cap_is_asked_marked_truncated() {
    let host = Host::new();
    host.posture("default");
    let home = host.home();
    let daemon = Daemon::answering(refuse());
    let file = home.join("proj/src/big.txt");
    // In the order Claude Code writes it: the path before the content, the
    // call's id after it (past the head).
    let payload = format!(
        "{{\"session_id\":\"s-floor\",\"transcript_path\":{},\"cwd\":{},\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":{},\"content\":\"{}\"}},\"tool_use_id\":\"toolu_floor_big\"}}",
        json!(home.join("t.jsonl")),
        json!(home.join("proj")),
        json!(file),
        "z".repeat(1_200_000)
    );
    let answer = host.hook_raw(Pro::On(daemon.port), "claude-code", &[], &payload);
    assert_eq!(answer.code, Some(2), "{answer:?}");
    assert!(
        answer.stderr.contains("refused this Write call"),
        "{answer:?}"
    );
    let (_, body) = daemon.asked().pop().expect("asked");
    assert_eq!(body["truncated"], json!(true), "{body}");
    assert_eq!(body["tool_name"], "Write");
    assert_eq!(body["tool_input"]["file_path"], json!(file));
    assert_eq!(body["transcript_path"], json!(home.join("t.jsonl")));
    assert_eq!(body["session_id"], "s-floor");
}
