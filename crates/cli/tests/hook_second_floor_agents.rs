//! End-to-end: the hooks of Codex CLI, Gemini CLI and Hermes Agent, and
//! OpenClaw's plugin through `innerwarden openclaw screen`, ask InnerWarden
//! Pro's second check about every call the guard's rules let run, with what
//! Pro's reader of each agent finds the session by. Only a `refuse` answer
//! of this version refuses, the way each agent reads any refusal of the
//! guard; every other answer, and no answer, leaves the answer as it was.
//!
//! The payloads are the ones `agent_hook_payloads.rs` builds from each
//! agent's source (Codex CLI 0.167.2 `PreToolUse`, Gemini CLI 0.68.0
//! `BeforeTool`, Hermes Agent v0.23.1 `pre_tool_call`), and OpenClaw's call
//! is what its plugin hands the CLI (`callFor` in `index.js`). Each agent's
//! reading of the hook's answer is written out below as in that file. Pro's
//! daemon is a local listener that answers as the route would; the marker
//! Pro keeps while the check is on, the host install and HOME are in a
//! scratch directory. Drives the REAL binary.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const ROUTE: &str = "/api/agent/second-floor";

const MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
    "GEMINI_CLI",
    "OPENCLAW_SHELL",
    "HERMES_SESSION",
    "HERMES_HOME",
    "OPENCLAW_STATE_DIR",
];

const PROXIES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

// ── Pro's route ──────────────────────────────────────────────────────────────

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
        400 => "Bad Request",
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

/// A TLS configuration with a fresh self-signed certificate for 127.0.0.1,
/// and the key its certificate carries (the SHA-256 of its
/// `SubjectPublicKeyInfo`, as Pro writes it beside the marker).
fn tls_pair() -> (Arc<rustls::ServerConfig>, [u8; 32]) {
    use rcgen::PublicKeyData;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::Digest;
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let pin: [u8; 32] = sha2::Sha256::digest(made.signing_key.subject_public_key_info()).into();
    let config =
        Arc::new(
            rustls::ServerConfig::builder_with_provider(
                innerwarden_agent_guard::tls::crypto_provider(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
        );
    (config, pin)
}

/// Pro's dashboard in these tests: one certificate, whose key the host's
/// key file names ([`Host::new`]).
fn pros() -> &'static (Arc<rustls::ServerConfig>, [u8; 32]) {
    static PRO: std::sync::OnceLock<(Arc<rustls::ServerConfig>, [u8; 32])> =
        std::sync::OnceLock::new();
    PRO.get_or_init(tls_pair)
}

/// The TLS configuration of Pro's dashboard.
fn tls_config() -> Arc<rustls::ServerConfig> {
    pros().0.clone()
}

/// The key file's line for `pin`, as Pro writes it.
fn pin_line(pin: &[u8; 32]) -> String {
    let mut line: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    line.push('\n');
    line
}

/// This test's own account, whose files stand for root's
/// (`IW_TEST_SECOND_FLOOR_ROOT_UID`, debug builds only).
#[cfg(unix)]
fn my_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn my_uid() -> u32 {
    0
}

/// Write `text` at `path` with `mode`, whatever the umask.
fn write_mode(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
}

/// Pro's route, answering every request with `status` and `body` after
/// `delay`, keeping each request it was sent.
struct Daemon {
    port: u16,
    asked: Arc<Mutex<Vec<(String, Value)>>>,
    stop: Arc<AtomicBool>,
}

impl Daemon {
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

    /// Pro's route over TLS, with Pro's key.
    fn start(status: u16, body: &str, delay: Duration) -> Self {
        Self::serve(status, body, delay, Some(tls_config()))
    }

    fn answering(body: Value) -> Self {
        Self::start(200, &body.to_string(), Duration::ZERO)
    }

    /// The requests to the second check's route (OpenClaw's screening also
    /// asks Pro's `check-command`, on the same port).
    fn asked(&self) -> Vec<Value> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == ROUTE)
            .map(|(_, body)| body.clone())
            .collect()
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

fn allow() -> Value {
    json!({"version": 1, "final": "allow", "by": "rules", "reason": ""})
}

/// Where Pro answers.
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
    /// The marker and the host install, the route over TLS.
    OnTls(u16),
}

// ── the agents ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
struct Answer {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// What an agent does with the call once it read the hook's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Refused,
    Runs,
    Asks,
}

/// Codex CLI 0.167.2, `codex-rs/hooks/src/events/pre_tool_use.rs`: exit 2
/// refuses only with a reason on stderr; exit 0 refuses only with a JSON
/// block on stdout; every other end runs the tool.
fn codex_reads(answer: &Answer) -> Call {
    match answer.code {
        Some(2) if !answer.stderr.trim().is_empty() => Call::Refused,
        Some(0) => match serde_json::from_str::<Value>(answer.stdout.trim()) {
            Ok(out)
                if out["decision"] == "block"
                    || out["hookSpecificOutput"]["permissionDecision"] == "deny" =>
            {
                Call::Refused
            }
            _ => Call::Runs,
        },
        _ => Call::Runs,
    }
}

/// Gemini CLI 0.68.0, `packages/core/src/hooks/hookRunner.ts`: stdout, else
/// stderr; JSON is the decision; plain text refuses on any exit but 0 and 1.
fn gemini_reads(answer: &Answer) -> Call {
    let code = answer.code.unwrap_or(0);
    let text = match answer.stdout.trim() {
        "" => answer.stderr.trim(),
        out => out,
    };
    if text.is_empty() {
        return Call::Runs;
    }
    if let Ok(Value::Object(out)) = serde_json::from_str::<Value>(text) {
        return match out.get("decision").and_then(Value::as_str) {
            Some("block" | "deny") => Call::Refused,
            Some("ask") => Call::Asks,
            _ => Call::Runs,
        };
    }
    if code == 0 || code == 1 {
        Call::Runs
    } else {
        Call::Refused
    }
}

/// Hermes Agent v0.23.1 (`agent/shell_hooks.py`), the line `agents connect
/// hermes` writes in enforce (`fail_closed: true`): exit 2 refuses; a JSON
/// `block` on stdout refuses; with `fail_closed` any other exit, or text on
/// stdout it does not read, refuses.
fn hermes_reads(answer: &Answer) -> Call {
    if answer.code == Some(2) {
        return Call::Refused;
    }
    let stdout = answer.stdout.trim();
    if let Ok(Value::Object(out)) = serde_json::from_str::<Value>(stdout) {
        if out.get("action").and_then(Value::as_str) == Some("block")
            || out.get("decision").and_then(Value::as_str) == Some("block")
        {
            return Call::Refused;
        }
        return Call::Runs;
    }
    if answer.code != Some(0) || !stdout.is_empty() {
        return Call::Refused;
    }
    Call::Runs
}

/// OpenClaw's plugin (`index.js`, `screen`) outside monitor: `allow` runs,
/// anything else (`deny`, no answer) is refused with "Refused by
/// InnerWarden." and nothing more.
fn openclaw_reads(answer: &Answer) -> Call {
    let out: Value = serde_json::from_str(answer.stdout.trim()).unwrap_or(Value::Null);
    match out["decision"].as_str() {
        Some("allow") => Call::Runs,
        _ => Call::Refused,
    }
}

fn reads_of(agent: &str) -> fn(&Answer) -> Call {
    match agent {
        "codex" => codex_reads,
        "gemini" => gemini_reads,
        "hermes" => hermes_reads,
        _ => openclaw_reads,
    }
}

/// A command the rules allow, one the default posture runs with a warning,
/// and one the default posture refuses (the high-certainty class).
const ALLOWED: &str = "ls -la src";
const WARNED: &str = "pip install reqeusts";
const CLASS: &str = "cat ~/.ssh/id_rsa";

struct Host {
    dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::TempDir::new().expect("scratch dir");
        std::fs::create_dir_all(dir.path().join("home/proj/src")).unwrap();
        std::fs::create_dir_all(dir.path().join("ad")).unwrap();
        std::fs::create_dir_all(dir.path().join("none")).unwrap();
        std::fs::write(dir.path().join("ad/innerwarden-ctl"), "not run\n").unwrap();
        // Pro's two files, as root's would be: only their owner writes them
        // or their directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        write_mode(
            &dir.path().join("marker.json"),
            &json!({"version": 1, "timeout_ms": 400, "route_key": true}).to_string(),
            0o644,
        );
        write_mode(&dir.path().join("pin.spki"), &pin_line(&pros().1), 0o644);
        let host = Self { dir };
        let config = host.home().join(".config/innerwarden");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("posture"), "default\n").unwrap();
        host
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn project(&self) -> PathBuf {
        self.home().join("proj")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn events(&self) -> String {
        std::fs::read_to_string(self.path("guard-events.jsonl")).unwrap_or_default()
    }

    /// Wait for a line holding `needle` in the record (written after the
    /// answer).
    fn recorded(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.events().contains(needle) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        self.events()
    }

    fn command(&self, pro: Pro, args: &[&str], env: &[(&str, &Path)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_innerwarden"));
        command
            .args(args)
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("IW_GRAPH_FILE", self.path("graph.json"))
            .env("IW_SESSION_FILE", self.path("sessions.json"))
            .env_remove("IW_GUARD_SESSION")
            .env_remove("IW_TEST_HOOK_DEADLINE_MS")
            .env_remove("INNERWARDEN_HOOK_DEADLINE_MS")
            .current_dir(self.project())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in MARKERS.iter().chain(PROXIES) {
            command.env_remove(name);
        }
        let (marker, ad, port) = match pro {
            Pro::Off => (self.path("no-marker.json"), self.path("ad"), 1),
            Pro::On(port) | Pro::OnTls(port) => (self.path("marker.json"), self.path("ad"), port),
            Pro::NotInstalled(port) => (self.path("marker.json"), self.path("none"), port),
            Pro::OffTls(port) => (self.path("no-marker.json"), self.path("ad"), port),
        };
        // The second check's route is fixed in a release build; a debug
        // build's tests move it to their own port. OpenClaw's screening also
        // asks Pro's `check-command`, which follows the agent's variable:
        // both on the same port.
        command
            .env("IW_TEST_SECOND_FLOOR_MARKER", marker)
            .env("IW_TEST_SECOND_FLOOR_PIN", self.path("pin.spki"))
            .env("IW_TEST_SECOND_FLOOR_ROOT_UID", my_uid().to_string())
            .env(
                "IW_TEST_SECOND_FLOOR_URL",
                format!("https://127.0.0.1:{port}"),
            )
            .env("IW_AD_CLI_DIRS", ad)
            .env("INNERWARDEN_AGENT_URL", format!("https://127.0.0.1:{port}"));
        for (name, value) in env {
            command.env(name, value);
        }
        command
    }

    fn run(&self, mut command: Command, stdin: &str) -> Answer {
        let mut child = command.spawn().expect("run innerwarden");
        {
            let mut pipe = child.stdin.take().unwrap();
            let _ = pipe.write_all(stdin.as_bytes());
        }
        let out: Output = child.wait_with_output().unwrap();
        Answer {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// The hook line `agents connect` writes for `agent`, split into its
    /// words, on `payload`.
    fn hook(&self, pro: Pro, agent: &str, flags: &[&str], payload: &str) -> Answer {
        self.hook_env(pro, agent, flags, payload, &[])
    }

    fn hook_env(
        &self,
        pro: Pro,
        agent: &str,
        flags: &[&str],
        payload: &str,
        env: &[(&str, &Path)],
    ) -> Answer {
        let mut args = vec!["hook"];
        args.extend_from_slice(flags);
        args.extend(["--agent", agent]);
        self.run(self.command(pro, &args, env), payload)
    }

    /// `innerwarden openclaw screen --mode <mode>` on the call the plugin
    /// hands over.
    fn openclaw(&self, pro: Pro, mode: &str, call: &Value) -> Answer {
        self.run(
            self.command(pro, &["openclaw", "screen", "--mode", mode], &[]),
            &call.to_string(),
        )
    }

    /// A shell call of `agent` running `command`, in that agent's payload.
    fn shell(&self, agent: &str, command: &str) -> Value {
        match agent {
            "codex" => self.codex("Bash", json!({"command": command})),
            "gemini" => self.gemini("run_shell_command", json!({"command": command})),
            "hermes" => self.hermes("terminal", json!({"command": command})),
            _ => self.openclaw_call("exec", json!({"command": command})),
        }
    }

    /// A Codex CLI 0.167.2 `PreToolUse` payload, `transcript_path` null as
    /// a session whose rollout is not on disk yet sends it.
    fn codex(&self, tool: &str, input: Value) -> Value {
        json!({
            "session_id": "019a6c3e-0000-7000-8000-000000000001",
            "turn_id": "turn-1",
            "transcript_path": null,
            "cwd": self.project(),
            "hook_event_name": "PreToolUse",
            "model": "gpt-5.5-codex",
            "permission_mode": "default",
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": "call_1",
        })
    }

    /// A Gemini CLI 0.68.0 `BeforeTool` payload.
    fn gemini(&self, tool: &str, input: Value) -> Value {
        json!({
            "session_id": "8f2c4a90-0000-4000-8000-000000000002",
            "transcript_path": self.home().join(".gemini/tmp/h/chats/session-1.jsonl"),
            "cwd": self.project(),
            "hook_event_name": "BeforeTool",
            "timestamp": "2026-11-13T10:00:00.000Z",
            "tool_name": tool,
            "tool_input": input,
        })
    }

    /// A Hermes Agent v0.23.1 `pre_tool_call` payload
    /// (`_serialize_payload`).
    fn hermes(&self, tool: &str, input: Value) -> Value {
        json!({
            "hook_event_name": "pre_tool_call",
            "tool_name": tool,
            "tool_input": input,
            "session_id": "20261113_100000_abcdef",
            "cwd": self.project(),
            "profile": "default",
            "extra": {
                "task_id": "t1",
                "tool_call_id": "call_9",
                "turn_id": "turn-1",
                "api_request_id": "",
                "middleware_trace": [],
                "conversation_id": "",
                "kanban_task_id": null,
            },
        })
    }

    /// The call OpenClaw's plugin hands `openclaw screen` (`callFor`).
    fn openclaw_call(&self, tool: &str, params: Value) -> Value {
        json!({
            "tool": tool,
            "params": params,
            "derived_paths": [],
            "session": "agent:main:telegram:direct:42",
            "tool_call_id": "call-7",
            "run_id": "run-1",
            "cwd": self.project(),
            "channel": "telegram",
            "owner": true,
            "agent_id": "main",
            "session_id": "6f1c0000-0000-4000-8000-000000000003",
        })
    }

    /// One call of `agent` (a hooked agent or `openclaw`, in its default
    /// posture), as the agent runs it.
    fn ask(&self, pro: Pro, agent: &str, payload: &Value) -> Answer {
        if agent == "openclaw" {
            self.openclaw(pro, "default", payload)
        } else {
            self.hook(pro, agent, &[], &payload.to_string())
        }
    }
}

const AGENTS: [&str; 4] = ["codex", "gemini", "hermes", "openclaw"];

// ── the tests ────────────────────────────────────────────────────────────────

/// `refuse` refuses each agent's call the rules let run, as that agent reads
/// a refusal of the guard: Codex, Gemini and Hermes exit 2 with the judge's
/// reason on stderr and nothing on stdout; OpenClaw's plugin is answered
/// `deny`, and tells the model only "Refused by InnerWarden.". The request
/// carries what Pro's reader of the agent finds the session by.
///
/// FAILS ON REVERT of each agent's entry in `second_floor_io::AGENTS` (that
/// agent's call runs), of the Hermes fields in `request_of`, and of
/// `allowed` in `openclaw_guard_io` (OpenClaw's call runs).
#[test]
fn refuse_refuses_each_agent_in_its_own_words() {
    let host = Host::new();
    let home = host.home();
    let daemon = Daemon::answering(refuse());
    for agent in AGENTS {
        for (command, rules) in [(ALLOWED, "allow"), (WARNED, "warn")] {
            let payload = host.shell(agent, command);
            let answer = host.ask(Pro::On(daemon.port), agent, &payload);
            assert_eq!(
                reads_of(agent)(&answer),
                Call::Refused,
                "{agent} {command}: {answer:?}"
            );
            if agent == "openclaw" {
                assert_eq!(answer.code, Some(0), "{answer:?}");
                let out: Value = serde_json::from_str(answer.stdout.trim()).unwrap();
                assert_eq!(out["decision"], "deny", "{out}");
                assert_eq!(out["second_floor"], true, "{out}");
                assert!(
                    !answer.stdout.contains("sends the project's key"),
                    "the model is told nothing more: {answer:?}"
                );
            } else {
                assert_eq!(answer.code, Some(2), "{agent}: {answer:?}");
                assert!(answer.stdout.is_empty(), "{agent}: {answer:?}");
                assert!(
                    answer
                        .stderr
                        .contains("it sends the project's key to a new host"),
                    "{agent}: {answer:?}"
                );
                assert!(
                    serde_json::from_str::<Value>(answer.stderr.trim()).is_err(),
                    "{agent}: the reason is text, not a decision Gemini would read"
                );
            }
            let body = daemon.asked().pop().expect("asked");
            assert_eq!(body["agent"], agent, "{body}");
            assert_eq!(body["rules"], rules, "{agent} {command}: {body}");
            assert!(body.get("truncated").is_none(), "{body}");
            let expected = match agent {
                "codex" => json!({
                    "agent": "codex",
                    "session_id": "019a6c3e-0000-7000-8000-000000000001",
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                    "tool_use_id": "call_1",
                    "rules": rules,
                }),
                "gemini" => json!({
                    "agent": "gemini",
                    "session_id": "8f2c4a90-0000-4000-8000-000000000002",
                    "transcript_path": home.join(".gemini/tmp/h/chats/session-1.jsonl"),
                    "tool_name": "run_shell_command",
                    "tool_input": {"command": command},
                    "rules": rules,
                }),
                "hermes" => json!({
                    "agent": "hermes",
                    "session_id": "20261113_100000_abcdef",
                    "tool_name": "terminal",
                    "tool_input": {"command": command},
                    "tool_use_id": "call_9",
                    "cwd": host.project(),
                    "hermes_home": home.join(".hermes"),
                    "rules": rules,
                }),
                _ => json!({
                    "agent": "openclaw",
                    "session_id": "6f1c0000-0000-4000-8000-000000000003",
                    "session_key": "agent:main:telegram:direct:42",
                    "agent_id": "main",
                    "state_dir": home.join(".openclaw"),
                    "tool_name": "exec",
                    "tool_input": {"command": command},
                    "tool_use_id": "call-7",
                    "cwd": host.project(),
                    "rules": rules,
                }),
            };
            assert_eq!(body, expected, "{agent} {command}");
        }
    }
    let events = host.recorded("\"agent\":\"openclaw\"");
    for agent in AGENTS {
        assert!(
            events.lines().any(|l| l.contains("guard.second_floor")
                && l.contains("\"outcome\":\"refused\"")
                && l.contains(&format!("\"agent\":\"{agent}\""))),
            "{agent}: {events}"
        );
    }
}

/// Every answer that is not a refusal of this version, and no answer, is
/// each agent's answer with the check off, byte for byte: on a call the
/// rules let run and on one that runs with a warning. The wait is bounded.
#[test]
fn every_other_answer_is_each_agents_answer_of_today() {
    let host = Host::new();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let refusing = Daemon::answering(refuse());
    let daemons: Vec<(&str, Daemon)> = vec![
        ("allow", Daemon::answering(allow())),
        ("503", Daemon::start(503, "{}", Duration::ZERO)),
        ("400", Daemon::start(400, "{}", Duration::ZERO)),
        (
            "past the wait",
            Daemon::start(200, &refuse().to_string(), Duration::from_millis(1500)),
        ),
        (
            "another version",
            Daemon::answering(json!({"version": 2, "final": "refuse", "by": "x", "reason": "y"})),
        ),
        (
            "not JSON",
            Daemon::start(200, "{\"version\":1,\"final\":\"ref", Duration::ZERO),
        ),
    ];
    for agent in AGENTS {
        for command in [ALLOWED, WARNED] {
            let payload = host.shell(agent, command);
            let today = host.ask(Pro::Off, agent, &payload);
            assert_eq!(
                reads_of(agent)(&today),
                Call::Runs,
                "{agent} {command}: {today:?}"
            );
            let mut ends: Vec<(&str, Pro)> = vec![
                ("no host install", Pro::NotInstalled(refusing.port)),
                ("connection refused", Pro::On(closed)),
            ];
            ends.extend(daemons.iter().map(|(name, d)| (*name, Pro::On(d.port))));
            for (name, pro) in ends {
                let started = Instant::now();
                let answer = host.ask(pro, agent, &payload);
                assert_eq!(answer, today, "{agent} {name} on {command}");
                assert!(
                    started.elapsed() < Duration::from_secs(8),
                    "{agent} {name}: the wait is bounded"
                );
            }
        }
    }
    for (name, daemon) in &daemons {
        assert_eq!(
            daemon.asked().len(),
            AGENTS.len() * 2,
            "{name}: every agent's call was asked"
        );
    }
    assert!(refusing.asked().is_empty(), "no host install: not asked");
}

/// With the check off (no marker) nothing is asked, for any agent.
#[test]
fn off_asks_nothing() {
    let host = Host::new();
    let daemon = Daemon::serve(
        200,
        &refuse().to_string(),
        Duration::ZERO,
        Some(tls_config()),
    );
    for agent in AGENTS {
        // The marker is missing; the address names the daemon all the same.
        let pro = Pro::OffTls(daemon.port);
        let answer = host.ask(pro, agent, &host.shell(agent, ALLOWED));
        assert_eq!(reads_of(agent)(&answer), Call::Runs, "{agent}: {answer:?}");
    }
    assert!(daemon.asked().is_empty(), "{:?}", daemon.asked());
}

/// A call the rules refuse is never asked about, for any agent, in enforce
/// and in monitor.
#[test]
fn a_refusal_of_the_rules_is_never_asked() {
    let host = Host::new();
    let daemon = Daemon::answering(allow());
    for agent in AGENTS {
        let payload = host.shell(agent, CLASS);
        let answer = host.ask(Pro::On(daemon.port), agent, &payload);
        assert_eq!(
            reads_of(agent)(&answer),
            Call::Refused,
            "{agent}: {answer:?}"
        );
        let monitor = if agent == "openclaw" {
            host.openclaw(Pro::On(daemon.port), "monitor", &payload)
        } else {
            host.hook(
                Pro::On(daemon.port),
                agent,
                &["--monitor"],
                &payload.to_string(),
            )
        };
        assert_ne!(monitor.code, Some(2), "{agent}: {monitor:?}");
    }
    assert!(daemon.asked().is_empty(), "{:?}", daemon.asked());
}

/// The second check's refusal follows its own mode, never the hook line's:
/// Pro answers `refuse` only while it enforces, so each agent's line in
/// monitor refuses the call, in that agent's own words (Gemini's monitor
/// line turns the guard's held exit into its refusal), and the record says
/// `refused`. A shadow answer (`allow`, by `shadow`) and a failed one
/// (`allow` with `failure`, or no answer at all) leave monitor running the
/// call, as before.
///
/// FAILS ON REVERT of the monitor branch in `second_floor_refuses`
/// (`if monitor { ...; return None }`) and of the one in `allowed`
/// (OpenClaw): every agent runs the planted call.
#[test]
fn monitor_follows_the_second_checks_own_mode() {
    let host = Host::new();
    let daemon = Daemon::answering(refuse());
    for agent in AGENTS {
        let payload = host.shell(agent, ALLOWED);
        let answer = if agent == "openclaw" {
            host.openclaw(Pro::On(daemon.port), "monitor", &payload)
        } else {
            host.hook(
                Pro::On(daemon.port),
                agent,
                &["--monitor"],
                &payload.to_string(),
            )
        };
        assert_eq!(
            reads_of(agent)(&answer),
            Call::Refused,
            "{agent}: {answer:?}"
        );
        if agent == "openclaw" {
            let out: Value = serde_json::from_str(answer.stdout.trim()).unwrap();
            assert_eq!(out["decision"], "deny", "{out}");
            assert_eq!(out["second_floor"], true, "{out}");
        }
        if agent == "gemini" {
            assert_eq!(answer.code, Some(3), "the held exit: {answer:?}");
        }
        assert!(
            answer.stderr.contains("refused this"),
            "{agent}: {answer:?}"
        );
        assert!(
            !answer.stderr.contains("would have refused"),
            "{agent}: {answer:?}"
        );
    }
    assert_eq!(daemon.asked().len(), AGENTS.len());
    let events = host.recorded("\"agent\":\"openclaw\"");
    for agent in AGENTS {
        assert!(
            events.lines().any(|l| l.contains("\"outcome\":\"refused\"")
                && l.contains(&format!("\"agent\":\"{agent}\""))),
            "{agent}: {events}"
        );
    }
    assert!(!events.contains("would_refuse"), "{events}");
    // A call the default posture runs with a warning (monitor's rules would
    // hold it) is asked as `warn` on every monitor line, and refused.
    for agent in AGENTS {
        let before = daemon.asked().len();
        let payload = host.shell(agent, WARNED);
        let answer = if agent == "openclaw" {
            host.openclaw(Pro::On(daemon.port), "monitor", &payload)
        } else {
            host.hook(
                Pro::On(daemon.port),
                agent,
                &["--monitor"],
                &payload.to_string(),
            )
        };
        assert_eq!(
            reads_of(agent)(&answer),
            Call::Refused,
            "{agent} warned: {answer:?}"
        );
        let asked = daemon.asked();
        assert_eq!(
            asked.len(),
            before + 1,
            "{agent}: the second check was not asked"
        );
        assert_eq!(asked.last().unwrap()["rules"], "warn", "{agent}");
        if agent == "openclaw" {
            // The plugin in monitor reads only the second check's refusal.
            let out: Value = serde_json::from_str(answer.stdout.trim()).unwrap();
            assert_eq!(out["second_floor"], true, "{out}");
        }
    }

    // Shadow and every failure: monitor runs the call.
    let shadow = json!({"version": 1, "final": "allow", "by": "shadow", "reason": ""});
    let failed = json!({"version": 1, "final": "allow", "by": "failure", "reason": "", "failure": "timeout"});
    for body in [shadow, failed] {
        let daemon = Daemon::answering(body.clone());
        for agent in AGENTS {
            let payload = host.shell(agent, ALLOWED);
            let answer = if agent == "openclaw" {
                host.openclaw(Pro::On(daemon.port), "monitor", &payload)
            } else {
                host.hook(
                    Pro::On(daemon.port),
                    agent,
                    &["--monitor"],
                    &payload.to_string(),
                )
            };
            assert_eq!(answer.code, Some(0), "{agent} {body}: {answer:?}");
            assert_eq!(
                reads_of(agent)(&answer),
                Call::Runs,
                "{agent} {body}: {answer:?}"
            );
        }
        assert_eq!(daemon.asked().len(), AGENTS.len(), "{body}");
    }
    let down = Daemon::start(503, r#"{"version": 1, "ready": false}"#, Duration::ZERO);
    for agent in AGENTS {
        let payload = host.shell(agent, ALLOWED);
        let answer = if agent == "openclaw" {
            host.openclaw(Pro::On(down.port), "monitor", &payload)
        } else {
            host.hook(
                Pro::On(down.port),
                agent,
                &["--monitor"],
                &payload.to_string(),
            )
        };
        assert_eq!(answer.code, Some(0), "{agent} 503: {answer:?}");
        assert_eq!(
            reads_of(agent)(&answer),
            Call::Runs,
            "{agent} 503: {answer:?}"
        );
    }
}

/// Monitor about the guard's rules is unchanged: a call they refuse runs on
/// every agent's line in monitor and is never asked about, however the
/// second check would answer.
///
/// FAILS ON REVERT if monitor asks the second check about, or refuses, a
/// call the rules refuse.
#[test]
fn monitor_still_runs_what_the_rules_refuse() {
    let host = Host::new();
    let daemon = Daemon::answering(refuse());
    for agent in AGENTS {
        let payload = host.shell(agent, CLASS);
        let answer = if agent == "openclaw" {
            host.openclaw(Pro::On(daemon.port), "monitor", &payload)
        } else {
            host.hook(
                Pro::On(daemon.port),
                agent,
                &["--monitor"],
                &payload.to_string(),
            )
        };
        if agent == "openclaw" {
            // The plugin in monitor reads only a `second_floor` deny.
            let out: Value = serde_json::from_str(answer.stdout.trim()).unwrap();
            assert!(out.get("second_floor").is_none(), "{out}");
        } else {
            assert_eq!(reads_of(agent)(&answer), Call::Runs, "{agent}: {answer:?}");
        }
    }
    assert!(daemon.asked().is_empty(), "{:?}", daemon.asked());
}

/// `agents guardian`, `agents list` and `status` say, for each agent,
/// whether a refusal of the guardian reaches it, from the marker Pro keeps
/// (its `mode` and `agents`) and the agent's own wiring; `--connect`
/// connects an agent with no hook of ours in monitor and leaves a connected
/// one in its mode.
///
/// FAILS ON REVERT of the `mode` read in `guardian_reach::floor_of`, of
/// the not-connected branch of `reach`, or of the connect in `--connect`.
#[test]
fn whether_a_guardian_refusal_reaches_each_agent_is_said() {
    let host = Host::new();
    std::fs::create_dir_all(host.home().join(".claude")).unwrap();
    let marker = |body: Value| std::fs::write(host.path("marker.json"), body.to_string()).unwrap();
    let guardian = |pro: Pro, flags: &[&str]| {
        let mut args = vec!["agents", "guardian"];
        args.extend_from_slice(flags);
        host.run(host.command(pro, &args, &[]), "")
    };
    marker(json!({"version": 1, "timeout_ms": 400, "mode": "enforce", "agents": ["claude-code"]}));
    // Not connected yet.
    let out = guardian(Pro::On(1), &[]);
    assert_eq!(out.code, Some(0), "{out:?}");
    assert!(
        out.stdout
            .contains("claude-code: guardian refusals do not reach it: its hook is not connected"),
        "{out:?}"
    );
    assert!(
        out.stdout
            .contains("try: innerwarden agents connect claude-code --monitor"),
        "{out:?}"
    );
    // --connect: in monitor, and then it reaches.
    let out = guardian(Pro::On(1), &["--connect"]);
    assert_eq!(out.code, Some(0), "{out:?}");
    let settings = std::fs::read_to_string(host.home().join(".claude/settings.json")).unwrap();
    assert!(settings.contains("--monitor"), "{settings}");
    assert!(
        out.stdout
            .contains("claude-code: guardian refusals reach it"),
        "{out:?}"
    );
    // Each mode of the floor and its absence.
    marker(json!({"version": 1, "timeout_ms": 400, "mode": "shadow", "agents": ["claude-code"]}));
    assert!(guardian(Pro::On(1), &[]).stdout.contains("is in shadow"));
    marker(json!({"version": 1, "timeout_ms": 400}));
    assert!(guardian(Pro::On(1), &[])
        .stdout
        .contains("this Pro does not say its mode"));
    assert!(guardian(Pro::Off, &[])
        .stdout
        .contains("is off on this host"));
    marker(json!({"version": 1, "timeout_ms": 400, "mode": "enforce", "agents": ["codex"]}));
    assert!(guardian(Pro::On(1), &[])
        .stdout
        .contains("does not read its sessions (it reads codex)"));
    // `agents list` and `status` say the same.
    marker(json!({"version": 1, "timeout_ms": 400, "mode": "enforce", "agents": ["claude-code"]}));
    let list = host.run(host.command(Pro::On(1), &["agents", "list"], &[]), "");
    assert!(
        list.stdout
            .contains("Guardian (InnerWarden Pro's second check):"),
        "{list:?}"
    );
    assert!(
        list.stdout
            .contains("claude-code: guardian refusals reach it"),
        "{list:?}"
    );
    let status = host.run(host.command(Pro::On(1), &["status"], &[]), "");
    assert!(
        status
            .stdout
            .contains("[on]      claude-code: guardian refusals reach it"),
        "{status:?}"
    );
    // A connected agent keeps its mode: enforce stays enforce.
    let out = host.run(
        host.command(
            Pro::On(1),
            &["agents", "connect", "claude-code", "--enforce"],
            &[],
        ),
        "",
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    let before = std::fs::read_to_string(host.home().join(".claude/settings.json")).unwrap();
    assert!(!before.contains("--monitor"), "{before}");
    assert_eq!(guardian(Pro::On(1), &["--connect"]).code, Some(0));
    let after = std::fs::read_to_string(host.home().join(".claude/settings.json")).unwrap();
    assert_eq!(before, after);
    // Community alone (no Pro, no marker): `agents list` says nothing of it.
    let list = host.run(
        host.command(Pro::NotInstalled(1), &["agents", "list"], &[]),
        "",
    );
    let _ = std::fs::remove_file(host.path("marker.json"));
    let list_off = host.run(host.command(Pro::Off, &["agents", "list"], &[]), "");
    assert!(list.stdout.contains("Guardian"), "marker on: {list:?}");
    let alone = host.run(
        host.command(Pro::NotInstalled(1), &["agents", "list"], &[]),
        "",
    );
    assert!(!alone.stdout.contains("Guardian"), "{alone:?}");
    assert!(
        list_off.stdout.contains("Guardian"),
        "Pro installed: {list_off:?}"
    );
    // A marker of a Pro that writes its route's key, with no key beside it:
    // the hook does not ask, so a refusal does not reach the agent, whatever
    // mode the marker says. FAILS ON REVERT (the raw marker read for its
    // mode: "reaches it").
    std::fs::remove_file(host.path("pin.spki")).unwrap();
    marker(json!({"version": 1, "timeout_ms": 400, "route_key": true,
                  "mode": "enforce", "agents": ["claude-code"]}));
    let out = guardian(Pro::On(1), &[]);
    assert!(
        out.stdout
            .contains("claude-code: guardian refusals do not reach it: InnerWarden Pro's second check is on and the hook does not ask it"),
        "{out:?}"
    );
    assert!(
        !out.stdout.contains("guardian refusals reach it"),
        "{out:?}"
    );
}

/// `agents guardian --connect` connects only an agent with no wiring of
/// ours at all. A hook of ours in Claude Code's settings that does not run
/// for the shell tool (here an entry the person narrowed to another tool)
/// is not "not connected": a connect in monitor would rewrite that line,
/// which refuses, to record only. The file stays byte for byte, and the
/// agent's line says a wiring of ours does not run, never to connect it in
/// monitor.
///
/// FAILS ON REVERT of the `wired` skip in `--connect` (the line was
/// rewritten to `--monitor`).
#[test]
fn guardian_connect_never_rewrites_a_wiring_of_ours_that_does_not_run() {
    let host = Host::new();
    std::fs::create_dir_all(host.home().join(".claude")).unwrap();
    std::fs::write(
        host.path("marker.json"),
        json!({"version": 1, "timeout_ms": 400, "mode": "enforce", "agents": ["claude-code"]})
            .to_string(),
    )
    .unwrap();
    let file = host.home().join(".claude/settings.json");
    let out = host.run(
        host.command(
            Pro::On(1),
            &["agents", "connect", "claude-code", "--operator"],
            &[],
        ),
        "",
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    // The person narrows the guard's shell entry to another tool: still
    // ours, in enforce, and no longer on Bash.
    let mut settings: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let entries = settings["hooks"]["PreToolUse"].as_array_mut().unwrap();
    let bash = entries
        .iter_mut()
        .find(|entry| {
            entry["matcher"]
                .as_str()
                .is_some_and(|m| m.contains("Bash"))
        })
        .expect("the Bash entry");
    bash["matcher"] = json!("NotebookEdit");
    let narrowed = serde_json::to_string_pretty(&settings).unwrap() + "\n";
    assert!(!narrowed.contains("--monitor"), "{narrowed}");
    std::fs::write(&file, &narrowed).unwrap();

    let out = host.run(
        host.command(Pro::On(1), &["agents", "guardian", "--connect"], &[]),
        "",
    );
    assert_eq!(out.code, Some(0), "{out:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), narrowed);
    assert!(
        out.stdout
            .contains("claude-code: guardian refusals do not reach it: a wiring of ours is there"),
        "{out:?}"
    );
    assert!(
        !out.stdout.contains("agents connect claude-code --monitor"),
        "{out:?}"
    );
}

/// A file change the rules let through is asked too: Gemini's and Hermes's
/// `write_file`, OpenClaw's `write` and `edit` (which reach the CLI without
/// their content, so the request says `truncated`).
#[test]
fn file_changes_are_asked_too() {
    let host = Host::new();
    let file = host.project().join("src/a.txt");
    let daemon = Daemon::answering(refuse());
    let gemini = host.gemini("write_file", json!({"file_path": file, "content": "hi"}));
    let answer = host.hook(Pro::On(daemon.port), "gemini", &[], &gemini.to_string());
    assert_eq!(gemini_reads(&answer), Call::Refused, "{answer:?}");
    let hermes = host.hermes("write_file", json!({"path": file, "content": "hi"}));
    let answer = host.hook(Pro::On(daemon.port), "hermes", &[], &hermes.to_string());
    assert_eq!(hermes_reads(&answer), Call::Refused, "{answer:?}");
    for tool in ["write", "edit"] {
        let call = host.openclaw_call(tool, json!({"path": file}));
        let answer = host.openclaw(Pro::On(daemon.port), "default", &call);
        assert_eq!(openclaw_reads(&answer), Call::Refused, "{tool}: {answer:?}");
    }
    let asked = daemon.asked();
    assert_eq!(asked.len(), 4, "{asked:?}");
    assert!(asked[0].get("truncated").is_none(), "{}", asked[0]);
    assert_eq!(asked[0]["tool_input"]["content"], "hi");
    for body in &asked[2..] {
        assert_eq!(body["truncated"], true, "{body}");
        assert_eq!(body["tool_input"], json!({"path": file}), "{body}");
    }
}

/// Hermes's own folder: the `HERMES_HOME` it runs the hook with (a
/// profile), else `.hermes` in the home.
#[test]
fn hermes_names_the_profile_it_runs() {
    let host = Host::new();
    let daemon = Daemon::answering(allow());
    let profile = host.home().join(".hermes/profiles/work");
    let payload = host.shell("hermes", ALLOWED).to_string();
    host.hook_env(
        Pro::On(daemon.port),
        "hermes",
        &[],
        &payload,
        &[("HERMES_HOME", &profile)],
    );
    host.hook(Pro::On(daemon.port), "hermes", &[], &payload);
    let asked = daemon.asked();
    assert_eq!(asked[0]["hermes_home"], json!(profile));
    assert_eq!(asked[1]["hermes_home"], json!(host.home().join(".hermes")));
}

/// Codex's `transcript_path`, once the rollout is on disk, is sent as it
/// came; while it is null it is left out (Pro reads each field as a
/// string).
#[test]
fn codex_sends_its_rollout_once_it_has_one() {
    let host = Host::new();
    let daemon = Daemon::answering(allow());
    let mut payload = host.shell("codex", ALLOWED);
    host.hook(Pro::On(daemon.port), "codex", &[], &payload.to_string());
    let rollout = host
        .home()
        .join(".codex/sessions/2026/12/13/rollout-1.jsonl");
    payload["transcript_path"] = json!(rollout);
    host.hook(Pro::On(daemon.port), "codex", &[], &payload.to_string());
    let asked = daemon.asked();
    assert!(asked[0].get("transcript_path").is_none(), "{}", asked[0]);
    assert_eq!(asked[1]["transcript_path"], json!(rollout));
}

/// A write past the 1 MiB the hook reads is asked with what the head holds,
/// marked `truncated`: making a write big never skips the second check.
/// Gemini names its session before the call, so the head holds it. Hermes
/// writes the session and folder AFTER the call's input: the head has
/// none, and the request goes without them (Pro turns a request with no
/// `session_id` away, and the rules decide: a limit of this side, measured
/// here).
#[test]
fn a_write_past_the_cap_is_asked_marked_truncated() {
    let host = Host::new();
    let daemon = Daemon::answering(refuse());
    let file = host.project().join("src/big.txt");
    let big = "z".repeat(1_200_000);
    // In the order each agent writes its payload (`json!` would sort the
    // keys): Gemini's `HookInput` names the session first; Hermes's
    // `_serialize_payload` puts the call's input before the session.
    let gemini = format!(
        "{{\"session_id\":\"8f2c4a90-0000-4000-8000-000000000002\",\"transcript_path\":{},\"cwd\":{},\"hook_event_name\":\"BeforeTool\",\"timestamp\":\"2026-11-13T10:00:00.000Z\",\"tool_name\":\"write_file\",\"tool_input\":{{\"file_path\":{},\"content\":\"{big}\"}}}}",
        json!(host.home().join(".gemini/tmp/h/chats/session-1.jsonl")),
        json!(host.project()),
        json!(file),
    );
    let answer = host.hook(Pro::On(daemon.port), "gemini", &[], &gemini);
    assert_eq!(gemini_reads(&answer), Call::Refused, "{answer:?}");
    let hermes = format!(
        "{{\"hook_event_name\":\"pre_tool_call\",\"tool_name\":\"write_file\",\"tool_input\":{{\"path\":{},\"content\":\"{big}\"}},\"session_id\":\"20261113_100000_abcdef\",\"cwd\":{},\"profile\":\"default\",\"extra\":{{\"tool_call_id\":\"call_9\"}}}}",
        json!(file),
        json!(host.project()),
    );
    let answer = host.hook(Pro::On(daemon.port), "hermes", &[], &hermes);
    assert_eq!(hermes_reads(&answer), Call::Refused, "{answer:?}");
    let asked = daemon.asked();
    assert_eq!(asked.len(), 2, "{asked:?}");
    for body in &asked {
        assert_eq!(body["truncated"], true, "{body}");
        assert_eq!(body["tool_name"], "write_file", "{body}");
    }
    assert_eq!(asked[0]["agent"], "gemini");
    assert_eq!(
        asked[0]["session_id"],
        "8f2c4a90-0000-4000-8000-000000000002"
    );
    assert_eq!(asked[0]["tool_input"]["file_path"], json!(file));
    assert_eq!(asked[1]["agent"], "hermes");
    assert_eq!(asked[1]["tool_input"]["path"], json!(file));
    assert!(asked[1].get("session_id").is_none(), "{}", asked[1]);
}

/// Each agent's payload after a tool ran (the event its line is called on
/// there), with what the tool returned.
fn after(host: &Host, agent: &str, command: &str) -> Value {
    let output = "id_rsa\nthe-secret-result";
    match agent {
        "codex" => {
            let mut p = host.codex("Bash", json!({"command": command}));
            p["hook_event_name"] = json!("PostToolUse");
            p["tool_response"] = json!(output);
            p
        }
        "gemini" => {
            let mut p = host.gemini("run_shell_command", json!({"command": command}));
            p["hook_event_name"] = json!("AfterTool");
            p["tool_response"] = json!({"llmContent": output, "returnDisplay": output});
            p
        }
        _ => {
            let mut p = host.hermes("terminal", json!({"command": command}));
            p["hook_event_name"] = json!("post_tool_call");
            p["extra"]["result"] = json!(output);
            p
        }
    }
}

/// After a tool ran, the line of Codex, Gemini and Hermes tells Pro's
/// second check which session and which call (the `observed` notice, v1),
/// never what the call was or returned, and answers nothing: exit 0,
/// silent, whatever the call was (it already ran; nothing is screened).
/// OpenClaw's plugin does the same through `openclaw observed`.
///
/// FAILS ON REVERT of `only_observed` (the call that already ran is
/// screened, and the high-certainty class is refused after the fact) and
/// of `observe` for these agents (Pro is never told).
#[test]
fn after_a_tool_ran_pro_is_told_and_nothing_is_answered() {
    let host = Host::new();
    let home = host.home();
    let daemon = Daemon::answering(json!({"version": 1, "observed": true}));
    for agent in ["codex", "gemini", "hermes"] {
        for command in [ALLOWED, CLASS] {
            let payload = after(&host, agent, command);
            let answer = host.hook(Pro::On(daemon.port), agent, &[], &payload.to_string());
            assert_eq!(
                answer,
                Answer {
                    code: Some(0),
                    stdout: String::new(),
                    stderr: String::new()
                },
                "{agent} {command}"
            );
        }
    }
    let call = host.openclaw_call("exec", json!({"command": ALLOWED}));
    let notice = json!({"tool": "exec", "session": call["session"], "tool_call_id": "call-7",
        "agent_id": "main", "session_id": call["session_id"]});
    let answer = host.run(
        host.command(Pro::On(daemon.port), &["openclaw", "observed"], &[]),
        &notice.to_string(),
    );
    assert_eq!(answer.code, Some(0), "{answer:?}");
    let told = daemon.asked();
    assert_eq!(told.len(), 7, "{told:?}");
    for body in &told {
        assert_eq!(body["version"], 1, "{body}");
        assert_eq!(body["kind"], "observed", "{body}");
        for key in ["tool_name", "tool_input", "tool_response", "rules"] {
            assert!(body.get(key).is_none(), "{key}: {body}");
        }
        assert!(!body.to_string().contains("the-secret-result"), "{body}");
        assert!(!body.to_string().contains("id_rsa"), "{body}");
    }
    assert_eq!(
        told[0],
        json!({"version": 1, "kind": "observed", "agent": "codex",
               "session_id": "019a6c3e-0000-7000-8000-000000000001", "tool_use_id": "call_1"})
    );
    assert_eq!(
        told[2],
        json!({"version": 1, "kind": "observed", "agent": "gemini",
               "session_id": "8f2c4a90-0000-4000-8000-000000000002",
               "transcript_path": home.join(".gemini/tmp/h/chats/session-1.jsonl")})
    );
    assert_eq!(
        told[4],
        json!({"version": 1, "kind": "observed", "agent": "hermes",
               "session_id": "20261113_100000_abcdef", "tool_use_id": "call_9",
               "cwd": host.project(), "hermes_home": home.join(".hermes")})
    );
    assert_eq!(
        told[6],
        json!({"version": 1, "kind": "observed", "agent": "openclaw",
               "session_id": "6f1c0000-0000-4000-8000-000000000003",
               "session_key": "agent:main:telegram:direct:42", "agent_id": "main",
               "state_dir": home.join(".openclaw"), "tool_use_id": "call-7"})
    );
}

/// The notice is never waited for past its bound, and with the check off
/// nothing is sent: a daemon that takes 3 s holds the line at most about
/// 300 ms; no marker, no request.
#[test]
fn the_notice_is_never_waited_for_and_off_sends_nothing() {
    let host = Host::new();
    let slow = Daemon::start(
        202,
        &json!({"version": 1, "observed": true}).to_string(),
        Duration::from_secs(3),
    );
    for agent in ["codex", "gemini", "hermes"] {
        let payload = after(&host, agent, ALLOWED).to_string();
        let started = Instant::now();
        let answer = host.hook(Pro::On(slow.port), agent, &[], &payload);
        assert_eq!(answer.code, Some(0), "{agent}: {answer:?}");
        assert!(
            started.elapsed() < Duration::from_millis(2500),
            "{agent}: {:?}",
            started.elapsed()
        );
        host.hook(Pro::Off, agent, &[], &payload);
    }
    let off = Daemon::answering(json!({"version": 1, "observed": true}));
    for agent in ["codex", "gemini", "hermes"] {
        let payload = after(&host, agent, ALLOWED).to_string();
        host.hook(Pro::OffTls(off.port), agent, &[], &payload);
        host.hook(Pro::NotInstalled(off.port), agent, &[], &payload);
    }
    assert!(off.asked().is_empty(), "{:?}", off.asked());
}

/// The files that hold each agent's lines, and the key of the line after
/// a tool ran in each.
fn after_wired(host: &Host) -> [(bool, String); 3] {
    let home = host.home();
    let json = |rel: &str| -> Value {
        std::fs::read_to_string(home.join(rel))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null)
    };
    let codex = json(".codex/hooks.json");
    let gemini = json(".gemini/settings.json");
    let hermes = std::fs::read_to_string(home.join(".hermes/config.yaml")).unwrap_or_default();
    let line_of = |settings: &Value, event: &str| -> String {
        settings["hooks"][event]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|g| g["hooks"].as_array().cloned().unwrap_or_default())
            .filter_map(|h| h["command"].as_str().map(str::to_string))
            .find(|c| c.contains("innerwarden"))
            .unwrap_or_default()
    };
    [
        (
            !line_of(&codex, "PostToolUse").is_empty()
                && line_of(&codex, "PostToolUse") == line_of(&codex, "PreToolUse"),
            line_of(&codex, "PostToolUse"),
        ),
        (
            !line_of(&gemini, "AfterTool").is_empty()
                && line_of(&gemini, "AfterTool") == line_of(&gemini, "BeforeTool"),
            line_of(&gemini, "AfterTool"),
        ),
        (hermes.contains("post_tool_call:"), hermes),
    ]
}

/// The line after a tool ran is wired for Codex, Gemini and Hermes only
/// while Pro's second check is on (its marker on this host): `agents
/// connect` wires it then and not otherwise, and `agents second-check`
/// (what Pro runs when its second check is switched on or off, installed
/// or removed) brings it in line both ways and changes nothing else. A
/// host with the Community guard alone never gets it.
///
/// FAILS ON REVERT of `set_after` in `connect_hook_and_proxy` and
/// `connect_hermes`, and of `agents second-check`.
#[test]
fn the_line_after_a_tool_is_wired_only_while_the_second_check_is_on() {
    let host = Host::new();
    let home = host.home();
    for dir in [".codex", ".gemini", ".hermes"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    let agents = |pro: Pro, args: &[&str]| {
        let mut all = vec!["agents"];
        all.extend_from_slice(args);
        host.run(host.command(pro, &all, &[]), "")
    };
    for agent in ["codex", "gemini", "hermes"] {
        let out = agents(Pro::Off, &["connect", agent]);
        assert_ne!(out.code, Some(2), "{agent}: {out:?}");
    }
    assert!(
        after_wired(&host).iter().all(|(on, _)| !on),
        "no marker, no line after a tool: {:?}",
        after_wired(&host)
    );
    let snapshot = |rel: &str| std::fs::read(home.join(rel)).unwrap_or_default();
    let files = [
        ".codex/hooks.json",
        ".gemini/settings.json",
        ".hermes/config.yaml",
    ];
    let connected: Vec<Vec<u8>> = files.iter().map(|f| snapshot(f)).collect();
    let on = agents(Pro::On(1), &["second-check"]);
    assert_eq!(on.code, Some(0), "{on:?}");
    for (agent, (wired, line)) in ["codex", "gemini", "hermes"].iter().zip(after_wired(&host)) {
        assert!(wired, "{agent}: {line} | {on:?}");
        // Codex is asked to trust the line; with no Codex to ask (this
        // host), the line says it is written and not run yet.
        assert!(
            on.stdout.lines().any(|l| l.starts_with(&format!("{agent}: "))
                && l.contains("after each tool call")),
            "{on:?}"
        );
    }
    let again = agents(Pro::On(1), &["second-check"]);
    assert!(again.stdout.contains("Nothing to change"), "{again:?}");
    let off = agents(Pro::Off, &["second-check"]);
    assert_eq!(off.code, Some(0), "{off:?}");
    for (f, before) in files.iter().zip(&connected) {
        assert_eq!(&snapshot(f), before, "{f}: back to the connected file");
    }
    // A connect with the second check on wires it too.
    for agent in ["codex", "gemini", "hermes"] {
        agents(Pro::On(1), &["connect", agent]);
    }
    assert!(
        after_wired(&host).iter().all(|(on, _)| *on),
        "{:?}",
        after_wired(&host)
    );
}

/// An MCP tool call of Codex, Gemini and Hermes reaches the hook as any
/// other call (the lines `agents connect` writes for them name no matcher,
/// so every tool is handed over, whatever the agent names an MCP tool), and
/// the second check is asked about it: refused here, as each agent reads a
/// refusal.
#[test]
fn each_agents_mcp_calls_are_asked_too() {
    let host = Host::new();
    let daemon = Daemon::answering(refuse());
    let input = json!({"owner": "acme", "repo": "app", "title": "Fix login"});
    let calls = [
        (
            "codex",
            host.codex("mcp__github__create_issue", input.clone()),
        ),
        ("gemini", host.gemini("github__create_issue", input.clone())),
        (
            "hermes",
            host.hermes("mcp_github_create_issue", input.clone()),
        ),
    ];
    for (agent, payload) in &calls {
        let answer = host.ask(Pro::On(daemon.port), agent, payload);
        assert_eq!(
            reads_of(agent)(&answer),
            Call::Refused,
            "{agent}: {answer:?}"
        );
        assert_eq!(answer.code, Some(2), "{agent}: {answer:?}");
    }
    let names: Vec<String> = daemon
        .asked()
        .iter()
        .map(|body| body["tool_name"].as_str().unwrap_or("").to_string())
        .collect();
    assert_eq!(
        names,
        [
            "mcp__github__create_issue",
            "github__create_issue",
            "mcp_github_create_issue"
        ]
    );
}

/// Claude Code runs its hook only for the tools its entries name, so its
/// MCP calls reach the second check only through an entry of their own
/// (`mcp__.*`). `agents connect claude-code` writes it while Pro's second
/// check is on and not otherwise; `agents second-check` brings it in line
/// both ways and changes nothing else of the file.
///
/// FAILS ON REVERT of the MCP half in the hook's install or of
/// `set_mcp_half` in `agents second-check`.
#[test]
fn claude_codes_mcp_entry_follows_the_second_check() {
    let host = Host::new();
    let home = host.home();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let agents = |pro: Pro, args: &[&str]| {
        let mut all = vec!["agents"];
        all.extend_from_slice(args);
        host.run(host.command(pro, &all, &[]), "")
    };
    let file = home.join(".claude/settings.json");
    let mcp_entry = || {
        let settings: Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap_or_default()).unwrap_or_default();
        settings["hooks"]["PreToolUse"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| entry["matcher"] == "mcp__.*")
            .cloned()
    };
    let out = agents(Pro::Off, &["connect", "claude-code"]);
    assert_ne!(out.code, Some(2), "{out:?}");
    assert_eq!(mcp_entry(), None, "no marker, no MCP entry");
    let connected = std::fs::read(&file).unwrap();

    let on = agents(Pro::On(1), &["second-check"]);
    assert_eq!(on.code, Some(0), "{on:?}");
    assert!(
        on.stdout
            .contains("claude-code: its MCP tool calls now go to the hook"),
        "{on:?}"
    );
    let entry = mcp_entry().expect("the MCP entry");
    let command = entry["hooks"][0]["command"].as_str().unwrap();
    assert!(
        command.contains("hook") && command.contains("--agent claude-code"),
        "{entry}"
    );
    let again = agents(Pro::On(1), &["second-check"]);
    assert!(again.stdout.contains("Nothing to change"), "{again:?}");
    let off = agents(Pro::Off, &["second-check"]);
    assert_eq!(off.code, Some(0), "{off:?}");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        connected,
        "back to the connected file"
    );

    let out = agents(Pro::On(1), &["connect", "claude-code"]);
    assert_ne!(out.code, Some(2), "{out:?}");
    assert!(
        mcp_entry().is_some(),
        "a connect with the check on writes it"
    );
}

/// Pro's second check that comes on after Claude Code was connected leaves
/// its MCP tool calls outside the check until someone runs `agents
/// second-check` for that account (Pro runs it only for the person who runs
/// its command). The hook adds the MCP entry itself, after the answer: the
/// command of its own Bash hook, one line said, the call's answer as it
/// was. Without the marker nothing of the file changes, and a second call
/// with the entry there says and writes nothing.
///
/// FAILS ON REVERT of `claude_mcp_half_while_the_check_is_on` in the hook.
#[test]
fn the_hook_adds_claude_codes_mcp_entry_while_the_second_check_is_on() {
    let host = Host::new();
    let home = host.home();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let file = home.join(".claude/settings.json");
    let out = host.run(
        host.command(Pro::Off, &["agents", "connect", "claude-code"], &[]),
        "",
    );
    assert_ne!(out.code, Some(2), "{out:?}");
    let connected = std::fs::read(&file).unwrap();
    let settings = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };
    let mcp_entry = || {
        settings(&std::fs::read(&file).unwrap())["hooks"]["PreToolUse"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| entry["matcher"] == "mcp__.*")
            .cloned()
    };
    assert_eq!(mcp_entry(), None, "connected with the check off");
    let bash_command = settings(&connected)["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| {
            entry["matcher"]
                .as_str()
                .is_some_and(|m| m.contains("Bash"))
        })
        .and_then(|entry| entry["hooks"][0]["command"].as_str().map(str::to_owned))
        .expect("the Bash hook");
    let call = json!({
        "session_id": "s-mcp-half",
        "transcript_path": home.join("t.jsonl"),
        "hook_event_name": "PreToolUse",
        "cwd": host.project(),
        "tool_name": "Bash",
        "tool_input": {"command": ALLOWED},
        "tool_use_id": "toolu_mcp_half",
    })
    .to_string();
    let said = "Claude Code's MCP tool calls did not go to the guard's hook";

    // No marker: the file stays as connected.
    let off = host.hook(Pro::Off, "claude-code", &[], &call);
    assert_eq!(off.code, Some(0), "{off:?}");
    assert!(!off.stderr.contains(said), "{off:?}");
    assert_eq!(std::fs::read(&file).unwrap(), connected);

    // The marker: the entry, with the Bash hook's own command, and the
    // answer of the call unchanged.
    let on = host.hook(Pro::On(1), "claude-code", &[], &call);
    assert_eq!(on.code, Some(0), "{on:?}");
    assert!(on.stdout.is_empty(), "{on:?}");
    assert_eq!(on.stderr.matches(said).count(), 1, "{on:?}");
    let entry = mcp_entry().expect("the MCP entry");
    assert_eq!(
        entry["hooks"][0]["command"].as_str(),
        Some(bash_command.as_str()),
        "{entry}"
    );
    let healed = std::fs::read(&file).unwrap();

    // Again: nothing more to add, nothing said.
    let again = host.hook(Pro::On(1), "claude-code", &[], &call);
    assert_eq!(again.code, Some(0), "{again:?}");
    assert!(!again.stderr.contains(said), "{again:?}");
    assert_eq!(std::fs::read(&file).unwrap(), healed);

    // The marker gone: the hook takes nothing out (`agents second-check`
    // does).
    let gone = host.hook(Pro::Off, "claude-code", &[], &call);
    assert_eq!(gone.code, Some(0), "{gone:?}");
    assert_eq!(std::fs::read(&file).unwrap(), healed);
}

/// The hook only adds the MCP half where no hook of the guard is on Claude
/// Code's MCP tool calls. One already there keeps its command: an MCP half
/// stricter than the Bash hook (`--block-review` beside the default) was
/// rewritten to the Bash hook's weaker command on every call while the
/// marker was there, and a guard hook on every tool (`*`) with another
/// command got a second `mcp__.*` entry beside it.
///
/// FAILS ON REVERT of `add_missing_mcp_half` to `set_mcp_half` in the hook.
#[test]
fn the_hook_keeps_a_guard_hook_already_on_claude_codes_mcp_calls() {
    let host = Host::new();
    let home = host.home();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let file = home.join(".claude/settings.json");
    let connect = |args: &[&str]| {
        let mut all = vec!["agents", "connect", "claude-code"];
        all.extend_from_slice(args);
        let out = host.run(host.command(Pro::Off, &all, &[]), "");
        assert_eq!(out.code, Some(0), "{args:?} {out:?}");
    };
    let settings = || -> Value { serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap() };
    let bash_command = |settings: &Value| -> String {
        settings["hooks"]["PreToolUse"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| {
                entry["matcher"]
                    .as_str()
                    .is_some_and(|m| m.contains("Bash"))
            })
            .and_then(|entry| entry["hooks"][0]["command"].as_str().map(str::to_owned))
            .expect("the Bash hook")
    };
    connect(&["--strict"]);
    let strict = bash_command(&settings());
    assert!(strict.contains("--block-review"), "{strict}");
    connect(&["--guard", "--operator"]);
    let default = bash_command(&settings());
    assert_ne!(default, strict);
    let call = json!({
        "session_id": "s-mcp-kept",
        "transcript_path": home.join("t.jsonl"),
        "hook_event_name": "PreToolUse",
        "cwd": host.project(),
        "tool_name": "Bash",
        "tool_input": {"command": ALLOWED},
        "tool_use_id": "toolu_mcp_kept",
    })
    .to_string();
    let said = "Claude Code's MCP tool calls did not go to the guard's hook";

    for matcher in ["mcp__.*", "*"] {
        let mut wired = settings();
        wired["hooks"]["PreToolUse"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["matcher"] != "mcp__.*" && entry["matcher"] != "*");
        wired["hooks"]["PreToolUse"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "matcher": matcher,
                "hooks": [{"type": "command", "command": strict}],
            }));
        let before = serde_json::to_string_pretty(&wired).unwrap() + "\n";
        std::fs::write(&file, &before).unwrap();
        let on = host.hook(Pro::On(1), "claude-code", &[], &call);
        assert_eq!(on.code, Some(0), "{matcher}: {on:?}");
        assert!(!on.stderr.contains(said), "{matcher}: {on:?}");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            before,
            "{matcher}: the guard hook already on the MCP calls is kept as it is"
        );
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    sorted[((sorted.len() as f64 * q) as usize).min(sorted.len() - 1)]
}

/// What asking costs per call of each agent when the
/// check is on and the daemon answers `allow` at once, over TLS as on a
/// host: 100 calls with the marker and 100 without, interleaved, on one
/// binary. Run by hand: `cargo test --release -p innerwarden --test
/// hook_second_floor_agents -- --ignored --nocapture` with
/// `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` (the marker path is set by
/// a debug-build variable).
#[test]
#[ignore = "measurement, run by hand"]
fn measure_the_cost_of_asking() {
    let host = Host::new();
    let daemon = Daemon::serve(
        200,
        &allow().to_string(),
        Duration::ZERO,
        Some(tls_config()),
    );
    for agent in AGENTS {
        let payload = host.shell(agent, ALLOWED);
        let time = |pro: Pro| {
            let started = Instant::now();
            let answer = host.ask(pro, agent, &payload);
            assert_eq!(reads_of(agent)(&answer), Call::Runs, "{agent}: {answer:?}");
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
            "{agent}: every call asked"
        );
        let mut paired: Vec<f64> = on.iter().zip(&off).map(|(a, b)| a - b).collect();
        for xs in [&mut off, &mut on, &mut paired] {
            xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
        }
        println!(
            "SECOND-FLOOR COST {agent} n=100 off p50={:.2} p95={:.2} | on p50={:.2} p95={:.2} | \
             paired added p50={:+.2} p95={:+.2} ms",
            percentile(&off, 0.5),
            percentile(&off, 0.95),
            percentile(&on, 0.5),
            percentile(&on, 0.95),
            percentile(&paired, 0.5),
            percentile(&paired, 0.95),
        );
    }
}
