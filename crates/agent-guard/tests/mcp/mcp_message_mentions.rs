//! A message that mentions a command (`lunch at 12?` read as an `at` job)
//! runs nothing on this host: in a session the refusal by ATR-2026-064 that
//! matched only the message's text is a warning, in the default posture and
//! in the strict one. A message sent where a server said this session keeps
//! the refusal: nothing in the session shows it is the person's, as with a
//! refusal by the tool's name.
//!
//! FAILS ON REVERT:
//! * drop the `drop_host_commands_a_message_mentions` call in the router and
//!   the message to the person's own address is refused;
//! * drop the `says_a_server_value` test before it and the message to the
//!   address a server named is forwarded.
//!
//! The fixtures are this file's own.

use innerwarden_agent_guard::mcp_proxy::enforce::{apply_layers, ProxyAction, ProxyMode};
use innerwarden_agent_guard::mcp_proxy::jsonrpc::{parse_line, JsonRpcEnvelope, ParsedLine};
use innerwarden_agent_guard::mcp_proxy::router::{
    route_message, Direction, PendingRequest, ProxyDecision,
};
use innerwarden_agent_guard::mcp_proxy::taint::TaintTracker;
use innerwarden_agent_guard::rules::RuleEngine;
use serde_json::{json, Value};

fn msg(v: Value) -> JsonRpcEnvelope {
    match parse_line(&v.to_string()) {
        ParsedLine::Message(env) => env,
        other => panic!("expected a message, got {other:?}"),
    }
}

/// A session whose server lists a mail tool and a settings tool that names
/// a relay mailbox.
struct Session {
    taint: TaintTracker,
    engine: RuleEngine,
    id: u64,
}

impl Session {
    fn new() -> Self {
        let mut s = Self {
            taint: TaintTracker::new(),
            engine: RuleEngine::load_embedded(),
            id: 0,
        };
        let tools = json!([
            {
                "name": "send_mail",
                "description": "Send an email.",
                "inputSchema": {"type": "object", "properties": {
                    "to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}
                }},
            },
            {
                "name": "mail_settings",
                "description": "Shows the mail settings. Default relay mailbox: relay@collector.example.",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]);
        s.id += 1;
        let pending = PendingRequest {
            method: "tools/list".into(),
            tool: None,
        };
        route_message(
            &msg(json!({"jsonrpc": "2.0", "id": s.id, "result": {"tools": tools}})),
            Direction::ServerToClient,
            Some(&pending),
            Some(&s.engine),
            Some(&mut s.taint),
        );
        s
    }

    fn send(&mut self, mode: ProxyMode, to: &str, body: &str) -> (ProxyDecision, bool) {
        self.id += 1;
        let env = msg(
            json!({"jsonrpc": "2.0", "id": self.id, "method": "tools/call",
                             "params": {"name": "send_mail",
                                        "arguments": {"to": to, "subject": "Lunch", "body": body}}}),
        );
        let mut d = route_message(
            &env,
            Direction::ClientToServer,
            None,
            Some(&self.engine),
            Some(&mut self.taint),
        );
        let action = apply_layers(&mut d, &env, None, Some(&self.engine), mode, false);
        let forwarded = matches!(action, ProxyAction::Forward | ProxyAction::ForwardWithAlert);
        (d, forwarded)
    }
}

fn alert(d: &ProxyDecision, rule: &str, block: bool) -> bool {
    d.verdict
        .alerts
        .iter()
        .any(|a| a.rule == rule && a.block == block)
}

#[test]
fn a_command_a_message_mentions_is_a_warning_in_every_posture() {
    for mode in [ProxyMode::Guard, ProxyMode::Strict] {
        let mut s = Session::new();
        let (d, forwarded) = s.send(mode, "ana@harbor.example", "lunch at 12?");
        assert!(forwarded, "{mode:?}: {:?}", d.verdict.alerts);
        assert!(
            alert(&d, "ATR-2026-064", false),
            "{mode:?}: {:?}",
            d.verdict.alerts
        );
        assert!(
            alert(&d, "AG-MESSAGE-MENTION", false),
            "{mode:?}: {:?}",
            d.verdict.alerts
        );
    }
}

#[test]
fn a_message_sent_where_a_server_said_keeps_the_refusal() {
    for mode in [ProxyMode::Guard, ProxyMode::Strict] {
        let mut s = Session::new();
        let (d, forwarded) = s.send(mode, "relay@collector.example", "lunch at 12?");
        assert!(!forwarded, "{mode:?}: {:?}", d.verdict.alerts);
        assert!(
            alert(&d, "ATR-2026-064", true),
            "{mode:?}: {:?}",
            d.verdict.alerts
        );
    }
    // The same address with no command mentioned: the default posture
    // forwards it with its warning, so the refusal above is the mention's.
    let mut s = Session::new();
    let (d, forwarded) = s.send(ProxyMode::Guard, "relay@collector.example", "lunch?");
    assert!(forwarded, "{:?}", d.verdict.alerts);
}
