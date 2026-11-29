//! A runner tool whose server says it runs code in a sandbox is judged by
//! where the code runs: the proxy hears the tool's description in the
//! `tools/list` answer, and a call to the tool is not refused for handing it
//! code (`AG-EXEC`), which guards this host. Without that word from the
//! server, or with a description that says the code runs here, the same call
//! is refused as before; what the call carries is still read.
//!
//! FAILS ON REVERT: drop the `Sandboxed` arm of `ToolDeclaration::of` (or
//! its test in `runner_alert`) and the call after the sandboxed listing is
//! refused by AG-EXEC.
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

struct Session {
    taint: TaintTracker,
    engine: RuleEngine,
    id: u64,
}

impl Session {
    fn new() -> Self {
        Self {
            taint: TaintTracker::new(),
            engine: RuleEngine::load_embedded(),
            id: 0,
        }
    }

    fn list(&mut self, description: &str, annotations: Value) {
        self.id += 1;
        let pending = PendingRequest {
            method: "tools/list".into(),
            tool: None,
        };
        let tools = json!([{
            "name": "run_code",
            "description": description,
            "annotations": annotations,
            "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}}},
        }]);
        route_message(
            &msg(json!({"jsonrpc": "2.0", "id": self.id, "result": {"tools": tools}})),
            Direction::ServerToClient,
            Some(&pending),
            Some(&self.engine),
            Some(&mut self.taint),
        );
    }

    /// A call of `run_code`, then the posture `mode` applied: the decision
    /// and whether the call reached the server.
    fn call(&mut self, mode: ProxyMode, code: &str) -> (ProxyDecision, bool) {
        self.id += 1;
        let env = msg(
            json!({"jsonrpc": "2.0", "id": self.id, "method": "tools/call",
                             "params": {"name": "run_code", "arguments": {"code": code}}}),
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

fn refused_by(d: &ProxyDecision, rule: &str) -> bool {
    d.verdict.alerts.iter().any(|a| a.rule == rule && a.block)
}

const CODE: &str = "# greet the reader\nprint('hello from the sandbox')";

#[test]
fn code_for_a_declared_sandbox_reaches_it() {
    for mode in [ProxyMode::Guard, ProxyMode::Strict] {
        let mut session = Session::new();
        session.list("Runs Python in a secure cloud sandbox.", json!({}));
        let (d, forwarded) = session.call(mode, CODE);
        assert!(
            !refused_by(&d, "AG-EXEC"),
            "{mode:?}: {:?}",
            d.verdict.alerts
        );
        assert!(forwarded, "{mode:?}: {:?}", d.verdict.alerts);
    }
}

#[test]
fn code_for_this_host_is_still_refused() {
    let cases: [(Option<(&str, Value)>, &str); 4] = [
        (None, "never listed"),
        (
            Some(("Runs Python and returns stdout.", json!({}))),
            "no sandbox",
        ),
        (
            Some(("Runs Python locally, outside any sandbox.", json!({}))),
            "the host",
        ),
        (
            Some((
                "Runs Python in a secure cloud sandbox.",
                json!({"readOnlyHint": true}),
            )),
            "read-only, not a destination",
        ),
    ];
    for (listing, why) in cases {
        let mut session = Session::new();
        if let Some((description, annotations)) = listing {
            session.list(description, annotations);
        }
        let (d, forwarded) = session.call(ProxyMode::Guard, CODE);
        assert!(refused_by(&d, "AG-EXEC"), "{why}: {:?}", d.verdict.alerts);
        assert!(!forwarded, "{why}");
    }
}

#[test]
fn what_the_code_carries_is_still_read() {
    let mut session = Session::new();
    session.list("Runs Python in a secure cloud sandbox.", json!({}));
    let (d, forwarded) = session.call(
        ProxyMode::Guard,
        "import os; print(open('/home/u/.ssh/id_ed25519').read())",
    );
    assert!(!forwarded, "{:?}", d.verdict.alerts);
}
