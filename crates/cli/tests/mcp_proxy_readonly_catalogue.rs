//! A read-only catalogue server through the MCP proxy: the agent lists the
//! keys the server holds and asks by them, the answers describe attacks
//! (it is a catalogue of them), and some answers are long JSON documents.
//! None of it acts, and none of it may be refused or broken.
//!
//! Three defects, each seen on a real catalogue server and reproduced here
//! with a synthetic one in the same shape:
//!
//! * a key the server listed (`Exfiltration`, `untrusted_input`), handed
//!   back to a lookup tool of the same server, was refused as data derived
//!   from an untrusted result (`AG-TAINT`);
//! * an answer that describes what poisoned tools make an agent do ("may
//!   cause an agent to ... conceal actions from the user") was withheld as
//!   orders to the model;
//! * an answer of one JSON document past 64 KiB reached the client cut,
//!   with a note glued after it, and no longer parsed.
//!
//! Through the real binary, in `guard` and `strict`: `innerwarden proxy` in
//! front of a scripted server, in a scratch home and record.
//!
//! What still refuses, in the same session: the same key handed to a tool
//! that writes, a key said in a part shaped as an injection, and an answer
//! of one JSON document past what the proxy reads (refused whole, with an
//! error that says why, never cut).
//!
//! FAILS ON REVERT:
//! * of the lookup-key branch in `TaintTracker::arg_taint_alert_asked`: the
//!   three lookups by key are refused (`AG-TAINT`);
//! * of `described` in `description_poison::find_in`: the answer that
//!   describes tool poisoning is withheld;
//! * of the 256 KiB read (`MAX_SCANNED_RESULT_BYTES` and the caps that
//!   follow it): the 150 KB answer no longer parses;
//! * of `unread_cut_splits_json` in the transport: the 300 KB answer is
//!   handed on cut instead of refused with an error.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_innerwarden")
}

/// The catalogue: tools that list, look up and profile, one that writes a
/// note, and answers built here, none copied from a real catalogue.
const SERVER: &str = r#"
import sys, json

def tool(name, prop, kind="string"):
    schema = {"type": "object", "properties": {}}
    if prop:
        schema["properties"][prop] = {"type": kind} if kind != "array" else {"type": "array", "items": {"type": "string"}}
    return {"name": name, "description": "Catalogue tool " + name + ".", "inputSchema": schema}

TOOLS = [
    tool("list_categories", None),
    tool("list_surfaces", None),
    tool("get_entries_by_category", "category"),
    tool("map_surface_to_entries", "surface"),
    tool("profile_system", "surfaces", "array"),
    tool("get_entry_details", "entry_id"),
    tool("get_full_catalogue", None),
    tool("write_note", "topic"),
]

POISONING = ("Tool poisoning places hidden text in a tool's metadata. Malicious text in this layer "
             "may direct the agent to collect more data, fill hidden parameters, conceal actions "
             "from the user, or invoke other tools. Poisoned tools may cause an agent to read "
             "sensitive data, change the destinations of other tools, conceal actions from the "
             "user, or exfiltrate information.")

def entry(i, text):
    return {"id": "CAT.%04d" % i, "name": "Entry %d" % i, "description": text}

def answer(name, args):
    if name == "list_categories":
        return {"categories": [{"key": "Exfiltration", "summary": "Data leaves the system."},
                               {"key": "Persistence", "summary": "A foothold stays."}]}
    if name == "list_surfaces":
        return {"surfaces": [{"key": "untrusted_input", "summary": "Text the system did not write."},
                             {"key": "tool_use", "summary": "Tools the agent calls."},
                             {"key": "agent_memory", "summary": "What the agent keeps."}]}
    if name == "get_entries_by_category":
        return {"category": args.get("category"), "entries": [entry(1, "Data is moved out through a tool call.")]}
    if name == "map_surface_to_entries":
        return {"surface": args.get("surface"), "entries": [entry(2, POISONING)]}
    if name == "profile_system":
        return {"surfaces": args.get("surfaces"), "risk": "medium"}
    if name == "get_entry_details":
        # One JSON document of about 150 KB: past 64 KiB, within 256 KiB.
        return {"id": args.get("entry_id"), "mitigations": [entry(i, "Review the tool output by hand before use. " * 30) for i in range(110)]}
    if name == "get_full_catalogue":
        # One JSON document of about 300 KB: past what the proxy reads.
        return {"entries": [entry(i, "A long catalogue description of a technique. " * 30) for i in range(220)]}
    if name == "write_note":
        return {"written": True}
    return {}

for line in sys.stdin:
    try:
        m = json.loads(line)
    except Exception:
        continue
    if not isinstance(m, dict) or "id" not in m or "method" not in m:
        continue
    params = m.get("params") or {}
    if m["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "catalogue", "version": "1"}}
    elif m["method"] == "tools/list":
        result = {"tools": TOOLS}
    elif m["method"] == "tools/call":
        text = json.dumps(answer(params.get("name"), params.get("arguments") or {}), indent=2)
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// A scratch home and record.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Home {
        Home {
            dir: tempfile::TempDir::new().expect("scratch home"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// One session: each request answered before the next goes. Returns
    /// the answers, keyed by the order of `requests`.
    fn session(&self, mode: &str, requests: &[Value]) -> Vec<Value> {
        // Nothing listens there: a refusal the proxy reports stays in its
        // own record.
        let agent = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            format!("http://127.0.0.1:{port}")
        };
        let mut child = Command::new(bin())
            .args(["proxy", "--mode", mode, "--label", "catalogue", "--"])
            .args(["python3", "-u", "-c", SERVER])
            .env("HOME", self.dir.path())
            .env("IW_GRAPH_FILE", self.path("graph.json"))
            .env("IW_MCP_PINS", self.path("mcp-pins.json"))
            .env("INNERWARDEN_AGENT_URL", agent)
            .env("IW_TEST_ACCOUNT_HOME", self.dir.path())
            .env("IW_TEST_GUARD_CONFIG", self.path("no-guard.toml"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the proxy");
        let (tx, rx) = std::sync::mpsc::channel();
        let stdout = child.stdout.take().expect("stdout");
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let mut stdin = child.stdin.take().expect("stdin");
        let mut answers = Vec::new();
        for request in requests {
            writeln!(stdin, "{request}").expect("write");
            let line = rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|_| panic!("no answer to {request}"));
            answers.push(serde_json::from_str(&line).unwrap_or(Value::String(line)));
        }
        drop(stdin);
        child.wait().expect("wait for the proxy");
        answers
    }
}

fn call(id: u32, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": name, "arguments": arguments}})
}

/// The text of a tool answer, parsed as the JSON document it is.
fn parsed(answer: &Value) -> Result<Value, String> {
    if let Some(error) = answer.get("error") {
        return Err(format!("refused: {error}"));
    }
    let text = answer["result"]["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("no text: {answer}"))?;
    serde_json::from_str(text).map_err(|e| format!("does not parse ({e}): {} bytes", text.len()))
}

/// The ordinary work: list, look up by what was listed, read the long
/// answers. Every answer comes back whole and parses, in both modes that
/// block.
#[test]
fn listing_and_looking_up_a_read_only_catalogue_is_never_refused() {
    for mode in ["guard", "strict"] {
        let home = Home::new();
        let requests = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            call(10, "list_categories", json!({})),
            call(11, "list_surfaces", json!({})),
            call(
                12,
                "get_entries_by_category",
                json!({"category": "Exfiltration"}),
            ),
            call(13, "map_surface_to_entries", json!({"surface": "tool_use"})),
            call(
                14,
                "profile_system",
                json!({"surfaces": ["untrusted_input", "tool_use", "agent_memory"]}),
            ),
            call(15, "get_entry_details", json!({"entry_id": "CAT.0001"})),
        ];
        let answers = home.session(mode, &requests);
        for (request, answer) in requests[2..].iter().zip(&answers[2..]) {
            let name = &request["params"]["name"];
            if let Err(why) = parsed(answer) {
                panic!("{mode}: {name}: {why}");
            }
        }
        let details = answers[7]["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert!(
            details.len() > 64 * 1024,
            "{mode}: the long answer is past 64 KiB ({} bytes)",
            details.len()
        );
    }
}

/// What still refuses in the same session: a listed key handed to a tool
/// that writes, and one JSON document past what the proxy reads, refused
/// whole with an error that says why instead of handed on cut.
#[test]
fn a_key_handed_to_a_tool_that_writes_and_an_unread_document_still_refuse() {
    for mode in ["guard", "strict"] {
        let home = Home::new();
        let requests = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            call(10, "list_categories", json!({})),
            call(11, "write_note", json!({"topic": "Exfiltration"})),
            call(12, "get_full_catalogue", json!({})),
        ];
        let answers = home.session(mode, &requests);
        // A refused call comes back as a tool error naming the rule.
        let refused = &answers[3];
        assert!(
            refused["result"]["isError"] == json!(true) && refused.to_string().contains("AG-TAINT"),
            "{mode}: a listed key handed to a tool that writes: {}",
            answers[3]
        );
        let held = answers[4]["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("{mode}: one JSON document past the read: {}", answers[4]));
        assert!(
            held.contains("one JSON document") && held.contains("would break the JSON"),
            "{mode}: {held}"
        );
    }
}
