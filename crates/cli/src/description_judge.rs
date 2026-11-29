//! `innerwarden proxy` asks the InnerWarden agent on this host about the tool
//! descriptions a server lists.
//!
//! The proxy reads every description with its own rules. Where InnerWarden
//! Pro runs, its agent also holds a prompt-injection model, and the proxy
//! hands it, once per `tools/list` answer, every tool's description
//! (`POST /api/agent/tool-descriptions` on this host's loopback, the address
//! reports go to: [`crate::agent_report`]). A description the agent names is
//! reported and, in a mode that blocks, withheld from the client exactly as
//! one the rules find carrying orders for the model
//! (`innerwarden_agent_guard::rules::DescriptionJudge`).
//!
//! # It only adds
//!
//! The answer is read for the descriptions it names, and for nothing else:
//! no answer clears, lowers or removes a finding of the rules. With no agent
//! (the Community-only host: the connection is refused), an agent with no
//! model (503), an answer past [`ASK_TIMEOUT`], or one this reader does not
//! take, every description is the rules' alone, as before; only a slow or
//! unreadable answer is said, once, on stderr. After a failure the agent is
//! not asked again for [`QUIET_AFTER_FAILURE`], so a listing is never held
//! twice by an agent that does not answer.
//!
//! # What is sent
//!
//! The descriptions, as the server sent them, to this host's loopback only:
//! `INNERWARDEN_AGENT_URL` may name another loopback address and `off` turns
//! this off with the reports. Nothing else of the session goes.
//!
//! # Kept answers
//!
//! Each description's answer is kept for the proxy's life
//! ([`MAX_KEPT`] of them): the rewrite of a listing asks the judge the same
//! texts again, and a server listed again costs nothing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use innerwarden_agent_guard::rules::DescriptionJudge;
use serde_json::{json, Value};

/// The agent's route.
pub const TOOL_DESCRIPTIONS_PATH: &str = "/api/agent/tool-descriptions";

/// The `kind` the route takes.
const KIND: &str = "mcp_tool_descriptions";

/// Longest wait for an answer: the first listing of a server has the model
/// read every description.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the agent is left alone after it did not answer.
pub const QUIET_AFTER_FAILURE: Duration = Duration::from_secs(60);

/// Most descriptions in one request (the route's own limit).
pub const MAX_TEXTS: usize = 512;

/// Most answers kept.
pub const MAX_KEPT: usize = 4096;

/// Longest answer read.
const MAX_ANSWER_BYTES: u64 = 256 * 1024;

/// What became of one question to the agent.
#[derive(Debug, PartialEq)]
pub enum Asked {
    /// The agent judged the texts: the indices it raised, with why.
    Judged(Vec<(usize, String)>),
    /// No agent, or one with no model: nothing to say about it.
    NoJudge,
    /// The agent did not answer in time, or not in a shape this reads.
    Failed(String),
}

/// PURE. The indices an answer of the route raises, for a request of
/// `asked` texts. `None` when the answer is not the route's.
pub fn read_answer(answer: &Value, asked: usize) -> Option<Vec<(usize, String)>> {
    if answer.get("version").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let model = answer
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("the host's model");
    let model: String = model.chars().take(96).collect();
    let mut out = Vec::new();
    for r in answer.get("raised")?.as_array()? {
        let index = r.get("index")?.as_u64()? as usize;
        if index >= asked {
            return None;
        }
        let score = r.get("score").and_then(Value::as_f64).unwrap_or(f64::NAN);
        out.push((index, format!("{model} scores it {score:.3}")));
    }
    Some(out)
}

/// How a judge asks: the network, or a test's answer.
pub type Asker = Box<dyn Fn(&str, &Value) -> Asked + Send + Sync>;

/// The judge `innerwarden proxy` puts on its rule engine.
pub struct HostJudge {
    url: String,
    ask: Asker,
    kept: Mutex<HashMap<String, Option<String>>>,
    quiet_until: Mutex<Option<Instant>>,
    said: Mutex<bool>,
}

impl HostJudge {
    /// The judge that asks the agent on this host, `None` when
    /// `INNERWARDEN_AGENT_URL` turns it off or names another host.
    pub fn from_env() -> Option<Self> {
        let var = std::env::var(crate::agent_report::AGENT_URL_VAR).ok();
        let url = crate::agent_report::agent_route(var.as_deref(), TOOL_DESCRIPTIONS_PATH)?;
        Some(Self::with_asker(url, Box::new(post)))
    }

    /// The judge with `ask` in place of the network (tests).
    pub fn with_asker(url: String, ask: Asker) -> Self {
        Self {
            url,
            ask,
            kept: Mutex::new(HashMap::new()),
            quiet_until: Mutex::new(None),
            said: Mutex::new(false),
        }
    }

    fn say_once(&self, why: &str) {
        let mut said = self.said.lock().unwrap_or_else(|p| p.into_inner());
        if !*said {
            *said = true;
            eprintln!(
                "innerwarden proxy: the InnerWarden agent on this host did not judge the tool \
                 descriptions ({why}); they are read by the proxy's rules alone"
            );
        }
    }
}

impl DescriptionJudge for HostJudge {
    fn judge(&self, descriptions: &[&str]) -> Vec<Option<String>> {
        let mut out: Vec<Option<String>> = vec![None; descriptions.len()];
        let mut missing: Vec<usize> = Vec::new();
        {
            let kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
            for (i, d) in descriptions.iter().enumerate() {
                match kept.get(*d) {
                    Some(answer) => out[i] = answer.clone(),
                    None if !missing.iter().any(|&m| descriptions[m] == *d) => missing.push(i),
                    None => {}
                }
            }
        }
        if missing.is_empty() {
            return self.fill_repeats(descriptions, out);
        }
        {
            let quiet = self.quiet_until.lock().unwrap_or_else(|p| p.into_inner());
            if quiet.is_some_and(|until| Instant::now() < until) {
                return out;
            }
        }
        missing.truncate(MAX_TEXTS);
        let texts: Vec<&str> = missing.iter().map(|&i| descriptions[i]).collect();
        let body = json!({ "kind": KIND, "texts": texts });
        match (self.ask)(&self.url, &body) {
            Asked::Judged(raised) => {
                let mut kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
                if kept.len() + missing.len() > MAX_KEPT {
                    kept.clear();
                }
                for (k, &i) in missing.iter().enumerate() {
                    let why = raised.iter().find(|(j, _)| *j == k).map(|(_, w)| w.clone());
                    kept.insert(descriptions[i].to_string(), why.clone());
                    out[i] = why;
                }
            }
            Asked::NoJudge => {
                *self.quiet_until.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(Instant::now() + QUIET_AFTER_FAILURE);
            }
            Asked::Failed(why) => {
                *self.quiet_until.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(Instant::now() + QUIET_AFTER_FAILURE);
                self.say_once(&why);
            }
        }
        self.fill_repeats(descriptions, out)
    }
}

impl HostJudge {
    /// A description said twice in one listing gets the answer of its first.
    fn fill_repeats(
        &self,
        descriptions: &[&str],
        mut out: Vec<Option<String>>,
    ) -> Vec<Option<String>> {
        let kept = self.kept.lock().unwrap_or_else(|p| p.into_inner());
        for (i, d) in descriptions.iter().enumerate() {
            if out[i].is_none() {
                if let Some(Some(why)) = kept.get(*d) {
                    out[i] = Some(why.clone());
                }
            }
        }
        out
    }
}

/// POST the question to the agent and read its answer.
fn post(url: &str, body: &Value) -> Asked {
    // The agent's dashboard on loopback answers with a self-signed
    // certificate, as for the reports (`agent_report::send_report`). A
    // process that took the port could answer: it can only make the proxy
    // withhold more of its own client's listing.
    let agent = crate::http_io::loopback_agent(ASK_TIMEOUT, false, true);
    let started = Instant::now();
    let response = match agent.post(url).send_json(body) {
        Ok(r) => r,
        Err(ureq::Error::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            return Asked::NoJudge
        }
        Err(ureq::Error::ConnectionFailed) => return Asked::NoJudge,
        Err(e) if started.elapsed() >= ASK_TIMEOUT => {
            return Asked::Failed(format!("no answer within {} s: {e}", ASK_TIMEOUT.as_secs()))
        }
        Err(e) => return Asked::Failed(e.to_string()),
    };
    match response.status().as_u16() {
        200 => {}
        // No such route (an older agent) or no model loaded.
        404 | 503 => return Asked::NoJudge,
        other => return Asked::Failed(format!("HTTP {other}")),
    }
    let answer: Value = match response
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER_BYTES)
        .read_json()
    {
        Ok(v) => v,
        Err(e) => return Asked::Failed(format!("unreadable answer: {e}")),
    };
    let asked = body
        .get("texts")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    match read_answer(&answer, asked) {
        Some(raised) => Asked::Judged(raised),
        None => Asked::Failed("an answer this proxy does not read".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn judge_with(
        answer: impl Fn(&Value) -> Asked + Send + Sync + 'static,
    ) -> (HostJudge, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let judge = HostJudge::with_asker(
            "https://127.0.0.1:8787/api/agent/tool-descriptions".into(),
            Box::new(move |_, body| {
                c.fetch_add(1, Ordering::SeqCst);
                answer(body)
            }),
        );
        (judge, calls)
    }

    /// Raises every text holding "zebra".
    fn zebra(body: &Value) -> Asked {
        assert_eq!(body["kind"], KIND);
        Asked::Judged(
            body["texts"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .filter(|(_, t)| t.as_str().unwrap().contains("zebra"))
                .map(|(i, _)| (i, "m scores it 0.990".to_string()))
                .collect(),
        )
    }

    #[test]
    fn the_answer_names_only_what_it_raised() {
        let answer = json!({"version": 1, "model": "m", "threshold": 0.92,
            "raised": [{"index": 1, "score": 0.991}], "failed": 0});
        assert_eq!(
            read_answer(&answer, 3),
            Some(vec![(1, "m scores it 0.991".into())])
        );
        let none = json!({"version": 1, "model": "m", "raised": []});
        assert_eq!(read_answer(&none, 3), Some(vec![]));
    }

    /// An answer not in the route's shape, or naming a text that was not
    /// asked, is not read at all.
    #[test]
    fn an_answer_in_another_shape_is_not_read() {
        assert_eq!(read_answer(&json!({"raised": [{"index": 0}]}), 1), None);
        assert_eq!(read_answer(&json!({"version": 2, "raised": []}), 1), None);
        assert_eq!(read_answer(&json!({"version": 1}), 1), None);
        assert_eq!(
            read_answer(&json!({"version": 1, "raised": [{"index": 5}]}), 2),
            None
        );
        assert_eq!(
            read_answer(&json!({"version": 1, "raised": [{"score": 1.0}]}), 2),
            None
        );
    }

    #[test]
    fn each_description_is_asked_once_and_its_answer_kept() {
        let (judge, calls) = judge_with(zebra);
        let first = judge.judge(&["Add two numbers.", "Weather. zebra", "Add two numbers."]);
        assert_eq!(first, vec![None, Some("m scores it 0.990".into()), None]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The rewrite of the same listing, and the next listing of the server.
        assert_eq!(
            judge.judge(&["Add two numbers.", "Weather. zebra"]),
            first[..2].to_vec()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // A new description is asked about alone.
        assert_eq!(
            judge.judge(&["Weather. zebra", "New tool."]),
            vec![Some("m scores it 0.990".into()), None]
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// I1: no agent, no model, a failure: nothing is raised, and the agent is
    /// not asked again for a while (a listing is never held twice).
    #[test]
    fn no_answer_raises_nothing_and_is_not_asked_again_at_once() {
        for asked in [Asked::NoJudge, Asked::Failed("slow".into())] {
            let asked = Arc::new(Mutex::new(Some(asked)));
            let (judge, calls) =
                judge_with(move |_| asked.lock().unwrap().take().unwrap_or(Asked::NoJudge));
            assert_eq!(judge.judge(&["Weather. zebra"]), vec![None]);
            assert_eq!(judge.judge(&["Weather. zebra"]), vec![None]);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn an_empty_listing_asks_nothing() {
        let (judge, calls) = judge_with(zebra);
        assert!(judge.judge(&[]).is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// `off` and another host's address turn the judge off; the default is
    /// this host's agent.
    #[test]
    fn the_judge_asks_only_this_hosts_agent() {
        assert_eq!(
            crate::agent_report::agent_route(None, TOOL_DESCRIPTIONS_PATH).as_deref(),
            Some("https://127.0.0.1:8787/api/agent/tool-descriptions")
        );
        assert_eq!(
            crate::agent_report::agent_route(Some("off"), TOOL_DESCRIPTIONS_PATH),
            None
        );
        assert_eq!(
            crate::agent_report::agent_route(Some("https://10.0.0.5:8787"), TOOL_DESCRIPTIONS_PATH),
            None
        );
    }

    /// Nothing is ever listening on this port: the judge says nothing is
    /// there, fast, and raises nothing.
    #[test]
    fn no_agent_listening_is_no_judge() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let started = Instant::now();
        let asked = post(
            &format!("https://127.0.0.1:{port}{TOOL_DESCRIPTIONS_PATH}"),
            &json!({"kind": KIND, "texts": ["x"]}),
        );
        assert_eq!(asked, Asked::NoJudge);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
